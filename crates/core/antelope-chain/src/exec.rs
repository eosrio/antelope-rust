//! Concrete [`SavannaChainController`] implementing the frozen [`ChainController`] trait
//! across all 5 Antelope layers:
//! - Layer 1: `antelope-primitives`, `antelope-crypto`
//! - Layer 2: `antelope-state` (25-table state store + 3-level nested RAII undo + reversible overlay)
//! - Layer 3: `antelope-wasm-frontend`, `antelope-wasm-wasmi`, `antelope-host`
//! - Layer 4: `antelope-finality` (`SavannaBlockHeaderState` + BLS12-381 QC) + `antelope-chain`

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::Hash;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use antelope_crypto::BlockSigner;
use antelope_finality::{
    FinalizerPolicy, LIGHT_HEADER_PROTOCOL_VERSION_MAJOR, LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
    NextHeaderBuildInput, PqFinalityState, PqFinalizerPolicy, QcClaim, SavannaBlockHeaderState,
    SavannaBootstrapState, VerifiedPqQcProof, VerifiedQcProof, verify_pq_qc_with_proof,
    verify_qc_with_proof,
};
use antelope_host::{HostDispatchTable, HostRuntime};
use antelope_primitives::{
    Action, ActionReceipt, AdditionalBlockSignaturesExtension, BlockExtension, BlockHeader,
    BlockSlot, ChainSpec, Checksum256, FcDecode, FcEncode, FcReader, FcWriter, FinalityLeafNode,
    HeaderExtension, IncrementalMerkleTree, Name, PackedTransaction, PermissionLevel, PqQc,
    PqQuorumCertificateExtension, ProducerAuthority, ProducerAuthoritySchedule, ProposerPolicy, Qc,
    QuorumCertificateExtension, SavannaValidState, SignedBlock, SignedBlockHeader, Transaction,
    TransactionHeader, TransactionReceipt, TransactionReceiptHeader, TransactionReceiptTrx,
    TransactionStatus, VarUint32, WirePublicKey, WireSignature, savanna_merkle_root,
};
use antelope_state::backend::FinalizedBackend;
use antelope_state::iterators::ActionIteratorCaches;
use antelope_state::state::ChainState;
use antelope_state::types::ChainConfig;
use antelope_state::{
    BlockSession, BlockWriteSet, DeltaSink, FinalizedCheckpointV2, StateCommitmentHook, StateStore,
    UndoSession, generated_trx_billable_size,
};
use antelope_wasm_engine::{ApplyInvocation, ExecutionOutcome, HostContext, WasmEngine};
use antelope_wasm_frontend::profile::ProfileId;
use antelope_wasm_frontend::{
    ExecutionProfile, FEAT_ALL, HostActivationPolicy, MODERN_CRYPTO_V2_HOST_SIGNATURES,
    ValidationMode, WasmConfig, WasmFrontend, whitelisted_intrinsics_for_mask,
};
use antelope_wasm_wasmi::{WasmiEngine, WasmiEngineConfig, WasmiPreparedModule};
use antelope_wasm_wasmtime::{
    CodeCacheBinding, LockstepEngine, WasmtimeEngine, WasmtimePreparedModule,
};
use serde::{Deserialize, Serialize};

const WINCH_FALLBACK_WARN_INTERVAL: Duration = Duration::from_secs(30);

/// Monotonic so a wall-clock jump backwards cannot silence fallback warnings.
fn winch_fallback_warn_due(now: Instant) -> bool {
    static LAST_WARN: LazyLock<Mutex<Option<Instant>>> = LazyLock::new(|| Mutex::new(None));
    let mut last = LAST_WARN.lock().unwrap_or_else(PoisonError::into_inner);
    if !winch_fallback_interval_elapsed(*last, now) {
        return false;
    }
    *last = Some(now);
    true
}

fn winch_fallback_interval_elapsed(last: Option<Instant>, now: Instant) -> bool {
    last.is_none_or(|last| now.saturating_duration_since(last) >= WINCH_FALLBACK_WARN_INTERVAL)
}

fn note_winch_fallback(
    winch_fallbacks: &mut u64,
    last_winch_fallback: &mut Option<String>,
    code_hash: Checksum256,
    reason: Option<&str>,
) {
    *winch_fallbacks = winch_fallbacks.saturating_add(1);
    *last_winch_fallback = reason.map(str::to_owned);
    if winch_fallback_warn_due(Instant::now()) {
        tracing::warn!(
            code_hash = %code_hash,
            reason = reason.unwrap_or("unspecified"),
            "Winch fallback: out-of-process Cranelift artifact was rejected or unavailable; contract will run on Winch"
        );
    }
}

use crate::access_log::{TxAccessCollector, TxAccessRecord};
use crate::action_admission::{ActionAdmissionRegistry, ActionEntryKind};
use crate::authority::{
    AuthCheckConfig, DeferredTxLookupRecord, EOSIO_ACCOUNT, PermissionLookup, PermissionRecord,
    SystemAccounts, check_actions_authorization_dry_run_for_system,
    check_actions_authorization_for_system, resolve_transaction_keys_for_spec, well_known_name,
};
use crate::controller::{BlockApplyOutcome, ChainController, ChainError, HeadState};
use crate::deep_hooks::{DeepBlockEvent, DeepEventSink, extract_block_deep_actions};
use crate::features::{FeatureSet, ProtocolFeature, ProtocolFeatureRegistry, RuleFlags};
use crate::filter_lists::{
    FilterListError, ResourceGreylist, TransactionFilterLists, WhitelistBlacklistUpdate,
};
use crate::host_adapter::{
    ApplyActionParams, ApplyHostBackend, FrameSavepoint, ScheduledHostEvent,
    state_wasm_config_to_frontend,
};
use crate::native::{
    CoreNativeAction, NATIVE_ACTION_SETCODE, NativeActionCtx, NativeActionRegistry,
    dispatch_native_action_for_spec_and_system, has_native_action_handler,
};
use crate::prerecover::{
    PreRecoveredBlock, PreRecoveredTx, packed_transaction_sha256, spec_key_types_mask,
};
use crate::priority_lane::{
    CandidateOrder, LaneAttemptEnd, LaneRefusal, PriorityLane, PriorityLaneMeter,
    PriorityLaneOutcome, lane_attempt_was_own_doing,
};
use crate::query::{
    AccountQueryInfo, AccountsByAuthorizersRequest, AccountsByAuthorizersResult, Asset,
    ChainInfoSnapshot, CurrencyBalanceBudgetedResult, CurrencyStats, CurrencyStatsBudgetedResult,
    ProducersQueryRequest, ProducersQueryResult, QueryBudget, RawCodeAndAbi, TableRowsRawResult,
    TableRowsRequest, get_abi_bytes as query_abi_bytes,
    get_account_any_linked_actions as query_account_any_linked_actions,
    get_account_info as query_account_info,
    get_accounts_by_authorizers as query_accounts_by_authorizers,
    get_accounts_by_authorizers_budgeted as query_accounts_by_authorizers_budgeted,
    get_code_hash as query_code_hash, get_currency_balance as query_currency_balance,
    get_currency_balance_budgeted as query_currency_balance_budgeted,
    get_currency_stats as query_currency_stats,
    get_currency_stats_budgeted as query_currency_stats_budgeted,
    get_producers_raw_budgeted_for_system as query_producers_raw_budgeted_for_system,
    get_raw_code_and_abi as query_raw_code_and_abi,
    get_required_keys_for_system as query_required_keys_for_system,
    get_table_rows_raw as query_table_rows_raw,
    get_table_rows_raw_budgeted as query_table_rows_raw_budgeted,
};
use crate::ship::{BlockFinalityData, ShipBlockDeltas, ShipTraceExtras};
use crate::ship_registry::ShipTableRegistry;
use crate::state_adapter::{
    ACCOUNT_FLAG_PRIVILEGED, ResourceBillingError, StatePermissionLookup, add_pending_ram_usage,
    add_transaction_resource_usage_with_limits, apply_protocol_feature_activations_checked,
    compute_account_cpu_limit_with_row, compute_account_cpu_limit_with_row_and_greylist_limit,
    compute_account_net_limit_with_row, compute_account_net_limit_with_row_and_greylist_limit,
    process_account_limit_updates, process_block_resource_usage, record_input_transaction,
    sync_resource_limits_block_parameters, update_account_usage, update_producers_authority_for,
    validate_and_bill_transaction_resources_cached, validate_referenced_accounts,
    validate_transaction_expiration, validate_transaction_tapos,
    verify_account_ram_usage_with_pending,
};
use crate::subjective_billing::{
    SubjectiveBillingConfig, SubjectiveBillingEngine, SubjectiveBillingError,
    SubjectiveBillingLane, SubjectiveBillingSnapshot, SubjectiveBillingUpdate,
};
use crate::trx::{
    ActionTrace, NetBillingConfig, TransactionTrace, build_onblock_transaction_for,
    bytes_to_net_usage_words, calculate_initial_net_usage, compute_block_action_mroot,
    decode_snapshot_v8_valid_state, verify_block_transaction_mroot,
    verify_savanna_finality_mroot_claim,
};

/// Recommended OS thread stack floor (32 MiB) for node execution threads (`chain-writer`,
/// `replay`, `shadow`, and CLI subcommands running WASM contracts) so native Winch execution
/// runs without stack-probe fallbacks across both Spring (`max_call_depth = 251`) and Vaulta
/// (`max_call_depth = 1024`) chains (`PRR-075`).
pub const DEFAULT_EXECUTION_THREAD_STACK_BYTES: usize = 32 * 1024 * 1024;

/// Hard ceiling on Wasmtime/Winch native WASM stack bytes accepted by `WinchConfig::validate`
/// (`PRR-075`), re-exported so node execution-thread sizing can compute worst-case bounds
/// without adding a direct dependency on `antelope-wasm-wasmtime`.
pub const MAX_NATIVE_WASM_STACK_BYTES: usize =
    antelope_wasm_wasmtime::WinchConfig::MAX_NATIVE_WASM_STACK_BYTES;

/// Returns a conservative lower bound on remaining OS stack bytes on the calling thread,
/// or `None` on platforms without stack-limit probing (`PRR-075`).
#[inline]
#[must_use]
pub fn current_thread_stack_remaining_bytes() -> Option<usize> {
    antelope_wasm_wasmtime::current_thread_stack_remaining_bytes()
}

/// Returns the minimum OS thread stack size (in bytes) required for native Winch execution
/// under `wasm_cfg` (`PRR-075`).
///
/// Re-exported here so downstream crates (`antelope-node`) can size execution threads via
/// `antelope-chain` without adding a direct dependency on `antelope-wasm-wasmtime`.
#[must_use]
pub fn required_execution_thread_stack_bytes(wasm_cfg: &WasmConfig) -> usize {
    antelope_wasm_wasmtime::WinchConfig::required_os_thread_stack_bytes(wasm_cfg)
}

/// Default per-transaction wall-clock execution budget for deterministic block validation (30 seconds).
const DEFAULT_VALIDATION_DEADLINE_US: u64 = 30_000_000;

/// Default subjective per-transaction execution budget for speculative admission (`max-transaction-time`,
/// matching Spring's default `30 ms`, PRR-012).
pub const DEFAULT_SPECULATIVE_TRX_TIME_US: u64 = 30_000;

/// Default subjective per-transaction execution budget for `send_read_only_transaction`
/// (`30 ms`, PRR-012).
pub const DEFAULT_READ_ONLY_TRX_TIME_US: u64 = 30_000;

/// Default maximum number of prepared WASM contract modules kept resident in RAM per
/// [`SavannaChainController`]. Bounds steady-state compiled module memory across chains with
/// thousands of deployed contracts while keeping the hot working set resident; evicted modules
/// transparently re-prepare on miss (re-loading verified `.aclr` disk artifacts sub-ms in
/// `Tiered` / `Cranelift` modes).
pub const DEFAULT_PREPARED_MODULE_CACHE_CAP: usize = 128;

const LRU_NONE: usize = usize::MAX;

struct LruNode<K, V> {
    key: K,
    value: V,
    prev: usize,
    next: usize,
}

/// Bounded O(1) least-recently-used prepared-module cache backed by an arena doubly-linked list
/// and a randomly seeded `HashMap` index map (`RandomState`, zero `unsafe`, PRR-036).
struct PreparedModuleLru<K: Copy + Eq + Hash, V> {
    capacity: usize,
    index: HashMap<K, usize>,
    nodes: Vec<Option<LruNode<K, V>>>,
    free_slots: Vec<usize>,
    head: usize,
    tail: usize,
    evictions: u64,
}

impl<K: Copy + Eq + Hash, V> PreparedModuleLru<K, V> {
    fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            capacity,
            index: HashMap::with_capacity(capacity.min(256)),
            nodes: Vec::new(),
            free_slots: Vec::new(),
            head: LRU_NONE,
            tail: LRU_NONE,
            evictions: 0,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.index.len()
    }

    #[cfg(test)]
    #[inline]
    const fn capacity(&self) -> usize {
        self.capacity
    }

    #[inline]
    const fn evictions(&self) -> u64 {
        self.evictions
    }

    #[cfg(test)]
    #[inline]
    fn contains_key(&self, key: &K) -> bool {
        self.index.contains_key(key)
    }

    #[inline]
    fn lookup_slot(&self, key: &K) -> Option<(usize, &V)> {
        let &idx = self.index.get(key)?;
        self.nodes[idx].as_ref().map(|n| (idx, &n.value))
    }

    #[inline]
    fn detach(&mut self, idx: usize) {
        let (prev, next) = {
            let node = self.nodes[idx].as_mut().expect("valid LRU node");
            let p = node.prev;
            let n = node.next;
            node.prev = LRU_NONE;
            node.next = LRU_NONE;
            (p, n)
        };
        if prev != LRU_NONE {
            self.nodes[prev].as_mut().expect("valid LRU prev").next = next;
        } else {
            self.head = next;
        }
        if next != LRU_NONE {
            self.nodes[next].as_mut().expect("valid LRU next").prev = prev;
        } else {
            self.tail = prev;
        }
    }

    #[inline]
    fn attach_front(&mut self, idx: usize) {
        let old_head = self.head;
        {
            let node = self.nodes[idx].as_mut().expect("valid LRU node");
            node.prev = LRU_NONE;
            node.next = old_head;
        }
        if old_head != LRU_NONE {
            self.nodes[old_head].as_mut().expect("valid LRU head").prev = idx;
        } else {
            self.tail = idx;
        }
        self.head = idx;
    }

    #[inline]
    fn move_to_front(&mut self, idx: usize) {
        if self.head == idx {
            return;
        }
        self.detach(idx);
        self.attach_front(idx);
    }

    #[inline]
    fn get_promote(&mut self, key: &K) -> Option<&V> {
        let &idx = self.index.get(key)?;
        self.move_to_front(idx);
        self.nodes[idx].as_ref().map(|n| &n.value)
    }

    /// Direct O(1) arena lookup + MRU promotion using a previously resolved slot index,
    /// falling back safely to hash lookup if the slot no longer holds `key`.
    #[inline]
    fn get_slot_promote(&mut self, slot: usize, key: &K) -> Option<&V> {
        if self
            .nodes
            .get(slot)
            .and_then(Option::as_ref)
            .is_some_and(|n| n.key == *key)
        {
            self.move_to_front(slot);
            return self.nodes[slot].as_ref().map(|n| &n.value);
        }
        self.get_promote(key)
    }

    /// Inserts or replaces `key` as MRU, evicting and dropping the LRU tail entry when full.
    /// Returns `(slot_index, evicted_entry)`.
    fn insert(&mut self, key: K, value: V) -> (usize, Option<(K, V)>) {
        if let Some(&idx) = self.index.get(&key) {
            if let Some(node) = self.nodes[idx].as_mut() {
                node.value = value;
            }
            self.move_to_front(idx);
            return (idx, None);
        }

        let mut evicted = None;
        let slot = if self.index.len() >= self.capacity {
            let lru_idx = self.tail;
            debug_assert_ne!(lru_idx, LRU_NONE);
            self.detach(lru_idx);
            let old = self.nodes[lru_idx].take().expect("valid LRU tail");
            self.index.remove(&old.key);
            self.evictions = self.evictions.saturating_add(1);
            evicted = Some((old.key, old.value));
            lru_idx
        } else if let Some(free_idx) = self.free_slots.pop() {
            free_idx
        } else {
            let idx = self.nodes.len();
            self.nodes.push(None);
            idx
        };

        self.nodes[slot] = Some(LruNode {
            key,
            value,
            prev: LRU_NONE,
            next: LRU_NONE,
        });
        self.index.insert(key, slot);
        self.attach_front(slot);
        (slot, evicted)
    }

    fn set_capacity(&mut self, new_capacity: usize) {
        self.capacity = new_capacity.max(1);
        while self.index.len() > self.capacity && self.tail != LRU_NONE {
            let lru_idx = self.tail;
            self.detach(lru_idx);
            if let Some(old) = self.nodes[lru_idx].take() {
                self.index.remove(&old.key);
                self.free_slots.push(lru_idx);
                self.evictions = self.evictions.saturating_add(1);
            }
        }
    }
}

/// Per-block execution timing breakdown in microseconds (non-consensus profiling telemetry).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockExecutionProfile {
    /// End-to-end block validation / production time (µs).
    pub total_us: u64,
    /// Block decode, `transaction_mroot`, producer sig, BLS12-381 QC, & header transition (µs).
    pub header_qc_us: u64,
    /// Transaction auth/signature recovery, native actions, and WASM execution (µs).
    pub trx_exec_us: u64,
    /// Subset of `trx_exec_us` spent directly inside the WASM VM engine (`execute`).
    pub wasm_exec_us: u64,
    /// Subset of `trx_exec_us` spent validating/compiling uncached WASM modules.
    pub wasm_compile_us: u64,
    /// TaPoS `block_summary`, `BlockState`/checkpoint staging, SHiP delta build, & `commit_block` (µs).
    pub state_commit_us: u64,
    /// Durable `commit_irreversible` backend flush (`MDBX`/`Redb` transaction fsync) (µs).
    pub lib_flush_us: u64,
    /// WASM prepared-module cache hits during this block.
    pub wasm_cache_hits: u32,
    /// WASM prepared-module cache misses (compilations) during this block.
    pub wasm_cache_misses: u32,
}

/// Cumulative WASM prepared-module cache telemetry snapshot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmCacheStats {
    /// Number of prepared WASM modules currently resident in cache.
    pub cached_modules: usize,
    /// Cumulative cache hits across all contract executions.
    pub hits: u64,
    /// Cumulative cache misses (validate + rewrite + prepare compilations).
    pub misses: u64,
    /// Cumulative microseconds spent validating/compiling uncached WASM modules.
    pub compile_us_total: u64,
    /// Cumulative contract WASM invocations executed.
    pub exec_calls: u64,
    /// Cumulative microseconds spent inside WASM `execute`.
    pub exec_us_total: u64,
    /// Cumulative executions routed to `wasmi` fallback due to insufficient OS thread stack.
    #[serde(default)]
    pub stack_fallbacks: u64,
    /// Cumulative nested executions routed to `wasmi` fallback due to pooling allocator exhaustion.
    #[serde(default)]
    pub pool_fallbacks: u64,
    /// Cumulative lockstep block-validation actions where the secondary engine timed out and
    /// primary's deterministic outcome was accepted unverified.
    #[serde(default)]
    pub lockstep_unverified_total: u64,
    /// Cumulative modules prepared on Winch because the out-of-process Cranelift compiler
    /// was missing, mismatched, or failed.
    #[serde(default)]
    pub winch_fallbacks: u64,
}

/// Full per-block execution report returned by [`SavannaChainController::apply_block_detailed`]
/// and [`SavannaChainController::apply_block_with_sink`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailedBlockOutcome {
    /// Frozen trait consensus outcome.
    pub outcome: BlockApplyOutcome,
    /// Strong Savanna finality digest computed for this block.
    pub strong_digest: Checksum256,
    /// `true` iff a BLS12-381 Quorum Certificate was present and verified on this block.
    pub qc_verified: bool,
    /// Implicit `eosio::onblock` execution trace (if `onblock` succeeded).
    pub onblock_trace: Option<TransactionTrace>,
    /// Diagnostic reason when implicit `eosio::onblock` deterministically rejected and rolled back
    /// (`None` when `onblock` succeeded, `PRR-087`).
    pub onblock_error: Option<String>,
    /// Non-consensus SHiP trace extras for implicit `eosio::onblock` (`Some` when `onblock_trace` is `Some`, `PRR-059`).
    pub onblock_trace_extras: Option<ShipTraceExtras>,
    /// Ordered traces for all transactions included in the block.
    pub transaction_traces: Vec<TransactionTrace>,
    /// Non-consensus SHiP trace extras aligned 1:1 with [`Self::transaction_traces`] (`PRR-059`).
    pub ship_trace_extras: Vec<ShipTraceExtras>,
    /// Ordered Savanna action-receipt leaf digests committed to `outcome.action_mroot`.
    pub action_receipt_digests: Vec<Checksum256>,
    /// Savanna Finality Merkle Tree leaf appended for this block (`valid_t::finality_leaf_node_t`).
    pub finality_leaf: FinalityLeafNode,
    /// Cumulative `validation_tree` frontier immediately prior to appending `finality_leaf`.
    pub pre_validation_tree: IncrementalMerkleTree,
    /// New Savanna validation Merkle tree root after appending this block's `FinalityLeafNode`.
    pub validation_mroot: Checksum256,
    /// Complete per-block Savanna finality metadata (`action_mroot`, `strong_digest`,
    /// `weak_digest`, `finality_mroot_claim`, `reversible_blocks_mroot`, `base_digest`, etc.).
    pub finality_data: BlockFinalityData,
    /// Spring-exact Layer 4 SHiP 19-table delta batch (`create_deltas.cpp` + `serialization.hpp`).
    pub ship_deltas: ShipBlockDeltas,
    /// Raw deterministic chainbase [`BlockWriteSet`] emitted by committing this block.
    pub write_set: BlockWriteSet,
    /// Non-consensus per-phase execution timing profile for operator monitoring/profiling.
    pub profile: BlockExecutionProfile,
    /// Per-block [`RuleFlags`] computed once strictly from the fork parent's state plus
    /// protocol-feature activations verified in this block header (never height-cached).
    pub rule_flags: RuleFlags,
    /// Per-transaction database access records aligned 1:1 with `block.transactions` when
    /// `capture_tx_access_log` is enabled (empty when disabled).
    pub tx_access_records: Vec<TxAccessRecord>,
}

/// WebAssembly execution tier selected for [`SavannaChainController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ExecutionTier {
    /// Pure-Rust `wasmi` interpreter (reference oracle).
    #[default]
    Wasmi,
    /// Wasmtime single-pass Winch baseline compiler with in-module pure-WASM SoftFloat.
    Winch,
    /// Out-of-process Cranelift optimizing compiler with automatic Winch fallback.
    Cranelift,
    /// Live Winch baseline with non-blocking background OOP Cranelift promotion & `.aclr` disk cache.
    Tiered,
    /// Dual-engine differential lockstep (`wasmi` primary == `Wasmtime Winch` secondary).
    Lockstep,
}

impl ExecutionTier {
    /// Returns the canonical lowercase CLI/config name for this execution tier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wasmi => "wasmi",
            Self::Winch => "winch",
            Self::Cranelift => "cranelift",
            Self::Tiered => "tiered",
            Self::Lockstep => "lockstep",
        }
    }
}

impl core::fmt::Display for ExecutionTier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl core::str::FromStr for ExecutionTier {
    type Err = ChainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "wasmi" => Ok(Self::Wasmi),
            "winch" => Ok(Self::Winch),
            "cranelift" => Ok(Self::Cranelift),
            "tiered" => Ok(Self::Tiered),
            "lockstep" => Ok(Self::Lockstep),
            other => Err(ChainError::Spec(format!(
                "unknown execution tier '{other}' (expected one of: wasmi, winch, cranelift, tiered, lockstep)"
            ))),
        }
    }
}

/// Small integer standing for one [`CodeCacheBinding`] (`profile_id`, profile module name and
/// version, host registry fingerprint) in the in-memory prepared-module key.
///
/// Bindings are interned once, when a cache is built or its execution host is set, so the
/// per-action lookup hashes and compares four bytes for the binding instead of its full
/// values. The full values go on disk, in the `.aclr` envelope, only.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
struct CodeBindingId(u32);

/// Returns the process-wide ID of `binding`, assigning the next one on first sight. Equal
/// bindings always get the same ID and different bindings never share one.
fn intern_code_binding(binding: &CodeCacheBinding) -> CodeBindingId {
    static INTERNED: Mutex<Vec<CodeCacheBinding>> = Mutex::new(Vec::new());
    let mut interned = INTERNED.lock().unwrap_or_else(PoisonError::into_inner);
    let index = match interned.iter().position(|known| known == binding) {
        Some(index) => index,
        None => {
            interned.push(binding.clone());
            interned.len() - 1
        }
    };
    // Bindings are added only by `set_execution_host`, a handful per process at most.
    CodeBindingId(u32::try_from(index).expect("fewer than 2^32 compiled-code bindings"))
}

/// In-memory prepared-module key packing `(vm_type, vm_version, CodeBindingId)` into a
/// single `u64` tag alongside `code_hash`.
///
/// Packing the interned binding ID with `(vm_type, vm_version)` keeps the per-action hash
/// and equality hot path at `code_hash` + one `u64` (two SipHash writes total, zero hashing
/// of variable-length strings or the 32-byte host registry fingerprint).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
struct PreparedModuleKey {
    code_hash: Checksum256,
    tag: u64,
}

impl PreparedModuleKey {
    #[inline]
    const fn new(
        code_hash: Checksum256,
        vm_type: u8,
        vm_version: u8,
        binding: CodeBindingId,
    ) -> Self {
        let tag = ((binding.0 as u64) << 16) | ((vm_type as u64) << 8) | (vm_version as u64);
        Self { code_hash, tag }
    }
}

enum EngineBackend {
    Wasmi {
        frontend: WasmFrontend,
        engine: Arc<WasmiEngine>,
        modules: PreparedModuleLru<PreparedModuleKey, Arc<WasmiPreparedModule>>,
    },
    Wasmtime {
        frontend: WasmFrontend,
        engine: Arc<WasmtimeEngine>,
        modules: PreparedModuleLru<PreparedModuleKey, (Arc<WasmtimePreparedModule>, bool)>,
    },
    Lockstep {
        wasmi_frontend: WasmFrontend,
        wasmtime_frontend: WasmFrontend,
        engine: Arc<LockstepEngine>,
        modules: PreparedModuleLru<
            PreparedModuleKey,
            (Arc<WasmiPreparedModule>, Arc<WasmtimePreparedModule>),
        >,
    },
}

/// Pinned engine + prepared-module handle that outlives LRU cache eviction and holds no
/// borrow of [`PreparedCache`] while WASM code runs (sync_call Appendix A.5, invariant B8).
enum PinnedModule {
    Wasmi {
        engine: Arc<WasmiEngine>,
        module: Arc<WasmiPreparedModule>,
        tier_name: &'static str,
    },
    Wasmtime {
        engine: Arc<WasmtimeEngine>,
        module: Arc<WasmtimePreparedModule>,
        tier_name: &'static str,
    },
    Lockstep {
        engine: Arc<LockstepEngine>,
        wasmi: Arc<WasmiPreparedModule>,
        winch: Arc<WasmtimePreparedModule>,
        tier_name: &'static str,
        #[cfg(test)]
        force_secondary_timeout: bool,
    },
}

impl PinnedModule {
    fn execute_raw(
        &self,
        invocation: &ApplyInvocation,
        host: &mut dyn HostContext,
    ) -> Result<ExecutionOutcome, (&'static str, antelope_wasm_engine::EngineError)> {
        match self {
            Self::Wasmi {
                engine,
                module,
                tier_name,
            } => engine
                .execute(module, invocation, host)
                .map_err(|e| (*tier_name, e)),
            Self::Wasmtime {
                engine,
                module,
                tier_name,
            } => engine
                .execute(module, invocation, host)
                .map_err(|e| (*tier_name, e)),
            Self::Lockstep {
                engine,
                wasmi,
                winch,
                tier_name,
                #[cfg(test)]
                force_secondary_timeout,
            } => {
                #[cfg(test)]
                if *force_secondary_timeout {
                    let primary_outcome = engine
                        .wasmi()
                        .execute(wasmi, invocation, host)
                        .map_err(|e| (*tier_name, e))?;
                    if !matches!(
                        primary_outcome,
                        ExecutionOutcome::Trapped(antelope_wasm_engine::TrapKind::DeadlineExceeded)
                    ) {
                        return Err((
                            *tier_name,
                            antelope_wasm_engine::EngineError::LockstepSecondaryTimeout {
                                primary: engine.wasmi().engine_id().to_owned(),
                                secondary: engine.winch().engine_id().to_owned(),
                                detail: "test-injected secondary lockstep timeout".to_owned(),
                                primary_outcome,
                            },
                        ));
                    }
                    return Ok(primary_outcome);
                }
                engine
                    .compare_executions(wasmi, winch, invocation, host)
                    .map_err(|e| (*tier_name, e))
            }
        }
    }

    #[cfg(test)]
    fn execute(
        &self,
        invocation: &ApplyInvocation,
        host: &mut dyn HostContext,
        block_num: u32,
        cur_receiver: Name,
        act_account: Name,
        act_name: Name,
    ) -> Result<ExecutionOutcome, ChainError> {
        self.execute_raw(invocation, host).map_err(|(tier_name, e)| {
            ChainError::ValidationFailed {
                block_num,
                reason: format!(
                    "WASM engine ({tier_name}) error on {cur_receiver} <= {act_account}::{act_name}: {e}",
                ),
            }
        })
    }
}

impl EngineBackend {
    fn build(
        tier: ExecutionTier,
        wasm_cfg: &WasmConfig,
        cranelift_cache_dir: Option<&Path>,
        module_cache_cap: usize,
        execution_profile: Option<&Arc<dyn ExecutionProfile>>,
        code_binding: &CodeCacheBinding,
    ) -> Result<Self, ChainError> {
        let wasmi_frontend = || match execution_profile {
            Some(profile) => WasmFrontend::for_wasmi_with_profile(Arc::clone(profile)),
            None => WasmFrontend::for_wasmi(),
        };
        let native_frontend = || match execution_profile {
            Some(profile) => WasmFrontend::for_native_compiled_with_profile(Arc::clone(profile)),
            None => WasmFrontend::for_native_compiled(),
        };
        let sw_frontend = || match execution_profile {
            Some(profile) => {
                WasmFrontend::for_in_module_softfloat_with_profile(Arc::clone(profile))
            }
            None => WasmFrontend::for_in_module_softfloat(),
        };
        match tier {
            ExecutionTier::Wasmi => {
                let wasmi_cfg = WasmiEngineConfig {
                    max_stack_frames: wasm_cfg
                        .max_call_depth
                        .saturating_add(WasmiEngineConfig::SOFTFLOAT_FRAME_HEADROOM),
                    ..WasmiEngineConfig::default()
                };
                let engine = WasmiEngine::new(wasmi_cfg, wasm_cfg).map_err(|e| {
                    ChainError::Spec(format!("failed initializing wasmi engine: {e}"))
                })?;
                Ok(Self::Wasmi {
                    frontend: wasmi_frontend(),
                    engine: Arc::new(engine),
                    modules: PreparedModuleLru::new(module_cache_cap),
                })
            }
            ExecutionTier::Winch => {
                let engine = WasmtimeEngine::winch(wasm_cfg).map_err(|e| {
                    ChainError::Spec(format!("failed initializing Wasmtime Winch engine: {e}"))
                })?;
                Ok(Self::Wasmtime {
                    frontend: native_frontend(),
                    engine: Arc::new(engine),
                    modules: PreparedModuleLru::new(module_cache_cap),
                })
            }
            ExecutionTier::Cranelift => {
                let mut engine = WasmtimeEngine::cranelift(wasm_cfg)
                    .map_err(|e| {
                        ChainError::Spec(format!(
                            "failed initializing Wasmtime OOP Cranelift engine: {e}"
                        ))
                    })?
                    .with_code_cache_binding(code_binding.clone());
                if let Some(dir) = cranelift_cache_dir {
                    engine = engine.with_cache_dir(dir.to_path_buf());
                }
                Ok(Self::Wasmtime {
                    frontend: native_frontend(),
                    engine: Arc::new(engine),
                    modules: PreparedModuleLru::new(module_cache_cap),
                })
            }
            ExecutionTier::Tiered => {
                let mut engine = WasmtimeEngine::tiered(wasm_cfg)
                    .map_err(|e| {
                        ChainError::Spec(format!("failed initializing Wasmtime Tiered engine: {e}"))
                    })?
                    .with_code_cache_binding(code_binding.clone());
                if let Some(dir) = cranelift_cache_dir {
                    engine = engine.with_cache_dir(dir.to_path_buf());
                }
                Ok(Self::Wasmtime {
                    frontend: native_frontend(),
                    engine: Arc::new(engine),
                    modules: PreparedModuleLru::new(module_cache_cap),
                })
            }
            ExecutionTier::Lockstep => {
                let engine = LockstepEngine::new_wasmi_winch(wasm_cfg).map_err(|e| {
                    ChainError::Spec(format!("failed initializing Lockstep engine: {e}"))
                })?;
                Ok(Self::Lockstep {
                    wasmi_frontend: wasmi_frontend(),
                    wasmtime_frontend: sw_frontend(),
                    engine: Arc::new(engine),
                    modules: PreparedModuleLru::new(module_cache_cap),
                })
            }
        }
    }

    #[inline]
    fn evictions(&self) -> u64 {
        match self {
            Self::Wasmi { modules, .. } => modules.evictions(),
            Self::Wasmtime { modules, .. } => modules.evictions(),
            Self::Lockstep { modules, .. } => modules.evictions(),
        }
    }

    fn set_capacity(&mut self, cap: usize) {
        match self {
            Self::Wasmi { modules, .. } => modules.set_capacity(cap),
            Self::Wasmtime { modules, .. } => modules.set_capacity(cap),
            Self::Lockstep { modules, .. } => modules.set_capacity(cap),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_and_rewrite_for_abi(
    frontend: &WasmFrontend,
    profile: ProfileId,
    code_hash: Checksum256,
    raw_wasm: &[u8],
    wasm_cfg: &WasmConfig,
    whitelisted: &[&str],
    policy: &HostActivationPolicy<'_>,
    block_num: u32,
    err_prefix: &str,
) -> Result<antelope_wasm_frontend::RewrittenModule, ChainError> {
    frontend
        .validate_and_rewrite_for_profile_with_policy(
            profile,
            code_hash,
            raw_wasm,
            ValidationMode::Apply,
            wasm_cfg,
            whitelisted,
            policy,
        )
        .map_err(|e| ChainError::ValidationFailed {
            block_num,
            reason: format!("{err_prefix} for {code_hash}: {e}"),
        })
}

struct PreparedCache {
    tier: ExecutionTier,
    active_wasm_cfg: WasmConfig,
    cranelift_cache_dir: Option<PathBuf>,
    module_cache_cap: usize,
    evictions_before_rebuild: u64,
    execution_profile: Option<Arc<dyn ExecutionProfile>>,
    host_dispatch_table: Option<Arc<HostDispatchTable>>,
    /// What compiled artifacts of this cache are bound to; the built-in Spring module and
    /// host registry until [`Self::set_execution_host`] says otherwise.
    code_binding: CodeCacheBinding,
    /// Interned [`Self::code_binding`], the last element of every [`PreparedModuleKey`].
    code_binding_id: CodeBindingId,
    setcode_frontend: WasmFrontend,
    backend: EngineBackend,
    hits: u64,
    misses: u64,
    compile_us_total: u64,
    exec_calls: u64,
    exec_us_total: u64,
    /// Modules prepared on the Winch baseline because the optimizing compiler was
    /// unavailable or failed.
    winch_fallbacks: u64,
    /// Why the most recent such module fell back.
    last_winch_fallback: Option<String>,
    /// Cumulative lockstep block-validation actions where secondary replay timed out and
    /// primary's deterministic outcome was accepted unverified.
    lockstep_unverified_total: u64,
    /// Test-only counter: remaining lockstep executions that simulate a secondary-only timeout
    /// after running primary live against the host.
    #[cfg(test)]
    force_lockstep_secondary_timeouts: usize,
}

impl PreparedCache {
    fn new(
        tier: ExecutionTier,
        wasm_cfg: &WasmConfig,
        cranelift_cache_dir: Option<PathBuf>,
    ) -> Result<Self, ChainError> {
        Self::with_capacity(
            tier,
            wasm_cfg,
            cranelift_cache_dir,
            DEFAULT_PREPARED_MODULE_CACHE_CAP,
        )
    }

    fn with_capacity(
        tier: ExecutionTier,
        wasm_cfg: &WasmConfig,
        cranelift_cache_dir: Option<PathBuf>,
        module_cache_cap: usize,
    ) -> Result<Self, ChainError> {
        let cap = module_cache_cap.max(1);
        let code_binding = CodeCacheBinding::spring_builtin();
        let backend = EngineBackend::build(
            tier,
            wasm_cfg,
            cranelift_cache_dir.as_deref(),
            cap,
            None,
            &code_binding,
        )?;
        Ok(Self {
            tier,
            active_wasm_cfg: *wasm_cfg,
            cranelift_cache_dir,
            module_cache_cap: cap,
            evictions_before_rebuild: 0,
            execution_profile: None,
            host_dispatch_table: None,
            code_binding_id: intern_code_binding(&code_binding),
            code_binding,
            setcode_frontend: WasmFrontend::for_wasmi(),
            backend,
            hits: 0,
            misses: 0,
            compile_us_total: 0,
            exec_calls: 0,
            exec_us_total: 0,
            winch_fallbacks: 0,
            last_winch_fallback: None,
            lockstep_unverified_total: 0,
            #[cfg(test)]
            force_lockstep_secondary_timeouts: 0,
        })
    }

    #[inline]
    fn setcode_frontend(&self) -> &WasmFrontend {
        &self.setcode_frontend
    }

    #[inline]
    fn host_dispatch_table(&self) -> Option<&Arc<HostDispatchTable>> {
        self.host_dispatch_table.as_ref()
    }

    #[inline]
    fn has_module_host_functions(&self) -> bool {
        self.execution_profile
            .as_ref()
            .is_some_and(|p| p.host_registry().has_module_functions())
    }

    /// Installs `profile` and `dispatch_table` as the execution host and binds compiled code
    /// to `code_binding`, which must name the profile's own host registry fingerprint.
    ///
    /// Two independent guards keep modules prepared under the previous host from being run
    /// under this one, and either alone is enough: the backend and its prepared-module cache
    /// are rebuilt from scratch, and the new binding gets its own interned ID in every
    /// [`PreparedModuleKey`] (and its own `.aclr` envelope fields on disk).
    fn set_execution_host(
        &mut self,
        profile: Arc<dyn ExecutionProfile>,
        dispatch_table: Arc<HostDispatchTable>,
        code_binding: CodeCacheBinding,
    ) -> Result<(), ChainError> {
        if profile.host_registry().fingerprint() != dispatch_table.fingerprint() {
            return Err(ChainError::Spec(format!(
                "execution profile host registry fingerprint {} does not match host dispatch table fingerprint {}",
                profile.host_registry().fingerprint(),
                dispatch_table.fingerprint()
            )));
        }
        if code_binding.host_registry_fingerprint() != profile.host_registry().fingerprint() {
            return Err(ChainError::Spec(format!(
                "compiled-code binding host registry fingerprint {} does not match execution profile host registry fingerprint {}",
                code_binding.host_registry_fingerprint(),
                profile.host_registry().fingerprint()
            )));
        }
        self.evictions_before_rebuild = self
            .evictions_before_rebuild
            .saturating_add(self.backend.evictions());
        self.setcode_frontend = WasmFrontend::for_wasmi_with_profile(Arc::clone(&profile));
        self.backend = EngineBackend::build(
            self.tier,
            &self.active_wasm_cfg,
            self.cranelift_cache_dir.as_deref(),
            self.module_cache_cap,
            Some(&profile),
            &code_binding,
        )?;
        self.execution_profile = Some(profile);
        self.host_dispatch_table = Some(dispatch_table);
        self.code_binding_id = intern_code_binding(&code_binding);
        self.code_binding = code_binding;
        Ok(())
    }

    /// Updates the compiled-code cache binding (e.g. at node startup for a non-Spring profile
    /// module using the built-in host registry), failing closed if `code_binding`'s host
    /// registry fingerprint does not match the active execution host's registry.
    ///
    /// Fast no-op when `code_binding` already matches the active binding.
    fn set_code_cache_binding(&mut self, code_binding: CodeCacheBinding) -> Result<(), ChainError> {
        let expected_fp = self.execution_profile.as_ref().map_or_else(
            || antelope_wasm_frontend::HostFunctionRegistry::builtin().fingerprint(),
            |p| p.host_registry().fingerprint(),
        );
        if code_binding.host_registry_fingerprint() != expected_fp {
            return Err(ChainError::Spec(format!(
                "compiled-code binding host registry fingerprint {} does not match active host registry fingerprint {}",
                code_binding.host_registry_fingerprint(),
                expected_fp
            )));
        }
        if code_binding == self.code_binding {
            return Ok(());
        }
        self.evictions_before_rebuild = self
            .evictions_before_rebuild
            .saturating_add(self.backend.evictions());
        self.backend = EngineBackend::build(
            self.tier,
            &self.active_wasm_cfg,
            self.cranelift_cache_dir.as_deref(),
            self.module_cache_cap,
            self.execution_profile.as_ref(),
            &code_binding,
        )?;
        self.code_binding_id = intern_code_binding(&code_binding);
        self.code_binding = code_binding;
        Ok(())
    }

    #[inline]
    fn code_cache_binding(&self) -> &CodeCacheBinding {
        &self.code_binding
    }

    /// Fails closed whenever the cache's compiled-code binding does not match the chain spec's
    /// profile identifier so a non-Spring spec can never silently prepare or persist `.aclr`
    /// artifacts under `"spring"`.
    #[inline]
    fn verify_binding_matches_spec_profile(
        &self,
        spec_profile: &str,
        block_num: u32,
    ) -> Result<(), ChainError> {
        let bound = self.code_binding.profile_id();
        if bound != spec_profile {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: format!(
                    "compiled-code cache binding profile_id `{bound}` does not match chain spec profile `{spec_profile}`"
                ),
            });
        }
        Ok(())
    }

    /// In-memory prepared-module key of `(code_hash, vm_type, vm_version)` under the active
    /// compiled-code binding.
    #[inline]
    const fn module_key(
        &self,
        code_hash: Checksum256,
        vm_type: u8,
        vm_version: u8,
    ) -> PreparedModuleKey {
        PreparedModuleKey::new(code_hash, vm_type, vm_version, self.code_binding_id)
    }

    #[inline]
    const fn capacity(&self) -> usize {
        self.module_cache_cap
    }

    fn set_capacity(&mut self, new_cap: usize) {
        let cap = new_cap.max(1);
        self.module_cache_cap = cap;
        self.backend.set_capacity(cap);
    }

    #[inline]
    fn evictions(&self) -> u64 {
        self.evictions_before_rebuild
            .saturating_add(self.backend.evictions())
    }

    fn set_cranelift_cache_dir(&mut self, dir: PathBuf) -> Result<(), ChainError> {
        if self.cranelift_cache_dir.as_deref() == Some(dir.as_path()) {
            return Ok(());
        }
        if matches!(self.tier, ExecutionTier::Cranelift | ExecutionTier::Tiered) {
            self.evictions_before_rebuild = self
                .evictions_before_rebuild
                .saturating_add(self.backend.evictions());
            self.backend = EngineBackend::build(
                self.tier,
                &self.active_wasm_cfg,
                Some(dir.as_path()),
                self.module_cache_cap,
                self.execution_profile.as_ref(),
                &self.code_binding,
            )?;
        }
        self.cranelift_cache_dir = Some(dir);
        Ok(())
    }

    fn stats(&self) -> WasmCacheStats {
        let (cached_modules, stack_fallbacks, pool_fallbacks) = match &self.backend {
            EngineBackend::Wasmi { modules, .. } => (modules.len(), 0, 0),
            EngineBackend::Wasmtime {
                engine, modules, ..
            } => (
                modules.len(),
                engine.stack_fallback_count(),
                engine.pool_fallback_count(),
            ),
            EngineBackend::Lockstep {
                engine, modules, ..
            } => (
                modules.len(),
                engine.winch().stack_fallback_count(),
                engine.winch().pool_fallback_count(),
            ),
        };
        WasmCacheStats {
            cached_modules,
            hits: self.hits,
            misses: self.misses,
            compile_us_total: self.compile_us_total,
            exec_calls: self.exec_calls,
            exec_us_total: self.exec_us_total,
            stack_fallbacks,
            pool_fallbacks,
            lockstep_unverified_total: self.lockstep_unverified_total,
            winch_fallbacks: self.winch_fallbacks,
        }
    }

    /// Compiles a tiny module through the out-of-process Cranelift compiler.
    ///
    /// `Ok` means the compiler binary matches this process. A missing binary or an envelope
    /// version mismatch is `Err`. Winch-only and wasmi tiers return `Ok`.
    pub fn check_oop_compiler(&self) -> Result<(), String> {
        match &self.backend {
            EngineBackend::Wasmtime { engine, .. }
                if matches!(self.tier, ExecutionTier::Cranelift | ExecutionTier::Tiered) =>
            {
                engine.check_oop_compiler()
            }
            _ => Ok(()),
        }
    }

    fn ensure_wasm_config(&mut self, wasm_cfg: &WasmConfig) -> Result<(), ChainError> {
        if *wasm_cfg != self.active_wasm_cfg {
            // Dynamically resize Wasmtime/wasmi stack limits (e.g. Vaulta max_call_depth = 1,024 ->
            // >= 12 MiB native & async stack) and invalidate cached modules compiled under old params.
            self.evictions_before_rebuild = self
                .evictions_before_rebuild
                .saturating_add(self.backend.evictions());
            self.backend = EngineBackend::build(
                self.tier,
                wasm_cfg,
                self.cranelift_cache_dir.as_deref(),
                self.module_cache_cap,
                self.execution_profile.as_ref(),
                &self.code_binding,
            )?;
            self.active_wasm_cfg = *wasm_cfg;
        }
        Ok(())
    }

    /// Single-lookup cache probe returning `(lru_slot, needs_negative_grow_savepoint)` on hit.
    #[inline]
    fn lookup_cached_slot(
        &self,
        code_hash: Checksum256,
        vm_type: u8,
        vm_version: u8,
        wasm_cfg: &WasmConfig,
    ) -> Option<(usize, bool)> {
        if *wasm_cfg != self.active_wasm_cfg {
            return None;
        }
        let key = self.module_key(code_hash, vm_type, vm_version);
        match &self.backend {
            EngineBackend::Wasmi { modules, .. } => {
                modules.lookup_slot(&key).map(|(slot, _)| (slot, false))
            }
            EngineBackend::Wasmtime { modules, .. } => modules
                .lookup_slot(&key)
                .map(|(slot, (_, needs))| (slot, *needs)),
            EngineBackend::Lockstep { modules, .. } => {
                modules.lookup_slot(&key).map(|(slot, _)| (slot, false))
            }
        }
    }

    /// [`Self::prepare_on_miss_until`] with no wait limit.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn prepare_on_miss(
        &mut self,
        code_hash: Checksum256,
        vm_type: u8,
        vm_version: u8,
        raw_wasm: &[u8],
        wasm_cfg: &WasmConfig,
        whitelisted: &[&str],
        custom_intrinsics: &[&str],
        allow_modern_profile: bool,
        block_num: u32,
    ) -> Result<(usize, bool), ChainError> {
        match self.prepare_on_miss_until(
            code_hash,
            vm_type,
            vm_version,
            raw_wasm,
            wasm_cfg,
            whitelisted,
            custom_intrinsics,
            &[],
            allow_modern_profile,
            antelope_primitives::SPRING_PROFILE_ID,
            block_num,
            None,
        ) {
            Ok(prepared) => Ok(prepared),
            Err(PrepareMissError::Chain(error)) => Err(error),
            Err(PrepareMissError::WaitLimit | PrepareMissError::Busy) => {
                Err(ChainError::ValidationFailed {
                    block_num,
                    reason: "module preparation stopped at a wait limit that was not set".into(),
                })
            }
        }
    }

    /// Prepares & inserts `(code_hash, vm_type, vm_version)` on a cache miss (no execution),
    /// evicting the least-recently-used module if at capacity, and returns
    /// `(lru_slot, needs_negative_grow_savepoint)`.
    ///
    /// With `wait_until`, an engine that waits for a compilation running elsewhere stops
    /// waiting then, and this returns [`PrepareMissError::WaitLimit`] with nothing cached,
    /// or [`PrepareMissError::Busy`] at once if the engine cannot start that compilation.
    #[allow(clippy::too_many_arguments)]
    fn prepare_on_miss_until(
        &mut self,
        code_hash: Checksum256,
        vm_type: u8,
        vm_version: u8,
        raw_wasm: &[u8],
        wasm_cfg: &WasmConfig,
        whitelisted: &[&str],
        custom_intrinsics: &[&str],
        active_feature_digests: &[Checksum256],
        allow_modern_profile: bool,
        spec_profile: &str,
        block_num: u32,
        wait_until: Option<Instant>,
    ) -> Result<(usize, bool), PrepareMissError> {
        self.verify_binding_matches_spec_profile(spec_profile, block_num)?;
        let profile = ProfileId::new(vm_type, vm_version);
        let valid_profile = profile.is_legacy()
            || (allow_modern_profile && profile.is_modern())
            || self
                .execution_profile
                .as_ref()
                .is_some_and(|p| p.profile_id() == profile);
        if !valid_profile {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: format!("unsupported contract VM profile ({vm_type}, {vm_version})"),
            }
            .into());
        }
        self.ensure_wasm_config(wasm_cfg)?;
        let policy = HostActivationPolicy {
            enabled_custom_intrinsics: custom_intrinsics,
            active_feature_digests,
        };
        let key = self.module_key(code_hash, vm_type, vm_version);
        match &mut self.backend {
            EngineBackend::Wasmi {
                frontend,
                engine,
                modules,
            } => {
                if let Some((slot, _)) = modules.lookup_slot(&key) {
                    return Ok((slot, false));
                }
                let c_t0 = Instant::now();
                let rewritten = validate_and_rewrite_for_abi(
                    frontend,
                    profile,
                    code_hash,
                    raw_wasm,
                    wasm_cfg,
                    whitelisted,
                    &policy,
                    block_num,
                    "WASM frontend validation/rewrite failed",
                )?;
                let prepared =
                    engine
                        .prepare(&rewritten)
                        .map_err(|e| ChainError::ValidationFailed {
                            block_num,
                            reason: format!("wasmi module preparation failed for {code_hash}: {e}"),
                        })?;
                self.misses = self.misses.saturating_add(1);
                self.compile_us_total = self
                    .compile_us_total
                    .saturating_add(c_t0.elapsed().as_micros() as u64);
                let (slot, _evicted) = modules.insert(key, Arc::new(prepared));
                Ok((slot, false))
            }
            EngineBackend::Wasmtime {
                frontend,
                engine,
                modules,
            } => {
                if let Some((slot, (_, needs))) = modules.lookup_slot(&key) {
                    return Ok((slot, *needs));
                }
                let c_t0 = Instant::now();
                let rewritten = validate_and_rewrite_for_abi(
                    frontend,
                    profile,
                    code_hash,
                    raw_wasm,
                    wasm_cfg,
                    whitelisted,
                    &policy,
                    block_num,
                    "WASM frontend validation/rewrite failed",
                )?;
                let needs_savepoint = rewritten.may_shrink_memory
                    && rewritten.internal_exports.mem_bytes_global.is_none();
                let prepared = match engine.prepare_until(&rewritten, wait_until) {
                    Ok(prepared) => prepared,
                    Err(antelope_wasm_engine::EngineError::PrepareLimitExceeded) => {
                        return Err(PrepareMissError::WaitLimit);
                    }
                    Err(antelope_wasm_engine::EngineError::PrepareBusy) => {
                        return Err(PrepareMissError::Busy);
                    }
                    Err(e) => {
                        return Err(ChainError::ValidationFailed {
                            block_num,
                            reason: format!(
                                "wasmtime ({}) module preparation failed for {code_hash}: {e}",
                                self.tier.as_str()
                            ),
                        }
                        .into());
                    }
                };
                if prepared.fell_back_to_winch() {
                    note_winch_fallback(
                        &mut self.winch_fallbacks,
                        &mut self.last_winch_fallback,
                        code_hash,
                        prepared.fallback_reason(),
                    );
                }
                self.misses = self.misses.saturating_add(1);
                self.compile_us_total = self
                    .compile_us_total
                    .saturating_add(c_t0.elapsed().as_micros() as u64);
                let (slot, _evicted) = modules.insert(key, (Arc::new(prepared), needs_savepoint));
                Ok((slot, needs_savepoint))
            }
            EngineBackend::Lockstep {
                wasmi_frontend,
                wasmtime_frontend,
                engine,
                modules,
            } => {
                if let Some((slot, _)) = modules.lookup_slot(&key) {
                    return Ok((slot, false));
                }
                let c_t0 = Instant::now();
                let wasmi_rewritten = validate_and_rewrite_for_abi(
                    wasmi_frontend,
                    profile,
                    code_hash,
                    raw_wasm,
                    wasm_cfg,
                    whitelisted,
                    &policy,
                    block_num,
                    "WASM frontend (wasmi) validation/rewrite failed",
                )?;
                let wasmtime_rewritten = validate_and_rewrite_for_abi(
                    wasmtime_frontend,
                    profile,
                    code_hash,
                    raw_wasm,
                    wasm_cfg,
                    whitelisted,
                    &policy,
                    block_num,
                    "WASM frontend (wasmtime) validation/rewrite failed",
                )?;
                let wasmi_mod = engine.wasmi().prepare(&wasmi_rewritten).map_err(|e| {
                    ChainError::ValidationFailed {
                        block_num,
                        reason: format!(
                            "lockstep wasmi module preparation failed for {code_hash}: {e}"
                        ),
                    }
                })?;
                let winch_mod = engine.winch().prepare(&wasmtime_rewritten).map_err(|e| {
                    ChainError::ValidationFailed {
                        block_num,
                        reason: format!(
                            "lockstep winch module preparation failed for {code_hash}: {e}"
                        ),
                    }
                })?;
                self.misses = self.misses.saturating_add(1);
                self.compile_us_total = self
                    .compile_us_total
                    .saturating_add(c_t0.elapsed().as_micros() as u64);
                let (slot, _evicted) =
                    modules.insert(key, (Arc::new(wasmi_mod), Arc::new(winch_mod)));
                Ok((slot, false))
            }
        }
    }

    /// Replaces a native-guard-page cached Wasmtime module with a full software-bounds-guarded
    /// compiled module after a rare contract invokes signed-negative `memory.grow(delta < 0)`.
    ///
    /// This is a second compilation of the contract, under its own cache key, so
    /// `wait_until` bounds it exactly as it bounds [`Self::prepare_on_miss_until`].
    #[allow(clippy::too_many_arguments)]
    fn reprepare_software_bounds_fallback(
        &mut self,
        code_hash: Checksum256,
        vm_type: u8,
        vm_version: u8,
        raw_wasm: &[u8],
        wasm_cfg: &WasmConfig,
        whitelisted: &[&str],
        custom_intrinsics: &[&str],
        active_feature_digests: &[Checksum256],
        spec_profile: &str,
        block_num: u32,
        wait_until: Option<Instant>,
    ) -> Result<usize, PrepareMissError> {
        self.verify_binding_matches_spec_profile(spec_profile, block_num)?;
        let profile = ProfileId::new(vm_type, vm_version);
        let key = self.module_key(code_hash, vm_type, vm_version);
        let sw_frontend = match &self.execution_profile {
            Some(p) => WasmFrontend::for_in_module_softfloat_with_profile(Arc::clone(p)),
            None => WasmFrontend::for_in_module_softfloat(),
        };
        let policy = HostActivationPolicy {
            enabled_custom_intrinsics: custom_intrinsics,
            active_feature_digests,
        };
        if let EngineBackend::Wasmtime {
            engine, modules, ..
        } = &mut self.backend
        {
            let rewritten = validate_and_rewrite_for_abi(
                &sw_frontend,
                profile,
                code_hash,
                raw_wasm,
                wasm_cfg,
                whitelisted,
                &policy,
                block_num,
                "WASM software-bounds fallback rewrite failed",
            )?;
            let prepared = match engine.prepare_until(&rewritten, wait_until) {
                Ok(prepared) => prepared,
                Err(antelope_wasm_engine::EngineError::PrepareLimitExceeded) => {
                    return Err(PrepareMissError::WaitLimit);
                }
                Err(antelope_wasm_engine::EngineError::PrepareBusy) => {
                    return Err(PrepareMissError::Busy);
                }
                Err(e) => {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: format!(
                            "wasmtime ({}) software-bounds fallback preparation failed for {code_hash}: {e}",
                            self.tier.as_str()
                        ),
                    }
                    .into());
                }
            };
            if prepared.fell_back_to_winch() {
                note_winch_fallback(
                    &mut self.winch_fallbacks,
                    &mut self.last_winch_fallback,
                    code_hash,
                    prepared.fallback_reason(),
                );
            }
            let (slot, _evicted) = modules.insert(key, (Arc::new(prepared), false));
            return Ok(slot);
        }
        Ok(LRU_NONE)
    }

    /// Pins an already-cached `(code_hash, vm_type, vm_version)` module via its pre-resolved
    /// LRU slot (O(1) MRU promotion, zero second hash lookup) and returns a [`PinnedModule`]
    /// handle that holds no borrow of `self` during execution (Appendix A.5, invariant B8).
    #[allow(clippy::too_many_arguments)]
    fn pin_cached_slot(
        &mut self,
        slot_idx: usize,
        code_hash: Checksum256,
        vm_type: u8,
        vm_version: u8,
        allow_modern_profile: bool,
        block_num: u32,
        was_hit: bool,
    ) -> Result<PinnedModule, ChainError> {
        let profile = ProfileId::new(vm_type, vm_version);
        let valid_profile = profile.is_legacy() || (allow_modern_profile && profile.is_modern());
        if !valid_profile {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: format!("unsupported contract VM profile ({vm_type}, {vm_version})"),
            });
        }
        if was_hit {
            self.hits = self.hits.saturating_add(1);
        }
        let key = self.module_key(code_hash, vm_type, vm_version);
        let tier_name = self.tier.as_str();
        match &mut self.backend {
            EngineBackend::Wasmi {
                engine, modules, ..
            } => {
                let prepared = modules.get_slot_promote(slot_idx, &key).ok_or_else(|| {
                    ChainError::ValidationFailed {
                        block_num,
                        reason: format!("missing cached wasmi module {code_hash}"),
                    }
                })?;
                Ok(PinnedModule::Wasmi {
                    engine: Arc::clone(engine),
                    module: Arc::clone(prepared),
                    tier_name,
                })
            }
            EngineBackend::Wasmtime {
                engine, modules, ..
            } => {
                let (prepared, _) = modules.get_slot_promote(slot_idx, &key).ok_or_else(|| {
                    ChainError::ValidationFailed {
                        block_num,
                        reason: format!("missing cached wasmtime module {code_hash}"),
                    }
                })?;
                Ok(PinnedModule::Wasmtime {
                    engine: Arc::clone(engine),
                    module: Arc::clone(prepared),
                    tier_name,
                })
            }
            EngineBackend::Lockstep {
                engine, modules, ..
            } => {
                let (wasmi_mod, winch_mod) =
                    modules.get_slot_promote(slot_idx, &key).ok_or_else(|| {
                        ChainError::ValidationFailed {
                            block_num,
                            reason: format!("missing cached lockstep module {code_hash}"),
                        }
                    })?;
                #[cfg(test)]
                let force_secondary_timeout = if self.force_lockstep_secondary_timeouts > 0 {
                    self.force_lockstep_secondary_timeouts -= 1;
                    true
                } else {
                    false
                };
                Ok(PinnedModule::Lockstep {
                    engine: Arc::clone(engine),
                    wasmi: Arc::clone(wasmi_mod),
                    winch: Arc::clone(winch_mod),
                    tier_name,
                    #[cfg(test)]
                    force_secondary_timeout,
                })
            }
        }
    }

    #[inline]
    fn record_exec_stats(&mut self, elapsed_us: u64) {
        self.exec_calls = self.exec_calls.saturating_add(1);
        self.exec_us_total = self.exec_us_total.saturating_add(elapsed_us);
    }

    #[inline]
    fn record_lockstep_unverified(&mut self) {
        self.lockstep_unverified_total = self.lockstep_unverified_total.saturating_add(1);
    }

    #[cfg(test)]
    fn cached_winch_fallback_count(&self) -> usize {
        match &self.backend {
            EngineBackend::Wasmtime { modules, .. } => modules
                .nodes
                .iter()
                .flatten()
                .filter(|node| node.value.0.fell_back_to_winch())
                .count(),
            _ => 0,
        }
    }
}

/// Request parameters for producing a new Proper Savanna Block via
/// [`SavannaChainController::produce_block`].
#[derive(Debug, Clone)]
pub struct ProduceBlockRequest {
    /// Target wire slot for the produced block (must strictly exceed current head slot).
    pub slot: BlockSlot,
    /// Optional expected scheduled producer name; production fails with [`ChainError::Finality`]
    /// (`WrongProducer`) if the active schedule assigns `slot` to another account.
    pub expected_producer: Option<Name>,
    /// Best ancestor QC from the fork tree (`controller.cpp:673-699`), if any.
    /// Embedded in `QuorumCertificateExtension` only when `header_state.is_qc_claim_needed(...)`.
    pub qc: Option<Qc>,
    /// Optional cryptographically-bound [`VerifiedQcProof`] accompanying `qc`.
    /// When `Some` and matching all 5 bound consensus inputs, skips redundant BLS12-381
    /// aggregate pairing verification while still enforcing `verify_qc_basic`; falls back
    /// fail-closed to full BLS verification on any mismatch.
    pub qc_proof: Option<VerifiedQcProof>,
    /// Candidate signed [`PackedTransaction`]s from the mempool to attempt in order.
    pub candidate_transactions: Vec<PackedTransaction>,
    /// Optional operator-scheduled protocol feature activations beyond mandatory preactivated
    /// features currently recorded in `protocol_state_object`.
    pub additional_protocol_feature_activations: Vec<Checksum256>,
    /// Optional subjective block CPU budget ceiling in microseconds (clamped to chain
    /// `max_block_cpu_usage`).
    pub max_block_cpu_budget_us: Option<u64>,
    /// Optional subjective per-transaction execution deadline in microseconds.
    pub max_transaction_time_us: Option<u64>,
    /// Optional hard wall-clock cutoff after which remaining candidate transactions are deferred
    /// to the next block instead of extending block production.
    pub production_deadline: Option<Instant>,
}

/// Reason a candidate mempool transaction was excluded while producing a block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedMempoolTransaction {
    /// Canonical transaction ID (or `Checksum256::ZERO` if unpacking failed).
    pub trx_id: Checksum256,
    /// Human-readable rejection detail.
    pub reason: String,
    /// `true` for permanent failures (expired, duplicate, invalid auth/TaPoS, WASM trap) that
    /// should be evicted from the mempool; `false` for transient block budget/deadline deferrals.
    pub permanent: bool,
}

/// When local block production treats the block being built as full, as Spring's
/// `block_is_exhausted` does: after a candidate could not fit in the block, no further candidate
/// is started once the block's remaining CPU or NET is below its threshold. Above both
/// thresholds a smaller transaction may still fit, so production goes on. Local production
/// policy only: never read by block validation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlockExhaustedThresholds {
    /// Spring `max-block-cpu-usage-threshold-us`: the block is full once less than this much
    /// CPU is left in it, in microseconds. `0` never ends the block on CPU.
    pub max_block_cpu_usage_threshold_us: u32,
    /// Spring `max-block-net-usage-threshold-bytes`: the block is full once less than this much
    /// NET is left in it, in bytes. `0` never ends the block on NET.
    pub max_block_net_usage_threshold_bytes: u32,
}

impl BlockExhaustedThresholds {
    /// Spring's defaults: 5000 us of CPU and 1024 bytes of NET.
    pub const SPRING_DEFAULT: Self = Self {
        max_block_cpu_usage_threshold_us: 5_000,
        max_block_net_usage_threshold_bytes: 1_024,
    };

    /// Spring's range check: the CPU threshold must be below one block interval. The NET
    /// threshold has no range.
    pub fn validate(self, block_interval_us: u64) -> Result<(), BlockExhaustedThresholdsError> {
        if u64::from(self.max_block_cpu_usage_threshold_us) < block_interval_us {
            Ok(())
        } else {
            Err(BlockExhaustedThresholdsError {
                threshold_us: self.max_block_cpu_usage_threshold_us,
                block_interval_us,
            })
        }
    }

    /// Spring's `block_is_exhausted` for a block with `cpu_left_us` of CPU and `net_left_bytes`
    /// of NET left.
    fn exhausted(self, cpu_left_us: u64, net_left_bytes: u64) -> bool {
        cpu_left_us < u64::from(self.max_block_cpu_usage_threshold_us)
            || net_left_bytes < u64::from(self.max_block_net_usage_threshold_bytes)
    }

    /// The reason the candidates left are kept for the next block with, if the block is
    /// exhausted ([`Self::exhausted`]).
    fn exhausted_reason(self, cpu_left_us: u64, net_left_bytes: u64) -> Option<String> {
        self.exhausted(cpu_left_us, net_left_bytes).then(|| {
            format!(
                "block exhausted: {cpu_left_us}us of CPU and {net_left_bytes} bytes of NET left (thresholds {}us, {} bytes)",
                self.max_block_cpu_usage_threshold_us, self.max_block_net_usage_threshold_bytes,
            )
        })
    }
}

/// [`BlockExhaustedThresholds`] with a CPU threshold of one block interval or more.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("max_block_cpu_usage_threshold_us {threshold_us} must be 0 .. {block_interval_us}")]
pub struct BlockExhaustedThresholdsError {
    /// Offending CPU threshold, in microseconds.
    pub threshold_us: u32,
    /// The chain's block interval, in microseconds.
    pub block_interval_us: u64,
}

/// Start of the reason of a transaction that needs more NET than the block has left
/// ([`TransactionNetUsage::charge`]). Block production reads it to tell that failure from the
/// other transient ones.
const BLOCK_NET_EXHAUSTED_REASON: &str = "block NET budget exhausted";

/// Execution options for [`SavannaChainController::push_transaction_speculative_with_options`]
/// (`PRR-012`).
#[derive(Debug, Clone, Default)]
pub struct SpeculativeTrxOptions {
    /// Read-only execution mode: skips signature/authorization verification, forbids mutating
    /// native actions and contract DB writes, emits zero `global_sequence`/`recv_sequence`, and
    /// performs zero CPU/NET billing.
    pub read_only: bool,
    /// `compute_transaction` dry-run mode: validates permission existence, special `eosio` auth
    /// actions, and linked minimum permissions without failing on unsatisfied signatures or unused
    /// keys (`authorization_manager.cpp:566, 581`), executes contract actions inside a fully
    /// rolled-back undo session, and returns the resulting [`TransactionTrace`].
    pub dry_run: bool,
    /// Optional absolute wall-clock hard cap passed as `hard_cap` into the transaction deadline so
    /// cold WASM compile billing pauses (`pause_for`) can never extend execution past this cutoff.
    pub hard_deadline: Option<Instant>,
    /// Optional cooperative cancellation flag polled between actions, before/after WASM compile,
    /// and inside [`ApplyHostBackend::check_deadline`].
    pub cancel: Option<Arc<AtomicBool>>,
    /// Origin lane for Spring subjective billing (`Api` by default; `P2p` for P2P gossip).
    /// Ignored when `read_only == true` or `dry_run == true`.
    pub subjective_billing_lane: SubjectiveBillingLane,
    /// When `true`, skips charging `SubjectiveBillingEngine` (and excludes this transaction's own
    /// prior pending bill from its CPU check). Used when rebuilding an open speculative pending
    /// block from already-billed mempool transactions after an eviction, expiry, block, or fork
    /// switch so no transaction is ever billed twice.
    pub skip_subjective_billing: bool,
    /// When `true`, runs full signed validation (signature/auth verification, filter lists,
    /// greylist, subjective billing) against current state while ignoring accumulated pending
    /// block CPU/NET usage and always rolling back its writes (leaving any open speculative
    /// pending block intact). Used when a newly pushed valid transaction encounters an already
    /// full speculative pending block so it can still be validated, queued, and relayed.
    pub rollback_only_ignore_pending_block: bool,
}

/// Classified failure from speculative transaction execution, distinguishing permanent
/// deterministic rejections, full speculative pending-block capacity deferrals, per-transaction
/// transient deferrals, and fatal node-local faults.
#[derive(Debug)]
pub enum SpeculativeExecError {
    /// Deterministic transaction/auth/resource-limit rejection that may depend on pending-block
    /// state mutations (e.g., missing account/permission or contract assertion).
    Permanent(ChainError),
    /// Deterministic transaction rejection that is independent of pending-block or fork-branch
    /// state (unpack failures, disallowed extensions, delay rules, malformed/invalid classical
    /// signatures, and past expiration). Safe to evict from the pending pool even after an
    /// earlier FIFO candidate was transiently skipped.
    PermanentStateIndependent(ChainError),
    /// Opt-in speculative pending block CPU or NET budget is full (not a failure of the
    /// transaction itself): zero subjective failure billing, stops FIFO pending-block rebuild
    /// without evicting queued transactions, and lets new pushes fall back to rolled-back
    /// validation so valid transactions still queue and relay.
    BlockBudgetExhausted(ChainError),
    /// Per-transaction transient deferral (subjective cap/throttle, hard deadline, cancellation,
    /// or non-deterministic runtime/storage error): zero subjective failure billing and never
    /// evicts queued transactions on rebuild.
    Transient(ChainError),
    /// Unrecoverable node-local fault (must fail-stop the writer).
    LocalFault(ChainError),
}

impl SpeculativeExecError {
    /// Unwraps the underlying [`ChainError`].
    #[must_use]
    pub fn into_chain_error(self) -> ChainError {
        match self {
            Self::Permanent(e)
            | Self::PermanentStateIndependent(e)
            | Self::BlockBudgetExhausted(e)
            | Self::Transient(e)
            | Self::LocalFault(e) => e,
        }
    }

    /// Returns `true` iff this failure is due to the speculative pending block CPU/NET budget
    /// being exhausted.
    #[must_use]
    pub const fn is_block_budget_exhausted(&self) -> bool {
        matches!(self, Self::BlockBudgetExhausted(_))
    }

    /// Returns `true` iff this failure is transient (must not evict from the pending pool).
    #[must_use]
    pub const fn is_transient(&self) -> bool {
        matches!(self, Self::BlockBudgetExhausted(_) | Self::Transient(_))
    }

    /// Returns `true` iff this failure is a deterministic permanent rejection.
    #[must_use]
    pub const fn is_permanent(&self) -> bool {
        matches!(
            self,
            Self::Permanent(_) | Self::PermanentStateIndependent(_)
        )
    }

    /// Returns `true` iff this failure is a state-independent deterministic permanent rejection
    /// (unpack failure, disallowed extensions, delay rules, malformed/invalid classical
    /// signature, or past expiration) that is safe to evict even when an earlier FIFO candidate
    /// was transiently skipped.
    #[must_use]
    pub const fn is_state_independent_permanent(&self) -> bool {
        matches!(self, Self::PermanentStateIndependent(_))
    }

    /// Returns `true` iff this failure is a node-stopping local fault.
    #[must_use]
    pub const fn is_local_fault(&self) -> bool {
        matches!(self, Self::LocalFault(_))
    }
}

fn permanent_state_independent(err: ChainError) -> SpeculativeExecError {
    match err {
        ChainError::LocalFault { .. } => SpeculativeExecError::LocalFault(err),
        ChainError::State(_) | ChainError::Spec(_) => SpeculativeExecError::Transient(err),
        other => SpeculativeExecError::PermanentStateIndependent(other),
    }
}

fn has_pq_wire_signatures(signatures: &[WireSignature]) -> bool {
    signatures.iter().any(|sig| {
        matches!(
            sig,
            WireSignature::MlDsa { .. }
                | WireSignature::MlDsa65 { .. }
                | WireSignature::FnDsa512 { .. }
                | WireSignature::FnDsa1024 { .. }
                | WireSignature::Lms { .. }
        )
    })
}

impl From<ChainError> for SpeculativeExecError {
    fn from(err: ChainError) -> Self {
        match err {
            ChainError::LocalFault { .. } => Self::LocalFault(err),
            ChainError::State(_) | ChainError::Spec(_) => Self::Transient(err),
            other => Self::Permanent(other),
        }
    }
}

impl From<antelope_state::StateError> for SpeculativeExecError {
    fn from(err: antelope_state::StateError) -> Self {
        Self::Transient(ChainError::from(err))
    }
}

/// Per-owner tracking state for the currently open speculative pending block session
/// (`UndoLevel::Block` at depth 1 in [`ChainState`]).
///
/// Cleared atomically whenever the single abort function aborts the pending speculative block.
#[derive(Debug, Default)]
pub struct SpeculativePendingBlockState {
    /// Per-account pending subjective CPU (µs) of transactions already squashed into the open
    /// speculative block (and therefore already reflected in `ResourceUsageRow` inside
    /// [`ChainState`]), so subsequent transactions in the same speculative block do not
    /// double-count that CPU against both `ResourceUsageRow` and `SubjectiveBillingEngine`.
    included_pending_us: BTreeMap<Name, u64>,
    /// Block-scoped `set_resource_limits` updates from transactions squashed into the open
    /// speculative block.
    pending_limits: BTreeMap<u64, antelope_state::types::ResourceLimitsRow>,
}

impl SpeculativePendingBlockState {
    /// Clears all pending-block tracking state (called atomically on speculative block abort).
    pub fn clear(&mut self) {
        self.included_pending_us.clear();
        self.pending_limits.clear();
    }
}

/// Complete output of producing, signing, and committing one Proper Savanna Block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProducedBlockOutcome {
    /// Assembled, signed Proper Savanna Block ready for P2P broadcast and BlockLog archival.
    pub signed_block: SignedBlock,
    /// Canonical `fc::raw`-encoded wire bytes of `signed_block`.
    pub raw_signed_block: Vec<u8>,
    /// Full consensus execution report (identical structure to [`SavannaChainController::apply_block_detailed`]).
    pub detailed: DetailedBlockOutcome,
    /// Transaction IDs accepted and committed into `signed_block.transactions`.
    pub included_trx_ids: Vec<Checksum256>,
    /// Candidate mempool transactions skipped during production, tagged permanent vs. transient.
    pub rejected_transactions: Vec<RejectedMempoolTransaction>,
    /// What the producer's priority lane did, when the block was produced with one
    /// ([`SavannaChainController::produce_block_with_priority_lane`]).
    pub priority_lane: Option<PriorityLaneOutcome>,
}

/// Reversible controller metadata checkpoint pushed for each reversible block so
/// [`SavannaChainController::pop_head_block`] can unwind forks atomically with `ChainState`.
#[derive(Clone)]
struct ReversibleBlockUndo {
    block_num: u32,
    block_id: Checksum256,
    prev_header_state: SavannaBlockHeaderState,
    prev_valid_state: SavannaValidState,
    prev_features: Option<FeatureSet>,
    prev_pq_finality: Option<PqFinalityState>,
}

/// Policy proposals surfaced from `set_proposed_producers*` / `set_finalizers` during action execution.
#[derive(Debug, Clone, Default)]
struct TxPolicyProposals {
    proposed_schedule: Option<Vec<ProducerAuthority>>,
    proposed_finalizers: Option<FinalizerPolicy>,
}

impl TxPolicyProposals {
    fn merge_from(&mut self, other: Self) {
        if other.proposed_schedule.is_some() {
            self.proposed_schedule = other.proposed_schedule;
        }
        if other.proposed_finalizers.is_some() {
            self.proposed_finalizers = other.proposed_finalizers;
        }
    }
}

/// Executes protocol features, onblock, and receipts of an authenticated legacy block.
/// Consensus validation and block session commit are the caller's responsibility.
pub struct LegacyBlockExecutor {
    wasm_cache: PreparedCache,
    native_action_registry: Arc<NativeActionRegistry>,
    action_admission_registry: Arc<ActionAdmissionRegistry>,
    contracts_console: bool,
    capture_tx_access_log: bool,
}

/// Execution commitments for legacy and transitional block validation.
pub(crate) struct LegacyBlockExecution {
    pub actions_executed: u32,
    pub legacy_action_mroot: Checksum256,
    pub savanna_action_mroot: Checksum256,
    pub proposed_finalizers: Option<FinalizerPolicy>,
    pub traces: LegacyBlockTraces,
}

/// Transaction execution data for SHiP on DPoS and transitional blocks.
pub struct LegacyBlockTraces {
    pub onblock_trace: Option<TransactionTrace>,
    pub onblock_trace_extras: Option<ShipTraceExtras>,
    pub transaction_traces: Vec<TransactionTrace>,
    pub ship_trace_extras: Vec<ShipTraceExtras>,
    pub no_dup_deferred_id_active: bool,
    pub rule_flags: RuleFlags,
    pub tx_access_records: Vec<TxAccessRecord>,
}

impl LegacyBlockExecutor {
    pub fn new(
        tier: ExecutionTier,
        wasm_cfg: &WasmConfig,
        cranelift_cache_dir: Option<PathBuf>,
    ) -> Result<Self, ChainError> {
        Ok(Self {
            wasm_cache: PreparedCache::new(tier, wasm_cfg, cranelift_cache_dir)?,
            native_action_registry: NativeActionRegistry::spring_shared(),
            action_admission_registry: ActionAdmissionRegistry::spring_shared(),
            contracts_console: false,
            capture_tx_access_log: false,
        })
    }

    /// Configures the startup [`NativeActionRegistry`] used when dispatching native system
    /// actions during legacy DPoS replay.
    pub fn set_native_action_registry(&mut self, registry: Arc<NativeActionRegistry>) {
        self.native_action_registry = registry;
    }

    /// Returns the active [`NativeActionRegistry`] backing this legacy executor.
    #[must_use]
    pub const fn native_action_registry(&self) -> &Arc<NativeActionRegistry> {
        &self.native_action_registry
    }

    /// Configures the startup [`ActionAdmissionRegistry`] used for pre-dispatch action admission
    /// and receipt extensions during legacy DPoS replay.
    pub fn set_action_admission_registry(&mut self, registry: Arc<ActionAdmissionRegistry>) {
        self.action_admission_registry = registry;
    }

    /// Returns the active [`ActionAdmissionRegistry`] backing this legacy executor.
    #[must_use]
    pub const fn action_admission_registry(&self) -> &Arc<ActionAdmissionRegistry> {
        &self.action_admission_registry
    }

    /// Enables or disables contract console output capture (`prints*`).
    pub fn set_contracts_console(&mut self, enabled: bool) {
        self.contracts_console = enabled;
    }

    /// Enables or disables per-transaction read/write/scan access-log capture
    /// (`--tx-access-log`, default `false`).
    pub fn set_capture_tx_access_log(&mut self, enabled: bool) {
        self.capture_tx_access_log = enabled;
    }

    /// Returns whether per-transaction access-log capture is enabled.
    #[must_use]
    pub const fn capture_tx_access_log(&self) -> bool {
        self.capture_tx_access_log
    }

    /// Binds this executor's compiled-code caches (in-memory interned key and on-disk `.aclr`
    /// envelopes) to `code_binding`.
    pub fn set_code_cache_binding(
        &mut self,
        code_binding: CodeCacheBinding,
    ) -> Result<(), ChainError> {
        self.wasm_cache.set_code_cache_binding(code_binding)
    }

    /// Returns the active compiled-code cache binding for this executor.
    #[must_use]
    pub fn code_cache_binding(&self) -> &CodeCacheBinding {
        self.wasm_cache.code_cache_binding()
    }

    /// Configures an on-disk directory for verified `.aclr` OOP Cranelift artifacts.
    pub fn set_cranelift_cache_dir(&mut self, dir: PathBuf) -> Result<(), ChainError> {
        self.wasm_cache.set_cranelift_cache_dir(dir)
    }

    /// Returns the configured on-disk `.aclr` Cranelift cache directory, if any.
    #[must_use]
    pub fn cranelift_cache_dir(&self) -> Option<&Path> {
        self.wasm_cache.cranelift_cache_dir.as_deref()
    }

    /// Returns cumulative WASM prepared-module cache statistics for monitoring/profiling.
    #[must_use]
    pub fn wasm_cache_stats(&self) -> WasmCacheStats {
        self.wasm_cache.stats()
    }

    /// Compiles a tiny module through the out-of-process Cranelift compiler.
    pub fn check_oop_compiler(&self) -> Result<(), String> {
        self.wasm_cache.check_oop_compiler()
    }

    #[cfg(test)]
    pub(crate) fn inject_lockstep_secondary_timeouts(&mut self, count: usize) {
        self.wasm_cache.force_lockstep_secondary_timeouts = count;
    }

    /// Execute in an open block session without committing it. The caller must pass the
    /// authenticated parent's feature set and the active schedule selected for this block.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute<B: FinalizedBackend>(
        &mut self,
        blk: &mut BlockSession<'_, B>,
        spec: &ChainSpec,
        features: &FeatureSet,
        block: &SignedBlock,
        parent: &BlockHeader,
        active_schedule: &ProducerAuthoritySchedule,
        proposal_base: &ProducerAuthoritySchedule,
        transition: bool,
    ) -> Result<LegacyBlockExecution, ChainError> {
        let header = &block.signed_header.header;
        let block_num = block.block_num();
        self.wasm_cache
            .verify_binding_matches_spec_profile(spec.extensions.profile.as_str(), block_num)?;
        self.native_action_registry
            .verify_dispatch_allowed_for_spec_at(spec.extensions.profile.as_str(), block_num)?;
        self.action_admission_registry
            .verify_dispatch_allowed_for_spec_at(spec.extensions.profile.as_str(), block_num)?;
        let pending_slot = header.timestamp;
        let pending_block_time_us =
            spec.timing
                .slot_to_timestamp_us(pending_slot)
                .map_err(|e| ChainError::ValidationFailed {
                    block_num,
                    reason: format!("slot_to_timestamp_us conversion failed: {e}"),
                })?;
        let header_exts = header
            .validate_and_extract_header_extensions()
            .map_err(|e| ChainError::ValidationFailed {
                block_num,
                reason: format!("extract header extensions: {e}"),
            })?;
        let mut activations = Vec::new();
        for ext in header_exts {
            if let HeaderExtension::ProtocolFeatureActivation(pfa) = ext {
                activations.extend(pfa.protocol_features);
            }
        }
        apply_protocol_feature_activations_checked(blk, features, &activations, block_num)?;
        let updated_features = features_for_block(features, &activations, block_num)?;
        let rule_flags = RuleFlags::compute_for_block(features, &activations).map_err(|e| {
            ChainError::ValidationFailed {
                block_num,
                reason: e.to_string(),
            }
        })?;
        let system_accounts = SystemAccounts::from_identity(&spec.identity).map_err(|e| {
            ChainError::ValidationFailed {
                block_num,
                reason: format!("invalid chain spec identity: {e}"),
            }
        })?;
        let mut exec_env = BlockExecEnv::new(
            spec,
            system_accounts,
            updated_features.as_ref().unwrap_or(features),
            rule_flags,
            &self.native_action_registry,
            &self.action_admission_registry,
            &active_schedule.producers,
            &proposal_base.producers,
            proposal_base.version.wrapping_add(1),
            block_num,
            pending_slot,
            pending_block_time_us,
            self.contracts_console,
            DEFAULT_VALIDATION_DEADLINE_US,
            false,
        );
        exec_env.legacy_producer_proposals = Some(std::cell::Cell::new(transition));
        let ValidatedBlockBody {
            block_action_receipt_digests,
            block_proposals,
            onblock_trace,
            onblock_trace_extras,
            transaction_traces,
            ship_trace_extras,
            tx_access_records,
            ..
        } = execute_validated_block_body(
            blk,
            &mut self.wasm_cache,
            &exec_env,
            &spec.network.chain_id,
            block,
            parent,
            &header.previous,
            None,
            false,
            self.capture_tx_access_log,
        )?;
        Ok(LegacyBlockExecution {
            actions_executed: block_action_receipt_digests.legacy.len() as u32,
            legacy_action_mroot: compute_block_action_mroot(
                &block_action_receipt_digests.legacy,
                false,
            ),
            savanna_action_mroot: compute_block_action_mroot(
                &block_action_receipt_digests.savanna,
                true,
            ),
            proposed_finalizers: block_proposals.proposed_finalizers,
            traces: LegacyBlockTraces {
                onblock_trace,
                onblock_trace_extras,
                transaction_traces,
                ship_trace_extras,
                no_dup_deferred_id_active: rule_flags.no_duplicate_deferred_id_enabled(),
                rule_flags,
                tx_access_records,
            },
        })
    }

    /// Executes `packed_trx` speculatively on top of an authenticated legacy head, with the
    /// same checks, limits, subjective billing and rollback as
    /// [`SavannaChainController::push_transaction_speculative_with_options`]. Nothing the
    /// transaction writes reaches `state`: the next block applies to the head state as if the
    /// transaction had never run.
    ///
    /// The caller passes the head's feature set, its active schedule and the schedule a
    /// `set_proposed_producers` call is compared against, and whether IF genesis has been
    /// applied (`transition`), as [`Self::execute`] takes them for a block.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn push_transaction_speculative<B: FinalizedBackend>(
        &mut self,
        state: &mut ChainState<B>,
        policy: &mut SpeculativeTrxPolicy,
        spec: &ChainSpec,
        features: &FeatureSet,
        head: &BlockHeader,
        active_schedule: &ProducerAuthoritySchedule,
        proposal_base: &ProducerAuthoritySchedule,
        transition: bool,
        packed_trx: &PackedTransaction,
        pre_recovered: Option<&PreRecoveredTx>,
        opts: &SpeculativeTrxOptions,
        keep_speculative_writes: bool,
        pending_block: Option<&mut SpeculativePendingBlockState>,
    ) -> Result<TransactionTrace, SpeculativeExecError> {
        let block_num = head.block_num().saturating_add(1);
        self.wasm_cache
            .verify_binding_matches_spec_profile(spec.extensions.profile.as_str(), block_num)?;
        self.native_action_registry
            .verify_dispatch_allowed_for_spec_at(spec.extensions.profile.as_str(), block_num)?;
        let system_accounts = SystemAccounts::from_identity(&spec.identity).map_err(|e| {
            ChainError::ValidationFailed {
                block_num,
                reason: format!("invalid chain spec identity: {e}"),
            }
        })?;
        SpeculativeTrxEnv {
            spec,
            system_accounts,
            chain_id: spec.network.chain_id,
            features,
            head_block_num: head.block_num(),
            head_slot: head.timestamp,
            active_producers: &active_schedule.producers,
            last_proposed_producers: &proposal_base.producers,
            next_proposer_version: proposal_base.version.wrapping_add(1),
            legacy_producer_proposals: Some(transition),
            native_action_registry: &self.native_action_registry,
            action_admission_registry: &self.action_admission_registry,
            contracts_console: self.contracts_console || policy.contracts_console,
            validation_deadline_us: policy.validation_deadline_us,
            max_speculative_transaction_time_us: policy.max_speculative_transaction_time_us,
            read_only_max_transaction_time_us: policy.read_only_max_transaction_time_us,
            filter_lists: &policy.filter_lists,
            resource_greylist: &policy.resource_greylist,
            subjective_billing: &mut policy.subjective_billing,
            wasm_cache: &mut self.wasm_cache,
            keep_speculative_writes,
            pending_block,
        }
        .run(state, packed_trx, pre_recovered, opts)
    }
}

/// The node-local policy and limits of speculative transaction execution on a legacy DPoS
/// head, where there is no [`SavannaChainController`] to hold them: the filter lists, the
/// resource greylist, the subjective billing engine, contract console capture and the
/// transaction time limits. Block replay never reads any of it.
#[derive(Debug)]
pub struct SpeculativeTrxPolicy {
    validation_deadline_us: u64,
    max_speculative_transaction_time_us: u64,
    read_only_max_transaction_time_us: u64,
    contracts_console: bool,
    filter_lists: TransactionFilterLists,
    resource_greylist: ResourceGreylist,
    subjective_billing: SubjectiveBillingEngine,
}

impl Default for SpeculativeTrxPolicy {
    /// The defaults of a new [`SavannaChainController`].
    fn default() -> Self {
        Self {
            validation_deadline_us: DEFAULT_VALIDATION_DEADLINE_US,
            max_speculative_transaction_time_us: DEFAULT_SPECULATIVE_TRX_TIME_US,
            read_only_max_transaction_time_us: DEFAULT_READ_ONLY_TRX_TIME_US,
            contracts_console: false,
            filter_lists: TransactionFilterLists::default(),
            resource_greylist: ResourceGreylist::default(),
            subjective_billing: SubjectiveBillingEngine::default(),
        }
    }
}

impl SpeculativeTrxPolicy {
    /// See [`SavannaChainController::set_contracts_console`]. Only affects speculative
    /// execution (`push_transaction_speculative`), leaving block replay and SHiP traces
    /// untouched.
    pub fn set_contracts_console(&mut self, enabled: bool) {
        self.contracts_console = enabled;
    }

    /// Whether speculative transactions capture contract console output (`prints*`).
    #[must_use]
    pub const fn contracts_console(&self) -> bool {
        self.contracts_console
    }

    /// See [`SavannaChainController::set_max_transaction_time_us`].
    pub fn set_max_transaction_time_us(&mut self, max_time_us: u64) {
        self.max_speculative_transaction_time_us = max_time_us.max(1);
    }

    /// See [`SavannaChainController::max_transaction_time_us`].
    #[must_use]
    pub const fn max_transaction_time_us(&self) -> u64 {
        self.max_speculative_transaction_time_us
    }

    /// See [`SavannaChainController::set_read_only_max_transaction_time_us`].
    pub fn set_read_only_max_transaction_time_us(&mut self, max_time_us: u64) {
        self.read_only_max_transaction_time_us = max_time_us.max(1);
    }

    /// See [`SavannaChainController::read_only_max_transaction_time_us`].
    #[must_use]
    pub const fn read_only_max_transaction_time_us(&self) -> u64 {
        self.read_only_max_transaction_time_us
    }

    /// See [`SavannaChainController::set_filter_lists`].
    pub fn set_filter_lists(
        &mut self,
        lists: TransactionFilterLists,
    ) -> Result<(), FilterListError> {
        lists.validate()?;
        self.filter_lists = lists;
        Ok(())
    }

    /// See [`SavannaChainController::set_resource_greylist`].
    pub fn set_resource_greylist(
        &mut self,
        greylist: ResourceGreylist,
    ) -> Result<(), FilterListError> {
        greylist.validate()?;
        self.resource_greylist = greylist;
        Ok(())
    }

    /// See [`SavannaChainController::set_subjective_billing_config`].
    pub fn set_subjective_billing_config(
        &mut self,
        config: SubjectiveBillingConfig,
    ) -> Result<(), SubjectiveBillingError> {
        self.subjective_billing.set_config(config)
    }

    /// The subjective billing engine, with what speculative transactions have been billed.
    #[must_use]
    pub const fn subjective_billing(&self) -> &SubjectiveBillingEngine {
        &self.subjective_billing
    }

    /// Clears the pending bills of the transactions a block included and prunes decayed
    /// accounts, as a [`SavannaChainController`] does for each block it applies.
    pub fn on_block_committed(
        &mut self,
        included_trx_ids: &[Checksum256],
        block_num: u32,
        block_time_us: i64,
    ) {
        self.subjective_billing
            .on_block_committed(included_trx_ids, block_num, block_time_us);
    }

    /// Hands the subjective billing engine to the controller that takes over at the Savanna
    /// switch, so accounts keep what they were billed.
    #[must_use]
    pub fn into_subjective_billing(self) -> SubjectiveBillingEngine {
        self.subjective_billing
    }
}

fn features_for_block(
    parent: &FeatureSet,
    activations: &[Checksum256],
    block_num: u32,
) -> Result<Option<FeatureSet>, ChainError> {
    if activations.is_empty() {
        return Ok(None);
    }
    let mut next = parent.clone();
    for &digest in activations {
        next.activate_digest_at(digest, block_num)
            .map_err(|e| ChainError::ValidationFailed {
                block_num,
                reason: e.to_string(),
            })?;
    }
    Ok(Some(next))
}

struct ValidatedBlockBody {
    block_action_receipt_digests: ActionReceiptDigests,
    total_actions_executed: u32,
    block_proposals: TxPolicyProposals,
    onblock_trace: Option<TransactionTrace>,
    onblock_error: Option<String>,
    onblock_trace_extras: Option<ShipTraceExtras>,
    transaction_traces: Vec<TransactionTrace>,
    ship_trace_extras: Vec<ShipTraceExtras>,
    tx_access_records: Vec<TxAccessRecord>,
}

#[allow(clippy::too_many_arguments)]
fn execute_validated_block_body<B: FinalizedBackend>(
    blk: &mut BlockSession<'_, B>,
    wasm_cache: &mut PreparedCache,
    exec_env: &BlockExecEnv<'_>,
    chain_id: &Checksum256,
    block: &SignedBlock,
    prev_header: &BlockHeader,
    prev_block_id: &Checksum256,
    pre_recovered: Option<&PreRecoveredBlock>,
    block_pre_matched: bool,
    capture_tx_access_log: bool,
) -> Result<ValidatedBlockBody, ChainError> {
    let block_num = exec_env.block_num;
    let pending_slot = exec_env.pending_slot;
    let pending_block_time_us = exec_env.pending_block_time_us;
    let rule_flags = exec_env.rule_flags;
    let active_producers = exec_env.active_producers;
    let mut block_action_receipt_digests = ActionReceiptDigests::with_capacity(
        block.transactions.len().saturating_add(1),
        exec_env.legacy_producer_proposals.is_some(),
    );
    let mut total_actions_executed = 0u32;
    let mut block_proposals = TxPolicyProposals::default();

    // 5. Execute implicit `eosio::onblock` (`controller.cpp:3365-3402`, PRR-003, PRR-087).
    let sys_accounts = exec_env.system_accounts;
    let onblock_trx = build_onblock_transaction_for(
        sys_accounts.system_account,
        prev_header,
        rule_flags.no_duplicate_deferred_id_enabled(),
        pending_block_time_us,
        prev_block_id,
    )?;
    let onblock_t0 = Instant::now();
    let (onblock_trace, onblock_error, onblock_trace_extras) = {
        let mut tx_session = blk.begin_transaction()?;
        match execute_transaction_body(
            &mut tx_session,
            wasm_cache,
            exec_env,
            &onblock_trx,
            &[],
            None,
            true,  // implicit
            false, // scheduled
            false, // read_only
            0,     // initial_net_usage
            // Spring block validation (`explicit_billed_cpu_time == true`,
            // `transaction_context.cpp:243-263`): never fail consensus validation on local wall clock.
            &mut TxDeadline::unbounded(),
            TxCpuBillingMode::ImplicitOnblock,
            None,
        ) {
            Ok((trace, digests, proposals, tx_pending_limits, _)) => {
                tx_session.squash()?;
                exec_env.merge_pending_limits(tx_pending_limits);
                exec_env.merge_validated_proposals(blk, &mut block_proposals, proposals)?;
                total_actions_executed =
                    total_actions_executed.saturating_add(trace.action_traces.len() as u32);
                block_action_receipt_digests.extend(digests);
                let extras = ship_extras_for_success(&trace, onblock_t0.elapsed(), None, None);
                (Some(trace), None, Some(extras))
            }
            Err(TxExecError::Permanent(ChainError::ValidationFailed { reason, .. })) => {
                // Spring rolls back deterministic contract rejections in `onblock` without
                // failing the block (`controller.cpp:3380`).
                tx_session.undo()?;
                exec_env.invalidate_all_caches();
                (None, Some(reason), None)
            }
            Err(TxExecError::Permanent(ChainError::ActionAdmissionRefused {
                code,
                reason,
                ..
            })) => {
                // Refused `onblock` behaves identically to a failed `onblock` today: rolls back
                // cleanly without stopping block validation.
                tx_session.undo()?;
                exec_env.invalidate_all_caches();
                (
                    None,
                    Some(format!("action admission refused (code {code}): {reason}")),
                    None,
                )
            }
            Err(TxExecError::Permanent(
                err @ ChainError::ActionReceiptExtensionTooLarge { .. },
            )) => {
                // Oversized receipt extension in `onblock` is a deterministic transaction failure:
                // rolls back cleanly without stopping block validation.
                tx_session.undo()?;
                exec_env.invalidate_all_caches();
                (None, Some(err.to_string()), None)
            }
            Err(non_det_err) => {
                tx_session.undo()?;
                exec_env.invalidate_all_caches();
                return Err(non_det_err.into_chain_error());
            }
        }
    };

    // 6. Prune expired dedup entries & sync `<prefix>prods` authority (`controller.cpp:3404-3405`).
    blk.clear_expired_transactions(pending_block_time_us)?;
    update_producers_authority_for(blk, sys_accounts.prods_account, active_producers)?;
    exec_env.invalidate_permission_caches();

    // 7. Execute every transaction in `block.transactions` inside nested Level 2/3 undo sessions.
    let mut transaction_traces = Vec::with_capacity(block.transactions.len());
    let mut ship_trace_extras = Vec::with_capacity(block.transactions.len());
    let mut tx_access_records = if capture_tx_access_log {
        Vec::with_capacity(block.transactions.len())
    } else {
        Vec::new()
    };
    for (tx_idx, receipt) in block.transactions.iter().enumerate() {
        match &receipt.trx {
            TransactionReceiptTrx::Packed(packed) => {
                let tx_t0 = Instant::now();
                let mut tx_session = blk.begin_transaction()?;
                let (
                    (trace, digests, proposals, tx_pending_limits, input_ram_delta),
                    access_record,
                ) = execute_packed_input_transaction(
                    &mut tx_session,
                    wasm_cache,
                    exec_env,
                    chain_id,
                    packed,
                    tx_idx,
                    pre_recovered,
                    block_pre_matched,
                    &receipt.header,
                    capture_tx_access_log,
                )?;
                tx_session.squash()?;
                exec_env.merge_pending_limits(tx_pending_limits);
                exec_env.merge_validated_proposals(blk, &mut block_proposals, proposals)?;
                total_actions_executed =
                    total_actions_executed.saturating_add(trace.action_traces.len() as u32);
                block_action_receipt_digests.extend(digests);
                let extras =
                    ship_extras_for_success(&trace, tx_t0.elapsed(), None, input_ram_delta);
                transaction_traces.push(trace);
                ship_trace_extras.push(extras);
                if let Some(record) = access_record {
                    tx_access_records.push(record);
                }
            }
            TransactionReceiptTrx::Id(trx_id) => {
                // Exact Spring `push_scheduled_transaction` (`controller.cpp:2685-3029`,
                // `apply_block` `controller.cpp:3883-3910`, PRR-088).
                let sched_t0 = Instant::now();
                let mut sched = blk.begin_scheduled_tx()?;
                let gto = sched
                    .get_generated_transaction(trx_id.as_bytes())?
                    .ok_or_else(|| ChainError::ValidationFailed {
                        block_num,
                        reason: format!("scheduled transaction {trx_id} missing from state"),
                    })?;

                // 7a. Remove GTO & refund payer RAM (`remove_scheduled_transaction`, `controller.cpp:2762-2774`).
                let payer = Name::from_raw(gto.payer);
                let ram_delta = -(generated_trx_billable_size(gto.packed_trx.len()) as i64);
                if !payer.is_empty() && sched.get_resource_usage(gto.payer)?.is_some() {
                    add_pending_ram_usage(&mut sched, payer, ram_delta, block_num)?;
                }
                let account_ram_delta = (!payer.is_empty()).then_some((payer, ram_delta));
                sched.delete_generated_transaction(trx_id.as_bytes())?;

                // 7b. Enforce `delay_until <= pending_block_time` only BEFORE `DISABLE_DEFERRED_TRXS_STAGE_1`
                //     (`controller.cpp:2837-2840`).
                let stage1_active = rule_flags.disable_deferred_trxs_stage1_enabled();
                if !stage1_active && gto.delay_until > pending_block_time_us {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: format!(
                            "scheduled transaction {trx_id} is not ready: delay_until={} > pending_block_time={pending_block_time_us}",
                            gto.delay_until
                        ),
                    });
                }

                let mut tx_r = antelope_primitives::FcReader::new(&gto.packed_trx);
                let trx = Transaction::fc_decode(&mut tx_r).map_err(|e| {
                    ChainError::ValidationFailed {
                        block_num,
                        reason: format!("decode deferred trx {trx_id}: {e}"),
                    }
                })?;
                let dtrx_partial_header = Some((trx.header, trx.transaction_extensions.clone()));

                // 7c. Retired as expired under `DISABLE_DEFERRED_TRXS_STAGE_1` OR
                //     `gto.expiration < pending_block_time_us` (`controller.cpp:2851-2867`).
                if stage1_active || gto.expiration < pending_block_time_us {
                    if receipt.header.status != TransactionStatus::Expired
                        || receipt.header.net_usage_words.0 != 0
                    {
                        return Err(ChainError::ValidationFailed {
                            block_num,
                            reason: format!(
                                "scheduled transaction {trx_id} retired as expired (stage1={stage1_active}, expiration={}, pbt={pending_block_time_us}) but block receipt is {:?}",
                                gto.expiration, receipt.header
                            ),
                        });
                    }
                    sched.squash()?;
                    transaction_traces.push(TransactionTrace {
                        id: *trx_id,
                        block_num,
                        block_time: pending_slot,
                        receipt: Some(receipt.header),
                        net_usage: 0,
                        scheduled: true,
                        action_traces: Vec::new(),
                    });
                    ship_trace_extras.push(ShipTraceExtras {
                        partial_header: dtrx_partial_header,
                        account_ram_delta,
                        elapsed_us: sched_t0.elapsed().as_micros() as i64,
                        ..ShipTraceExtras::default()
                    });
                    if capture_tx_access_log {
                        tx_access_records.push(TxAccessCollector::new().into_record(
                            block_num,
                            tx_idx as u32,
                            *trx_id,
                            receipt.header.status,
                            receipt.header.cpu_usage_us,
                            receipt.header.net_usage_words.0,
                            trx.first_authorizer(),
                            &[],
                        ));
                    }
                    continue;
                }

                // Spring disallow_transaction_extensions rejects the block.
                // Expired rows retire above without initializing the deferred
                // context. No receipt or onerror may mask this failure.
                if trx.header.expiration != 0 && !trx.transaction_extensions.is_empty() {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: format!(
                            "nonzero-expiration deferred transaction {trx_id} has extensions"
                        ),
                    });
                }

                // 7d. Execute deferred body inside nested Level-3 `Transaction` undo session.
                //     Spring checks the receipt's CPU against the transaction's own cap
                //     in `transaction_context::init`, before any action runs
                //     (`transaction_context.cpp:167-181`). An over-cap bill fails the
                //     transaction there, so the body must not execute.
                let scheduled_cpu_us = u64::from(receipt.header.cpu_usage_us);
                let cpu_cap_cfg = exec_env.chain_config(&sched)?;
                let cpu_cap_rl_cfg = exec_env.rl_config(&sched)?;
                let cpu_cap_rl_state = sched.get_resource_limits_state()?;
                let body_over_cpu_cap = scheduled_cpu_bill_exceeds_transaction_cap(
                    &cpu_cap_cfg,
                    cpu_cap_rl_cfg.as_ref(),
                    cpu_cap_rl_state.as_ref(),
                    &trx,
                    scheduled_cpu_us,
                );
                let mut inner = sched.begin_undo_session(antelope_state::UndoLevel::Transaction)?;
                let mut body_access_collector = capture_tx_access_log.then(TxAccessCollector::new);
                let body_result = if body_over_cpu_cap {
                    Err(TxExecError::Permanent(ChainError::ValidationFailed {
                        block_num,
                        reason: format!(
                            "billed CPU time ({scheduled_cpu_us} us) is greater than the maximum billable CPU time for the transaction"
                        ),
                    }))
                } else {
                    execute_transaction_body_with_overrides(
                        &mut inner,
                        wasm_cache,
                        exec_env,
                        &trx,
                        &[],
                        Some(*trx_id),
                        false,
                        true,
                        false,
                        0,
                        &mut TxDeadline::unbounded(),
                        TxCpuBillingMode::ValidateScheduledBody {
                            cpu_usage_us: receipt.header.cpu_usage_us,
                        },
                        Some(gto.published),
                        None,
                        body_access_collector.as_mut(),
                    )
                };
                match body_result {
                    Ok((trace, digests, proposals, tx_pending_limits, _)) => {
                        if receipt.header.status != TransactionStatus::Executed
                            || receipt.header.net_usage_words
                                != bytes_to_net_usage_words(trace.net_usage)
                        {
                            return Err(ChainError::ValidationFailed {
                                block_num,
                                reason: format!(
                                    "scheduled transaction {trx_id} executed cleanly but block receipt is {:?}",
                                    receipt.header
                                ),
                            });
                        }
                        inner.squash()?;
                        sched.squash()?;
                        exec_env.merge_pending_limits(tx_pending_limits);
                        exec_env.merge_validated_proposals(blk, &mut block_proposals, proposals)?;
                        total_actions_executed =
                            total_actions_executed.saturating_add(trace.action_traces.len() as u32);
                        block_action_receipt_digests.extend(digests);
                        let extras = ship_extras_for_success(
                            &trace,
                            sched_t0.elapsed(),
                            dtrx_partial_header,
                            account_ram_delta,
                        );
                        transaction_traces.push(trace);
                        ship_trace_extras.push(extras);
                        if let Some(collector) = body_access_collector {
                            let billed = collect_billed_accounts(
                                &trx,
                                rule_flags.only_bill_first_authorizer_enabled(),
                            );
                            tx_access_records.push(collector.into_record(
                                block_num,
                                tx_idx as u32,
                                *trx_id,
                                receipt.header.status,
                                receipt.header.cpu_usage_us,
                                receipt.header.net_usage_words.0,
                                trx.first_authorizer(),
                                &billed,
                            ));
                        }
                    }
                    Err(TxExecError::LocalFault(e))
                    | Err(TxExecError::NonDeterministic(e))
                    | Err(TxExecError::TransientBudget(e))
                    | Err(TxExecError::SpeculativeBlockFull(e)) => {
                        return Err(e);
                    }
                    Err(TxExecError::Permanent(exec_err)) => {
                        if !exec_err.is_deterministic_tx_failure() {
                            return Err(exec_err);
                        }
                        inner.undo()?;
                        exec_env.invalidate_all_caches();

                        let failed_error_code = match &exec_err {
                            ChainError::ActionAdmissionRefused { code, .. }
                            | ChainError::ActionReceiptExtensionTooLarge { code, .. } => *code,
                            _ => 0,
                        };
                        let failed_trace = TransactionTrace {
                            id: *trx_id,
                            block_num,
                            block_time: pending_slot,
                            receipt: None,
                            net_usage: 0,
                            scheduled: true,
                            action_traces: Vec::new(),
                        };
                        let failed_extras = ShipTraceExtras {
                            partial_header: dtrx_partial_header.clone(),
                            except: Some(exec_err.to_string()),
                            error_code: Some(failed_error_code),
                            elapsed_us: sched_t0.elapsed().as_micros() as i64,
                            ..ShipTraceExtras::default()
                        };

                        // 7e. If `gto.sender != 0`, run `eosio::onerror` delivered directly to
                        //     `gto.sender` (`controller.cpp:2685-2760, 2961-2981`).
                        let mut outer_trx_id = *trx_id;
                        let mut outer_partial_header = dtrx_partial_header;
                        let mut outer_except = Some(exec_err.to_string());
                        let mut outer_scheduled = true;
                        let mut failed_dtrx_box = None;

                        if gto.sender != 0 {
                            let sender_name = Name::from_raw(gto.sender);
                            let etrx = build_onerror_transaction_for(
                                sys_accounts.system_account,
                                sender_name,
                                gto.sender_id,
                                &gto.packed_trx,
                                rule_flags.no_duplicate_deferred_id_enabled(),
                                pending_block_time_us,
                                prev_block_id,
                                block_num,
                            )?;
                            let etrx_id = etrx.id().map_err(|e| ChainError::ValidationFailed {
                                block_num,
                                reason: format!("compute onerror trx id: {e}"),
                            })?;
                            let etrx_partial_header =
                                Some((etrx.header, etrx.transaction_extensions.clone()));

                            let mut onerror_sess =
                                sched.begin_undo_session(antelope_state::UndoLevel::Transaction)?;
                            let mut onerror_access_collector =
                                capture_tx_access_log.then(TxAccessCollector::new);
                            // The onerror transaction goes through the same `init`
                            // check with its own header (`controller.cpp:2729`).
                            let onerror_result = if scheduled_cpu_bill_exceeds_transaction_cap(
                                &cpu_cap_cfg,
                                cpu_cap_rl_cfg.as_ref(),
                                cpu_cap_rl_state.as_ref(),
                                &etrx,
                                scheduled_cpu_us,
                            ) {
                                Err(TxExecError::Permanent(ChainError::ValidationFailed {
                                    block_num,
                                    reason: format!(
                                        "billed CPU time ({scheduled_cpu_us} us) is greater than the maximum billable CPU time for eosio::onerror"
                                    ),
                                }))
                            } else {
                                execute_transaction_body_with_overrides(
                                    &mut onerror_sess,
                                    wasm_cache,
                                    exec_env,
                                    &etrx,
                                    &[],
                                    Some(etrx_id),
                                    true,  // implicit
                                    false, // not scheduled
                                    false, // not read-only
                                    0,
                                    &mut TxDeadline::unbounded(),
                                    TxCpuBillingMode::ValidateOnerror {
                                        cpu_usage_us: receipt.header.cpu_usage_us,
                                    },
                                    Some(gto.published),
                                    Some(sender_name),
                                    onerror_access_collector.as_mut(),
                                )
                            };
                            match onerror_result {
                                Ok((mut err_trace, digests, proposals, tx_pending_limits, _)) => {
                                    if receipt.header.status != TransactionStatus::SoftFail
                                        || receipt.header.net_usage_words
                                            != bytes_to_net_usage_words(err_trace.net_usage)
                                    {
                                        return Err(ChainError::ValidationFailed {
                                            block_num,
                                            reason: format!(
                                                "scheduled transaction {trx_id} soft-failed via eosio::onerror but block receipt is {:?}",
                                                receipt.header
                                            ),
                                        });
                                    }
                                    err_trace.receipt = Some(receipt.header);
                                    onerror_sess.squash()?;
                                    sched.squash()?;
                                    exec_env.merge_pending_limits(tx_pending_limits);
                                    exec_env.merge_validated_proposals(
                                        blk,
                                        &mut block_proposals,
                                        proposals,
                                    )?;
                                    total_actions_executed = total_actions_executed
                                        .saturating_add(err_trace.action_traces.len() as u32);
                                    block_action_receipt_digests.extend(digests);
                                    let mut extras = ship_extras_for_success(
                                        &err_trace,
                                        sched_t0.elapsed(),
                                        etrx_partial_header,
                                        account_ram_delta,
                                    );
                                    extras.failed_dtrx_trace =
                                        Some(Box::new((failed_trace, failed_extras)));
                                    transaction_traces.push(err_trace);
                                    ship_trace_extras.push(extras);
                                    if let Some(collector) = onerror_access_collector {
                                        let billed = collect_billed_accounts(
                                            &etrx,
                                            rule_flags.only_bill_first_authorizer_enabled(),
                                        );
                                        tx_access_records.push(collector.into_record(
                                            block_num,
                                            tx_idx as u32,
                                            *trx_id,
                                            receipt.header.status,
                                            receipt.header.cpu_usage_us,
                                            receipt.header.net_usage_words.0,
                                            etrx.first_authorizer(),
                                            &billed,
                                        ));
                                    }
                                    continue;
                                }
                                Err(TxExecError::LocalFault(e))
                                | Err(TxExecError::NonDeterministic(e))
                                | Err(TxExecError::TransientBudget(e))
                                | Err(TxExecError::SpeculativeBlockFull(e)) => {
                                    return Err(e);
                                }
                                Err(TxExecError::Permanent(onerror_err)) => {
                                    if !onerror_err.is_deterministic_tx_failure() {
                                        return Err(onerror_err);
                                    }
                                    onerror_sess.undo()?;
                                    exec_env.invalidate_all_caches();
                                    outer_trx_id = etrx_id;
                                    outer_partial_header = etrx_partial_header;
                                    outer_except = Some(onerror_err.to_string());
                                    outer_scheduled = false;
                                    failed_dtrx_box = Some(Box::new((failed_trace, failed_extras)));
                                }
                            }
                        }

                        // 7f. Hard-fail path (`controller.cpp:2993-3019`): require receipt
                        //     `HardFail`, bill `cpu_usage_us` to original `trx`'s billed
                        //     accounts, enforce account and block limits, then commit GTO removal.
                        if receipt.header.status != TransactionStatus::HardFail
                            || receipt.header.net_usage_words.0 != 0
                        {
                            return Err(ChainError::ValidationFailed {
                                block_num,
                                reason: format!(
                                    "scheduled transaction {trx_id} hard-failed ({}) but block receipt is {:?}",
                                    outer_except.as_deref().unwrap_or("unknown"),
                                    receipt.header
                                ),
                            });
                        }
                        // Spring validates the explicit CPU bill in
                        // `transaction_context::init` before it records
                        // `bill_to_accounts` (`transaction_context.cpp:167-181`). A
                        // receipt above the transaction's own objective cap fails
                        // there with `tx_cpu_usage_exceeded`, so the hard-fail
                        // branch then bills an empty account set and only the
                        // block usage grows (`controller.cpp:3008`).
                        let billed_accounts = if body_over_cpu_cap {
                            Vec::new()
                        } else {
                            collect_billed_accounts(
                                &trx,
                                rule_flags.only_bill_first_authorizer_enabled(),
                            )
                        };
                        add_transaction_resource_usage_with_limits(
                            &mut sched,
                            &billed_accounts,
                            u64::from(receipt.header.cpu_usage_us),
                            0,
                            pending_slot.as_u32(),
                            block_num,
                            |state, owner| exec_env.rl_limits_cached(state, owner),
                        )?;
                        sched.squash()?;
                        transaction_traces.push(TransactionTrace {
                            id: outer_trx_id,
                            block_num,
                            block_time: pending_slot,
                            receipt: Some(receipt.header),
                            net_usage: 0,
                            scheduled: outer_scheduled,
                            action_traces: Vec::new(),
                        });
                        ship_trace_extras.push(ShipTraceExtras {
                            partial_header: outer_partial_header,
                            account_ram_delta,
                            except: outer_except,
                            error_code: Some(0),
                            failed_dtrx_trace: failed_dtrx_box,
                            elapsed_us: sched_t0.elapsed().as_micros() as i64,
                            ..ShipTraceExtras::default()
                        });
                        if capture_tx_access_log {
                            tx_access_records.push(TxAccessCollector::new().into_record(
                                block_num,
                                tx_idx as u32,
                                *trx_id,
                                receipt.header.status,
                                receipt.header.cpu_usage_us,
                                receipt.header.net_usage_words.0,
                                trx.first_authorizer(),
                                &billed_accounts,
                            ));
                        }
                    }
                }
            }
        }
    }

    debug_assert_eq!(
        tx_access_records.len(),
        if capture_tx_access_log {
            block.transactions.len()
        } else {
            0
        }
    );

    // 8. Finalize pending account limits (PRR-002), sync elastic block parameters (PRR-018),
    //    and advance elastic block resource usage (`controller.cpp:3438-3450`).
    process_account_limit_updates(blk, &exec_env.block_pending_limits.borrow(), block_num)?;
    let finish_cfg = load_chain_config(blk)?;
    sync_resource_limits_block_parameters(blk, &finish_cfg, exec_env.timing.block_interval_ms)?;
    process_block_resource_usage(blk, block_num)?;

    Ok(ValidatedBlockBody {
        block_action_receipt_digests,
        total_actions_executed,
        block_proposals,
        onblock_trace,
        onblock_error,
        onblock_trace_extras,
        transaction_traces,
        ship_trace_extras,
        tx_access_records,
    })
}

/// Fail-closed guard run before emitting per-block SHiP deltas:
/// - `registry.slot_map()` must match `state_slot_map`, and
/// - any non-Spring profile must have explicitly installed its profile's `ShipTableRegistry` via
///   `SavannaChainController::set_ship_table_registry` (never silently emitting under the default
///   built-in Spring registry).
#[inline]
fn verify_controller_ship_registry(
    spec: &ChainSpec,
    registry: &ShipTableRegistry,
    explicitly_configured: bool,
    state_slot_map: &antelope_state::SlotMap,
    block_num: u32,
) -> Result<(), ChainError> {
    if !spec.extensions.profile.is_spring() && !explicitly_configured {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "SHiP delta emission refused for non-Spring profile '{}': matching ShipTableRegistry was not installed via set_ship_table_registry",
                spec.extensions.profile
            ),
        });
    }
    if let Some(mismatch) = registry.slot_map().describe_mismatch(state_slot_map) {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "SHiP delta emission refused: installed ShipTableRegistry slot map does not match chain state slot map ({mismatch})"
            ),
        });
    }
    Ok(())
}

/// Concrete single-threaded Savanna Antelope chain controller wiring all 5 layers:
/// `antelope-primitives` + `antelope-crypto` + `antelope-state` +
/// `antelope-wasm-{frontend,wasmi,wasmtime}` + `antelope-host` + `antelope-finality`.
pub struct SavannaChainController<B: FinalizedBackend> {
    spec: ChainSpec,
    system_accounts: SystemAccounts,
    chain_id: Checksum256,
    features: FeatureSet,
    state: ChainState<B>,
    header_state: SavannaBlockHeaderState,
    valid_state: SavannaValidState,
    pq_finality: Option<PqFinalityState>,
    reversible_history: Vec<ReversibleBlockUndo>,
    reversible_write_sets: BTreeMap<u32, BlockWriteSet>,
    commitment_hook: Option<Box<dyn StateCommitmentHook>>,
    latest_state_commitment: Option<(u32, Checksum256)>,
    deep_event_sink: Option<Box<dyn DeepEventSink>>,
    wasm_cache: PreparedCache,
    native_action_registry: Arc<NativeActionRegistry>,
    action_admission_registry: Arc<ActionAdmissionRegistry>,
    contracts_console: bool,
    emit_ship_deltas: bool,
    ship_table_registry: Arc<ShipTableRegistry>,
    ship_table_registry_configured: bool,
    capture_tx_access_log: bool,
    defer_lib_commit: bool,
    validation_deadline_us: u64,
    max_speculative_transaction_time_us: u64,
    read_only_max_transaction_time_us: u64,
    /// When local block production treats the block being built as full (local block
    /// production ONLY).
    block_exhausted_thresholds: BlockExhaustedThresholds,
    /// Local-policy Spring filter lists (speculative admission & local block production ONLY).
    filter_lists: TransactionFilterLists,
    /// Local-policy Spring resource greylist + `greylist_limit` (speculative admission & local production ONLY).
    resource_greylist: ResourceGreylist,
    /// Local-policy Spring subjective CPU billing engine with SB-08 auth guard
    /// (speculative admission & local block production ONLY).
    subjective_billing: SubjectiveBillingEngine,
    /// When `true` (strictly opt-in `[http] read_mode = "speculative"`), accepted signed
    /// non-dry-run speculative transactions squash into one controller-owned pending speculative
    /// block session (`undo_depth == 1`) until [`Self::abort_pending_speculative_block`] runs.
    /// Defaults to `false` (`head` mode: every speculative run is rolled back).
    keep_speculative_writes: bool,
    /// Tracking state for the currently open speculative pending block session.
    speculative_pending: SpeculativePendingBlockState,
}

impl<B: FinalizedBackend> SavannaChainController<B> {
    /// Configures a custom [`ExecutionProfile`] and [`HostDispatchTable`] (e.g., for
    /// non-Spring profiles such as `test_v0`) for both `setcode` validation and `apply`
    /// execution, clearing any previously cached modules, and binds compiled code to
    /// `code_binding` (the profile module's `profile_id`, name and version, and the
    /// profile's host registry fingerprint).
    ///
    /// Fails closed if the profile's host-function registry fingerprint does not match
    /// the dispatch table's fingerprint or the binding's.
    pub fn with_execution_host(
        mut self,
        profile: Arc<dyn ExecutionProfile>,
        dispatch_table: Arc<HostDispatchTable>,
        code_binding: CodeCacheBinding,
    ) -> Result<Self, ChainError> {
        let spec_profile = self.spec.extensions.profile.as_str();
        if code_binding.profile_id() != spec_profile {
            return Err(ChainError::Spec(format!(
                "compiled-code binding profile_id `{}` does not match chain spec profile `{spec_profile}`",
                code_binding.profile_id()
            )));
        }
        self.wasm_cache
            .set_execution_host(profile, dispatch_table, code_binding)?;
        Ok(self)
    }

    /// Binds this controller's compiled-code caches (in-memory interned key and on-disk
    /// `.aclr` envelopes) to `code_binding`.
    ///
    /// Fails closed if `code_binding`'s `profile_id` does not match the chain spec's profile
    /// or its host registry fingerprint does not match the active execution host's registry.
    /// No-op when `code_binding` already matches.
    pub fn set_code_cache_binding(
        &mut self,
        code_binding: CodeCacheBinding,
    ) -> Result<(), ChainError> {
        let spec_profile = self.spec.extensions.profile.as_str();
        if code_binding.profile_id() != spec_profile {
            return Err(ChainError::Spec(format!(
                "compiled-code binding profile_id `{}` does not match chain spec profile `{spec_profile}`",
                code_binding.profile_id()
            )));
        }
        self.wasm_cache.set_code_cache_binding(code_binding)
    }

    /// Returns the active compiled-code cache binding for this controller.
    #[must_use]
    pub fn code_cache_binding(&self) -> &CodeCacheBinding {
        self.wasm_cache.code_cache_binding()
    }

    /// Configures the immutable startup [`NativeActionRegistry`] for this controller, failing
    /// closed if the registry's profile does not match `self.spec.extensions.profile`.
    pub fn set_native_action_registry(
        &mut self,
        registry: Arc<NativeActionRegistry>,
    ) -> Result<(), ChainError> {
        registry.verify_matches_spec_profile(self.spec.extensions.profile.as_str())?;
        self.native_action_registry = registry;
        Ok(())
    }

    /// Builder variant of [`Self::set_native_action_registry`].
    pub fn with_native_action_registry(
        mut self,
        registry: Arc<NativeActionRegistry>,
    ) -> Result<Self, ChainError> {
        self.set_native_action_registry(registry)?;
        Ok(self)
    }

    /// Returns the active [`NativeActionRegistry`] backing this controller.
    #[must_use]
    pub const fn native_action_registry(&self) -> &Arc<NativeActionRegistry> {
        &self.native_action_registry
    }

    /// Configures the immutable startup [`ActionAdmissionRegistry`] for this controller, failing
    /// closed if the registry's profile does not match `self.spec.extensions.profile`.
    pub fn set_action_admission_registry(
        &mut self,
        registry: Arc<ActionAdmissionRegistry>,
    ) -> Result<(), ChainError> {
        registry.verify_matches_spec_profile(self.spec.extensions.profile.as_str())?;
        self.action_admission_registry = registry;
        Ok(())
    }

    /// Builder variant of [`Self::set_action_admission_registry`].
    pub fn with_action_admission_registry(
        mut self,
        registry: Arc<ActionAdmissionRegistry>,
    ) -> Result<Self, ChainError> {
        self.set_action_admission_registry(registry)?;
        Ok(self)
    }

    /// Returns the active [`ActionAdmissionRegistry`] backing this controller.
    #[must_use]
    pub const fn action_admission_registry(&self) -> &Arc<ActionAdmissionRegistry> {
        &self.action_admission_registry
    }

    /// Bootstraps a [`SavannaChainController`] directly from a [`ChainState`] loaded from a
    /// Spring v8 portable Savanna snapshot using the default [`ExecutionTier::Wasmi`] tier.
    pub fn from_chain_state(spec: ChainSpec, state: ChainState<B>) -> Result<Self, ChainError> {
        Self::from_chain_state_with_tier(spec, state, ExecutionTier::Wasmi)
    }

    /// Bootstraps a [`SavannaChainController`] directly from a [`ChainState`] loaded from a
    /// Spring v8 portable Savanna snapshot using the requested [`ExecutionTier`]
    /// (`Wasmi`, `Winch`, `Cranelift`, `Tiered`, or `Lockstep`).
    pub fn from_chain_state_with_tier(
        spec: ChainSpec,
        state: ChainState<B>,
        tier: ExecutionTier,
    ) -> Result<Self, ChainError> {
        Self::from_chain_state_with_tier_and_cache_dir(spec, state, tier, None)
    }

    /// Bootstraps a [`SavannaChainController`] directly from a [`ChainState`] loaded from a
    /// Spring v8 portable Savanna snapshot using the requested [`ExecutionTier`] and optional
    /// on-disk `.aclr` OOP Cranelift cache directory (used by `Tiered` and `Cranelift`).
    pub fn from_chain_state_with_tier_and_cache_dir(
        spec: ChainSpec,
        state: ChainState<B>,
        tier: ExecutionTier,
        cranelift_cache_dir: Option<PathBuf>,
    ) -> Result<Self, ChainError> {
        let feature_registry =
            ProtocolFeatureRegistry::for_spec(&spec).map_err(|e| ChainError::ValidationFailed {
                block_num: 0,
                reason: e.to_string(),
            })?;
        Self::from_chain_state_with_feature_registry(
            spec,
            state,
            tier,
            cranelift_cache_dir,
            feature_registry,
        )
    }

    /// Bootstraps a [`SavannaChainController`] from a [`ChainState`] using an explicitly built
    /// startup [`ProtocolFeatureRegistry`] (which owns protocol-feature definitions, activation
    /// side effects, and validated `custom_features` bindings for the resolved profile).
    pub fn from_chain_state_with_feature_registry(
        spec: ChainSpec,
        mut state: ChainState<B>,
        tier: ExecutionTier,
        cranelift_cache_dir: Option<PathBuf>,
        feature_registry: Arc<ProtocolFeatureRegistry>,
    ) -> Result<Self, ChainError> {
        spec.validate()?;

        if state.has_incomplete_snapshot_load()? {
            return Err(ChainError::ValidationFailed {
                block_num: 0,
                reason: "incomplete v8 snapshot load detected in state backend; reload snapshot or wipe state DB"
                    .into(),
            });
        }

        let raw_bs = state.get_block_state_raw()?.ok_or_else(|| {
            ChainError::Spec("chain state is missing v8 block_state section".into())
        })?;
        let bootstrap = SavannaBootstrapState::from_snapshot_v8_section_bytes(&raw_bs)?;
        let header_state = SavannaBlockHeaderState::from_bootstrap(bootstrap)?;
        if state.committed_lib_block_num() < header_state.block_num() {
            state.set_committed_lib_block_num(header_state.block_num());
        }
        let valid_state = decode_snapshot_v8_valid_state(&raw_bs)?.ok_or_else(|| {
            ChainError::Spec("v8 snapshot block_state is missing Savanna valid_t section".into())
        })?;
        Self::from_verified_head(
            spec,
            state,
            header_state,
            valid_state,
            tier,
            cranelift_cache_dir,
            true,
            feature_registry,
        )
    }

    /// Continue replay at an authenticated legacy-to-Savanna transition. The replay
    /// state retains its existing committed LIB and any reversible transition blocks.
    pub fn from_legacy_transition(
        state: ChainState<B>,
        transition: crate::legacy_dpos::VerifiedSavannaHandoff,
        tier: ExecutionTier,
    ) -> Result<Self, ChainError> {
        let (spec, feature_registry, header_state, valid_state) = transition.into_parts(&state)?;
        Self::from_verified_head(
            spec,
            state,
            header_state,
            valid_state,
            tier,
            None,
            false,
            feature_registry,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_verified_head(
        spec: ChainSpec,
        state: ChainState<B>,
        header_state: SavannaBlockHeaderState,
        valid_state: SavannaValidState,
        tier: ExecutionTier,
        cranelift_cache_dir: Option<PathBuf>,
        allow_implicit_snapshot_features: bool,
        feature_registry: Arc<ProtocolFeatureRegistry>,
    ) -> Result<Self, ChainError> {
        if state.has_speculative_block() || state.undo_depth() != 0 {
            return Err(ChainError::LocalFault {
                block_num: header_state.block_num(),
                component: "speculative_pending_block".to_owned(),
                reason: format!(
                    "cannot initialize SavannaChainController with open undo sessions (has_speculative_block={}, undo_depth={})",
                    state.has_speculative_block(),
                    state.undo_depth()
                ),
            });
        }
        let system_accounts = SystemAccounts::from_identity(&spec.identity)?;
        let gp = state.get_global_property()?;
        let chain_id = gp
            .as_ref()
            .map(|g| Checksum256::from_bytes(g.chain_id))
            .filter(|id| *id != Checksum256::ZERO)
            .unwrap_or(spec.network.chain_id);

        let wasm_cfg = gp
            .as_ref()
            .map(|g| state_wasm_config_to_frontend(&g.wasm_configuration))
            .unwrap_or(WasmConfig::SPRING_DEFAULT);

        let ps_opt = state.get_protocol_state()?;
        let has_explicit_activations = !header_state.activated_protocol_features().is_empty()
            || ps_opt
                .as_ref()
                .is_some_and(|ps| !ps.activated_protocol_features.is_empty());

        let features = if has_explicit_activations || !allow_implicit_snapshot_features {
            let mut fs = FeatureSet::from_registry(feature_registry);
            if let Some(ps) = &ps_opt {
                for f in &ps.activated_protocol_features {
                    fs.load_persisted_activation(
                        Checksum256::from_bytes(f.feature_digest),
                        f.activation_block_num,
                    )
                    .map_err(|reason| ChainError::ValidationFailed {
                        block_num: header_state.block_num(),
                        reason,
                    })?;
                }
            }
            for &digest in header_state.activated_protocol_features() {
                fs.load_persisted_activation(digest, header_state.block_num())
                    .map_err(|reason| ChainError::ValidationFailed {
                        block_num: header_state.block_num(),
                        reason,
                    })?;
            }
            fs
        } else {
            let mut fs = FeatureSet::all_savanna_active_with_registry(
                feature_registry,
                header_state.block_num(),
            );
            if let Some(ps) = &ps_opt {
                for raw in &ps.preactivated_protocol_features {
                    if let Some(builtin) =
                        ProtocolFeature::from_default_digest(&Checksum256::from_bytes(*raw))
                    {
                        fs.deactivate(builtin);
                    }
                }
            }
            fs
        };

        let wasm_cache = PreparedCache::new(tier, &wasm_cfg, cranelift_cache_dir)?;

        Ok(Self {
            spec,
            system_accounts,
            chain_id,
            features,
            state,
            header_state,
            valid_state,
            pq_finality: None,
            reversible_history: Vec::new(),
            reversible_write_sets: BTreeMap::new(),
            commitment_hook: None,
            latest_state_commitment: None,
            deep_event_sink: None,
            wasm_cache,
            native_action_registry: NativeActionRegistry::spring_shared(),
            action_admission_registry: ActionAdmissionRegistry::spring_shared(),
            contracts_console: false,
            emit_ship_deltas: true,
            ship_table_registry: ShipTableRegistry::spring_shared(),
            ship_table_registry_configured: false,
            capture_tx_access_log: false,
            defer_lib_commit: false,
            validation_deadline_us: DEFAULT_VALIDATION_DEADLINE_US,
            max_speculative_transaction_time_us: DEFAULT_SPECULATIVE_TRX_TIME_US,
            read_only_max_transaction_time_us: DEFAULT_READ_ONLY_TRX_TIME_US,
            block_exhausted_thresholds: BlockExhaustedThresholds::default(),
            filter_lists: TransactionFilterLists::default(),
            resource_greylist: ResourceGreylist::default(),
            subjective_billing: SubjectiveBillingEngine::default(),
            keep_speculative_writes: false,
            speculative_pending: SpeculativePendingBlockState::default(),
        })
    }

    /// Returns the active local-policy [`TransactionFilterLists`].
    #[must_use]
    pub const fn filter_lists(&self) -> &TransactionFilterLists {
        &self.filter_lists
    }

    /// Replaces the local-policy [`TransactionFilterLists`] atomically after validating
    /// Spring's mutual-exclusion rules (never applied to peer blocks, fork switches, or replay).
    pub fn set_filter_lists(
        &mut self,
        lists: TransactionFilterLists,
    ) -> Result<(), FilterListError> {
        lists.validate()?;
        self.filter_lists = lists;
        Ok(())
    }

    /// Applies a partial [`WhitelistBlacklistUpdate`] atomically (`None` fields unchanged).
    pub fn update_filter_lists(
        &mut self,
        update: WhitelistBlacklistUpdate,
    ) -> Result<(), FilterListError> {
        self.filter_lists.apply_update(update)
    }

    /// Returns the active local-policy [`ResourceGreylist`] and `greylist_limit`.
    #[must_use]
    pub const fn resource_greylist(&self) -> &ResourceGreylist {
        &self.resource_greylist
    }

    /// Replaces the local-policy [`ResourceGreylist`] after validating `greylist_limit` (`1..=1000`).
    pub fn set_resource_greylist(
        &mut self,
        greylist: ResourceGreylist,
    ) -> Result<(), FilterListError> {
        greylist.validate()?;
        self.resource_greylist = greylist;
        Ok(())
    }

    /// Updates `greylist_limit` (`1..=1000`, default `1000`).
    pub fn set_greylist_limit(&mut self, limit: u32) -> Result<(), FilterListError> {
        self.resource_greylist.set_limit(limit)
    }

    /// Adds accounts to the local-policy resource greylist.
    pub fn add_greylist_accounts(&mut self, accounts: impl IntoIterator<Item = Name>) {
        self.resource_greylist.add_accounts(accounts);
    }

    /// Removes accounts from the local-policy resource greylist.
    pub fn remove_greylist_accounts(&mut self, accounts: impl IntoIterator<Item = Name>) {
        self.resource_greylist.remove_accounts(accounts);
    }

    /// Returns the active local-policy [`SubjectiveBillingEngine`].
    #[must_use]
    pub const fn subjective_billing(&self) -> &SubjectiveBillingEngine {
        &self.subjective_billing
    }

    /// Returns a mutable reference to the active [`SubjectiveBillingEngine`] (primarily for tests
    /// configuring custom pending-ledger caps).
    pub fn subjective_billing_mut(&mut self) -> &mut SubjectiveBillingEngine {
        &mut self.subjective_billing
    }

    /// Returns the active local-policy [`SubjectiveBillingConfig`].
    #[must_use]
    pub const fn subjective_billing_config(&self) -> &SubjectiveBillingConfig {
        self.subjective_billing.config()
    }

    /// Replaces the local-policy [`SubjectiveBillingConfig`] after validation, preserving all
    /// live accrued subjective CPU bills and failure counters.
    pub fn set_subjective_billing_config(
        &mut self,
        config: SubjectiveBillingConfig,
    ) -> Result<(), SubjectiveBillingError> {
        self.subjective_billing.set_config(config)
    }

    /// Applies a partial [`SubjectiveBillingUpdate`] atomically while preserving unrelated
    /// accounts' live accrued subjective CPU bills and failure counters.
    pub fn update_subjective_billing(
        &mut self,
        update: &SubjectiveBillingUpdate,
    ) -> Result<(), SubjectiveBillingError> {
        self.subjective_billing.apply_update(update)
    }

    /// Updates `subjective_cpu_leeway_us` (`>= 0`) while preserving live subjective state.
    pub fn set_subjective_cpu_leeway_us(
        &mut self,
        leeway_us: i32,
    ) -> Result<(), SubjectiveBillingError> {
        self.subjective_billing
            .set_subjective_cpu_leeway_us(leeway_us)
    }

    /// Returns the live decayed subjective CPU bill (µs) for `account` at the current head time
    /// (`0` if globally disabled or `account` is exempt), powering `/v1/chain/get_account`.
    #[must_use]
    pub fn subjective_cpu_bill_for_account(&self, account: Name) -> u64 {
        let head_time_us = self
            .spec
            .timing
            .slot_to_timestamp_us(self.header_state.timestamp())
            .unwrap_or(0);
        self.subjective_billing
            .get_subjective_bill(account, head_time_us)
    }

    /// Returns a live [`SubjectiveBillingSnapshot`] at the next pending block for
    /// `/v1/producer/get_subjective_billing`.
    #[must_use]
    pub fn subjective_billing_snapshot(&self, account: Option<Name>) -> SubjectiveBillingSnapshot {
        let next_block_num = self.header_state.block_num().saturating_add(1);
        let head_time_us = self
            .spec
            .timing
            .slot_to_timestamp_us(self.header_state.timestamp())
            .unwrap_or(0);
        self.subjective_billing
            .snapshot(account, next_block_num, head_time_us)
    }

    /// Sets when local block production treats the block being built as full, after Spring's
    /// range check against this chain's block interval. A new controller never does (both
    /// thresholds `0`); a producing node sets Spring's defaults
    /// ([`BlockExhaustedThresholds::SPRING_DEFAULT`]) unless configured otherwise.
    pub fn set_block_exhausted_thresholds(
        &mut self,
        thresholds: BlockExhaustedThresholds,
    ) -> Result<(), BlockExhaustedThresholdsError> {
        thresholds.validate(self.spec.timing.block_interval_ms.saturating_mul(1_000))?;
        self.block_exhausted_thresholds = thresholds;
        Ok(())
    }

    /// Returns when local block production treats the block being built as full.
    #[must_use]
    pub const fn block_exhausted_thresholds(&self) -> BlockExhaustedThresholds {
        self.block_exhausted_thresholds
    }

    /// Configures the subjective per-transaction wall-clock execution limit (microseconds) for
    /// speculative signed transactions (`push_transaction`, default `30_000` us = 30 ms, PRR-012).
    pub fn set_max_transaction_time_us(&mut self, max_time_us: u64) {
        self.max_speculative_transaction_time_us = max_time_us.max(1);
    }

    /// Returns the configured subjective per-transaction wall-clock limit (microseconds) for
    /// speculative signed transactions (`PRR-012`).
    #[must_use]
    pub const fn max_transaction_time_us(&self) -> u64 {
        self.max_speculative_transaction_time_us
    }

    /// Configures the subjective per-transaction wall-clock execution limit (microseconds) for
    /// speculative read-only transactions (`send_read_only_transaction`, default `30_000` us, PRR-012).
    pub fn set_read_only_max_transaction_time_us(&mut self, max_time_us: u64) {
        self.read_only_max_transaction_time_us = max_time_us.max(1);
    }

    /// Returns the configured subjective per-transaction wall-clock limit (microseconds) for
    /// speculative read-only transactions (`PRR-012`).
    #[must_use]
    pub const fn read_only_max_transaction_time_us(&self) -> u64 {
        self.read_only_max_transaction_time_us
    }

    /// Configures whether per-block SHiP delta payloads are built during block apply
    /// and block production (default `true`; nodes without `--ship-listen` disable this to skip
    /// unnecessary SHiP delta serialization on heavy blocks).
    pub fn set_emit_ship_deltas(&mut self, enabled: bool) {
        self.emit_ship_deltas = enabled;
    }

    /// Installs the startup-validated [`ShipTableRegistry`] used to build per-block SHiP deltas
    /// (defaults to [`ShipTableRegistry::spring_shared`]).
    ///
    /// Fails closed if `registry.slot_map()` does not match `self.state.slot_map()`.
    pub fn set_ship_table_registry(
        &mut self,
        registry: Arc<ShipTableRegistry>,
    ) -> Result<(), ChainError> {
        if let Some(mismatch) = registry.slot_map().describe_mismatch(self.state.slot_map()) {
            return Err(ChainError::ValidationFailed {
                block_num: self.header_state.block_num(),
                reason: format!(
                    "SHiP table registry slot map does not match chain state slot map ({mismatch})"
                ),
            });
        }
        self.ship_table_registry = registry;
        self.ship_table_registry_configured = true;
        Ok(())
    }

    /// Returns the active immutable startup [`ShipTableRegistry`].
    #[must_use]
    pub const fn ship_table_registry(&self) -> &Arc<ShipTableRegistry> {
        &self.ship_table_registry
    }

    /// Enables or disables per-transaction read/write/scan access-log capture
    /// (`--tx-access-log`, default `false`). When disabled, zero allocations and zero
    /// extra work occur on DB host calls.
    pub fn set_capture_tx_access_log(&mut self, enabled: bool) {
        self.capture_tx_access_log = enabled;
    }

    /// Returns whether per-transaction access-log capture is enabled.
    #[must_use]
    pub const fn capture_tx_access_log(&self) -> bool {
        self.capture_tx_access_log
    }

    /// Installs a post-quantum Savanna [`PqFinalizerPolicy`] anchored at the current controller
    /// head block so subsequent blocks may attach and verify `BlockExtension::PqQuorumCertificate`
    /// (ID 4).
    ///
    /// Strictly gated on `PQ_SAVANNA_FINALITY` activation (`ChainSpec.extensions.custom_features`);
    /// existing non-PQ chains fail closed.
    pub fn install_pq_finality_policy(
        &mut self,
        active_policy: PqFinalizerPolicy,
    ) -> Result<(), ChainError> {
        if !self.rule_flags().is_pq_savanna_finality_enabled() {
            return Err(ChainError::ValidationFailed {
                block_num: self.header_state.block_num(),
                reason: "install_pq_finality_policy requires PQ_SAVANNA_FINALITY activation"
                    .to_owned(),
            });
        }
        let pq_state = PqFinalityState::from_genesis(
            self.header_state.block_id(),
            self.header_state.timestamp(),
            self.header_state.strong_digest(),
            active_policy,
        )?;
        self.pq_finality = Some(pq_state);
        Ok(())
    }

    /// Stages a pending [`PqFinalizerPolicy`] on the installed [`PqFinalityState`] for live
    /// dual-policy hot-swap (e.g., BLS -> FN-DSA-512 / ML-DSA-65 / ML-DSA-87 / LMS).
    pub fn stage_pending_pq_finality_policy(
        &mut self,
        pending_policy: PqFinalizerPolicy,
    ) -> Result<(), ChainError> {
        let Some(ref mut pq_state) = self.pq_finality else {
            return Err(ChainError::ValidationFailed {
                block_num: self.header_state.block_num(),
                reason: "stage_pending_pq_finality_policy requires an installed PQ finality policy"
                    .to_owned(),
            });
        };
        pq_state.stage_pending_policy(pending_policy)?;
        Ok(())
    }

    /// Returns the installed [`PqFinalityState`] (if `PQ_SAVANNA_FINALITY` is active and a PQ
    /// finalizer policy has been installed).
    #[must_use]
    pub const fn pq_finality_state(&self) -> Option<&PqFinalityState> {
        self.pq_finality.as_ref()
    }

    /// Pops the current reversible head block atomically across `ChainState`,
    /// `SavannaBlockHeaderState`, `SavannaValidState`, and `FeatureSet`.
    ///
    /// Returns `true` iff accepted signed non-dry-run speculative transactions squash into a
    /// pending speculative block session (Spring `read-mode = speculative` or producing mode).
    #[must_use]
    pub const fn keeps_speculative_writes(&self) -> bool {
        self.keep_speculative_writes
    }

    /// Enables or disables keeping speculative transaction writes in a pending block session.
    ///
    /// Disabling while a pending speculative block is open aborts it immediately via
    /// [`Self::abort_pending_speculative_block`].
    pub fn set_keep_speculative_writes(&mut self, enabled: bool) -> Result<(), ChainError> {
        self.keep_speculative_writes = enabled;
        if !enabled && self.state.has_speculative_block() {
            self.abort_pending_speculative_block()?;
        }
        Ok(())
    }

    /// Returns `true` iff a speculative pending block session (`undo_depth == 1`) is currently open.
    #[must_use]
    pub const fn has_speculative_block(&self) -> bool {
        self.state.has_speculative_block()
    }

    /// Monotonic generation counter bumped whenever the underlying [`ChainState`] opens, aborts,
    /// or clears a speculative pending block session.
    #[must_use]
    pub const fn speculative_block_generation(&self) -> u64 {
        self.state.speculative_block_generation()
    }

    /// Enforces the exact undo-depth invariant on this controller's [`ChainState`]:
    /// `undo_depth == 1` iff `state.has_speculative_block()` is `true`, and `undo_depth == 0`
    /// otherwise. Any other depth is a fatal local fault.
    pub fn verify_undo_depth_invariant(&self) -> Result<(), ChainError> {
        let has_spec = self.state.has_speculative_block();
        let expected = usize::from(has_spec);
        let actual = self.state.undo_depth();
        if actual != expected {
            return Err(ChainError::LocalFault {
                block_num: self.header_state.block_num(),
                component: "speculative_pending_block".to_owned(),
                reason: format!(
                    "undo-depth invariant violated on SavannaChainController: expected {expected} (has_speculative_block={has_spec}), found {actual}"
                ),
            });
        }
        Ok(())
    }

    /// Single canonical abort entry point for any open speculative pending block session on this
    /// controller.
    ///
    /// Clears pending-block tracking metadata, rolls back the pending [`UndoLevel::Block`] undo
    /// session on `self.state`, and verifies exact post-abort `undo_depth == 0` (fail-stopping
    /// with [`ChainError::LocalFault`] on any violation).
    ///
    /// MUST be called before every block apply, local block production, fork switch
    /// (`pop_head_block`), LIB/finalize commit, snapshot export, or shutdown.
    pub fn abort_pending_speculative_block(&mut self) -> Result<(), ChainError> {
        self.speculative_pending.clear();
        if let Err(err) = self.state.abort_speculative_block() {
            return Err(ChainError::LocalFault {
                block_num: self.header_state.block_num(),
                component: "speculative_pending_block".to_owned(),
                reason: format!("failed aborting pending speculative block: {err}"),
            });
        }
        if self.state.has_speculative_block() || self.state.undo_depth() != 0 {
            return Err(ChainError::LocalFault {
                block_num: self.header_state.block_num(),
                component: "speculative_pending_block".to_owned(),
                reason: format!(
                    "post-abort undo-depth invariant violated: expected 0, found {} (has_speculative_block={})",
                    self.state.undo_depth(),
                    self.state.has_speculative_block()
                ),
            });
        }
        Ok(())
    }

    /// Returns `Ok(None)` when the head block is already irreversible (LIB) or no reversible
    /// history exists above the bootstrap snapshot.
    pub fn pop_head_block(&mut self) -> Result<Option<(u32, Checksum256)>, ChainError> {
        self.abort_pending_speculative_block()?;
        let Some(top) = self.reversible_history.last() else {
            return Ok(None);
        };
        if top.block_num <= self.header_state.last_final_block_num() {
            return Ok(None);
        }
        let collect_restore = self.deep_event_sink.is_some();
        let popped_state = self
            .state
            .pop_reversible_block_with_restore(collect_restore)?;
        let Some((state_bn, state_id, restore)) = popped_state else {
            return Ok(None);
        };
        let undo = self
            .reversible_history
            .pop()
            .expect("reversible_history verified non-empty");
        if state_bn != undo.block_num || state_id != undo.block_id {
            return Err(ChainError::ValidationFailed {
                block_num: state_bn,
                reason: format!(
                    "reversible undo mismatch on pop_head_block: state=({state_bn}, {state_id}) != controller=({}, {})",
                    undo.block_num, undo.block_id
                ),
            });
        }
        self.header_state = undo.prev_header_state;
        self.valid_state = undo.prev_valid_state;
        if let Some(prev_features) = undo.prev_features {
            self.features = prev_features;
        }
        if undo.prev_pq_finality.is_some() {
            self.pq_finality = undo.prev_pq_finality;
        }
        if !self.reversible_write_sets.is_empty() {
            self.reversible_write_sets.remove(&state_bn);
        }
        if let Some(sink) = self.deep_event_sink.as_mut() {
            sink.on_deep_event(DeepBlockEvent::BlockReverted {
                block_num: state_bn,
                block_id: state_id,
                new_head_block_num: self.header_state.block_num(),
                new_head_block_id: self.header_state.block_id(),
                restore,
            })?;
        }
        Ok(Some((state_bn, state_id)))
    }

    /// Returns the number of reversible blocks tracked above LIB/bootstrap that can be popped
    /// via [`Self::pop_head_block`].
    #[must_use]
    pub fn reversible_history_len(&self) -> usize {
        self.reversible_history.len()
    }

    /// Installs or clears the optional post-finality [`StateCommitmentHook`].
    ///
    /// When `None` (default), zero write-set buffering or commitment hashing occurs on the
    /// block execution hot path.
    pub fn set_commitment_hook(&mut self, hook: Option<Box<dyn StateCommitmentHook>>) {
        self.commitment_hook = hook;
        self.latest_state_commitment = None;
        if self.commitment_hook.is_none() {
            self.reversible_write_sets.clear();
        }
    }

    /// Removes and returns the currently installed [`StateCommitmentHook`], if any.
    pub fn take_commitment_hook(&mut self) -> Option<Box<dyn StateCommitmentHook>> {
        let hook = self.commitment_hook.take();
        self.reversible_write_sets.clear();
        hook
    }

    /// Returns the runtime [`ChainSpec`] governing this controller's protocol profile and limits.
    #[must_use]
    pub const fn spec(&self) -> &ChainSpec {
        &self.spec
    }

    /// Returns the most recent `(block_num, digest)` produced by the installed
    /// [`StateCommitmentHook`], if any finalized block has returned a commitment.
    #[must_use]
    pub const fn latest_state_commitment(&self) -> Option<(u32, Checksum256)> {
        self.latest_state_commitment
    }

    /// Installs or clears the optional rollback-aware [`DeepEventSink`].
    ///
    /// When `None` (default), zero action-event extraction or block-event cloning occurs on
    /// the block execution hot path.
    pub fn set_deep_event_sink(&mut self, sink: Option<Box<dyn DeepEventSink>>) {
        self.deep_event_sink = sink;
    }

    /// Removes and returns the currently installed [`DeepEventSink`], if any.
    pub fn take_deep_event_sink(&mut self) -> Option<Box<dyn DeepEventSink>> {
        self.deep_event_sink.take()
    }

    /// Returns the number of reversible block write sets currently buffered awaiting Savanna
    /// finality delivery to [`StateCommitmentHook`] (`0` whenever no commitment hook is set).
    #[must_use]
    pub fn reversible_write_sets_len(&self) -> usize {
        self.reversible_write_sets.len()
    }

    fn resolve_block_id_for_lib(&self, lib_block_num: u32) -> Result<Checksum256, ChainError> {
        if let Some(entry) = self
            .reversible_history
            .iter()
            .rev()
            .find(|u| u.block_num == lib_block_num)
        {
            return Ok(entry.block_id);
        }
        if let Ok(r) = self.header_state.core().get_block_reference(lib_block_num) {
            return Ok(r.block_id);
        }
        if let Some(summary) = self
            .state
            .get_block_summary((lib_block_num & 0xffff) as u16)?
        {
            return Ok(Checksum256::from_bytes(summary.block_id));
        }
        Ok(self.header_state.block_id())
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_committed_block_hooks(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        previous_id: Checksum256,
        timestamp_us: i64,
        producer: u64,
        prev_lib: u32,
        new_lib: u32,
        lib_block_id: Option<Checksum256>,
        write_set: &BlockWriteSet,
        onblock_trace: Option<&TransactionTrace>,
        transaction_traces: &[TransactionTrace],
    ) -> Result<(), ChainError> {
        let deferred_current_ws = self.commitment_hook.is_some() && block_num > new_lib;
        if deferred_current_ws {
            self.reversible_write_sets
                .insert(block_num, write_set.clone());
        }

        if let Some(sink) = self.deep_event_sink.as_mut() {
            let actions = extract_block_deep_actions(onblock_trace, transaction_traces);
            if let Err(err) = sink.on_deep_event(DeepBlockEvent::BlockApplied {
                block_num,
                block_id,
                previous_id,
                timestamp_us,
                producer,
                lib_block_num: new_lib,
                write_set: write_set.clone(),
                actions,
            }) {
                if !deferred_current_ws && self.commitment_hook.is_some() && block_num <= new_lib {
                    self.reversible_write_sets
                        .insert(block_num, write_set.clone());
                }
                return Err(err);
            }
        }

        if new_lib > prev_lib {
            let mut lib_commitment: Option<Checksum256> = None;

            if self.commitment_hook.is_some() {
                while self
                    .reversible_write_sets
                    .first_key_value()
                    .is_some_and(|(&bn, _)| bn <= new_lib)
                {
                    let Some((bn, ws)) = self.reversible_write_sets.pop_first() else {
                        break;
                    };
                    if let Some(hook) = self.commitment_hook.as_mut() {
                        match hook.on_irreversible_write_set(&ws) {
                            Ok(commit_opt) => {
                                if let Some(digest) = commit_opt {
                                    self.latest_state_commitment = Some((bn, digest));
                                }
                                if bn == new_lib {
                                    lib_commitment = commit_opt;
                                }
                            }
                            Err(err) => {
                                self.reversible_write_sets.insert(bn, ws);
                                return Err(err.into());
                            }
                        }
                    }
                }

                if !deferred_current_ws
                    && block_num <= new_lib
                    && let Some(hook) = self.commitment_hook.as_mut()
                {
                    match hook.on_irreversible_write_set(write_set) {
                        Ok(commit_opt) => {
                            if let Some(digest) = commit_opt {
                                self.latest_state_commitment = Some((block_num, digest));
                            }
                            if block_num == new_lib {
                                lib_commitment = commit_opt;
                            }
                        }
                        Err(err) => {
                            self.reversible_write_sets
                                .insert(block_num, write_set.clone());
                            return Err(err.into());
                        }
                    }
                }
            } else if !self.reversible_write_sets.is_empty() {
                while self
                    .reversible_write_sets
                    .first_key_value()
                    .is_some_and(|(&bn, _)| bn <= new_lib)
                {
                    let _ = self.reversible_write_sets.pop_first();
                }
            }

            if self.deep_event_sink.is_some() {
                let resolved_lib_id = match lib_block_id {
                    Some(id) => id,
                    None => self.resolve_block_id_for_lib(new_lib)?,
                };
                if let Some(sink) = self.deep_event_sink.as_mut() {
                    sink.on_deep_event(DeepBlockEvent::IrreversibleAdvanced {
                        lib_block_num: new_lib,
                        lib_block_id: resolved_lib_id,
                        state_commitment: lib_commitment,
                    })?;
                }
            }
        }

        Ok(())
    }

    /// Returns the active [`ExecutionTier`] configured on this controller.
    #[must_use]
    pub const fn execution_tier(&self) -> ExecutionTier {
        self.wasm_cache.tier
    }

    /// Configures an on-disk directory for verified `.aclr` OOP Cranelift artifacts
    /// (used by [`ExecutionTier::Tiered`] and [`ExecutionTier::Cranelift`]).
    ///
    /// Preserved automatically across dynamic `setwasmparams` engine rebuilds.
    pub fn set_cranelift_cache_dir(&mut self, dir: PathBuf) -> Result<(), ChainError> {
        self.wasm_cache.set_cranelift_cache_dir(dir)
    }

    /// Returns the configured on-disk `.aclr` Cranelift cache directory, if any.
    #[must_use]
    pub fn cranelift_cache_dir(&self) -> Option<&Path> {
        self.wasm_cache.cranelift_cache_dir.as_deref()
    }

    /// Enables or disables contract console output capture (`prints*`).
    pub fn set_contracts_console(&mut self, enabled: bool) {
        self.contracts_console = enabled;
    }

    /// Configures how often finalized LIB commits force a synchronous backend `fsync` barrier.
    pub fn set_lib_sync_interval(&mut self, interval: u32) {
        self.state.set_lib_sync_interval(interval);
    }

    /// Enables or disables off-thread asynchronous periodic `fsync` barriers during LIB commits
    /// (`flush_irreversible` always remains synchronous for shutdown and snapshot exports).
    pub fn set_async_periodic_sync(&mut self, enabled: bool) {
        self.state.set_async_periodic_sync(enabled);
    }

    /// Enables or disables deferred finalized-state commits (`PRR-054`).
    ///
    /// When `true`, `apply_block*` and `produce_block` advance `header_state` / `valid_state`
    /// and push reversible blocks into `ChainState` WITHOUT calling `state.commit_irreversible`
    /// internally. The host node (e.g., `antelope-node`) MUST append and durably `fsync` all
    /// finalized blocks `<= outcome.last_irreversible_block_num` to its block log FIRST, and then call
    /// [`Self::commit_irreversible_up_to`] so a crash can never leave finalized state ahead of
    /// the block log. Default is `false`.
    pub fn set_defer_lib_commit(&mut self, defer: bool) {
        self.defer_lib_commit = defer;
    }

    /// Returns whether finalized-state commits are deferred until explicit
    /// [`Self::commit_irreversible_up_to`] calls (`PRR-054`).
    #[must_use]
    pub const fn defer_lib_commit(&self) -> bool {
        self.defer_lib_commit
    }

    /// Returns the highest block height durably committed to the finalized state backend.
    #[must_use]
    pub fn committed_lib_block_num(&self) -> u32 {
        self.state.committed_lib_block_num()
    }

    /// Commits finalized blocks up to `min(target_lib, header_state.last_final_block_num())`
    /// into the finalized backend (intended for callers using [`Self::set_defer_lib_commit`]
    /// strictly AFTER the block log has durably appended and fsynced all blocks `<= target_lib`,
    /// `PRR-054`). Returns the new [`Self::committed_lib_block_num`].
    pub fn commit_irreversible_up_to(
        &mut self,
        target_lib: u32,
        force_sync: bool,
    ) -> Result<u32, ChainError> {
        self.abort_pending_speculative_block()?;
        let clamped_lib = target_lib.min(self.header_state.last_final_block_num());
        if clamped_lib > self.state.committed_lib_block_num() {
            self.state
                .commit_irreversible_with_sync(clamped_lib, force_sync)?;
        }
        Ok(self.state.committed_lib_block_num())
    }

    /// Commits any deferred finalized blocks up to the current LIB and syncs the finalized
    /// backend durably to disk (called on graceful shutdown and prior to snapshot exports).
    pub fn flush_irreversible(&mut self) -> Result<(), ChainError> {
        self.abort_pending_speculative_block()?;
        let lib = self.header_state.last_final_block_num();
        if lib > self.state.committed_lib_block_num() {
            self.state.commit_irreversible_with_sync(lib, true)?;
        }
        self.state.sync_backend()?;
        Ok(())
    }

    /// Flushes any pending finalized state pages durably to disk (called on graceful shutdown).
    pub fn sync_state_backend(&self) -> Result<(), ChainError> {
        self.state.sync_backend().map_err(ChainError::from)
    }

    /// Returns the active 32-byte chain ID used for transaction signature verification.
    #[must_use]
    pub const fn chain_id(&self) -> Checksum256 {
        self.chain_id
    }

    /// Returns a shared reference to the active [`FeatureSet`].
    #[must_use]
    pub const fn features(&self) -> &FeatureSet {
        &self.features
    }

    /// Returns a mutable reference to the active [`FeatureSet`] (e.g., to configure subjective
    /// feature restrictions or custom fork feature specifications).
    pub fn features_mut(&mut self) -> &mut FeatureSet {
        &mut self.features
    }

    /// Returns the fork-head [`RuleFlags`] for the current canonical head block (rolled back
    /// atomically on [`Self::pop_head_block`]).
    #[must_use]
    pub const fn rule_flags(&self) -> RuleFlags {
        self.features.rule_flags()
    }

    /// Returns the immutable startup [`ProtocolFeatureRegistry`] backing this controller.
    #[must_use]
    pub const fn feature_registry(&self) -> &Arc<ProtocolFeatureRegistry> {
        self.features.registry_arc()
    }

    /// Returns a shared reference to the underlying 25-table [`ChainState`].
    #[must_use]
    pub const fn state(&self) -> &ChainState<B> {
        &self.state
    }

    /// Returns a mutable reference to the underlying 25-table [`ChainState`].
    pub fn state_mut(&mut self) -> &mut ChainState<B> {
        &mut self.state
    }

    /// Returns the current verified [`SavannaBlockHeaderState`].
    #[must_use]
    pub const fn header_state(&self) -> &SavannaBlockHeaderState {
        &self.header_state
    }

    /// Returns the current [`SavannaValidState`] (incremental validation Merkle tree + window).
    #[must_use]
    pub const fn valid_state(&self) -> &SavannaValidState {
        &self.valid_state
    }

    /// Returns a typed [`ChainInfoSnapshot`] for off-thread `/v1/chain/get_info` serialization.
    pub fn chain_info_snapshot(
        &self,
        earliest_available_block_num: u32,
    ) -> Result<ChainInfoSnapshot, ChainError> {
        let head_slot = self.header_state.timestamp();
        let head_block_time_us = self
            .spec
            .timing
            .slot_to_timestamp_us(head_slot)
            .unwrap_or(0);
        let lib_num = self.header_state.last_final_block_num();
        let (lib_id, lib_time_us) = match self.header_state.core().get_block_reference(lib_num) {
            Ok(r) => (
                r.block_id,
                self.spec.timing.slot_to_timestamp_us(r.timestamp).ok(),
            ),
            Err(_) => {
                let id = self
                    .state
                    .get_block_summary((lib_num & 0xffff) as u16)?
                    .map(|s| Checksum256::from_bytes(s.block_id))
                    .unwrap_or(self.header_state.block_id());
                let ts = self
                    .spec
                    .timing
                    .slot_to_timestamp_us(self.header_state.core().last_final_block_timestamp())
                    .ok();
                (id, ts)
            }
        };
        let cfg = load_chain_config(&self.state)?;
        let rls = self.state.get_resource_limits_state()?;
        let (virtual_cpu, virtual_net, total_cpu_w, total_net_w) = match rls {
            Some(s) => (
                s.virtual_cpu_limit,
                s.virtual_net_limit,
                s.total_cpu_weight,
                s.total_net_weight,
            ),
            None => (
                u64::from(cfg.max_block_cpu_usage),
                cfg.max_block_net_usage,
                0,
                0,
            ),
        };
        Ok(ChainInfoSnapshot {
            chain_id: self.chain_id,
            head_block_num: self.header_state.block_num(),
            head_block_id: self.header_state.block_id(),
            head_block_slot: head_slot,
            head_block_time_us,
            head_block_producer: self.header_state.header().producer,
            last_irreversible_block_num: lib_num,
            last_irreversible_block_id: lib_id,
            last_irreversible_block_time_us: lib_time_us,
            fork_db_head_block_num: self.header_state.block_num(),
            fork_db_head_block_id: self.header_state.block_id(),
            earliest_available_block_num,
            virtual_block_cpu_limit: virtual_cpu,
            virtual_block_net_limit: virtual_net,
            block_cpu_limit: u64::from(cfg.max_block_cpu_usage),
            block_net_limit: cfg.max_block_net_usage,
            total_cpu_weight: total_cpu_w,
            total_net_weight: total_net_w,
        })
    }

    /// Reads complete typed account state for `account` at the current controller head.
    pub fn get_account_info(&self, account: Name) -> Result<Option<AccountQueryInfo>, ChainError> {
        let head_slot = self.header_state.timestamp();
        let head_time_us = self
            .spec
            .timing
            .slot_to_timestamp_us(head_slot)
            .unwrap_or(0);
        query_account_info(
            &self.state,
            account,
            self.header_state.block_num(),
            head_slot,
            head_time_us,
            self.spec.timing,
        )
    }

    /// Returns all `(contract, action)` pairs linked to the virtual `eosio.any` permission on
    /// `account` (`PRR-064`).
    pub fn get_account_eosio_any_linked_actions(
        &self,
        account: Name,
    ) -> Result<Vec<(Name, Name)>, ChainError> {
        query_account_any_linked_actions(&self.state, account, self.system_accounts.any_permission)
    }

    /// Reads raw ABI bytes for `account`.
    pub fn get_abi_bytes(&self, account: Name) -> Result<Option<Vec<u8>>, ChainError> {
        query_abi_bytes(&self.state, account)
    }

    /// Reads deployed contract `code_hash` for `account`.
    pub fn get_code_hash(&self, account: Name) -> Result<Option<Checksum256>, ChainError> {
        query_code_hash(&self.state, account)
    }

    /// Reads raw deployed WASM bytecode and raw binary ABI bytes for `account`.
    pub fn get_raw_code_and_abi(&self, account: Name) -> Result<Option<RawCodeAndAbi>, ChainError> {
        query_raw_code_and_abi(&self.state, account)
    }

    /// Queries raw contract table rows across primary or secondary indexes (bounded by `MAX_TABLE_ROWS_LIMIT`).
    pub fn get_table_rows_raw(
        &self,
        req: &TableRowsRequest,
    ) -> Result<TableRowsRawResult, ChainError> {
        query_table_rows_raw(&self.state, req)
    }

    /// Reads `(code, scope, table)` at the current state when it holds at most `max_rows` rows
    /// of exactly `row_len` bytes ([`crate::query::read_fixed_size_rows`]). A storage read
    /// failure is a [`ChainError::LocalFault`].
    pub fn read_fixed_size_rows(
        &self,
        code: Name,
        scope: u64,
        table: Name,
        row_len: usize,
        max_rows: usize,
    ) -> Result<crate::query::FixedSizeRows, ChainError> {
        crate::query::read_fixed_size_rows(&self.state, code, scope, table, row_len, max_rows)
            .map_err(|err| ChainError::LocalFault {
                block_num: self.header_state.block_num(),
                component: "fixed_size_table_read".to_owned(),
                reason: format!("failed reading {code}/{scope}/{table}: {err}"),
            })
    }

    /// Budget-bounded variant of [`Self::get_table_rows_raw`] (`PRR-045`).
    pub fn get_table_rows_raw_budgeted(
        &self,
        req: &TableRowsRequest,
        budget: &QueryBudget,
    ) -> Result<TableRowsRawResult, ChainError> {
        query_table_rows_raw_budgeted(&self.state, req, budget)
    }

    /// Queries token balances for `(code, account)` with optional case-insensitive symbol filter.
    pub fn get_currency_balance(
        &self,
        code: Name,
        account: Name,
        symbol_filter: Option<&str>,
    ) -> Result<Vec<Asset>, ChainError> {
        query_currency_balance(&self.state, code, account, symbol_filter)
    }

    /// Budget-bounded variant of [`Self::get_currency_balance`] (`PRR-045`).
    pub fn get_currency_balance_budgeted(
        &self,
        code: Name,
        account: Name,
        symbol_filter: Option<&str>,
        budget: &QueryBudget,
    ) -> Result<CurrencyBalanceBudgetedResult, ChainError> {
        query_currency_balance_budgeted(&self.state, code, account, symbol_filter, budget)
    }

    /// Queries token statistics for `(code, symbol)`.
    pub fn get_currency_stats(
        &self,
        code: Name,
        symbol: &str,
    ) -> Result<BTreeMap<String, CurrencyStats>, ChainError> {
        query_currency_stats(&self.state, code, symbol)
    }

    /// Budget-bounded variant of [`Self::get_currency_stats`] (`PRR-045`).
    pub fn get_currency_stats_budgeted(
        &self,
        code: Name,
        symbol: &str,
        budget: &QueryBudget,
    ) -> Result<CurrencyStatsBudgetedResult, ChainError> {
        query_currency_stats_budgeted(&self.state, code, symbol, budget)
    }

    /// Queries raw `<system_account>::producers` rows ordered by secondary `float64` vote weight.
    pub fn get_producers_raw(
        &self,
        req: &ProducersQueryRequest,
    ) -> Result<ProducersQueryResult, ChainError> {
        self.get_producers_raw_budgeted(req, &QueryBudget::default())
    }

    /// Budget-bounded variant of [`Self::get_producers_raw`] (`PRR-045`).
    pub fn get_producers_raw_budgeted(
        &self,
        req: &ProducersQueryRequest,
        budget: &QueryBudget,
    ) -> Result<ProducersQueryResult, ChainError> {
        query_producers_raw_budgeted_for_system(
            &self.state,
            req,
            budget,
            self.system_accounts.system_account,
        )
    }

    /// Computes the required subset of `available_keys` needed to authorize `trx`.
    pub fn get_required_keys(
        &self,
        trx: &Transaction,
        available_keys: &[antelope_primitives::WirePublicKey],
    ) -> Result<Vec<antelope_primitives::WirePublicKey>, ChainError> {
        query_required_keys_for_system(
            &self.state,
            &self.features,
            trx,
            available_keys,
            self.header_state.block_num(),
            self.system_accounts,
        )
    }

    /// Queries account permissions authorized by any account permission or public key in `req`,
    /// deterministically sorted by `(account_name, permission_name, authorizer)` with bounded
    /// cursor pagination.
    pub fn get_accounts_by_authorizers(
        &self,
        req: &AccountsByAuthorizersRequest,
    ) -> Result<AccountsByAuthorizersResult, ChainError> {
        query_accounts_by_authorizers(&self.state, req)
    }

    /// Budget-bounded variant of [`Self::get_accounts_by_authorizers`] (`PRR-044` / `PRR-045`).
    pub fn get_accounts_by_authorizers_budgeted(
        &self,
        req: &AccountsByAuthorizersRequest,
        budget: &QueryBudget,
    ) -> Result<AccountsByAuthorizersResult, ChainError> {
        query_accounts_by_authorizers_budgeted(&self.state, req, budget)
    }

    /// Executes a [`PackedTransaction`] speculatively against the current head state inside a
    /// nested RAII undo session with **`is_speculative_block = true`** (enabling Spring's
    /// speculative `mod_exp` guards and read-only enforcement).
    ///
    /// - When `read_only == true`: skips signature/authorization verification and unconditionally
    ///   rolls back the undo session so **zero** state mutations can ever escape.
    /// - When `read_only == false`: runs full expiration, TaPoS, deduplication, signature recovery,
    ///   authorization, resource limit, and WASM execution checks before rolling back the
    ///   speculative session so canonical head state remains cleanly aligned for subsequent blocks.
    pub fn push_transaction_speculative(
        &mut self,
        packed_trx: &PackedTransaction,
        read_only: bool,
    ) -> Result<TransactionTrace, ChainError> {
        self.push_transaction_speculative_with_options(
            packed_trx,
            None,
            &SpeculativeTrxOptions {
                read_only,
                ..SpeculativeTrxOptions::default()
            },
        )
    }

    /// Executes a [`PackedTransaction`] speculatively against the current head state inside a
    /// nested RAII undo session, optionally reusing an opaque off-thread [`PreRecoveredTx`] hint
    /// when `(chain_id, spec, packed_trx_sha256)` match 100% identically (falling back
    /// fail-closed to synchronous unpacking and key resolution on any mismatch or `None`).
    pub fn push_transaction_speculative_pre_recovered(
        &mut self,
        packed_trx: &PackedTransaction,
        pre_recovered: Option<&PreRecoveredTx>,
        read_only: bool,
    ) -> Result<TransactionTrace, ChainError> {
        self.push_transaction_speculative_with_options(
            packed_trx,
            pre_recovered,
            &SpeculativeTrxOptions {
                read_only,
                ..SpeculativeTrxOptions::default()
            },
        )
    }

    /// Full options-driven speculative transaction entry point (`PRR-012`), supporting read-only
    /// execution, `compute_transaction` (`dry_run`) non-failing auth simulation, a hard wall-clock
    /// cutoff capping cold-compile pauses, and cooperative cancellation (`AtomicBool`).
    pub fn push_transaction_speculative_with_options(
        &mut self,
        packed_trx: &PackedTransaction,
        pre_recovered: Option<&PreRecoveredTx>,
        opts: &SpeculativeTrxOptions,
    ) -> Result<TransactionTrace, ChainError> {
        self.push_transaction_speculative_classified(packed_trx, pre_recovered, opts)
            .map_err(SpeculativeExecError::into_chain_error)
    }

    /// Classified variant of [`Self::push_transaction_speculative_with_options`] returning
    /// [`SpeculativeExecError`] so pending-block rebuild callers distinguish permanent rejections
    /// from transient block-budget / deadline / cancel deferrals without string matching.
    pub fn push_transaction_speculative_classified(
        &mut self,
        packed_trx: &PackedTransaction,
        pre_recovered: Option<&PreRecoveredTx>,
        opts: &SpeculativeTrxOptions,
    ) -> Result<TransactionTrace, SpeculativeExecError> {
        let result = SpeculativeTrxEnv {
            spec: &self.spec,
            system_accounts: self.system_accounts,
            chain_id: self.chain_id,
            features: &self.features,
            head_block_num: self.header_state.block_num(),
            head_slot: self.header_state.timestamp(),
            active_producers: &self
                .header_state
                .active_proposer_policy()
                .proposer_schedule
                .producers,
            last_proposed_producers: &self
                .header_state
                .last_proposed_proposer_policy()
                .proposer_schedule
                .producers,
            next_proposer_version: self
                .header_state
                .last_proposed_proposer_policy()
                .proposer_schedule
                .version
                .saturating_add(1),
            legacy_producer_proposals: None,
            native_action_registry: &self.native_action_registry,
            action_admission_registry: &self.action_admission_registry,
            contracts_console: self.contracts_console,
            validation_deadline_us: self.validation_deadline_us,
            max_speculative_transaction_time_us: self.max_speculative_transaction_time_us,
            read_only_max_transaction_time_us: self.read_only_max_transaction_time_us,
            filter_lists: &self.filter_lists,
            resource_greylist: &self.resource_greylist,
            subjective_billing: &mut self.subjective_billing,
            wasm_cache: &mut self.wasm_cache,
            keep_speculative_writes: self.keep_speculative_writes,
            pending_block: Some(&mut self.speculative_pending),
        }
        .run(&mut self.state, packed_trx, pre_recovered, opts);
        if let Err(err) = self.verify_undo_depth_invariant() {
            return Err(SpeculativeExecError::LocalFault(err));
        }
        result
    }
}

/// Everything a speculative transaction reads besides the chain state it runs on: the head
/// it extends, the producer schedules `set_proposed_producers` compares against, the
/// execution registries and caches, and the node's local policy. A Savanna controller fills
/// it from its header state; a legacy DPoS follower from its replay head
/// ([`LegacyBlockExecutor::push_transaction_speculative`]).
struct SpeculativeTrxEnv<'a> {
    spec: &'a ChainSpec,
    system_accounts: SystemAccounts,
    chain_id: Checksum256,
    features: &'a FeatureSet,
    /// Block number and slot of the head the pending block extends.
    head_block_num: u32,
    head_slot: BlockSlot,
    active_producers: &'a [ProducerAuthority],
    last_proposed_producers: &'a [ProducerAuthority],
    next_proposer_version: u32,
    /// `None` on a Savanna head. On a legacy DPoS head, whether IF genesis has been applied
    /// (legacy producer proposals are then refused), as in block replay.
    legacy_producer_proposals: Option<bool>,
    native_action_registry: &'a NativeActionRegistry,
    action_admission_registry: &'a ActionAdmissionRegistry,
    contracts_console: bool,
    validation_deadline_us: u64,
    max_speculative_transaction_time_us: u64,
    read_only_max_transaction_time_us: u64,
    filter_lists: &'a TransactionFilterLists,
    resource_greylist: &'a ResourceGreylist,
    subjective_billing: &'a mut SubjectiveBillingEngine,
    wasm_cache: &'a mut PreparedCache,
    /// Whether successful signed non-dry-run transactions squash into an open speculative
    /// pending block session (`UndoLevel::Block` at depth 1) instead of rolling back.
    keep_speculative_writes: bool,
    /// Pending-block tracking state for the open speculative pending block session.
    pending_block: Option<&'a mut SpeculativePendingBlockState>,
}

impl SpeculativeTrxEnv<'_> {
    /// Executes `packed_trx` speculatively on top of `state`'s head (or open speculative
    /// pending block).
    ///
    /// - When `keep_speculative_writes == false` (default `head` mode on a non-producer), opens a
    ///   throwaway block session and rolls both the transaction and block sessions back on every
    ///   path so zero writes reach `state`.
    /// - When `keep_speculative_writes == true` (`speculative` read mode or producing mode),
    ///   squashes successful signed non-dry-run transactions into the open speculative pending
    ///   block (`undo_depth == 1`). Failed, `read_only`, and `dry_run` transactions ALWAYS undo
    ///   their nested transaction session and never mutate pending state.
    fn run<B: FinalizedBackend>(
        mut self,
        state: &mut ChainState<B>,
        packed_trx: &PackedTransaction,
        pre_recovered: Option<&PreRecoveredTx>,
        opts: &SpeculativeTrxOptions,
    ) -> Result<TransactionTrace, SpeculativeExecError> {
        let block_num = self.head_block_num.saturating_add(1);
        self.action_admission_registry
            .verify_dispatch_allowed_for_spec_at(
                self.spec.extensions.profile.as_str(),
                block_num,
            )?;
        if opts
            .cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
        {
            return Err(SpeculativeExecError::Transient(
                ChainError::DeadlineExceeded {
                    block_num,
                    reason:
                        "deadline exceeded 0us: speculative transaction cancelled before execution"
                            .into(),
                },
            ));
        }
        if opts.hard_deadline.is_some_and(|cap| Instant::now() >= cap) {
            return Err(SpeculativeExecError::Transient(
                ChainError::DeadlineExceeded {
                    block_num,
                    reason:
                        "deadline exceeded 0us: speculative transaction hard deadline already expired"
                            .into(),
                },
            ));
        }

        let read_only = opts.read_only;
        let dry_run = !read_only && opts.dry_run;
        let keep_writes = self.keep_speculative_writes
            && !read_only
            && !dry_run
            && !opts.rollback_only_ignore_pending_block;
        let pending_slot = BlockSlot::new(self.head_slot.as_u32().saturating_add(1));
        let pending_block_time_us = self
            .spec
            .timing
            .slot_to_timestamp_us(pending_slot)
            .map_err(|e| ChainError::ValidationFailed {
                block_num,
                reason: format!("slot_to_timestamp_us conversion failed: {e}"),
            })?;

        if state.has_speculative_block() || keep_writes {
            let opened_here = !state.has_speculative_block();
            if opened_here {
                state.begin_speculative_block()?;
            }
            let result = (|| -> Result<TransactionTrace, SpeculativeExecError> {
                let _read_scope = state.begin_read_scope()?;
                let tx_session = state.begin_speculative_transaction().map_err(|e| {
                    SpeculativeExecError::LocalFault(ChainError::LocalFault {
                        block_num,
                        component: "speculative_pending_block".to_owned(),
                        reason: format!("failed opening speculative transaction session: {e}"),
                    })
                })?;
                self.run_in_tx_session(
                    tx_session,
                    packed_trx,
                    pre_recovered,
                    opts,
                    block_num,
                    pending_slot,
                    pending_block_time_us,
                    keep_writes,
                )
            })();
            if result.is_err() && opened_here {
                if let Some(pending) = self.pending_block.as_deref_mut() {
                    pending.clear();
                }
                let _ = state.abort_speculative_block();
            }
            result
        } else {
            let mut blk = state.open_block_session()?;
            let tx_session = blk.begin_transaction()?;
            let res = self.run_in_tx_session(
                tx_session,
                packed_trx,
                pre_recovered,
                opts,
                block_num,
                pending_slot,
                pending_block_time_us,
                false,
            );
            drop(blk);
            res
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_in_tx_session<B: FinalizedBackend>(
        &mut self,
        mut tx_session: antelope_state::StateUndoSession<'_, B>,
        packed_trx: &PackedTransaction,
        pre_recovered: Option<&PreRecoveredTx>,
        opts: &SpeculativeTrxOptions,
        block_num: u32,
        pending_slot: BlockSlot,
        pending_block_time_us: i64,
        keep_writes: bool,
    ) -> Result<TransactionTrace, SpeculativeExecError> {
        let read_only = opts.read_only;
        let dry_run = !read_only && opts.dry_run;
        let ignore_pending = read_only || dry_run || opts.rollback_only_ignore_pending_block;
        let bill_subjective = !read_only && !dry_run && !opts.skip_subjective_billing;

        let active_producers = self.active_producers;
        let last_proposed_producers = self.last_proposed_producers;
        let next_proposer_version = self.next_proposer_version;

        let tx_start = Instant::now();

        let matched_pre =
            pre_recovered.filter(|pre| pre.matches(&self.chain_id, self.spec, packed_trx));
        let sync_unpacked = if matched_pre.is_none() {
            let trx = packed_trx.unpack_transaction().map_err(|e| {
                SpeculativeExecError::PermanentStateIndependent(ChainError::ValidationFailed {
                    block_num,
                    reason: format!("failed unpacking packed_transaction: {e}"),
                })
            })?;
            let context_free_data = packed_trx.unpack_context_free_data().map_err(|e| {
                SpeculativeExecError::PermanentStateIndependent(ChainError::ValidationFailed {
                    block_num,
                    reason: format!("failed unpacking packed_context_free_data: {e}"),
                })
            })?;
            let trx_id = trx.id().map_err(|e| {
                SpeculativeExecError::PermanentStateIndependent(ChainError::ValidationFailed {
                    block_num,
                    reason: format!("failed computing transaction id: {e}"),
                })
            })?;
            Some((trx, context_free_data, trx_id))
        } else {
            None
        };
        let (trx, context_free_data, trx_id) = match (matched_pre, &sync_unpacked) {
            (Some(pre), _) => (pre.transaction(), pre.context_free_data(), pre.tx_id()),
            (None, Some((trx, cfd, trx_id))) => (trx, cfd.as_slice(), *trx_id),
            (None, None) => unreachable!("sync_unpacked populated whenever matched_pre is None"),
        };

        // Spring treats read-only and dry-run requests as transient.
        // A signed speculative push can still simulate delayed input before stage 1.
        if (read_only || dry_run) && trx.header.delay_sec.0 != 0 {
            return Err(SpeculativeExecError::PermanentStateIndependent(
                ChainError::ValidationFailed {
                    block_num,
                    reason: "transaction cannot be delayed".into(),
                },
            ));
        }
        if !trx.transaction_extensions.is_empty() {
            return Err(SpeculativeExecError::PermanentStateIndependent(
                ChainError::ValidationFailed {
                    block_num,
                    reason: format!("disallowed transaction extensions on {trx_id}"),
                },
            ));
        }

        let cfg = load_chain_config(&tx_session)?;
        let lane = opts.subjective_billing_lane;
        let hit_node_cutoff = || {
            opts.cancel
                .as_ref()
                .is_some_and(|c| c.load(Ordering::Relaxed))
                || opts.hard_deadline.is_some_and(|cap| Instant::now() >= cap)
        };
        // SB-08: explicitly reset `authorization_verified = false` at the start of every
        // non-read-only transaction attempt; set `true` ONLY after `check_authorization` succeeds.
        let mut authorization_verified = false;
        // Speculative/read-only/dry-run transactions execute against the fork head's pending
        // block (no header activations of its own), so every predicate below reads the same
        // head-derived flags that the execution env carries.
        let rule_flags = self.features.rule_flags();
        let billed_accounts = if read_only || dry_run {
            Vec::new()
        } else {
            collect_billed_accounts(trx, rule_flags.only_bill_first_authorizer_enabled())
        };
        let empty_limits = BTreeMap::new();
        let (
            initial_net_usage,
            tx_budget_us,
            objective_budget_us,
            greylist_cpu_cap_us,
            subjective_cpu_cap_us,
            objective_account_cpu_limit_us,
            armed_limit,
            cpu_limit_due_to_greylist,
            pending_cpu_used,
        ) = if read_only {
            validate_referenced_accounts(&tx_session, trx, true, block_num)?;
            let mut budget = u64::from(cfg.max_transaction_cpu_usage);
            let mut armed_limit = DeadlineLimit::TxCpuUsageExceeded {
                reason: TxCpuLimitReason::OnChainMaxTransactionCpuUsage,
                limit_us: budget,
                subjective_cpu_us: None,
            };
            if trx.header.max_cpu_usage_ms > 0 {
                let user_us = u64::from(trx.header.max_cpu_usage_ms).saturating_mul(1_000);
                if user_us <= budget {
                    budget = user_us;
                    armed_limit = DeadlineLimit::TxCpuUsageExceeded {
                        reason: TxCpuLimitReason::UserSpecifiedMaxCpuUsageMs,
                        limit_us: user_us,
                        subjective_cpu_us: None,
                    };
                }
            }
            let node_max_us = self
                .read_only_max_transaction_time_us
                .min(self.validation_deadline_us);
            if node_max_us <= budget {
                budget = node_max_us;
                armed_limit = DeadlineLimit::TxCpuUsageExceeded {
                    reason: TxCpuLimitReason::NodeConfiguredMaxTransactionTime,
                    limit_us: node_max_us,
                    subjective_cpu_us: None,
                };
            }
            let b = budget.max(1);
            (0, b, b, None, None, None, armed_limit, false, 0)
        } else {
            if bill_subjective {
                if let Some((throttled_acct, count)) = self
                    .subjective_billing
                    .check_failure_throttle(lane, &billed_accounts, block_num)
                {
                    return Err(SpeculativeExecError::Transient(
                        ChainError::TxCpuUsageExceeded {
                            block_num,
                            reason: format!(
                                "account {throttled_acct} exceeded subjective_account_max_failures ({count} >= {})",
                                self.subjective_billing
                                    .config()
                                    .subjective_account_max_failures
                            ),
                        },
                    ));
                }
                // Refuse speculative admission rather than silently admitting unbilled transactions
                // if the pending subjective billing ledger remains at capacity after pruning.
                self.subjective_billing
                    .ensure_pending_capacity(
                        lane,
                        &billed_accounts,
                        pending_block_time_us,
                        block_num,
                    )
                    .map_err(|e| {
                        SpeculativeExecError::Transient(ChainError::ValidationFailed {
                            block_num,
                            reason: e.to_string(),
                        })
                    })?;
            }
            if rule_flags.disable_deferred_trxs_stage1_enabled() && trx.header.delay_sec.0 != 0 {
                return Err(SpeculativeExecError::PermanentStateIndependent(
                    ChainError::ValidationFailed {
                        block_num,
                        reason: format!(
                            "delayed transaction {trx_id} disallowed after DISABLE_DEFERRED_TRXS_STAGE_1"
                        ),
                    },
                ));
            }
            crate::state_adapter::check_transaction_not_expired(
                trx.header.expiration,
                pending_block_time_us,
                block_num,
            )
            .map_err(permanent_state_independent)?;
            crate::state_adapter::check_transaction_expiration_not_too_far(
                trx.header.expiration,
                pending_block_time_us,
                cfg.max_transaction_lifetime,
                block_num,
            )?;
            validate_transaction_tapos(&tx_session, trx, block_num)?;
            record_input_transaction(&mut tx_session, &trx_id, trx.header.expiration, block_num)?;
            validate_referenced_accounts(&tx_session, trx, false, block_num)?;

            // Enforce local-policy Spring filter lists on speculative signed transactions
            // (never applied to read-only transactions, peer blocks, fork switches, or replay).
            if !self.filter_lists.is_empty() {
                check_transaction_top_level_filters(self.filter_lists, trx, block_num)?;
            }

            let lookup = StatePermissionLookup(&tx_session);
            let sync_recovered_keys;
            let recovered_keys: &BTreeSet<WirePublicKey> = if let Some(pre) = matched_pre
                && pre.pq_bindings_still_valid(&lookup, cfg.max_authority_depth)
            {
                pre.recovered_keys()
            } else {
                let pq_sigs = has_pq_wire_signatures(&packed_trx.signatures);
                sync_recovered_keys = resolve_transaction_keys_for_spec(
                    &lookup,
                    trx,
                    &packed_trx.signatures,
                    &self.chain_id,
                    context_free_data,
                    false,
                    cfg.max_authority_depth,
                    self.spec,
                    block_num,
                )
                .map_err(|err| {
                    if !pq_sigs {
                        permanent_state_independent(err)
                    } else {
                        SpeculativeExecError::from(err)
                    }
                })?;
                &sync_recovered_keys
            };
            let auth_cfg = AuthCheckConfig {
                max_authority_depth: cfg.max_authority_depth,
                max_transaction_delay_sec: cfg.max_transaction_delay,
                provided_delay_us: i64::from(trx.header.delay_sec.0).saturating_mul(1_000_000),
                allow_unused_keys: false,
                fix_linkauth_restriction_activated: rule_flags.fix_linkauth_restriction_enabled(),
                block_num,
            };
            let sys = self.system_accounts;
            if dry_run {
                check_actions_authorization_dry_run_for_system(
                    &lookup,
                    &trx.actions,
                    recovered_keys,
                    &BTreeSet::new(),
                    &BTreeSet::new(),
                    &auth_cfg,
                    sys,
                )?;
            } else {
                check_actions_authorization_for_system(
                    &lookup,
                    &trx.actions,
                    recovered_keys,
                    &BTreeSet::new(),
                    &BTreeSet::new(),
                    &auth_cfg,
                    sys,
                )?;
                // SB-08: mark authorization verified ONLY after `check_authorization` succeeded.
                authorization_verified = true;
            }

            let net_cfg = NetBillingConfig {
                base_per_transaction_net_usage: cfg.base_per_transaction_net_usage,
                context_free_discount_net_usage_num: cfg.context_free_discount_net_usage_num,
                context_free_discount_net_usage_den: cfg.context_free_discount_net_usage_den,
            };
            let net_usage = match calculate_initial_net_usage(packed_trx, trx, &net_cfg, block_num)
            {
                Ok(n) => n,
                Err(err) => {
                    if bill_subjective && authorization_verified && !hit_node_cutoff() {
                        let elapsed_us = u64::try_from(tx_start.elapsed().as_micros())
                            .unwrap_or(u64::MAX)
                            .max(u64::from(cfg.min_transaction_cpu_usage))
                            .max(1);
                        self.subjective_billing.record_failure(
                            lane,
                            &billed_accounts,
                            elapsed_us,
                            pending_block_time_us,
                            block_num,
                            authorization_verified,
                        );
                    }
                    return Err(SpeculativeExecError::Permanent(err));
                }
            };

            // Enforce per-transaction CPU deadline and reject, up front, accounts that cannot pay
            // even with the leeway (PRR-012):
            // Start from remaining block CPU matching Spring `transaction_context.cpp:123-130`,
            // ignoring accumulated pending-block CPU when `ignore_pending` is set (`dry_run`,
            // `read_only`, or full-block rolled-back fallback validation).
            let (block_cpu_limit, pending_cpu_used) = match (
                tx_session.get_resource_limits_state()?,
                tx_session.get_resource_limits_config()?,
            ) {
                (Some(rls), Some(rc)) => {
                    let pending = if ignore_pending {
                        0
                    } else {
                        rls.pending_cpu_usage
                    };
                    (
                        rc.cpu_limit_parameters
                            .max
                            .saturating_sub(pending)
                            .min(u64::from(cfg.max_block_cpu_usage)),
                        pending,
                    )
                }
                _ => (u64::from(cfg.max_block_cpu_usage), 0),
            };
            let min_cpu_precheck = u64::from(cfg.min_transaction_cpu_usage);
            if keep_writes && pending_cpu_used > 0 && block_cpu_limit < min_cpu_precheck {
                return Err(SpeculativeExecError::BlockBudgetExhausted(
                    ChainError::BlockCpuUsageExceeded {
                        block_num,
                        reason: format!(
                            "block CPU budget exhausted ({min_cpu_precheck} us > {block_cpu_limit} us)"
                        ),
                    },
                ));
            }
            let mut objective_cap = block_cpu_limit;
            let mut armed_limit = DeadlineLimit::BlockCpuUsageExceeded {
                limit_us: block_cpu_limit,
            };
            let on_chain_max = u64::from(cfg.max_transaction_cpu_usage);
            if on_chain_max <= objective_cap {
                objective_cap = on_chain_max;
                armed_limit = DeadlineLimit::TxCpuUsageExceeded {
                    reason: TxCpuLimitReason::OnChainMaxTransactionCpuUsage,
                    limit_us: on_chain_max,
                    subjective_cpu_us: None,
                };
            }
            if trx.header.max_cpu_usage_ms > 0 {
                let user_us = u64::from(trx.header.max_cpu_usage_ms).saturating_mul(1_000);
                if user_us <= objective_cap {
                    objective_cap = user_us;
                    armed_limit = DeadlineLimit::TxCpuUsageExceeded {
                        reason: TxCpuLimitReason::UserSpecifiedMaxCpuUsageMs,
                        limit_us: user_us,
                        subjective_cpu_us: None,
                    };
                }
            }
            let block_pending_limits = self
                .pending_block
                .as_deref()
                .map_or(&empty_limits, |p| &p.pending_limits);
            let already_included_pending_us = self
                .pending_block
                .as_deref()
                .filter(|p| !p.included_pending_us.is_empty())
                .map(|p| &p.included_pending_us);
            let BilledAccountCpuLimits {
                account_cpu_limit: acct_cpu_limit,
                greylist_cpu_limit,
                subjective_cpu_limit,
                subjective_bill_us,
            } = compute_min_billed_account_cpu_limit(
                &tx_session,
                rule_flags,
                trx,
                pending_slot.as_u32(),
                block_num,
                block_pending_limits,
                Some(self.resource_greylist),
                (!dry_run).then_some(SubjectiveCpuQuery {
                    engine: self.subjective_billing,
                    lane,
                    now_us: pending_block_time_us,
                    exclude_trx_id: opts.skip_subjective_billing.then_some(trx_id),
                    already_included_pending_us,
                }),
            )?;
            let effective_subjective_cap = subjective_cpu_limit.map(|s| s.min(objective_cap));
            let min_cpu = u64::from(cfg.min_transaction_cpu_usage);
            // Spring checks the billed accounts up front with the subjective leeway added
            // (transaction_context.cpp:227, "Add leeway to allow powerup"): an account with no
            // CPU left may rent some in this very transaction. The objective limits are checked
            // again once the actions have run, against the limits they left.
            //
            // The leeway is an allowance, not a fresh grant per attempt: what the billed accounts
            // already used up in failed transactions is taken off it (leeway debt, local policy).
            let leeway_us = self
                .subjective_billing
                .effective_leeway_us(&billed_accounts, pending_block_time_us);
            let leeway_debt_us = self
                .subjective_billing
                .subjective_cpu_leeway_us()
                .saturating_sub(leeway_us);
            let account_cap_us = acct_cpu_limit.saturating_add(leeway_us);
            if account_cap_us < min_cpu {
                if bill_subjective && authorization_verified && !hit_node_cutoff() {
                    let elapsed_us = u64::try_from(tx_start.elapsed().as_micros())
                        .unwrap_or(u64::MAX)
                        .max(min_cpu)
                        .max(1);
                    self.subjective_billing.record_failure(
                        lane,
                        &billed_accounts,
                        elapsed_us,
                        pending_block_time_us,
                        block_num,
                        authorization_verified,
                    );
                }
                return Err(SpeculativeExecError::Transient(
                    ChainError::ValidationFailed {
                        block_num,
                        reason: leeway_refusal_reason(
                            trx_id,
                            acct_cpu_limit,
                            leeway_us,
                            leeway_debt_us,
                            min_cpu,
                        ),
                    },
                ));
            }
            if let Some(sub_cpu) = effective_subjective_cap
                && sub_cpu < min_cpu
            {
                if bill_subjective && authorization_verified && !hit_node_cutoff() {
                    let elapsed_us = u64::try_from(tx_start.elapsed().as_micros())
                        .unwrap_or(u64::MAX)
                        .max(min_cpu)
                        .max(1);
                    self.subjective_billing.record_failure(
                        lane,
                        &billed_accounts,
                        elapsed_us,
                        pending_block_time_us,
                        block_num,
                        authorization_verified,
                    );
                }
                return Err(SpeculativeExecError::Transient(
                    ChainError::TxCpuUsageExceeded {
                        block_num,
                        reason: format!(
                            "transaction {trx_id} account CPU limit after subjective billing ({sub_cpu}us) is below minimum ({min_cpu}us)"
                        ),
                    },
                ));
            }
            if let Some(gl_cpu) = greylist_cpu_limit
                && gl_cpu < min_cpu
            {
                if bill_subjective && authorization_verified && !hit_node_cutoff() {
                    let elapsed_us = u64::try_from(tx_start.elapsed().as_micros())
                        .unwrap_or(u64::MAX)
                        .max(min_cpu)
                        .max(1);
                    self.subjective_billing.record_failure(
                        lane,
                        &billed_accounts,
                        elapsed_us,
                        pending_block_time_us,
                        block_num,
                        authorization_verified,
                    );
                }
                return Err(SpeculativeExecError::Transient(
                    ChainError::GreylistCpuUsageExceeded {
                        block_num,
                        reason: format!(
                            "transaction {trx_id} greylisted account CPU limit ({gl_cpu}us) is below minimum ({min_cpu}us)"
                        ),
                    },
                ));
            }
            let mut objective_budget = objective_cap;
            if account_cap_us <= objective_budget {
                objective_budget = account_cap_us;
                // Spring `transaction_context.cpp:205-208`: any `(account_cpu_limit + leeway)`
                // cap arms `leeway_deadline_exception` (`3081001`) regardless of whether
                // `leeway_us == 0` or `> 0`.
                armed_limit = DeadlineLimit::LeewayDeadlineExceeded {
                    limit_us: account_cap_us,
                };
            }
            let node_max_us = self
                .max_speculative_transaction_time_us
                .min(self.validation_deadline_us);
            if node_max_us <= objective_budget {
                objective_budget = node_max_us;
                armed_limit = DeadlineLimit::TxCpuUsageExceeded {
                    reason: TxCpuLimitReason::NodeConfiguredMaxTransactionTime,
                    limit_us: node_max_us,
                    subjective_cpu_us: None,
                };
            }
            let mut budget = objective_budget;
            // `effective_subjective_cap` already includes `+ leeway_us` (Spring transaction_context.cpp:229).
            if let Some(sub_cap) = effective_subjective_cap
                && sub_cap < budget
            {
                budget = sub_cap;
                armed_limit = DeadlineLimit::TxCpuUsageExceeded {
                    reason: TxCpuLimitReason::AccountCpuLimit,
                    limit_us: sub_cap,
                    subjective_cpu_us: subjective_bill_us,
                };
            }
            // Spring `transaction_context.cpp:189-191, 205-208` folds greylist into
            // `account_cpu_limit` and takes the same `leeway_deadline_exception` (`3081001`) arm.
            if let Some(gl_cpu) = greylist_cpu_limit {
                let gl_cap = gl_cpu.saturating_add(leeway_us);
                if gl_cap < budget {
                    budget = gl_cap;
                    armed_limit = DeadlineLimit::LeewayDeadlineExceeded { limit_us: gl_cap };
                }
            }
            let cpu_limit_due_to_greylist =
                greylist_cpu_limit.is_some_and(|gl| gl < acct_cpu_limit);
            (
                net_usage,
                budget.max(1),
                objective_budget.max(1),
                greylist_cpu_limit,
                effective_subjective_cap,
                Some(acct_cpu_limit),
                armed_limit,
                cpu_limit_due_to_greylist,
                pending_cpu_used,
            )
        };

        let mut exec_env = BlockExecEnv::new(
            self.spec,
            self.system_accounts,
            self.features,
            rule_flags,
            self.native_action_registry,
            self.action_admission_registry,
            active_producers,
            last_proposed_producers,
            next_proposer_version,
            block_num,
            pending_slot,
            pending_block_time_us,
            self.contracts_console,
            tx_budget_us,
            true,
        );
        if let Some(pending) = self.pending_block.as_deref()
            && !pending.pending_limits.is_empty()
        {
            exec_env.merge_pending_limits(pending.pending_limits.clone());
        }
        // On a legacy DPoS head `set_proposed_producers` follows the legacy rules, as block
        // replay does (`LegacyBlockExecutor::execute`).
        exec_env.legacy_producer_proposals =
            self.legacy_producer_proposals.map(std::cell::Cell::new);
        // Transient `compute_transaction` (`dry_run`), `send_read_only_transaction` (`read_only`),
        // and full-block rolled-back fallback validation never enter the pending block and must
        // ignore accumulated `pending_cpu_usage` / `pending_net_usage`.
        exec_env.ignore_pending_block_usage = ignore_pending;
        // ONLY opt-in kept speculative execution classifies pending-block CPU/NET exhaustion as
        // `SpeculativeBlockFull`; block validation, scheduled txs, `onerror`, production, and
        // default `head` mode keep exact canonical/head error classification unchanged.
        exec_env.defer_block_budget_exhaustion = keep_writes;
        if !read_only {
            exec_env =
                exec_env.with_local_policy(Some(self.filter_lists), Some(self.resource_greylist));
        }
        let mut tx_deadline = TxDeadline::from_budget_with_cancel_and_limit(
            tx_start,
            tx_budget_us,
            opts.hard_deadline,
            opts.cancel.clone(),
            Some(armed_limit),
        )
        .with_trx_id(trx_id)
        .with_cpu_limit_due_to_greylist(cpu_limit_due_to_greylist);
        let billing_mode = if read_only {
            TxCpuBillingMode::ReadOnly
        } else {
            TxCpuBillingMode::SpeculativeSigned {
                tx_start,
                max_time_us: objective_budget_us,
                greylist_cpu_cap_us,
                subjective_cpu_cap_us,
            }
        };

        let exec_res = execute_transaction_body(
            &mut tx_session,
            self.wasm_cache,
            &exec_env,
            trx,
            context_free_data,
            Some(trx_id),
            false,
            false,
            read_only,
            initial_net_usage,
            &mut tx_deadline,
            billing_mode,
            None,
        );
        let (trace, _digests, _proposals, tx_pending_limits, _) = match exec_res {
            Ok(out) => out,
            Err(tx_err) => {
                // SB-08 + Spring parity: never charge subjective failure CPU or increment failure
                // counts on unverified auth, node-caused hard-deadline/cancellation cutoffs,
                // transient budget deferrals, or non-deterministic runtime/storage errors.
                if bill_subjective
                    && authorization_verified
                    && matches!(tx_err, TxExecError::Permanent(_))
                    && !hit_node_cutoff()
                {
                    // Deliberate divergence from Spring: both subjective success and subjective
                    // failure billing exclude paused cold-compile windows (via
                    // `tx_deadline.billed_elapsed_us(tx_start)`), whereas Spring passes raw
                    // `trace->elapsed` including instantiation pause. Excluding cold compile pause
                    // avoids locking out the first caller after restart/`setcode`, and the
                    // unbilled compile work is bounded to one compile per code hash.
                    let elapsed_us = tx_deadline
                        .billed_elapsed_us(tx_start)
                        .max(u64::from(cfg.min_transaction_cpu_usage))
                        .max(1);
                    self.subjective_billing.record_failure(
                        lane,
                        &billed_accounts,
                        elapsed_us,
                        pending_block_time_us,
                        block_num,
                        authorization_verified,
                    );
                    // Where the lane does not bill failures, still count what this attempt ran
                    // beyond its accounts' own CPU, so the leeway is not granted again in full.
                    if let Some(limit_us) = objective_account_cpu_limit_us {
                        self.subjective_billing.record_leeway_overrun(
                            lane,
                            &billed_accounts,
                            elapsed_us,
                            limit_us,
                            pending_block_time_us,
                            block_num,
                            authorization_verified,
                        );
                    }
                }
                return Err(match tx_err {
                    TxExecError::Permanent(e) => SpeculativeExecError::Permanent(e),
                    TxExecError::SpeculativeBlockFull(e) => {
                        SpeculativeExecError::BlockBudgetExhausted(e)
                    }
                    TxExecError::TransientBudget(e @ ChainError::BlockCpuUsageExceeded { .. })
                        if keep_writes && pending_cpu_used > 0 =>
                    {
                        SpeculativeExecError::BlockBudgetExhausted(e)
                    }
                    TxExecError::TransientBudget(e) | TxExecError::NonDeterministic(e) => {
                        SpeculativeExecError::Transient(e)
                    }
                    TxExecError::LocalFault(e) => SpeculativeExecError::LocalFault(e),
                });
            }
        };

        if bill_subjective && authorization_verified {
            // Deliberate divergence from Spring: keep subjective success billing pause-excluded
            // (`trace.receipt.cpu_usage_us`, derived from `tx_deadline.billed_elapsed_us`)
            // consistently with subjective failure billing above, rather than charging cold
            // compile pauses to the first caller after restart/`setcode`.
            let billed_cpu_us = trace
                .receipt
                .map_or(u64::from(cfg.min_transaction_cpu_usage), |r| {
                    u64::from(r.cpu_usage_us)
                });
            let expiration_us = i64::from(trx.header.expiration).saturating_mul(1_000_000);
            if let Err(e) = self.subjective_billing.record_speculative_success(
                lane,
                trx_id,
                expiration_us,
                &billed_accounts,
                billed_cpu_us,
                pending_block_time_us,
                block_num,
            ) {
                tx_session.undo()?;
                return Err(SpeculativeExecError::Transient(
                    ChainError::ValidationFailed {
                        block_num,
                        reason: e.to_string(),
                    },
                ));
            }
        }

        if keep_writes {
            tx_session.squash()?;
            if let Some(pending) = self.pending_block.as_deref_mut() {
                for (owner, row) in tx_pending_limits {
                    pending.pending_limits.insert(owner, row);
                }
                if let Some((accts, billed_us)) = self.subjective_billing.pending_tx_bill(&trx_id) {
                    for &acct in accts {
                        let entry = pending.included_pending_us.entry(acct).or_insert(0);
                        *entry = entry.saturating_add(billed_us);
                    }
                }
            }
        } else {
            // Read-only, dry-run, and default `head` mode on non-producing nodes ALWAYS undo.
            tx_session.undo()?;
        }
        Ok(trace)
    }
}

impl<B: FinalizedBackend> SavannaChainController<B> {
    /// Returns cumulative WASM prepared-module cache statistics for monitoring/profiling.
    #[must_use]
    pub fn wasm_cache_stats(&self) -> WasmCacheStats {
        self.wasm_cache.stats()
    }

    /// Compiles a tiny module through the out-of-process Cranelift compiler.
    ///
    /// `Ok` means the compiler binary matches this process. A missing binary or an envelope
    /// version mismatch is `Err`. Winch-only and wasmi tiers return `Ok`.
    pub fn check_oop_compiler(&self) -> Result<(), String> {
        self.wasm_cache.check_oop_compiler()
    }

    #[cfg(test)]
    pub(crate) fn inject_lockstep_secondary_timeouts(&mut self, count: usize) {
        self.wasm_cache.force_lockstep_secondary_timeouts = count;
    }

    /// Returns how many contract modules were prepared on the Winch baseline because the
    /// out-of-process Cranelift compiler was unavailable or failed, and the latest reason.
    ///
    /// Both engines produce the same results. A fallback is still an operator signal: the
    /// optimizing compiler was missing or rejected the artifact, so the contract ran on Winch.
    /// A rate-limited warning is emitted when a fallback is recorded. Always `(0, None)` on tiers
    /// that never use Cranelift.
    #[must_use]
    pub fn winch_fallbacks(&self) -> (u64, Option<&str>) {
        (
            self.wasm_cache.winch_fallbacks,
            self.wasm_cache.last_winch_fallback.as_deref(),
        )
    }

    /// Configures the maximum number of prepared WASM contract modules retained in the bounded
    /// LRU cache (clamped to `>= 1`; defaults to [`DEFAULT_PREPARED_MODULE_CACHE_CAP`]).
    /// Immediately evicts least-recently-used modules if the cache currently exceeds `max_modules`.
    pub fn set_wasm_cache_capacity(&mut self, max_modules: usize) {
        self.wasm_cache.set_capacity(max_modules);
    }

    /// Returns the configured capacity ceiling of the bounded WASM prepared-module LRU cache.
    #[must_use]
    pub const fn wasm_cache_capacity(&self) -> usize {
        self.wasm_cache.capacity()
    }

    /// Returns the cumulative count of least-recently-used prepared WASM modules evicted from cache.
    #[must_use]
    pub fn wasm_cache_evictions(&self) -> u64 {
        self.wasm_cache.evictions()
    }

    /// Encodes the current head `(SavannaBlockHeaderState, SavannaValidState)` into exact
    /// Spring v8 `eosio::chain::block_state` (`snapshot_block_state_data_v8`) wire bytes.
    pub fn encode_v8_block_state_bytes(&self) -> Result<Vec<u8>, ChainError> {
        encode_v8_block_state_for(&self.header_state, &self.valid_state)
    }

    /// Validates and applies one raw `fc::raw`-encoded `signed_block` through the full
    /// 5-layer Antelope consensus pipeline, returning all execution traces, action receipts,
    /// SHiP 19-table deltas, Savanna `finality_data`, and Merkle commitments.
    pub fn apply_block_detailed(
        &mut self,
        raw_signed_block: &[u8],
    ) -> Result<DetailedBlockOutcome, ChainError> {
        self.apply_block_with_sink_and_hints(raw_signed_block, None, None, None)
    }

    /// Validates and applies one raw `fc::raw`-encoded `signed_block` through the full
    /// 5-layer Antelope consensus pipeline, optionally reusing a cryptographically-bound
    /// [`VerifiedQcProof`] to avoid redundant BLS12-381 pairing verification when all 5 bound
    /// consensus inputs match (falling back fail-closed on any mismatch).
    pub fn apply_block_detailed_with_verified_qc(
        &mut self,
        raw_signed_block: &[u8],
        qc_proof: Option<&VerifiedQcProof>,
    ) -> Result<DetailedBlockOutcome, ChainError> {
        self.apply_block_with_sink_and_hints(raw_signed_block, None, qc_proof, None)
    }

    /// Validates and applies one raw `fc::raw`-encoded `signed_block` through the full
    /// 5-layer Antelope consensus pipeline, combining an optional cryptographically-bound
    /// [`VerifiedQcProof`] with an optional off-thread [`PreRecoveredBlock`] fast path.
    ///
    /// Both hints are strictly fail-closed: any mismatch, tampering, or missing transaction slot
    /// falls back cleanly to synchronous BLS12-381 / ECDSA verification with bit-exact parity.
    pub fn apply_block_detailed_with_hints(
        &mut self,
        raw_signed_block: &[u8],
        qc_proof: Option<&VerifiedQcProof>,
        pre_recovered: Option<&PreRecoveredBlock>,
    ) -> Result<DetailedBlockOutcome, ChainError> {
        self.apply_block_with_sink_and_hints(raw_signed_block, None, qc_proof, pre_recovered)
    }

    /// Validates and applies one raw `fc::raw`-encoded `signed_block` through the full
    /// 5-layer Antelope consensus pipeline, streaming committed state mutations to an optional
    /// [`DeltaSink`] and returning complete SHiP 19-table deltas and Savanna [`BlockFinalityData`].
    pub fn apply_block_with_sink(
        &mut self,
        raw_signed_block: &[u8],
        sink: Option<&mut dyn DeltaSink>,
    ) -> Result<DetailedBlockOutcome, ChainError> {
        self.apply_block_with_sink_and_hints(raw_signed_block, sink, None, None)
    }

    /// Validates and applies one raw `fc::raw`-encoded `signed_block` through the full
    /// 5-layer Antelope consensus pipeline, combining optional [`DeltaSink`] streaming with an
    /// optional cryptographically-bound [`VerifiedQcProof`] fast path (fail-closed on any
    /// mismatch; `verify_qc_basic` always executes synchronously).
    pub fn apply_block_with_sink_and_verified_qc(
        &mut self,
        raw_signed_block: &[u8],
        sink: Option<&mut dyn DeltaSink>,
        qc_proof: Option<&VerifiedQcProof>,
    ) -> Result<DetailedBlockOutcome, ChainError> {
        self.apply_block_with_sink_and_hints(raw_signed_block, sink, qc_proof, None)
    }

    /// Validates and applies one raw `fc::raw`-encoded `signed_block` carrying an optional
    /// post-quantum [`PqQc`] (`BlockExtension::PqQuorumCertificate`, ID 4) and optional
    /// cryptographically-bound [`VerifiedPqQcProof`] + [`PreRecoveredBlock`] hints.
    pub fn apply_block_detailed_with_pq_qc(
        &mut self,
        raw_signed_block: &[u8],
        pq_qc_proof: Option<&VerifiedPqQcProof>,
        pre_recovered: Option<&PreRecoveredBlock>,
    ) -> Result<DetailedBlockOutcome, ChainError> {
        let block = SignedBlock::from_fc_bytes(raw_signed_block).map_err(|e| {
            ChainError::ValidationFailed {
                block_num: self.header_state.block_num().saturating_add(1),
                reason: format!("failed decoding SignedBlock: {e}"),
            }
        })?;
        self.apply_parsed_block_inner(&block, None, None, pq_qc_proof, pre_recovered)
    }

    /// Validates and applies one already-decoded [`SignedBlock`] (paired with its canonical
    /// raw `fc::raw` bytes) through the full 5-layer Antelope consensus pipeline, avoiding
    /// redundant `SignedBlock::from_fc_bytes` decoding on the single writer thread.
    pub fn apply_signed_block_with_sink_and_hints(
        &mut self,
        block: &SignedBlock,
        raw_signed_block: &[u8],
        sink: Option<&mut dyn DeltaSink>,
        qc_proof: Option<&VerifiedQcProof>,
        pre_recovered: Option<&PreRecoveredBlock>,
    ) -> Result<DetailedBlockOutcome, ChainError> {
        let _ = raw_signed_block;
        self.apply_parsed_block_inner(block, sink, qc_proof, None, pre_recovered)
    }

    /// Validates and applies one raw `fc::raw`-encoded `signed_block` through the full
    /// 5-layer Antelope consensus pipeline, combining optional [`DeltaSink`] streaming,
    /// an optional cryptographically-bound [`VerifiedQcProof`], and an optional off-thread
    /// [`PreRecoveredBlock`] fast path (both fail-closed on any mismatch or missing entry).
    pub fn apply_block_with_sink_and_hints(
        &mut self,
        raw_signed_block: &[u8],
        sink: Option<&mut dyn DeltaSink>,
        qc_proof: Option<&VerifiedQcProof>,
        pre_recovered: Option<&PreRecoveredBlock>,
    ) -> Result<DetailedBlockOutcome, ChainError> {
        let block = SignedBlock::from_fc_bytes(raw_signed_block).map_err(|e| {
            ChainError::ValidationFailed {
                block_num: self.header_state.block_num().saturating_add(1),
                reason: format!("failed decoding SignedBlock: {e}"),
            }
        })?;
        self.apply_parsed_block_inner(&block, sink, qc_proof, None, pre_recovered)
    }

    fn apply_parsed_block_inner(
        &mut self,
        block: &SignedBlock,
        sink: Option<&mut dyn DeltaSink>,
        qc_proof: Option<&VerifiedQcProof>,
        pq_qc_proof: Option<&VerifiedPqQcProof>,
        pre_recovered: Option<&PreRecoveredBlock>,
    ) -> Result<DetailedBlockOutcome, ChainError> {
        let block_t0 = Instant::now();
        let wasm_before = self.wasm_cache.stats();

        // 1. Verify block signatures & `transaction_mroot` (`controller.cpp:4289`).
        //    Run these cheap, stateless header checks BEFORE aborting any open speculative
        //    pending block so invalid peer headers do not force unnecessary pending rebuilds.
        let block_num = block.block_num();
        self.action_admission_registry
            .verify_dispatch_allowed_for_spec_at(
                self.spec.extensions.profile.as_str(),
                block_num,
            )?;
        reject_wallet_block_signatures(block_num, block)?;
        validate_block_signatures_for_spec(block_num, block, &self.spec)?;
        let block_pre_matched = pre_recovered.is_some_and(|pb| pb.matches_block_receipts(block));
        let _tx_mroot = if block_pre_matched
            && let Some(computed) =
                pre_recovered.and_then(PreRecoveredBlock::precomputed_transaction_mroot)
        {
            let expected = block.signed_header.header.transaction_mroot;
            if computed != expected {
                return Err(ChainError::ValidationFailed {
                    block_num,
                    reason: format!(
                        "invalid transaction_mroot: header={expected} != computed={computed}"
                    ),
                });
            }
            computed
        } else {
            verify_block_transaction_mroot(block)?
        };

        let pending_slot = block.signed_header.header.timestamp;
        let pending_block_time_us = self
            .spec
            .timing
            .slot_to_timestamp_us(pending_slot)
            .map_err(|e| ChainError::ValidationFailed {
                block_num,
                reason: format!("slot_to_timestamp_us conversion failed: {e}"),
            })?;

        // Abort any open speculative pending block BEFORE reading `self.state` or opening the
        // canonical block session.
        self.abort_pending_speculative_block()?;

        // 2. Verify Savanna block header, producer ECDSA sigs, BLS12-381 QC, protocol feature
        //    activations (`controller.cpp:3692-3742, 4295-4304`, `block_header_state.cpp:514`),
        //    & policy transitions. Lazily load `ProtocolState` ONLY when `new_features` is non-empty!
        let timing = self.spec.timing;
        let features_ref = &self.features;
        let state_ref = &self.state;
        let effective_qc_proof =
            qc_proof.or_else(|| pre_recovered.and_then(PreRecoveredBlock::verified_qc));
        let effective_pq_qc_proof =
            pq_qc_proof.or_else(|| pre_recovered.and_then(PreRecoveredBlock::verified_pq_qc));
        let block_pq_qc: Option<PqQc> = block.block_extensions.iter().find_map(|ext| {
            if let Ok(BlockExtension::PqQuorumCertificate(boxed)) =
                BlockExtension::from_extension(ext)
            {
                Some(boxed.qc)
            } else {
                None
            }
        });
        let applied = if self.rule_flags().is_pq_savanna_finality_enabled()
            && let Some(ref pq_state) = self.pq_finality
        {
            self.header_state
                .apply_block_header_with_feature_validator_and_pq_qc(
                    &block.signed_header,
                    &block.block_extensions,
                    &self.spec.timing,
                    effective_qc_proof,
                    |pq_qc| {
                        let resolved = pq_state.policies_for_block(pq_qc.block_num)?;
                        let effective_pending = if pq_qc.pending_policy_sig.is_some() {
                            resolved.pending_policy.as_deref()
                        } else {
                            None
                        };
                        verify_pq_qc_with_proof(
                            pq_qc,
                            &resolved.active_policy,
                            effective_pending,
                            &resolved.finality_digest,
                            effective_pq_qc_proof,
                        )
                    },
                    |parent_slot, cur_activated, new_features| {
                        if new_features.is_empty() {
                            return Ok(());
                        }
                        let parent_time_us = timing
                            .slot_to_timestamp_us(parent_slot)
                            .map_err(|e| e.to_string())?;
                        let mut combined = cur_activated.clone();
                        if let Ok(Some(ps)) = state_ref.get_protocol_state() {
                            combined.extend(
                                ps.activated_protocol_features
                                    .iter()
                                    .map(|f| Checksum256::from_bytes(f.feature_digest)),
                            );
                        }
                        features_ref
                            .validate_header_activations(parent_time_us, &combined, new_features)
                            .map_err(|e| e.to_string())
                    },
                )?
        } else {
            self.header_state
                .apply_block_header_with_feature_validator_and_verified_qc(
                    &block.signed_header,
                    &block.block_extensions,
                    &self.spec.timing,
                    effective_qc_proof,
                    |parent_slot, cur_activated, new_features| {
                        if new_features.is_empty() {
                            return Ok(());
                        }
                        let parent_time_us = timing
                            .slot_to_timestamp_us(parent_slot)
                            .map_err(|e| e.to_string())?;
                        let mut combined = cur_activated.clone();
                        if let Ok(Some(ps)) = state_ref.get_protocol_state() {
                            combined.extend(
                                ps.activated_protocol_features
                                    .iter()
                                    .map(|f| Checksum256::from_bytes(f.feature_digest)),
                            );
                        }
                        features_ref
                            .validate_header_activations(parent_time_us, &combined, new_features)
                            .map_err(|e| e.to_string())
                    },
                )?
        };
        let prev_lib = self.header_state.last_final_block_num();
        let prev_block_id = self.header_state.block_id();
        let prev_header = self.header_state.header();
        let prev_timestamp = self.header_state.timestamp();

        // 3. Verify Savanna `finality_mroot_claim` (`block.header.action_mroot`) against our
        //    validation tree root at `applied.state.latest_qc_claim().block_num` (`controller.cpp:3924-3930`).
        let claim_bn = applied.state.latest_qc_claim().block_num;
        let claim_is_genesis = applied.state.core().is_genesis_block_num(claim_bn);
        let header_finality_mroot = verify_savanna_finality_mroot_claim(
            block,
            &self.valid_state,
            prev_lib,
            claim_is_genesis,
            claim_bn,
        )?;

        let header_exts = block
            .signed_header
            .header
            .validate_and_extract_header_extensions()
            .map_err(|e| ChainError::ValidationFailed {
                block_num,
                reason: format!("extract header extensions: {e}"),
            })?;
        let mut new_feature_activations = Vec::new();
        let mut header_finality_ext = None;
        for ext in header_exts {
            match ext {
                HeaderExtension::ProtocolFeatureActivation(pfa) => {
                    new_feature_activations.extend(pfa.protocol_features);
                }
                HeaderExtension::Finality(f_ext) => {
                    header_finality_ext = Some(f_ext);
                }
                _ => {}
            }
        }

        let mut updated_features =
            features_for_block(&self.features, &new_feature_activations, block_num)?;
        let next_features_ref = updated_features.as_ref().unwrap_or(&self.features);

        let active_producers = &applied
            .state
            .active_proposer_policy()
            .proposer_schedule
            .producers;
        let last_proposed_producers = &self
            .header_state
            .last_proposed_proposer_policy()
            .proposer_schedule
            .producers;
        let next_proposer_version = self
            .header_state
            .last_proposed_proposer_policy()
            .proposer_schedule
            .version
            .saturating_add(1);

        // 4. Open Level 1 RAII `BlockSession` (auto-rolls back on any error!).
        let header_qc_us = block_t0.elapsed().as_micros() as u64;
        let trx_t0 = Instant::now();
        let mut blk = self.state.open_block_session()?;
        apply_protocol_feature_activations_checked(
            &mut blk,
            &self.features,
            &new_feature_activations,
            block_num,
        )?;
        let rule_flags = RuleFlags::compute_for_block(&self.features, &new_feature_activations)
            .map_err(|e| ChainError::ValidationFailed {
                block_num,
                reason: e.to_string(),
            })?;

        let exec_env = BlockExecEnv::new(
            &self.spec,
            self.system_accounts,
            next_features_ref,
            rule_flags,
            &self.native_action_registry,
            &self.action_admission_registry,
            active_producers,
            last_proposed_producers,
            next_proposer_version,
            block_num,
            pending_slot,
            pending_block_time_us,
            self.contracts_console,
            self.validation_deadline_us,
            false,
        );

        let ValidatedBlockBody {
            block_action_receipt_digests:
                ActionReceiptDigests {
                    savanna: block_action_receipt_digests,
                    ..
                },
            total_actions_executed,
            block_proposals,
            onblock_trace,
            onblock_error,
            onblock_trace_extras,
            transaction_traces,
            ship_trace_extras,
            tx_access_records,
        } = execute_validated_block_body(
            &mut blk,
            &mut self.wasm_cache,
            &exec_env,
            &self.chain_id,
            block,
            prev_header,
            &prev_block_id,
            pre_recovered,
            block_pre_matched,
            self.capture_tx_access_log,
        )?;

        // 8b. Verify incoming Savanna header policy diffs match executed transaction proposals
        //     (`controller.cpp:3464-3480, 3942-3950`).
        if let Some(f_ext) = &header_finality_ext {
            let expected_proposer_diff = match block_proposals.proposed_schedule {
                Some(producers) if producers.as_slice() != last_proposed_producers.as_slice() => {
                    let new_pol = ProposerPolicy {
                        proposal_time: pending_slot,
                        proposer_schedule: ProducerAuthoritySchedule {
                            version: next_proposer_version,
                            producers,
                        },
                    };
                    Some(
                        self.header_state
                            .last_proposed_proposer_policy()
                            .create_diff(&new_pol)
                            .map_err(|e| ChainError::ValidationFailed {
                                block_num,
                                reason: format!("create expected proposer policy diff: {e}"),
                            })?,
                    )
                }
                _ => None,
            };
            if expected_proposer_diff != f_ext.new_proposer_policy_diff {
                return Err(ChainError::ValidationFailed {
                    block_num,
                    reason:
                        "block header new_proposer_policy_diff does not match executed transactions"
                            .into(),
                });
            }
            let expected_finalizer_diff = match block_proposals.proposed_finalizers {
                Some(mut new_pol) => {
                    new_pol.generation = self
                        .header_state
                        .finalizer_policy_generation()
                        .saturating_add(1);
                    Some(
                        self.header_state
                            .last_proposed_finalizer_policy()
                            .create_diff(&new_pol)
                            .map_err(|e| ChainError::ValidationFailed {
                                block_num,
                                reason: format!("create expected finalizer policy diff: {e}"),
                            })?,
                    )
                }
                None => None,
            };
            if expected_finalizer_diff != f_ext.new_finalizer_policy_diff {
                return Err(ChainError::ValidationFailed {
                    block_num,
                    reason: "block header new_finalizer_policy_diff does not match executed transactions".into(),
                });
            }
        }

        // 9. Compute per-block Savanna `action_mroot` & advance `SavannaValidState` (`block_state.cpp:292-326`).
        let action_mroot = compute_block_action_mroot(&block_action_receipt_digests, true);
        let leaf = FinalityLeafNode {
            major_version: LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
            minor_version: LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
            block_num,
            timestamp: pending_slot,
            parent_timestamp: prev_timestamp,
            finality_digest: applied.strong_digest,
            action_mroot,
        };
        let pre_validation_tree = self.valid_state.validation_tree.clone();
        let next_valid = self
            .valid_state
            .advance(prev_lib, applied.new_lib, &leaf)
            .map_err(|e| ChainError::ValidationFailed {
                block_num,
                reason: format!("failed advancing Savanna validation tree: {e}"),
            })?;
        let validation_mroot = next_valid.validation_tree.root();

        // 10. Record TaPoS `block_summary_object` (`controller.cpp:3491`), stage per-block
        //     `BlockState` + `FinalizedCheckpoint` so finalized commits flush atomically for
        //     instant crash-safe restarts, build exact Spring 19-table SHiP deltas from
        //     chronologically ordered block diffs (`undo_index.hpp:768, 852`), and commit block.
        let trx_exec_us = trx_t0.elapsed().as_micros() as u64;
        let commit_t0 = Instant::now();
        blk.record_block_summary(block_num, *applied.block_id.as_bytes())?;
        let bs_bytes = encode_v8_block_state_for(&applied.state, &next_valid)?;
        blk.put_block_state_raw_staged(bs_bytes)?;
        blk.put_checkpoint_v2_staged(FinalizedCheckpointV2 {
            block_num,
            block_id: *applied.block_id.as_bytes(),
            block_time_us: pending_block_time_us,
        })?;
        let ship_deltas = if self.emit_ship_deltas {
            verify_controller_ship_registry(
                &self.spec,
                &self.ship_table_registry,
                self.ship_table_registry_configured,
                blk.slot_map(),
                block_num,
            )?;
            let diffs = blk.uncommitted_table_diffs_ordered()?;
            let module_diffs = blk.uncommitted_module_slot_diffs_ordered()?;
            self.ship_table_registry.build_block_deltas(
                block_num,
                applied.block_id,
                &diffs,
                &module_diffs,
            )?
        } else {
            ShipBlockDeltas {
                block_num,
                block_id: applied.block_id,
                tables: Vec::new(),
            }
        };
        let lib_advances = applied.new_lib > blk.committed_lib_block_num();
        let emit_ws = sink.is_some()
            || self.emit_ship_deltas
            || self.commitment_hook.is_some()
            || self.deep_event_sink.is_some();
        let write_set = blk.commit_block_with_options(
            block_num,
            applied.block_id,
            sink,
            emit_ws,
            lib_advances,
        )?;
        let state_commit_us = commit_t0.elapsed().as_micros() as u64;

        // 11. Build exact Savanna `BlockFinalityData` (`block_state.cpp:354-390`).
        let reversible_blocks_mroot = applied.state.core().get_reversible_blocks_mroot()?;
        let base_digest = applied.state.compute_base_digest()?;
        let pending_finalizer_policy = applied
            .state
            .pending_finalizer_policy()
            .and_then(|(promoted_bn, pol)| (promoted_bn == block_num).then(|| pol.clone()));
        let finality_data = BlockFinalityData {
            major_version: LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
            minor_version: LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
            active_finalizer_policy_generation: applied.state.active_finalizer_policy().generation,
            action_mroot,
            strong_digest: applied.strong_digest,
            weak_digest: applied.weak_digest,
            finality_mroot_claim: header_finality_mroot,
            reversible_blocks_mroot,
            latest_qc_claim_block_num: claim_bn,
            latest_qc_claim_finality_digest: applied.state.core().latest_qc_claim_finality_digest(),
            latest_qc_claim_timestamp: applied.state.core().latest_qc_claim_timestamp(),
            base_digest,
            pending_finalizer_policy,
            last_pending_finalizer_policy_generation: applied
                .state
                .last_pending_finalizer_policy()
                .generation,
        };

        // 12. Persist irreversible blocks into finalized backend up to `applied.new_lib`.
        //     When `lib_sync_interval > 1`, defer `commit_irreversible` while
        //     `pending_finalized < lib_sync_interval && reversible_block_count() < 64` so
        //     multiple finalized blocks coalesce into one deduplicated batched backend txn.
        //     When `lib_sync_interval <= 1` (tests/replays), commit on every block unchanged.
        //     If `commit_irreversible` fails (e.g., disk full), pop the just-committed reversible
        //     block so `self.state` never desynchronizes from `self.header_state`.
        let lib_t0 = Instant::now();
        let lib_sync_interval = self.state.lib_sync_interval();
        let pending_finalized = applied
            .new_lib
            .saturating_sub(self.state.committed_lib_block_num());
        let cap_blocks = self.state.reversible_limits().max_in_memory_blocks as usize;
        let at_or_above_cap = cap_blocks > 0 && self.state.reversible_block_count() >= cap_blocks;
        let should_commit_lib = !self.defer_lib_commit
            && pending_finalized > 0
            && (lib_sync_interval <= 1
                || pending_finalized >= lib_sync_interval
                || self.state.reversible_block_count() >= 64
                || at_or_above_cap);
        if should_commit_lib && let Err(e) = self.state.commit_irreversible(applied.new_lib) {
            let _ = self.state.pop_reversible_block();
            return Err(e.into());
        }
        let lib_flush_us = lib_t0.elapsed().as_micros() as u64;
        let wasm_after = self.wasm_cache.stats();
        let profile = BlockExecutionProfile {
            total_us: block_t0.elapsed().as_micros() as u64,
            header_qc_us,
            trx_exec_us,
            wasm_exec_us: wasm_after
                .exec_us_total
                .saturating_sub(wasm_before.exec_us_total),
            wasm_compile_us: wasm_after
                .compile_us_total
                .saturating_sub(wasm_before.compile_us_total),
            state_commit_us,
            lib_flush_us,
            wasm_cache_hits: wasm_after.hits.saturating_sub(wasm_before.hits) as u32,
            wasm_cache_misses: wasm_after.misses.saturating_sub(wasm_before.misses) as u32,
        };

        // 13. Atomically advance controller head state and maintain reversible undo history.
        let transactions_applied = block.transactions.len() as u32;
        let reversible_depth = self.state.reversible_block_count() as u32;
        let prev_features = updated_features
            .take()
            .map(|nf| std::mem::replace(&mut self.features, nf));
        let prev_pq_finality = if let Some(ref mut pq_state) = self.pq_finality {
            let snapshot = pq_state.clone();
            pq_state.apply_block_with_proof(
                applied.block_id,
                pending_slot,
                applied.strong_digest,
                block_pq_qc.as_ref(),
                effective_pq_qc_proof,
                None,
            )?;
            Some(snapshot)
        } else {
            None
        };
        let undo_entry = ReversibleBlockUndo {
            block_num,
            block_id: applied.block_id,
            prev_header_state: std::mem::replace(&mut self.header_state, applied.state),
            prev_valid_state: std::mem::replace(&mut self.valid_state, next_valid),
            prev_features,
            prev_pq_finality,
        };
        self.reversible_history.push(undo_entry);
        let new_lib = applied.new_lib;
        let lib_block_id = if new_lib > prev_lib && self.deep_event_sink.is_some() {
            Some(self.resolve_block_id_for_lib(new_lib)?)
        } else {
            None
        };
        self.reversible_history.retain(|u| u.block_num > new_lib);
        let included_ids: Vec<Checksum256> = transaction_traces.iter().map(|t| t.id).collect();
        self.subjective_billing
            .on_block_committed(&included_ids, block_num, pending_block_time_us);

        if self.commitment_hook.is_some() || self.deep_event_sink.is_some() {
            let producer = self.header_state.header().producer.as_u64();
            self.dispatch_committed_block_hooks(
                block_num,
                applied.block_id,
                prev_block_id,
                pending_block_time_us,
                producer,
                prev_lib,
                new_lib,
                lib_block_id,
                &write_set,
                onblock_trace.as_ref(),
                &transaction_traces,
            )?;
        }

        let outcome = BlockApplyOutcome {
            block_num,
            block_id: applied.block_id,
            slot: pending_slot,
            action_mroot,
            finality_mroot_claim: Some(header_finality_mroot),
            last_irreversible_block_num: applied.new_lib,
            transactions_applied,
            actions_executed: total_actions_executed,
            reversible_depth,
        };

        Ok(DetailedBlockOutcome {
            outcome,
            strong_digest: applied.strong_digest,
            qc_verified: applied.qc_verified,
            onblock_trace,
            onblock_error,
            onblock_trace_extras,
            transaction_traces,
            ship_trace_extras,
            action_receipt_digests: block_action_receipt_digests,
            finality_leaf: leaf,
            pre_validation_tree,
            validation_mroot,
            finality_data,
            ship_deltas,
            write_set,
            profile,
            rule_flags,
            tx_access_records,
        })
    }

    /// Validates incoming header protocol feature activations at `parent_slot` strictly against
    /// the branch parent's `cur_activated` set and this controller's configured [`FeatureSet`]
    /// recognition/timing/dependency rules (`controller.cpp:3692-3742, 4295-4304`,
    /// `block_header_state.cpp:514`). Never pollutes off-head fork checks with canonical head
    /// reversible state.
    pub fn validate_header_activations_at(
        &self,
        parent_slot: BlockSlot,
        cur_activated: &BTreeSet<Checksum256>,
        new_features: &[Checksum256],
    ) -> Result<(), String> {
        let parent_time_us = self
            .spec
            .timing
            .slot_to_timestamp_us(parent_slot)
            .map_err(|e| e.to_string())?;
        self.features
            .validate_header_activations_strict_set(parent_time_us, cur_activated, new_features)
            .map_err(|e| e.to_string())
    }

    /// Returns `true` iff `digest` is activated in this controller's canonical head [`RuleFlags`]
    /// according to its startup [`ProtocolFeatureRegistry`] (single digest lookup, zero state scan).
    #[must_use]
    pub fn is_feature_digest_activated(&self, digest: &Checksum256) -> bool {
        self.features
            .rule_flags()
            .is_digest_active(digest, self.features.registry())
    }

    /// Validates protocol feature digests scheduled via `/v1/producer/schedule_protocol_feature_activations`
    /// against Spring `producer_plugin.cpp:1875-1890` and `controller.cpp:5382-5386`:
    /// rejects duplicate digests, validates against the current parent head timestamp & active set,
    /// and rejects features whose `preactivation_required` flag is `true`.
    pub fn validate_protocol_features_to_schedule(
        &self,
        digests: &[Checksum256],
    ) -> Result<(), ChainError> {
        let head_bn = self.header_state.block_num();
        let mut seen = BTreeSet::new();
        for &d in digests {
            if !seen.insert(d) {
                return Err(ChainError::ValidationFailed {
                    block_num: head_bn,
                    reason: format!("duplicate protocol feature digest '{d}'"),
                });
            }
        }
        let parent_time_us = self
            .spec
            .timing
            .slot_to_timestamp_us(self.header_state.timestamp())
            .map_err(|e| ChainError::ValidationFailed {
                block_num: head_bn,
                reason: format!("parent slot_to_timestamp_us failed: {e}"),
            })?;
        let mut combined_activated = self.header_state.activated_protocol_features().clone();
        if let Some(ps) = self.state.get_protocol_state()? {
            for f in &ps.activated_protocol_features {
                combined_activated.insert(Checksum256::from_bytes(f.feature_digest));
            }
        }
        self.features
            .validate_header_activations(parent_time_us, &combined_activated, digests)
            .map_err(|e| ChainError::ValidationFailed {
                block_num: head_bn,
                reason: e.to_string(),
            })?;
        for &d in digests {
            if self.features.requires_preactivation(&d) {
                return Err(ChainError::ValidationFailed {
                    block_num: head_bn,
                    reason: format!("protocol feature requires preactivation: {d}"),
                });
            }
        }
        Ok(())
    }

    /// Produces, signs, and commits one Proper Savanna Block at `req.slot` extending the current
    /// controller head, mirroring Spring (`e6a99f68b`) `controller.cpp:673-825, 3217-3496` and
    /// `block_state.cpp:71-129`.
    ///
    /// Guarantees:
    /// - Enforces scheduled producer authority and verifies `signer.can_satisfy` before mutating state.
    /// - Automatically activates all `protocol_state_object.preactivated_protocol_features` plus
    ///   validated `req.additional_protocol_feature_activations`.
    /// - Packs candidate mempool transactions inside isolated Level-2 RAII undo sessions so any
    ///   failing/expired/over-budget transaction rolls back cleanly without aborting block production.
    /// - Embeds `set_proposed_producers*` / `set_finalizers` policy diffs and verified best ancestor
    ///   `QuorumCertificateExtension` (only when `is_qc_claim_needed` holds).
    /// - Every produced `SignedBlock` passes [`Self::apply_block_detailed`] bit-for-bit on peers.
    pub fn produce_block(
        &mut self,
        req: ProduceBlockRequest,
        signer: &dyn BlockSigner,
        sink: Option<&mut dyn DeltaSink>,
    ) -> Result<ProducedBlockOutcome, ChainError> {
        self.produce_block_with_pre_recovered(req, &[], signer, sink)
    }

    /// Produces, signs, and commits one Proper Savanna Block at `req.slot` extending the current
    /// controller head, optionally reusing off-thread [`PreRecoveredTx`] hints for candidate
    /// transactions whose `(chain_id, spec, packed_trx_sha256)` match 100% identically.
    ///
    /// Keeps [`ProduceBlockRequest`] unchanged for 100% downstream API compatibility and falls
    /// back fail-closed to synchronous unpacking and key resolution on any missing or mismatched
    /// candidate hint.
    pub fn produce_block_with_pre_recovered(
        &mut self,
        req: ProduceBlockRequest,
        pre_recovered_txs: &[PreRecoveredTx],
        signer: &dyn BlockSigner,
        sink: Option<&mut dyn DeltaSink>,
    ) -> Result<ProducedBlockOutcome, ChainError> {
        self.produce_block_with_pre_recovered_and_lanes(req, pre_recovered_txs, &[], signer, sink)
    }

    /// Produces, signs, and commits one Proper Savanna Block at `req.slot` extending the current
    /// controller head, supplying both optional off-thread [`PreRecoveredTx`] hints and per-tx
    /// [`SubjectiveBillingLane`] origin lanes aligned 1:1 with `req.candidate_transactions`
    /// (entries beyond `candidate_lanes.len()` default to [`SubjectiveBillingLane::Api`]).
    pub fn produce_block_with_pre_recovered_and_lanes(
        &mut self,
        req: ProduceBlockRequest,
        pre_recovered_txs: &[PreRecoveredTx],
        candidate_lanes: &[SubjectiveBillingLane],
        signer: &dyn BlockSigner,
        sink: Option<&mut dyn DeltaSink>,
    ) -> Result<ProducedBlockOutcome, ChainError> {
        self.produce_block_with_pq_qc_and_lanes(
            req,
            None,
            None,
            pre_recovered_txs,
            candidate_lanes,
            signer,
            sink,
        )
    }

    /// Produces, signs, and commits one Proper Savanna Block at `req.slot` extending the current
    /// controller head, optionally attaching a post-quantum [`PqQc`]
    /// (`BlockExtension::PqQuorumCertificate`, ID 4) when `PQ_SAVANNA_FINALITY` is active and a
    /// PQ finalizer policy is installed.
    pub fn produce_block_with_pq_qc(
        &mut self,
        req: ProduceBlockRequest,
        pq_qc: Option<PqQc>,
        pq_qc_proof: Option<&VerifiedPqQcProof>,
        pre_recovered_txs: &[PreRecoveredTx],
        signer: &dyn BlockSigner,
        sink: Option<&mut dyn DeltaSink>,
    ) -> Result<ProducedBlockOutcome, ChainError> {
        self.produce_block_with_pq_qc_and_lanes(
            req,
            pq_qc,
            pq_qc_proof,
            pre_recovered_txs,
            &[],
            signer,
            sink,
        )
    }

    /// Full block production entry point with optional post-quantum [`PqQc`], pre-recovered hints,
    /// and per-candidate [`SubjectiveBillingLane`] origin lanes.
    #[allow(clippy::too_many_arguments)]
    pub fn produce_block_with_pq_qc_and_lanes(
        &mut self,
        req: ProduceBlockRequest,
        pq_qc: Option<PqQc>,
        pq_qc_proof: Option<&VerifiedPqQcProof>,
        pre_recovered_txs: &[PreRecoveredTx],
        candidate_lanes: &[SubjectiveBillingLane],
        signer: &dyn BlockSigner,
        sink: Option<&mut dyn DeltaSink>,
    ) -> Result<ProducedBlockOutcome, ChainError> {
        self.produce_block_inner(
            req,
            pq_qc,
            pq_qc_proof,
            pre_recovered_txs,
            candidate_lanes,
            None,
            signer,
            sink,
        )
    }

    /// [`Self::produce_block_with_pre_recovered_and_lanes`] with a producer priority lane: the
    /// first `priority_lane.len` candidates run first, within the lane's CPU and NET shares and
    /// under its per-transaction CPU cap. A lane candidate the lane cannot take, or whose lane
    /// attempt is stopped or fails, is undone and goes back among the FIFO candidates at its
    /// arrival rank, with every later lane candidate of its accounts; the FIFO part of the block
    /// runs it there and alone decides whether it fails. A failed or capped attempt is charged
    /// to its accounts' subjective CPU and reported in
    /// [`PriorityLaneOutcome::stopped_trx_ids`]. Local production policy only: the produced
    /// block validates like any other.
    ///
    /// `priority_lane.arrival` must hold one rank per candidate, and `priority_lane.len` must
    /// not exceed the candidate count.
    pub fn produce_block_with_priority_lane(
        &mut self,
        req: ProduceBlockRequest,
        pre_recovered_txs: &[PreRecoveredTx],
        candidate_lanes: &[SubjectiveBillingLane],
        priority_lane: &PriorityLane,
        signer: &dyn BlockSigner,
        sink: Option<&mut dyn DeltaSink>,
    ) -> Result<ProducedBlockOutcome, ChainError> {
        let candidates = req.candidate_transactions.len();
        if priority_lane.arrival.len() != candidates || priority_lane.len > candidates {
            return Err(ChainError::LocalFault {
                block_num: self.header_state.block_num().saturating_add(1),
                component: "priority_lane".to_owned(),
                reason: format!(
                    "lane of {} with {} arrival ranks for {candidates} candidates",
                    priority_lane.len,
                    priority_lane.arrival.len()
                ),
            });
        }
        self.produce_block_inner(
            req,
            None,
            None,
            pre_recovered_txs,
            candidate_lanes,
            Some(priority_lane),
            signer,
            sink,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn produce_block_inner(
        &mut self,
        req: ProduceBlockRequest,
        pq_qc: Option<PqQc>,
        pq_qc_proof: Option<&VerifiedPqQcProof>,
        pre_recovered_txs: &[PreRecoveredTx],
        candidate_lanes: &[SubjectiveBillingLane],
        priority_lane: Option<&PriorityLane>,
        signer: &dyn BlockSigner,
        sink: Option<&mut dyn DeltaSink>,
    ) -> Result<ProducedBlockOutcome, ChainError> {
        self.abort_pending_speculative_block()?;
        let block_t0 = Instant::now();
        let wasm_before = self.wasm_cache.stats();
        let block_num = self
            .header_state
            .block_num()
            .checked_add(1)
            .ok_or_else(|| ChainError::ValidationFailed {
                block_num: u32::MAX,
                reason: "block_num overflow during block production".into(),
            })?;
        self.action_admission_registry
            .verify_dispatch_allowed_for_spec_at(
                self.spec.extensions.profile.as_str(),
                block_num,
            )?;
        let pending_slot = req.slot;
        let pending_block_time_us = self
            .spec
            .timing
            .slot_to_timestamp_us(pending_slot)
            .map_err(|e| ChainError::ValidationFailed {
                block_num,
                reason: format!("slot_to_timestamp_us conversion failed: {e}"),
            })?;

        // 1. Verify scheduled producer & local signing authority BEFORE mutating any state.
        let scheduled = self
            .header_state
            .producer_for_block_at(pending_slot, &self.spec.timing)?
            .clone();
        if let Some(expected) = req.expected_producer
            && scheduled.producer_name != expected
        {
            return Err(antelope_finality::FinalityError::WrongProducer {
                expected: scheduled.producer_name,
                actual: expected,
            }
            .into());
        }
        if !signer.can_satisfy(&scheduled.authority) {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: format!(
                    "block signer cannot satisfy scheduled producer '{}' signing authority at slot {}",
                    scheduled.producer_name,
                    pending_slot.as_u32()
                ),
            });
        }

        // 2. Select & validate QC claim (`controller.cpp:673-699`) and compute `finality_mroot_claim`.
        let (qc_claim, attached_qc, attached_pq_qc) = match (req.qc, pq_qc) {
            (Some(_), Some(_)) => {
                return Err(ChainError::ValidationFailed {
                    block_num,
                    reason: "cannot attach both classical Qc and PqQc in the same block".into(),
                });
            }
            (None, Some(pqc)) => {
                if !self.rule_flags().is_pq_savanna_finality_enabled() {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: "PqQc attachment requires PQ_SAVANNA_FINALITY activation".into(),
                    });
                }
                let Some(ref pq_state) = self.pq_finality else {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: "PqQc attachment requires an installed PQ finalizer policy".into(),
                    });
                };
                let claim = QcClaim::from(pqc.to_qc_claim());
                if self.header_state.is_qc_claim_needed(claim) {
                    let resolved = pq_state.policies_for_block(pqc.block_num)?;
                    let effective_pending = if pqc.pending_policy_sig.is_some() {
                        resolved.pending_policy.as_deref()
                    } else {
                        None
                    };
                    verify_pq_qc_with_proof(
                        &pqc,
                        &resolved.active_policy,
                        effective_pending,
                        &resolved.finality_digest,
                        pq_qc_proof,
                    )?;
                    (claim, None, Some(pqc))
                } else {
                    (self.header_state.latest_qc_claim(), None, None)
                }
            }
            (Some(qc), None) => {
                let claim = QcClaim::from(qc.to_qc_claim());
                if self.header_state.is_qc_claim_needed(claim) {
                    let policies = self.header_state.get_finalizer_policies(qc.block_num)?;
                    verify_qc_with_proof(&qc, &policies, req.qc_proof.as_ref())?;
                    (claim, Some(qc), None)
                } else {
                    (self.header_state.latest_qc_claim(), None, None)
                }
            }
            (None, None) => (self.header_state.latest_qc_claim(), None, None),
        };
        let header_finality_mroot = self
            .header_state
            .finality_mroot_claim_for(&self.valid_state, qc_claim)?;

        // 3. Collect mandatory preactivated protocol features + requested activations & validate.
        let ps_opt = self.state.get_protocol_state()?;
        let mut new_feature_activations: Vec<Checksum256> = Vec::new();
        let mut seen_new_feats: BTreeSet<Checksum256> = BTreeSet::new();
        if let Some(ps) = &ps_opt {
            for raw in &ps.preactivated_protocol_features {
                let d = Checksum256::from_bytes(*raw);
                if seen_new_feats.insert(d) {
                    new_feature_activations.push(d);
                }
            }
        }
        for d in req.additional_protocol_feature_activations {
            if seen_new_feats.insert(d) {
                new_feature_activations.push(d);
            }
        }
        if !new_feature_activations.is_empty() {
            let mut combined_activated = self.header_state.activated_protocol_features().clone();
            if let Some(ps) = &ps_opt {
                for f in &ps.activated_protocol_features {
                    combined_activated.insert(Checksum256::from_bytes(f.feature_digest));
                }
            }
            let parent_block_time_us = self
                .spec
                .timing
                .slot_to_timestamp_us(self.header_state.timestamp())
                .map_err(|e| ChainError::ValidationFailed {
                    block_num,
                    reason: format!("parent slot_to_timestamp_us conversion failed: {e}"),
                })?;
            self.features
                .validate_header_activations(
                    parent_block_time_us,
                    &combined_activated,
                    &new_feature_activations,
                )
                .map_err(|e| ChainError::ValidationFailed {
                    block_num,
                    reason: e.to_string(),
                })?;
        }

        let mut updated_features: Option<FeatureSet> = if new_feature_activations.is_empty() {
            None
        } else {
            let mut f = self.features.clone();
            for &digest in &new_feature_activations {
                f.activate_digest_at(digest, block_num).map_err(|e| {
                    ChainError::ValidationFailed {
                        block_num,
                        reason: e.to_string(),
                    }
                })?;
            }
            Some(f)
        };
        let next_features_ref = updated_features.as_ref().unwrap_or(&self.features);

        let active_producers = &self
            .header_state
            .active_proposer_policy_for_block_at(pending_slot, &self.spec.timing)?
            .proposer_schedule
            .producers;
        let last_proposed_producers = &self
            .header_state
            .last_proposed_proposer_policy()
            .proposer_schedule
            .producers;
        let next_proposer_version = self
            .header_state
            .last_proposed_proposer_policy()
            .proposer_schedule
            .version
            .saturating_add(1);

        let prev_lib = self.header_state.last_final_block_num();
        let prev_block_id = self.header_state.block_id();
        let prev_header = self.header_state.header();
        let prev_timestamp = self.header_state.timestamp();

        // 4. Open Level-1 RAII `BlockSession` and activate protocol features.
        let mut blk = self.state.open_block_session()?;
        apply_protocol_feature_activations_checked(
            &mut blk,
            &self.features,
            &new_feature_activations,
            block_num,
        )?;
        let rule_flags = RuleFlags::compute_for_block(&self.features, &new_feature_activations)
            .map_err(|e| ChainError::ValidationFailed {
                block_num,
                reason: e.to_string(),
            })?;

        let tx_deadline_us = req
            .max_transaction_time_us
            .unwrap_or(self.max_speculative_transaction_time_us)
            .min(self.validation_deadline_us);

        // Spring block production runs under `block_status::incomplete` (`is_speculative_block == true`,
        // `controller.cpp:5150`, PRR-040) so producer-side `mod_exp` caps, local filter lists, and
        // resource greylist apply (implicit `eosio::onblock` explicitly bypasses local policies).
        let exec_env = BlockExecEnv::new(
            &self.spec,
            self.system_accounts,
            next_features_ref,
            rule_flags,
            &self.native_action_registry,
            &self.action_admission_registry,
            active_producers,
            last_proposed_producers,
            next_proposer_version,
            block_num,
            pending_slot,
            pending_block_time_us,
            self.contracts_console,
            tx_deadline_us,
            true,
        )
        .with_local_policy(Some(&self.filter_lists), Some(&self.resource_greylist));

        let mut block_action_receipt_digests: Vec<Checksum256> = Vec::new();
        let mut total_actions_executed = 0u32;
        let mut block_proposals = TxPolicyProposals::default();

        // 5. Execute implicit `eosio::onblock` (`controller.cpp:3365-3402`, PRR-003, PRR-087).
        //    CRITICAL: Spring pushes `onblock` with `fc::time_point::maximum()` (`TxDeadline::unbounded()`)
        //    so a slow cold compile or tight `req.production_deadline` can NEVER produce a signed
        //    block missing `onblock` state transitions. Only deterministic contract rejections undo
        //    and continue; non-deterministic/runtime/state errors abort block production cleanly.
        let sys_accounts = self.system_accounts;
        let onblock_trx = build_onblock_transaction_for(
            sys_accounts.system_account,
            prev_header,
            rule_flags.no_duplicate_deferred_id_enabled(),
            pending_block_time_us,
            &prev_block_id,
        )?;
        let onblock_t0 = Instant::now();
        let (onblock_trace, onblock_error, onblock_trace_extras) = {
            let mut tx_session = blk.begin_transaction()?;
            match execute_transaction_body(
                &mut tx_session,
                &mut self.wasm_cache,
                &exec_env,
                &onblock_trx,
                &[],
                None,
                true,  // implicit
                false, // scheduled
                false, // read_only
                0,
                &mut TxDeadline::unbounded(),
                TxCpuBillingMode::ImplicitOnblock,
                None,
            ) {
                Ok((trace, digests, proposals, tx_pending_limits, _)) => {
                    tx_session.squash()?;
                    exec_env.merge_pending_limits(tx_pending_limits);
                    block_proposals.merge_from(proposals);
                    total_actions_executed =
                        total_actions_executed.saturating_add(trace.action_traces.len() as u32);
                    block_action_receipt_digests.extend(digests.savanna);
                    let extras = ship_extras_for_success(&trace, onblock_t0.elapsed(), None, None);
                    (Some(trace), None, Some(extras))
                }
                Err(TxExecError::Permanent(ChainError::ValidationFailed { reason, .. })) => {
                    // Deterministic contract rejection ("onblock is REJECTING", `controller.cpp:3380`).
                    tx_session.undo()?;
                    exec_env.invalidate_all_caches();
                    (None, Some(reason), None)
                }
                Err(TxExecError::Permanent(ChainError::ActionAdmissionRefused {
                    code,
                    reason,
                    ..
                })) => {
                    // Refused `onblock` behaves identically to a failed `onblock` today: rolls
                    // back cleanly without stopping block production.
                    tx_session.undo()?;
                    exec_env.invalidate_all_caches();
                    (
                        None,
                        Some(format!("action admission refused (code {code}): {reason}")),
                        None,
                    )
                }
                Err(TxExecError::Permanent(
                    err @ ChainError::ActionReceiptExtensionTooLarge { .. },
                )) => {
                    // Oversized receipt extension in `onblock` is a deterministic transaction
                    // failure: rolls back cleanly without stopping block production.
                    tx_session.undo()?;
                    exec_env.invalidate_all_caches();
                    (None, Some(err.to_string()), None)
                }
                Err(non_det_err) => {
                    tx_session.undo()?;
                    exec_env.invalidate_all_caches();
                    return Err(non_det_err.into_chain_error());
                }
            }
        };

        // 6. Prune expired dedup entries & sync `<prefix>prods` authority (`controller.cpp:3404-3405`).
        blk.clear_expired_transactions(pending_block_time_us)?;
        update_producers_authority_for(&mut blk, sys_accounts.prods_account, active_producers)?;
        exec_env.invalidate_permission_caches();

        // 7. Execute candidate mempool transactions inside Level-2 RAII undo sessions.
        let cfg = load_chain_config(&blk)?;
        let block_cpu_budget_us = req
            .max_block_cpu_budget_us
            .unwrap_or(u64::from(cfg.max_block_cpu_usage))
            .min(u64::from(cfg.max_block_cpu_usage));
        // Account for implicit `eosio::onblock`'s billed CPU in remaining block budget (PRR-003).
        let mut used_cpu_us: u64 = onblock_trace
            .as_ref()
            .and_then(|t| t.receipt)
            .map_or(0, |r| u64::from(r.cpu_usage_us));

        let mut transaction_receipts: Vec<TransactionReceipt> =
            Vec::with_capacity(req.candidate_transactions.len());
        let mut transaction_traces: Vec<TransactionTrace> =
            Vec::with_capacity(req.candidate_transactions.len());
        let mut ship_trace_extras: Vec<ShipTraceExtras> =
            Vec::with_capacity(req.candidate_transactions.len());
        let mut included_trx_ids: Vec<Checksum256> =
            Vec::with_capacity(req.candidate_transactions.len());
        let mut block_included_pending_us: BTreeMap<Name, u64> = BTreeMap::new();
        let mut rejected_transactions: Vec<RejectedMempoolTransaction> = Vec::new();
        let remaining_wall_us = req.production_deadline.map(|cutoff| {
            u64::try_from(cutoff.saturating_duration_since(Instant::now()).as_micros())
                .unwrap_or(u64::MAX)
        });
        let mut lane_meter = priority_lane.map(|lane| {
            PriorityLaneMeter::new(
                lane,
                block_cpu_budget_us,
                cfg.max_block_net_usage,
                remaining_wall_us,
            )
        });
        let mut order = CandidateOrder::new(
            req.candidate_transactions.len(),
            priority_lane.map_or(0, |lane| lane.len),
            priority_lane.map_or(&[], |lane| lane.arrival.as_slice()),
        );
        // Undone lane attempts that were their transactions' own doing. Charged once the block
        // has run every candidate, so a charge never shrinks the CPU the same transaction gets
        // when FIFO runs it again in this block.
        let mut lane_attempt_charges: Vec<LaneAttemptCharge> = Vec::new();
        // Set once the block is exhausted (Spring `block_is_exhausted`): the reason every
        // candidate left is kept for the next block with, none of them started.
        let block_exhausted_thresholds = self.block_exhausted_thresholds;
        let mut block_exhausted: Option<String> = None;
        // A lane candidate sent back to FIFO is tried again later in this block.
        let mut candidates: Vec<Option<PackedTransaction>> =
            req.candidate_transactions.into_iter().map(Some).collect();

        let spec_mask = spec_key_types_mask(&self.spec);
        let pre_by_digest: HashMap<Checksum256, usize> = if pre_recovered_txs.is_empty() {
            HashMap::new()
        } else {
            let mut map = HashMap::with_capacity(pre_recovered_txs.len());
            for (idx, pre) in pre_recovered_txs.iter().enumerate() {
                if pre.chain_id() == self.chain_id {
                    map.entry(pre.packed_trx_sha256()).or_insert(idx);
                }
            }
            map
        };

        while let Some((tx_idx, in_lane)) = order.next_candidate() {
            let Some(packed) = candidates.get_mut(tx_idx).and_then(Option::take) else {
                continue;
            };
            let pre_digest = if pre_recovered_txs.is_empty() {
                None
            } else {
                packed_transaction_sha256(&packed).ok()
            };
            let matched_pre = pre_digest.and_then(|digest| {
                pre_recovered_txs
                    .get(tx_idx)
                    .filter(|pre| pre.matches_prehashed(&self.chain_id, spec_mask, &digest))
                    .or_else(|| {
                        pre_by_digest
                            .get(&digest)
                            .and_then(|&idx| pre_recovered_txs.get(idx))
                            .filter(|pre| pre.matches_prehashed(&self.chain_id, spec_mask, &digest))
                    })
            });

            let sync_unpacked = if matched_pre.is_none() {
                let trx = match packed.unpack_transaction() {
                    Ok(t) => t,
                    Err(e) => {
                        rejected_transactions.push(RejectedMempoolTransaction {
                            trx_id: Checksum256::ZERO,
                            reason: format!("failed unpacking packed_transaction: {e}"),
                            permanent: true,
                        });
                        continue;
                    }
                };
                let trx_id = match trx.id() {
                    Ok(id) => id,
                    Err(e) => {
                        rejected_transactions.push(RejectedMempoolTransaction {
                            trx_id: Checksum256::ZERO,
                            reason: format!("failed computing transaction id: {e}"),
                            permanent: true,
                        });
                        continue;
                    }
                };
                Some((trx, trx_id))
            } else {
                None
            };
            let (trx, trx_id) = match (matched_pre, &sync_unpacked) {
                (Some(pre), _) => (pre.transaction(), pre.tx_id()),
                (None, Some((trx, trx_id))) => (trx, *trx_id),
                (None, None) => {
                    unreachable!("sync_unpacked populated whenever matched_pre is None")
                }
            };

            if let Some(reason) = &block_exhausted {
                rejected_transactions.push(RejectedMempoolTransaction {
                    trx_id,
                    reason: reason.clone(),
                    permanent: false,
                });
                continue;
            }
            if req
                .production_deadline
                .is_some_and(|cutoff| Instant::now() >= cutoff)
            {
                rejected_transactions.push(RejectedMempoolTransaction {
                    trx_id,
                    reason: "block production deadline reached".into(),
                    permanent: false,
                });
                continue;
            }

            let cfg = exec_env.chain_config(&blk)?;
            let net_cfg = NetBillingConfig {
                base_per_transaction_net_usage: cfg.base_per_transaction_net_usage,
                context_free_discount_net_usage_num: cfg.context_free_discount_net_usage_num,
                context_free_discount_net_usage_den: cfg.context_free_discount_net_usage_den,
            };
            let initial_net = match calculate_initial_net_usage(&packed, trx, &net_cfg, block_num) {
                Ok(n) => n,
                Err(e) => {
                    rejected_transactions.push(RejectedMempoolTransaction {
                        trx_id,
                        reason: e.to_string(),
                        permanent: true,
                    });
                    continue;
                }
            };
            if used_cpu_us.saturating_add(u64::from(cfg.min_transaction_cpu_usage))
                > block_cpu_budget_us
            {
                // Not even the smallest transaction fits (Spring's "could not fit" before a
                // transaction is started): the same rule decides whether the block is full.
                let rl_state = blk.get_resource_limits_state()?;
                block_exhausted = block_exhausted_thresholds.exhausted_reason(
                    block_cpu_budget_us.saturating_sub(used_cpu_us),
                    block_net_left(&blk, &exec_env, &cfg, rl_state)?,
                );
                rejected_transactions.push(RejectedMempoolTransaction {
                    trx_id,
                    reason: "block CPU budget exhausted".into(),
                    permanent: false,
                });
                continue;
            }
            // Producer priority lane: a lane candidate the lane cannot take goes back to FIFO
            // at its arrival position, with every later lane candidate of its accounts.
            let lane = lane_meter.as_mut().filter(|_| in_lane);
            let lane_authorizers = lane.as_ref().map(|_| trx.authorizers());
            if let (Some(meter), Some(authorizers)) = (lane, lane_authorizers.as_deref())
                && let Some(refusal) = meter.refusal(authorizers, initial_net)
            {
                let never_again = (refusal == LaneRefusal::Never).then_some(trx_id);
                meter.record_demoted(authorizers, 0, never_again);
                order.demote(tx_idx);
                candidates[tx_idx] = Some(packed);
                continue;
            }

            let tx_lane = candidate_lanes
                .get(tx_idx)
                .copied()
                .unwrap_or(SubjectiveBillingLane::Api);
            // Subjective failure-throttle pre-check: keeps today's timing (fork-head flags,
            // i.e. the parent of the block being produced); consensus billing for the included
            // transaction reads `exec_env.rule_flags` inside `execute_packed_input_transaction_*`.
            let billed_accounts = collect_billed_accounts(
                trx,
                self.features
                    .rule_flags()
                    .only_bill_first_authorizer_enabled(),
            );
            if let Some((throttled_acct, count)) =
                self.subjective_billing
                    .check_failure_throttle(tx_lane, &billed_accounts, block_num)
            {
                rejected_transactions.push(RejectedMempoolTransaction {
                    trx_id,
                    reason: format!(
                        "tx_cpu_usage_exceeded: account {throttled_acct} exceeded subjective_account_max_failures ({count} >= {})",
                        self.subjective_billing
                            .config()
                            .subjective_account_max_failures
                    ),
                    permanent: true,
                });
                continue;
            }

            let tx_t0 = Instant::now();
            let mut tx_session = blk.begin_transaction()?;
            let block_cpu_left_us = block_cpu_budget_us.saturating_sub(used_cpu_us);
            // The lane cap is a limit of the block, not of the transaction: running past it
            // stops the attempt like running out of block CPU, never fails it. `Some` when the
            // cap is what limits this lane attempt.
            let lane_cap_us = lane_meter
                .as_ref()
                .filter(|_| in_lane)
                .map(PriorityLaneMeter::max_trx_cpu_us)
                .filter(|&cap_us| cap_us < block_cpu_left_us);
            let remaining_block_cpu = lane_cap_us.unwrap_or(block_cpu_left_us);
            match execute_packed_input_transaction_producing(
                &mut tx_session,
                &mut self.wasm_cache,
                &exec_env,
                &self.chain_id,
                &packed,
                trx,
                trx_id,
                matched_pre,
                pre_digest,
                initial_net,
                remaining_block_cpu,
                req.production_deadline,
                &self.subjective_billing,
                tx_lane,
                &block_included_pending_us,
            ) {
                Ok((trace, digests, proposals, tx_pending_limits, input_ram_delta)) => {
                    let receipt_header = trace.receipt.unwrap_or(TransactionReceiptHeader {
                        status: TransactionStatus::Executed,
                        cpu_usage_us: cfg.min_transaction_cpu_usage,
                        net_usage_words: bytes_to_net_usage_words(trace.net_usage),
                    });
                    tx_session.squash()?;
                    exec_env.merge_pending_limits(tx_pending_limits);
                    block_proposals.merge_from(proposals);
                    used_cpu_us =
                        used_cpu_us.saturating_add(u64::from(receipt_header.cpu_usage_us));
                    if in_lane && let Some(meter) = lane_meter.as_mut() {
                        meter.record_included(
                            u64::from(receipt_header.cpu_usage_us),
                            u64::from(receipt_header.net_usage_words.0).saturating_mul(8),
                        );
                    }
                    total_actions_executed =
                        total_actions_executed.saturating_add(trace.action_traces.len() as u32);
                    block_action_receipt_digests.extend(digests.savanna);
                    transaction_receipts.push(TransactionReceipt {
                        header: receipt_header,
                        trx: TransactionReceiptTrx::Packed(Box::new(packed)),
                    });
                    if let Some((accts, billed_us)) =
                        self.subjective_billing.pending_tx_bill(&trx_id)
                    {
                        for &acct in accts {
                            let entry = block_included_pending_us.entry(acct).or_insert(0);
                            *entry = entry.saturating_add(billed_us);
                        }
                    }
                    included_trx_ids.push(trx_id);
                    let extras =
                        ship_extras_for_success(&trace, tx_t0.elapsed(), None, input_ram_delta);
                    transaction_traces.push(trace);
                    ship_trace_extras.push(extras);
                }
                Err(failure) => {
                    tx_session.undo()?;
                    exec_env.invalidate_all_caches();
                    if let TxExecError::LocalFault(err) = failure.err {
                        return Err(err);
                    }
                    let prod_deadline_hit = req
                        .production_deadline
                        .is_some_and(|cutoff| Instant::now() >= cutoff);
                    if let (Some(meter), Some(authorizers)) = (
                        lane_meter.as_mut().filter(|_| in_lane),
                        lane_authorizers.as_deref(),
                    ) {
                        // A lane attempt never ends a transaction: it is undone and goes back
                        // to FIFO at its arrival rank, and FIFO decides whether it fails. It may
                        // have failed only because it ran ahead of an earlier FIFO transaction
                        // it depends on.
                        let attempt_us = failure.elapsed_us.max(u64::from(failure.min_cpu_us));
                        let end = classify_lane_attempt_end(&failure.err);
                        // Its own doing: charged to its accounts, never lifted again.
                        let own_doing =
                            lane_attempt_was_own_doing(end, lane_cap_us, prod_deadline_hit);
                        if own_doing {
                            lane_attempt_charges.push(LaneAttemptCharge {
                                origin: tx_lane,
                                accounts: billed_accounts,
                                attempt_us,
                                authorization_verified: failure.authorization_verified,
                            });
                        }
                        meter.record_demoted(authorizers, attempt_us, own_doing.then_some(trx_id));
                        order.demote(tx_idx);
                        candidates[tx_idx] = Some(packed);
                        continue;
                    }
                    // Spring `block_is_exhausted`: this FIFO transaction could not fit in the
                    // block. With less CPU or NET left than the threshold the block is full
                    // and no further candidate is started; above both a smaller one may fit.
                    // A lane attempt (handled above) and the production deadline never end
                    // the block.
                    if !prod_deadline_hit && is_block_exhausted_failure(&failure.err) {
                        let rl_state = blk.get_resource_limits_state()?;
                        block_exhausted = block_exhausted_thresholds.exhausted_reason(
                            block_cpu_budget_us.saturating_sub(used_cpu_us),
                            block_net_left(&blk, &exec_env, &cfg, rl_state)?,
                        );
                    }
                    let is_permanent_tx_error = matches!(failure.err, TxExecError::Permanent(_));
                    let (err, is_budget_deferral) = match failure.err {
                        TxExecError::TransientBudget(e) | TxExecError::SpeculativeBlockFull(e) => {
                            (e, true)
                        }
                        TxExecError::Permanent(e) | TxExecError::NonDeterministic(e) => (e, false),
                        TxExecError::LocalFault(_) => unreachable!("handled above"),
                    };
                    // SB-08 + Spring parity: charge subjective failure CPU and increment failure
                    // count ONLY on genuine permanent transaction errors with
                    // `authorization_verified == true` (NEVER on transient budget deferrals,
                    // block production deadline cutoffs, or non-deterministic runtime errors).
                    if failure.authorization_verified && is_permanent_tx_error && !prod_deadline_hit
                    {
                        let charge_us =
                            failure.elapsed_us.max(u64::from(failure.min_cpu_us)).max(1);
                        self.subjective_billing.record_failure(
                            tx_lane,
                            &billed_accounts,
                            charge_us,
                            pending_block_time_us,
                            block_num,
                            failure.authorization_verified,
                        );
                        if let Some(limit_us) = failure.objective_account_cpu_limit_us {
                            self.subjective_billing.record_leeway_overrun(
                                tx_lane,
                                &billed_accounts,
                                charge_us,
                                limit_us,
                                pending_block_time_us,
                                block_num,
                                failure.authorization_verified,
                            );
                        }
                    }
                    rejected_transactions.push(RejectedMempoolTransaction {
                        trx_id,
                        reason: err.to_string(),
                        permanent: !is_budget_deferral,
                    });
                }
            }
        }
        for charge in lane_attempt_charges {
            self.subjective_billing.record_priority_lane_attempt(
                charge.origin,
                &charge.accounts,
                charge.attempt_us,
                pending_block_time_us,
                block_num,
                charge.authorization_verified,
            );
        }

        // 8. Finalize pending account limits (PRR-002), sync elastic block parameters (PRR-018),
        //    and advance elastic block resource usage (`controller.cpp:3438-3450`).
        process_account_limit_updates(
            &mut blk,
            &exec_env.block_pending_limits.borrow(),
            block_num,
        )?;
        let finish_cfg = load_chain_config(&blk)?;
        sync_resource_limits_block_parameters(
            &mut blk,
            &finish_cfg,
            self.spec.timing.block_interval_ms,
        )?;
        process_block_resource_usage(&mut blk, block_num)?;

        // 9. Build optional `new_proposer_policy` / `new_finalizer_policy` (`controller.cpp:491-515, 3464-3480`).
        let new_proposer_policy = block_proposals.proposed_schedule.and_then(|producers| {
            if producers.as_slice() == last_proposed_producers.as_slice() {
                None
            } else {
                Some(ProposerPolicy {
                    proposal_time: pending_slot,
                    proposer_schedule: ProducerAuthoritySchedule {
                        version: next_proposer_version,
                        producers,
                    },
                })
            }
        });
        let new_finalizer_policy = block_proposals.proposed_finalizers.map(|mut pol| {
            pol.generation = self
                .header_state
                .finalizer_policy_generation()
                .saturating_add(1);
            pol
        });

        // 10. Compute exact Savanna `transaction_mroot` & build next `SavannaBlockHeaderState`.
        let transaction_mroot =
            compute_savanna_transaction_mroot(&transaction_receipts, block_num)?;
        let applied = self.header_state.build_next_header_state(
            NextHeaderBuildInput {
                timestamp: pending_slot,
                producer: scheduled.producer_name,
                transaction_mroot,
                qc_claim,
                finality_mroot_claim: header_finality_mroot,
                new_protocol_feature_activations: new_feature_activations,
                new_proposer_policy,
                new_finalizer_policy,
            },
            &self.spec.timing,
        )?;

        // 11. Sign `block_id` via `BlockSigner` (`block_state.cpp:71-82`) and assemble `SignedBlock`.
        let mut sigs = signer
            .sign_block_id(&applied.block_id, &scheduled.authority)
            .map_err(|e| ChainError::ValidationFailed {
                block_num,
                reason: format!("block signing failed: {e}"),
            })?;
        let producer_signature = sigs.pop().ok_or_else(|| ChainError::ValidationFailed {
            block_num,
            reason: "BlockSigner returned zero signatures".into(),
        })?;

        let mut block_extensions = Vec::with_capacity(2);
        if !sigs.is_empty() {
            // Extension ID 2: AdditionalBlockSignatures
            block_extensions.push(
                BlockExtension::AdditionalBlockSignatures(AdditionalBlockSignaturesExtension {
                    signatures: sigs,
                })
                .to_extension()
                .map_err(|e| ChainError::ValidationFailed {
                    block_num,
                    reason: format!("encode AdditionalBlockSignatures: {e}"),
                })?,
            );
        }
        if let Some(qc) = attached_qc {
            // Extension ID 3: QuorumCertificate (strictly > ID 2)
            block_extensions.push(
                BlockExtension::QuorumCertificate(Box::new(QuorumCertificateExtension { qc }))
                    .to_extension()
                    .map_err(|e| ChainError::ValidationFailed {
                        block_num,
                        reason: format!("encode QuorumCertificateExtension: {e}"),
                    })?,
            );
        } else if let Some(ref pqc) = attached_pq_qc {
            // Extension ID 4: PqQuorumCertificate (strictly > ID 2, gated on PQ_SAVANNA_FINALITY)
            block_extensions.push(
                BlockExtension::PqQuorumCertificate(Box::new(PqQuorumCertificateExtension {
                    qc: pqc.clone(),
                }))
                .to_extension()
                .map_err(|e| ChainError::ValidationFailed {
                    block_num,
                    reason: format!("encode PqQuorumCertificateExtension: {e}"),
                })?,
            );
        }

        let signed_block = SignedBlock {
            signed_header: SignedBlockHeader {
                header: applied.state.header().clone(),
                producer_signature,
            },
            transactions: transaction_receipts,
            block_extensions,
        };
        reject_wallet_block_signatures(block_num, &signed_block)?;
        validate_block_signatures_for_spec(block_num, &signed_block, &self.spec)?;
        let _ = verify_block_transaction_mroot(&signed_block)?;
        let raw_signed_block =
            signed_block
                .to_fc_bytes()
                .map_err(|e| ChainError::ValidationFailed {
                    block_num,
                    reason: format!("failed encoding produced SignedBlock: {e}"),
                })?;

        // 12. Compute Savanna `action_mroot`, advance `SavannaValidState`, record TaPoS, emit SHiP deltas.
        let action_mroot = compute_block_action_mroot(&block_action_receipt_digests, true);
        let leaf = FinalityLeafNode {
            major_version: LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
            minor_version: LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
            block_num,
            timestamp: pending_slot,
            parent_timestamp: prev_timestamp,
            finality_digest: applied.strong_digest,
            action_mroot,
        };
        let pre_validation_tree = self.valid_state.validation_tree.clone();
        let next_valid = self
            .valid_state
            .advance(prev_lib, applied.new_lib, &leaf)
            .map_err(|e| ChainError::ValidationFailed {
                block_num,
                reason: format!("failed advancing Savanna validation tree: {e}"),
            })?;
        let validation_mroot = next_valid.validation_tree.root();
        let commit_t0 = Instant::now();

        blk.record_block_summary(block_num, *applied.block_id.as_bytes())?;
        let bs_bytes = encode_v8_block_state_for(&applied.state, &next_valid)?;
        blk.put_block_state_raw_staged(bs_bytes)?;
        blk.put_checkpoint_v2_staged(FinalizedCheckpointV2 {
            block_num,
            block_id: *applied.block_id.as_bytes(),
            block_time_us: pending_block_time_us,
        })?;
        let ship_deltas = if self.emit_ship_deltas {
            verify_controller_ship_registry(
                &self.spec,
                &self.ship_table_registry,
                self.ship_table_registry_configured,
                blk.slot_map(),
                block_num,
            )?;
            let diffs = blk.uncommitted_table_diffs_ordered()?;
            let module_diffs = blk.uncommitted_module_slot_diffs_ordered()?;
            self.ship_table_registry.build_block_deltas(
                block_num,
                applied.block_id,
                &diffs,
                &module_diffs,
            )?
        } else {
            ShipBlockDeltas {
                block_num,
                block_id: applied.block_id,
                tables: Vec::new(),
            }
        };
        let lib_advances = applied.new_lib > blk.committed_lib_block_num();
        let emit_ws = sink.is_some()
            || self.emit_ship_deltas
            || self.commitment_hook.is_some()
            || self.deep_event_sink.is_some();
        let write_set = blk.commit_block_with_options(
            block_num,
            applied.block_id,
            sink,
            emit_ws,
            lib_advances,
        )?;
        let state_commit_us = commit_t0.elapsed().as_micros() as u64;

        let claim_bn = applied.state.latest_qc_claim().block_num;
        let reversible_blocks_mroot = applied.state.core().get_reversible_blocks_mroot()?;
        let base_digest = applied.state.compute_base_digest()?;
        let pending_finalizer_policy = applied
            .state
            .pending_finalizer_policy()
            .and_then(|(promoted_bn, pol)| (promoted_bn == block_num).then(|| pol.clone()));
        let finality_data = BlockFinalityData {
            major_version: LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
            minor_version: LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
            active_finalizer_policy_generation: applied.state.active_finalizer_policy().generation,
            action_mroot,
            strong_digest: applied.strong_digest,
            weak_digest: applied.weak_digest,
            finality_mroot_claim: header_finality_mroot,
            reversible_blocks_mroot,
            latest_qc_claim_block_num: claim_bn,
            latest_qc_claim_finality_digest: applied.state.core().latest_qc_claim_finality_digest(),
            latest_qc_claim_timestamp: applied.state.core().latest_qc_claim_timestamp(),
            base_digest,
            pending_finalizer_policy,
            last_pending_finalizer_policy_generation: applied
                .state
                .last_pending_finalizer_policy()
                .generation,
        };

        // When coalesced LIB sync is active (`lib_sync_interval > 1`) and reversible depth stays
        // small (< 64 blocks), defer the MDBX disk flush during our local block-production round
        // so NTFS/NVMe `FlushViewOfFile` stalls never interrupt a 200 ms slot deadline. The very
        // next received peer block (or graceful shutdown `flush_irreversible`) commits all
        // finalized blocks atomically in one batched MDBX transaction.
        let defer_prod_lib_flush =
            self.state.lib_sync_interval() > 1 && self.state.reversible_block_count() < 64;
        let lib_t0 = Instant::now();
        if !self.defer_lib_commit
            && !defer_prod_lib_flush
            && applied.new_lib > self.state.committed_lib_block_num()
            && let Err(e) = self
                .state
                .commit_irreversible_with_sync(applied.new_lib, false)
        {
            let _ = self.state.pop_reversible_block();
            return Err(e.into());
        }
        let lib_flush_us = lib_t0.elapsed().as_micros() as u64;
        let total_us = block_t0.elapsed().as_micros() as u64;
        let wasm_after = self.wasm_cache.stats();
        let wasm_exec_us = wasm_after
            .exec_us_total
            .saturating_sub(wasm_before.exec_us_total);
        let wasm_compile_us = wasm_after
            .compile_us_total
            .saturating_sub(wasm_before.compile_us_total);
        let trx_exec_us = total_us.saturating_sub(state_commit_us.saturating_add(lib_flush_us));
        let profile = BlockExecutionProfile {
            total_us,
            header_qc_us: 0,
            trx_exec_us,
            wasm_exec_us,
            wasm_compile_us,
            state_commit_us,
            lib_flush_us,
            wasm_cache_hits: wasm_after.hits.saturating_sub(wasm_before.hits) as u32,
            wasm_cache_misses: wasm_after.misses.saturating_sub(wasm_before.misses) as u32,
        };

        let transactions_applied = signed_block.transactions.len() as u32;
        let reversible_depth = self.state.reversible_block_count() as u32;
        let new_lib = applied.new_lib;
        let prev_features = updated_features
            .take()
            .map(|nf| std::mem::replace(&mut self.features, nf));
        let prev_pq_finality = if let Some(ref mut pq_state) = self.pq_finality {
            let snapshot = pq_state.clone();
            pq_state.apply_block_with_proof(
                applied.block_id,
                pending_slot,
                applied.strong_digest,
                attached_pq_qc.as_ref(),
                pq_qc_proof,
                None,
            )?;
            Some(snapshot)
        } else {
            None
        };
        let undo_entry = ReversibleBlockUndo {
            block_num,
            block_id: applied.block_id,
            prev_header_state: std::mem::replace(&mut self.header_state, applied.state),
            prev_valid_state: std::mem::replace(&mut self.valid_state, next_valid),
            prev_features,
            prev_pq_finality,
        };
        self.reversible_history.push(undo_entry);
        let lib_block_id = if new_lib > prev_lib && self.deep_event_sink.is_some() {
            Some(self.resolve_block_id_for_lib(new_lib)?)
        } else {
            None
        };
        self.reversible_history.retain(|u| u.block_num > new_lib);
        let included_ids: Vec<Checksum256> = transaction_traces.iter().map(|t| t.id).collect();
        self.subjective_billing
            .on_block_committed(&included_ids, block_num, pending_block_time_us);

        if self.commitment_hook.is_some() || self.deep_event_sink.is_some() {
            let producer = self.header_state.header().producer.as_u64();
            self.dispatch_committed_block_hooks(
                block_num,
                applied.block_id,
                prev_block_id,
                pending_block_time_us,
                producer,
                prev_lib,
                new_lib,
                lib_block_id,
                &write_set,
                onblock_trace.as_ref(),
                &transaction_traces,
            )?;
        }

        let outcome = BlockApplyOutcome {
            block_num,
            block_id: applied.block_id,
            slot: pending_slot,
            action_mroot,
            finality_mroot_claim: Some(header_finality_mroot),
            last_irreversible_block_num: new_lib,
            transactions_applied,
            actions_executed: total_actions_executed,
            reversible_depth,
        };

        Ok(ProducedBlockOutcome {
            signed_block,
            raw_signed_block,
            detailed: DetailedBlockOutcome {
                outcome,
                strong_digest: applied.strong_digest,
                qc_verified: applied.qc_verified,
                onblock_trace,
                onblock_error,
                onblock_trace_extras,
                transaction_traces,
                ship_trace_extras,
                action_receipt_digests: block_action_receipt_digests,
                finality_leaf: leaf,
                pre_validation_tree,
                validation_mroot,
                finality_data,
                ship_deltas,
                write_set,
                profile,
                rule_flags,
                tx_access_records: Vec::new(),
            },
            included_trx_ids,
            rejected_transactions,
            priority_lane: lane_meter.map(PriorityLaneMeter::finish),
        })
    }
}

fn compute_savanna_transaction_mroot(
    receipts: &[TransactionReceipt],
    block_num: u32,
) -> Result<Checksum256, ChainError> {
    match receipts {
        [] => Ok(Checksum256::ZERO),
        [only] => only.digest().map_err(|e| ChainError::ValidationFailed {
            block_num,
            reason: format!("compute single transaction receipt digest: {e}"),
        }),
        many => {
            let mut digests = Vec::with_capacity(many.len());
            for receipt in many {
                digests.push(receipt.digest().map_err(|e| ChainError::ValidationFailed {
                    block_num,
                    reason: format!("compute transaction receipt digest: {e}"),
                })?);
            }
            Ok(savanna_merkle_root(&digests))
        }
    }
}

/// Validates block body integrity prior to caching an off-head fork candidate (`controller.cpp:4278-4292`):
/// rejects wallet-only block signatures (`EM`/`ED`) and verifies `header.transaction_mroot`
/// matches the Merkle root of `block.transactions`.
pub fn verify_block_body_integrity(block: &SignedBlock) -> Result<(), ChainError> {
    let block_num = block.block_num();
    reject_wallet_block_signatures(block_num, block)?;
    let _ = verify_block_transaction_mroot(block)?;
    Ok(())
}

/// Rejects wallet-only fork key types (`EM` / `ED` / `TR`) as block-signing signatures
/// (`alcor-chain/libraries/chain/include/eosio/chain/key_types.hpp:is_block_signing_key_type`).
fn reject_wallet_block_signatures(block_num: u32, block: &SignedBlock) -> Result<(), ChainError> {
    if matches!(
        block.signed_header.producer_signature,
        WireSignature::Em(_) | WireSignature::Ed(_) | WireSignature::Tr(_)
    ) {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "block producer signature uses wallet-only key type '{}' which cannot sign blocks",
                block.signed_header.producer_signature.key_type_name()
            ),
        });
    }
    for ext in &block.block_extensions {
        if let Ok(BlockExtension::AdditionalBlockSignatures(addl)) =
            BlockExtension::from_extension(ext)
        {
            for sig in &addl.signatures {
                if matches!(
                    sig,
                    WireSignature::Em(_) | WireSignature::Ed(_) | WireSignature::Tr(_)
                ) {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: format!(
                            "additional block signature uses wallet-only key type '{}' which cannot sign blocks",
                            sig.key_type_name()
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

/// Enforces that every block signature (`producer_signature` and `AdditionalBlockSignatures`)
/// uses a key type permitted by `spec.extensions.key_types`, strictly rejecting `MLDSA`/`LMS`
/// block signatures on non-PQ chains (`vaulta.toml`, `telos.toml`, `alcor-testnet.toml`).
fn validate_block_signatures_for_spec(
    block_num: u32,
    block: &SignedBlock,
    spec: &ChainSpec,
) -> Result<(), ChainError> {
    let primary_type = block.signed_header.producer_signature.key_type_name();
    if !spec.supports_key_type(primary_type) {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "block producer signature uses key type '{primary_type}' which is not enabled in chain spec '{}'",
                spec.network.name
            ),
        });
    }
    for ext in &block.block_extensions {
        if let Ok(BlockExtension::AdditionalBlockSignatures(addl)) =
            BlockExtension::from_extension(ext)
        {
            for sig in &addl.signatures {
                let kt = sig.key_type_name();
                if !spec.supports_key_type(kt) {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: format!(
                            "additional block signature uses key type '{kt}' which is not enabled in chain spec '{}'",
                            spec.network.name
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

/// Encodes `(SavannaBlockHeaderState, SavannaValidState)` into exact Spring v8
/// `eosio::chain::block_state` (`snapshot_block_state_data_v8`) wire bytes.
fn encode_v8_block_state_for(
    header_state: &SavannaBlockHeaderState,
    valid_state: &SavannaValidState,
) -> Result<Vec<u8>, ChainError> {
    let bs = header_state.to_bootstrap();
    let mut w = FcWriter::new();
    let err = |e: antelope_primitives::CodecError| {
        ChainError::Spec(format!("encode v8 block_state: {e}"))
    };
    false.fc_encode(&mut w).map_err(err)?; // no legacy bs_l
    true.fc_encode(&mut w).map_err(err)?; // has savanna bs
    bs.block_id.fc_encode(&mut w).map_err(err)?;
    bs.header.fc_encode(&mut w).map_err(err)?;
    let feats: Vec<Checksum256> = bs.activated_protocol_features.into_iter().collect();
    Some(feats).fc_encode(&mut w).map_err(err)?;
    bs.core.fc_encode(&mut w).map_err(err)?;
    Some(bs.active_finalizer_policy)
        .fc_encode(&mut w)
        .map_err(err)?;
    Some(bs.active_proposer_policy)
        .fc_encode(&mut w)
        .map_err(err)?;
    bs.latest_proposed_proposer_policy
        .fc_encode(&mut w)
        .map_err(err)?;
    bs.latest_pending_proposer_policy
        .fc_encode(&mut w)
        .map_err(err)?;
    let proposed_wrapped: Vec<(u32, Option<antelope_finality::FinalizerPolicy>)> = bs
        .proposed_finalizer_policies
        .into_iter()
        .map(|(bn, pol)| (bn, Some(pol)))
        .collect();
    proposed_wrapped.fc_encode(&mut w).map_err(err)?;
    let pending_wrapped = bs.pending_finalizer_policy.map(|(bn, pol)| (bn, Some(pol)));
    pending_wrapped.fc_encode(&mut w).map_err(err)?;
    bs.latest_qc_claim_block_active_finalizer_policy
        .fc_encode(&mut w)
        .map_err(err)?;
    bs.finalizer_policy_generation
        .fc_encode(&mut w)
        .map_err(err)?;
    bs.last_pending_finalizer_policy_digest
        .fc_encode(&mut w)
        .map_err(err)?;
    bs.last_pending_finalizer_policy_start_timestamp
        .fc_encode(&mut w)
        .map_err(err)?;
    true.fc_encode(&mut w).map_err(err)?; // has valid_t
    valid_state
        .validation_tree
        .mask
        .fc_encode(&mut w)
        .map_err(err)?;
    valid_state
        .validation_tree
        .trees
        .fc_encode(&mut w)
        .map_err(err)?;
    valid_state
        .validation_mroots
        .fc_encode(&mut w)
        .map_err(err)?;
    Ok(w.into_bytes())
}

impl<B: FinalizedBackend + Send> ChainController for SavannaChainController<B> {
    fn chain_spec(&self) -> &ChainSpec {
        &self.spec
    }

    fn features(&self) -> &FeatureSet {
        &self.features
    }

    fn head(&self) -> HeadState {
        HeadState {
            block_num: self.header_state.block_num(),
            block_id: self.header_state.block_id(),
            slot: self.header_state.timestamp(),
            last_irreversible_block_num: self.header_state.last_final_block_num(),
        }
    }

    fn apply_block(&mut self, raw_signed_block: &[u8]) -> Result<BlockApplyOutcome, ChainError> {
        Ok(self.apply_block_detailed(raw_signed_block)?.outcome)
    }
}

struct BlockExecEnv<'a> {
    spec: &'a ChainSpec,
    system_accounts: SystemAccounts,
    timing: antelope_primitives::TimingSpec,
    features: &'a FeatureSet,
    rule_flags: RuleFlags,
    native_action_registry: &'a NativeActionRegistry,
    action_admission_registry: &'a ActionAdmissionRegistry,
    active_producers: &'a [ProducerAuthority],
    last_proposed_producers: &'a [ProducerAuthority],
    next_proposer_version: u32,
    block_num: u32,
    pending_slot: BlockSlot,
    pending_block_time_us: i64,
    contracts_console: bool,
    deadline_us: u64,
    is_speculative_block: bool,
    /// When `true` (`dry_run` / `read_only` / full-block fallback validation), ignore accumulated
    /// `pending_cpu_usage` / `pending_net_usage` on `resource_limits_state` so transient
    /// simulations are not blocked by an already-full speculative pending block.
    ignore_pending_block_usage: bool,
    /// When `true` (ONLY opt-in kept speculative execution), map remaining-block CPU/NET
    /// exhaustion to [`TxExecError::SpeculativeBlockFull`] instead of [`TxExecError::Permanent`].
    /// Always `false` for block validation, scheduled transactions, `onerror`, production, and
    /// default `head` mode.
    defer_block_budget_exhaustion: bool,
    allow_modern_profile: bool,
    legacy_producer_proposals: Option<std::cell::Cell<bool>>,
    cached_global_props: std::cell::RefCell<Option<(ChainConfig, WasmConfig)>>,
    // Snapshots without resource-limit rows still need one shared block budget.
    fallback_block_net: std::cell::Cell<Option<u64>>,
    cached_rl_config:
        std::cell::RefCell<Option<Option<antelope_state::types::ResourceLimitsConfigRow>>>,
    cached_rl_limits:
        std::cell::RefCell<HashMap<u64, Option<antelope_state::types::ResourceLimitsRow>>>,
    /// Block-scoped pending `set_resource_limits` updates committed only in `finish_block` (PRR-002).
    block_pending_limits:
        std::cell::RefCell<BTreeMap<u64, antelope_state::types::ResourceLimitsRow>>,
    cached_whitelisted_intrinsics: std::cell::RefCell<Option<Vec<String>>>,
    auth_cache: crate::host_adapter::BlockAuthCache,
    cached_num_supported_key_types: std::cell::Cell<Option<u32>>,
    /// [`spec_key_types_mask`] of `spec`, computed once per block.
    spec_key_types_mask: u16,
    cached_tapos: std::cell::RefCell<[(u16, Checksum256); 4]>,
    cached_tapos_len: std::cell::Cell<u8>,
    iter_cache_pool: std::cell::RefCell<Vec<ActionIteratorCaches>>,
    /// Local-policy filter lists (`Some` ONLY on speculative signed & producing environments).
    filter_lists: Option<&'a TransactionFilterLists>,
    /// Local-policy resource greylist (`Some` ONLY on speculative signed & producing environments).
    resource_greylist: Option<&'a ResourceGreylist>,
}

struct CachedPermissionLookup<'a, B: FinalizedBackend> {
    state: &'a ChainState<B>,
    env: &'a BlockExecEnv<'a>,
}

impl<B: FinalizedBackend> PermissionLookup for CachedPermissionLookup<'_, B> {
    #[inline]
    fn find_permission(
        &self,
        level: antelope_primitives::PermissionLevel,
    ) -> Option<PermissionRecord> {
        self.env
            .auth_cache
            .find_permission_arc(self.state, level)
            .map(|arc| (*arc).clone())
    }

    #[inline]
    fn find_permission_arc(
        &self,
        level: antelope_primitives::PermissionLevel,
    ) -> Option<std::sync::Arc<PermissionRecord>> {
        self.env.auth_cache.find_permission_arc(self.state, level)
    }

    #[inline]
    fn has_permission(&self, level: antelope_primitives::PermissionLevel) -> bool {
        self.env.auth_cache.has_permission(self.state, level)
    }

    #[inline]
    fn find_linked_permission(&self, authorizer: Name, code: Name, action: Name) -> Option<Name> {
        self.env
            .auth_cache
            .find_linked_permission(self.state, authorizer, code, action)
    }

    fn find_deferred_transaction(&self, trx_id: &Checksum256) -> Option<DeferredTxLookupRecord> {
        self.state
            .get_generated_transaction(trx_id.as_bytes())
            .ok()
            .flatten()
            .map(|row| DeferredTxLookupRecord {
                sender: Name::from_raw(row.sender),
                published_us: row.published,
                delay_until_us: row.delay_until,
                packed_trx: row.packed_trx,
            })
    }
}

impl<'a> BlockExecEnv<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        spec: &'a ChainSpec,
        system_accounts: SystemAccounts,
        features: &'a FeatureSet,
        rule_flags: RuleFlags,
        native_action_registry: &'a NativeActionRegistry,
        action_admission_registry: &'a ActionAdmissionRegistry,
        active_producers: &'a [ProducerAuthority],
        last_proposed_producers: &'a [ProducerAuthority],
        next_proposer_version: u32,
        block_num: u32,
        pending_slot: BlockSlot,
        pending_block_time_us: i64,
        contracts_console: bool,
        deadline_us: u64,
        is_speculative_block: bool,
    ) -> Self {
        debug_assert_eq!(
            rule_flags.verify_matches_feature_set(features),
            Ok(()),
            "per-block RuleFlags diverged from FeatureSet at block #{block_num}"
        );
        let allow_modern_profile = rule_flags.is_pq_signatures_enabled()
            || spec
                .extensions
                .custom_intrinsics
                .iter()
                .any(|n| n == "mldsa_verify" || n == "lms_verify" || n == "fndsa_verify");
        Self {
            spec,
            system_accounts,
            timing: spec.timing,
            features,
            rule_flags,
            native_action_registry,
            action_admission_registry,
            active_producers,
            last_proposed_producers,
            next_proposer_version,
            block_num,
            pending_slot,
            pending_block_time_us,
            contracts_console,
            deadline_us,
            is_speculative_block,
            ignore_pending_block_usage: false,
            defer_block_budget_exhaustion: false,
            allow_modern_profile,
            legacy_producer_proposals: None,
            cached_global_props: std::cell::RefCell::new(None),
            fallback_block_net: std::cell::Cell::new(None),
            cached_rl_config: std::cell::RefCell::new(None),
            cached_rl_limits: std::cell::RefCell::new(HashMap::new()),
            block_pending_limits: std::cell::RefCell::new(BTreeMap::new()),
            cached_whitelisted_intrinsics: std::cell::RefCell::new(None),
            auth_cache: crate::host_adapter::BlockAuthCache::new(),
            cached_num_supported_key_types: std::cell::Cell::new(None),
            spec_key_types_mask: spec_key_types_mask(spec),
            cached_tapos: std::cell::RefCell::new([(0, Checksum256::ZERO); 4]),
            cached_tapos_len: std::cell::Cell::new(0),
            iter_cache_pool: std::cell::RefCell::new(Vec::with_capacity(4)),
            filter_lists: None,
            resource_greylist: None,
        }
    }

    fn with_local_policy(
        mut self,
        filter_lists: Option<&'a TransactionFilterLists>,
        resource_greylist: Option<&'a ResourceGreylist>,
    ) -> Self {
        self.filter_lists = filter_lists;
        self.resource_greylist = resource_greylist;
        self
    }

    #[inline]
    fn active_filter_lists(
        &self,
        billing_mode: &TxCpuBillingMode<'_>,
    ) -> Option<&'a TransactionFilterLists> {
        if matches!(
            billing_mode,
            TxCpuBillingMode::SpeculativeSigned { .. } | TxCpuBillingMode::Producing { .. }
        ) {
            self.filter_lists.filter(|fl| !fl.is_empty())
        } else {
            None
        }
    }

    #[inline]
    fn active_resource_greylist(
        &self,
        billing_mode: &TxCpuBillingMode<'_>,
    ) -> Option<&'a ResourceGreylist> {
        if matches!(
            billing_mode,
            TxCpuBillingMode::SpeculativeSigned { .. } | TxCpuBillingMode::Producing { .. }
        ) {
            self.resource_greylist.filter(|gl| gl.is_active())
        } else {
            None
        }
    }

    fn merge_validated_proposals<B: FinalizedBackend>(
        &self,
        state: &mut ChainState<B>,
        block: &mut TxPolicyProposals,
        trx: TxPolicyProposals,
    ) -> Result<(), ChainError> {
        if let Some(transition) = &self.legacy_producer_proposals
            && trx.proposed_finalizers.is_some()
        {
            // Spring applies this at transaction squash, not when set_finalizers
            // is first invoked in the transaction.
            transition.set(true);
            if let Some(mut global) = state.get_global_property()?
                && global.proposed_schedule_block_num.take().is_some()
            {
                global.proposed_schedule = Default::default();
                state.put_global_property(&global)?;
            }
        }
        block.merge_from(trx);
        Ok(())
    }

    fn effective_custom_intrinsics(&self) -> Vec<&str> {
        let mut refs: Vec<&str> = self
            .spec
            .extensions
            .custom_intrinsics
            .iter()
            .map(String::as_str)
            .collect();
        for name in activated_extension_names(self.rule_flags) {
            if !refs.contains(&name) {
                refs.push(name);
            }
        }
        refs
    }

    fn ensure_whitelisted_intrinsics<B: FinalizedBackend>(
        &self,
        state: &ChainState<B>,
    ) -> Result<(), ChainError> {
        if self.cached_whitelisted_intrinsics.borrow().is_none() {
            let loaded = load_whitelisted_intrinsics_for_spec(state, self.spec, self.rule_flags)?;
            *self.cached_whitelisted_intrinsics.borrow_mut() = Some(loaded);
        }
        Ok(())
    }

    fn with_cached_whitelisted_intrinsics<R>(
        &self,
        f: impl FnOnce(&[&str]) -> Result<R, ChainError>,
    ) -> Result<R, ChainError> {
        let guard = self.cached_whitelisted_intrinsics.borrow();
        let owned = guard.as_ref().expect("whitelisted intrinsics populated");
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        f(&refs)
    }

    fn with_whitelisted_intrinsics<B: FinalizedBackend, R>(
        &self,
        state: &ChainState<B>,
        f: impl FnOnce(&[&str]) -> Result<R, ChainError>,
    ) -> Result<R, ChainError> {
        self.ensure_whitelisted_intrinsics(state)?;
        self.with_cached_whitelisted_intrinsics(f)
    }

    #[inline]
    fn invalidate_whitelisted_intrinsics(&self) {
        *self.cached_whitelisted_intrinsics.borrow_mut() = None;
    }

    #[inline]
    fn take_iter_caches(&self) -> ActionIteratorCaches {
        self.iter_cache_pool.borrow_mut().pop().unwrap_or_default()
    }

    #[inline]
    fn return_iter_caches(&self, mut caches: ActionIteratorCaches) {
        caches.clear();
        let mut pool = self.iter_cache_pool.borrow_mut();
        if pool.len() < 8 {
            pool.push(caches);
        }
    }

    #[inline]
    fn num_supported_key_types<B: FinalizedBackend>(&self, state: &ChainState<B>) -> u32 {
        if let Some(n) = self.cached_num_supported_key_types.get() {
            return n;
        }
        let n = state
            .get_protocol_state()
            .ok()
            .flatten()
            .map_or(3, |ps| ps.num_supported_key_types);
        self.cached_num_supported_key_types.set(Some(n));
        n
    }

    #[inline]
    fn rl_config<B: FinalizedBackend>(
        &self,
        state: &ChainState<B>,
    ) -> Result<Option<antelope_state::types::ResourceLimitsConfigRow>, ChainError> {
        if let Some(cached) = *self.cached_rl_config.borrow() {
            return Ok(cached);
        }
        let cfg = state.get_resource_limits_config()?;
        *self.cached_rl_config.borrow_mut() = Some(cfg);
        Ok(cfg)
    }

    #[inline]
    fn rl_limits_cached<B: FinalizedBackend>(
        &self,
        state: &ChainState<B>,
        owner: u64,
    ) -> Result<Option<antelope_state::types::ResourceLimitsRow>, ChainError> {
        if let Some(&pending) = self.block_pending_limits.borrow().get(&owner) {
            return Ok(Some(pending));
        }
        if let Some(&cached) = self.cached_rl_limits.borrow().get(&owner) {
            return Ok(cached);
        }
        let row = state.get_resource_limits(owner)?;
        self.cached_rl_limits.borrow_mut().insert(owner, row);
        Ok(row)
    }

    #[inline]
    fn merge_pending_limits(
        &self,
        tx_pending: BTreeMap<u64, antelope_state::types::ResourceLimitsRow>,
    ) {
        if tx_pending.is_empty() {
            return;
        }
        let mut block_pending = self.block_pending_limits.borrow_mut();
        let mut cached = self.cached_rl_limits.borrow_mut();
        for (owner, row) in tx_pending {
            block_pending.insert(owner, row);
            cached.insert(owner, Some(row));
        }
    }

    #[inline]
    fn account_exists_cached<B: FinalizedBackend>(
        &self,
        state: &ChainState<B>,
        account: Name,
    ) -> Result<bool, ChainError> {
        Ok(self.auth_cache.account_or_meta_exists(state, account)?)
    }

    #[inline]
    fn has_permission_cached<B: FinalizedBackend>(
        &self,
        state: &ChainState<B>,
        level: antelope_primitives::PermissionLevel,
    ) -> bool {
        self.auth_cache.has_permission(state, level)
    }

    fn validate_referenced_accounts_cached<B: FinalizedBackend>(
        &self,
        state: &ChainState<B>,
        trx: &Transaction,
        read_only: bool,
    ) -> Result<(), ChainError> {
        for a in &trx.context_free_actions {
            if !self.account_exists_cached(state, a.account)? {
                return Err(ChainError::ValidationFailed {
                    block_num: self.block_num,
                    reason: format!("action's code account '{}' does not exist", a.account),
                });
            }
            if !a.authorization.is_empty() {
                return Err(ChainError::ValidationFailed {
                    block_num: self.block_num,
                    reason: "context-free actions cannot have authorizations".into(),
                });
            }
        }
        let mut one_auth = false;
        for a in &trx.actions {
            if !self.account_exists_cached(state, a.account)? {
                return Err(ChainError::ValidationFailed {
                    block_num: self.block_num,
                    reason: format!("action's code account '{}' does not exist", a.account),
                });
            }
            if read_only && !a.authorization.is_empty() {
                return Err(ChainError::ValidationFailed {
                    block_num: self.block_num,
                    reason: format!("read-only action '{}' cannot have authorizations", a.name),
                });
            }
            for &auth in &a.authorization {
                one_auth = true;
                if !self.account_exists_cached(state, auth.actor)? {
                    return Err(ChainError::ValidationFailed {
                        block_num: self.block_num,
                        reason: format!(
                            "action's authorizing actor '{}' does not exist",
                            auth.actor
                        ),
                    });
                }
                if !self.has_permission_cached(state, auth) {
                    return Err(ChainError::ValidationFailed {
                        block_num: self.block_num,
                        reason: format!(
                            "action's authorizations include a non-existent permission: {}@{}",
                            auth.actor, auth.permission
                        ),
                    });
                }
            }
        }
        if !one_auth && !read_only {
            return Err(ChainError::ValidationFailed {
                block_num: self.block_num,
                reason: "transaction must have at least one authorization".into(),
            });
        }
        Ok(())
    }

    #[inline]
    fn invalidate_permission_caches(&self) {
        self.auth_cache.invalidate_permissions();
    }

    #[inline]
    fn invalidate_resource_caches(&self) {
        *self.cached_rl_config.borrow_mut() = None;
        self.cached_rl_limits.borrow_mut().clear();
    }

    #[inline]
    fn invalidate_all_caches(&self) {
        *self.cached_global_props.borrow_mut() = None;
        *self.cached_rl_config.borrow_mut() = None;
        self.cached_rl_limits.borrow_mut().clear();
        *self.cached_whitelisted_intrinsics.borrow_mut() = None;
        self.auth_cache.invalidate_all();
        self.cached_num_supported_key_types.set(None);
    }
    #[inline]
    fn validate_tapos_cached<B: FinalizedBackend>(
        &self,
        state: &ChainState<B>,
        trx: &Transaction,
    ) -> Result<(), ChainError> {
        let ref_num = trx.header.ref_block_num;
        let len = usize::from(self.cached_tapos_len.get());
        {
            let slots = self.cached_tapos.borrow();
            for &(k, ref ref_id) in &slots[..len] {
                if k == ref_num {
                    if !trx.header.verify_reference_block(ref_id) {
                        return Err(ChainError::ValidationFailed {
                            block_num: self.block_num,
                            reason: format!(
                                "TaPoS mismatch for ref_block_num={} prefix={} against summary block_id={ref_id}",
                                trx.header.ref_block_num, trx.header.ref_block_prefix
                            ),
                        });
                    }
                    return Ok(());
                }
            }
        }
        let summary =
            state
                .get_block_summary(ref_num)?
                .ok_or_else(|| ChainError::ValidationFailed {
                    block_num: self.block_num,
                    reason: format!("missing block_summary_object for ref_block_num={ref_num}"),
                })?;
        let ref_id = Checksum256(summary.block_id);
        if !trx.header.verify_reference_block(&ref_id) {
            return Err(ChainError::ValidationFailed {
                block_num: self.block_num,
                reason: format!(
                    "TaPoS mismatch for ref_block_num={} prefix={} against summary block_id={ref_id}",
                    trx.header.ref_block_num, trx.header.ref_block_prefix
                ),
            });
        }
        let mut slots = self.cached_tapos.borrow_mut();
        if len < slots.len() {
            slots[len] = (ref_num, ref_id);
            self.cached_tapos_len.set((len + 1) as u8);
        } else {
            slots[0] = (ref_num, ref_id);
        }
        Ok(())
    }
    #[inline]
    fn global_props<B: FinalizedBackend>(
        &self,
        state: &ChainState<B>,
    ) -> Result<(ChainConfig, WasmConfig), ChainError> {
        if let Some(cached) = self.cached_global_props.borrow().as_ref() {
            return Ok(*cached);
        }
        let gp = state.get_global_property()?;
        let pair = match gp {
            Some(g) => (
                g.configuration,
                state_wasm_config_to_frontend(&g.wasm_configuration),
            ),
            None => (default_chain_config(), WasmConfig::SPRING_DEFAULT),
        };
        *self.cached_global_props.borrow_mut() = Some(pair);
        Ok(pair)
    }

    #[inline]
    fn chain_config<B: FinalizedBackend>(
        &self,
        state: &ChainState<B>,
    ) -> Result<ChainConfig, ChainError> {
        Ok(self.global_props(state)?.0)
    }

    #[inline]
    fn invalidate_global_props(&self) {
        *self.cached_global_props.borrow_mut() = None;
    }
}

fn default_chain_config() -> ChainConfig {
    ChainConfig {
        max_block_net_usage: 1_048_576,
        target_block_net_usage_pct: 1_000,
        max_transaction_net_usage: 524_288,
        base_per_transaction_net_usage: 12,
        net_usage_leeway: 500,
        context_free_discount_net_usage_num: 20,
        context_free_discount_net_usage_den: 100,
        max_block_cpu_usage: 200_000,
        target_block_cpu_usage_pct: 1_000,
        max_transaction_cpu_usage: 150_000,
        min_transaction_cpu_usage: 100,
        max_transaction_lifetime: 3_600,
        deferred_trx_expiration_window: 600,
        max_transaction_delay: 45 * 86_400,
        max_inline_action_size: 524_288,
        max_inline_action_depth: 6,
        max_authority_depth: 6,
        max_action_return_value_size: 256,
    }
}

fn load_chain_config<B: FinalizedBackend>(
    state: &ChainState<B>,
) -> Result<ChainConfig, ChainError> {
    Ok(state
        .get_global_property()?
        .map(|g| g.configuration)
        .unwrap_or_else(|| ChainConfig {
            max_block_net_usage: 1_048_576,
            target_block_net_usage_pct: 1_000,
            max_transaction_net_usage: 524_288,
            base_per_transaction_net_usage: 12,
            net_usage_leeway: 500,
            context_free_discount_net_usage_num: 20,
            context_free_discount_net_usage_den: 100,
            max_block_cpu_usage: 200_000,
            target_block_cpu_usage_pct: 1_000,
            max_transaction_cpu_usage: 150_000,
            min_transaction_cpu_usage: 100,
            max_transaction_lifetime: 3_600,
            deferred_trx_expiration_window: 600,
            max_transaction_delay: 3_888_000,
            max_inline_action_size: 524_288,
            max_inline_action_depth: 6,
            max_authority_depth: 6,
            max_action_return_value_size: 256,
        }))
}

fn load_whitelisted_intrinsics<B: FinalizedBackend>(
    state: &ChainState<B>,
) -> Result<Vec<String>, ChainError> {
    if let Some(ps) = state.get_protocol_state()?
        && !ps.whitelisted_intrinsics.is_empty()
    {
        return Ok(ps.whitelisted_intrinsics);
    }
    Ok(whitelisted_intrinsics_for_mask(FEAT_ALL)
        .into_iter()
        .map(str::to_owned)
        .collect())
}

// Apply and setcode must recognize the same protocol-activated extensions even
// when a restored protocol state carries an older whitelist.
fn activated_extension_names(rule_flags: RuleFlags) -> impl Iterator<Item = &'static str> {
    let mldsa = rule_flags
        .is_alcor_mldsa_verify_activated()
        .then_some("mldsa_verify");
    let crypto_v2 = rule_flags
        .is_modern_crypto_v2_activated()
        .then_some(&MODERN_CRYPTO_V2_HOST_SIGNATURES);
    mldsa
        .into_iter()
        .chain(crypto_v2.into_iter().flatten().map(|sig| sig.name))
}

fn load_whitelisted_intrinsics_for_spec<B: FinalizedBackend>(
    state: &ChainState<B>,
    spec: &ChainSpec,
    rule_flags: RuleFlags,
) -> Result<Vec<String>, ChainError> {
    let mut wl = load_whitelisted_intrinsics(state)?;
    for custom in &spec.extensions.custom_intrinsics {
        if !wl.iter().any(|existing| existing == custom) {
            wl.push(custom.clone());
        }
    }
    for name in activated_extension_names(rule_flags) {
        if !wl.iter().any(|existing| existing == name) {
            wl.push(name.to_owned());
        }
    }
    Ok(wl)
}

fn peek_setcode_profile(act: &Action, system_account: Name) -> ProfileId {
    if act.account == system_account && act.name == well_known_name("setcode") {
        let mut r = FcReader::new(&act.data);
        if Name::fc_decode(&mut r).is_ok()
            && let (Ok(vm_type), Ok(vm_version)) = (u8::fc_decode(&mut r), u8::fc_decode(&mut r))
        {
            return ProfileId::new(vm_type, vm_version);
        }
    }
    ProfileId::LEGACY
}

/// Unbounded engine timeout (~1 year in microseconds) used during deterministic block validation
/// (`explicit_billed_cpu_time == true`, matching Spring `transaction_context.cpp:243-263` where
/// `_deadline = time_point::maximum()`). Large enough to never fire on any real block while
/// avoiding `u64::MAX` arithmetic wraps in engine timers.
const UNBOUNDED_ENGINE_DEADLINE_US: u64 = 365 * 24 * 3600 * 1_000_000;

/// Single per-transaction wall-clock execution deadline shared across every action,
/// notification, and inline action within one transaction (`PRR-012` / `PRR-039`).
///
/// Why a transaction's CPU limit armed `TxCpuUsageExceeded` (`3080004`), matching Spring
/// `transaction_context::checktime()` (`transaction_context.cpp:481-532`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TxCpuLimitReason {
    AccountCpuLimit,
    OnChainMaxTransactionCpuUsage,
    UserSpecifiedMaxCpuUsageMs,
    NodeConfiguredMaxTransactionTime,
}

impl TxCpuLimitReason {
    fn spring_suffix(self, limit_us: u64) -> String {
        match self {
            Self::AccountCpuLimit => format!(" reached account cpu limit {limit_us}us"),
            Self::OnChainMaxTransactionCpuUsage => {
                format!(" reached on chain max_transaction_cpu_usage {limit_us}us")
            }
            Self::UserSpecifiedMaxCpuUsageMs => {
                format!(" reached trx specified max_cpu_usage_ms {limit_us}us")
            }
            Self::NodeConfiguredMaxTransactionTime => {
                format!(" reached node configured max-transaction-time {limit_us}us")
            }
        }
    }
}

/// Which limit armed [`TxDeadline`], mirroring Spring `transaction_context::deadline_exception_code`
/// (`transaction_context.cpp:123-249, 558-564`).
///
/// Used exclusively for error reporting (`ChainError` variant + Spring message template) when a
/// deadline fires; budgets, retry classification (`TransientBudget` vs `Permanent`), and
/// subjective billing remain unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeadlineLimit {
    /// `3080004` (`tx_cpu_usage_exceeded`).
    TxCpuUsageExceeded {
        reason: TxCpuLimitReason,
        limit_us: u64,
        subjective_cpu_us: Option<u64>,
    },
    /// `3080005` (`block_cpu_usage_exceeded`).
    BlockCpuUsageExceeded { limit_us: u64 },
    /// `3080006` (`deadline_exception`) — node-imposed wall-clock cutoff (`hard_cap`,
    /// `production_deadline`, HTTP timeout, read-only window) or cooperative cancellation.
    DeadlineException { limit_us: Option<u64> },
    /// `3080008` (`greylist_cpu_usage_exceeded`).
    GreylistCpuUsageExceeded { limit_us: u64 },
    /// `3081001` (`leeway_deadline_exception`).
    LeewayDeadlineExceeded { limit_us: u64 },
}

/// Mirrors Spring `transaction_context` (`transaction_context.cpp:243-263`,
/// `wasm_interface.cpp` `pause_billing_timer` / `resume_billing_timer`):
/// - During deterministic block validation (`ValidateReceipt` / `ImplicitOnblock` inside
///   `apply_block`), [`Self::unbounded`] leaves the wall-clock timer unarmed so consensus
///   validity never depends on local machine speed or Wasmi fallback latency; objective CPU
///   limits are enforced strictly against each block receipt's `cpu_usage_us`.
/// - During speculative admission (`push_transaction`, `send_read_only_transaction`) and
///   block production (`produce_block`), [`Self::from_budget`] enforces a single shared
///   deadline and supports pausing the billing clock across one-time cold WASM compilation
///   (`prepare_on_miss` / `reprepare_software_bounds_fallback`) without ever extending past
///   any `hard_cap` (`production_deadline`).
#[derive(Debug, Clone)]
pub(crate) struct TxDeadline {
    start: Option<Instant>,
    deadline: Option<Instant>,
    hard_cap: Option<Instant>,
    paused: Duration,
    cancel: Option<Arc<AtomicBool>>,
    armed_limit: Option<DeadlineLimit>,
    trx_id: Option<Checksum256>,
    /// True when resource greylist reduced a billed account's CPU limit (`greylist < account`),
    /// mirroring Spring `transaction_context::cpu_limit_due_to_greylist`
    /// (`transaction_context.cpp:191, 525-528`).
    cpu_limit_due_to_greylist: bool,
}

impl TxDeadline {
    #[inline]
    fn unbounded() -> Self {
        Self {
            start: None,
            deadline: None,
            hard_cap: None,
            paused: Duration::ZERO,
            cancel: None,
            armed_limit: None,
            trx_id: None,
            cpu_limit_due_to_greylist: false,
        }
    }

    #[inline]
    #[cfg(test)]
    fn from_budget(start: Instant, budget_us: u64, hard_cap: Option<Instant>) -> Self {
        Self::from_budget_with_cancel_and_limit(start, budget_us, hard_cap, None, None)
    }

    #[inline]
    #[cfg(test)]
    fn from_budget_with_cancel(
        start: Instant,
        budget_us: u64,
        hard_cap: Option<Instant>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Self {
        Self::from_budget_with_cancel_and_limit(start, budget_us, hard_cap, cancel, None)
    }

    #[inline]
    fn from_budget_with_cancel_and_limit(
        start: Instant,
        budget_us: u64,
        hard_cap: Option<Instant>,
        cancel: Option<Arc<AtomicBool>>,
        armed_limit: Option<DeadlineLimit>,
    ) -> Self {
        let raw = start
            .checked_add(Duration::from_micros(budget_us))
            .unwrap_or(start + Duration::from_secs(86_400));
        let (deadline, armed_limit) = match hard_cap {
            Some(cap) if cap < raw => {
                let cap_limit_us = u64::try_from(cap.saturating_duration_since(start).as_micros())
                    .unwrap_or(u64::MAX);
                (
                    cap,
                    Some(DeadlineLimit::DeadlineException {
                        limit_us: Some(cap_limit_us),
                    }),
                )
            }
            Some(cap) => (raw.min(cap), armed_limit),
            None => (raw, armed_limit),
        };
        Self {
            start: Some(start),
            deadline: Some(deadline),
            hard_cap,
            paused: Duration::ZERO,
            cancel,
            armed_limit,
            trx_id: None,
            cpu_limit_due_to_greylist: false,
        }
    }

    #[inline]
    fn with_trx_id(mut self, trx_id: Checksum256) -> Self {
        self.trx_id = Some(trx_id);
        self
    }

    #[inline]
    fn with_cpu_limit_due_to_greylist(mut self, due_to_greylist: bool) -> Self {
        self.cpu_limit_due_to_greylist = due_to_greylist;
        self
    }

    #[inline]
    fn hard_cap_limit_us(&self) -> Option<u64> {
        let start = self.start?;
        let cap = self.hard_cap?;
        Some(u64::try_from(cap.saturating_duration_since(start).as_micros()).unwrap_or(u64::MAX))
    }

    #[inline]
    fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
    }

    #[inline]
    pub(crate) fn is_expired(&self) -> bool {
        self.is_cancelled() || self.deadline.is_some_and(|d| Instant::now() >= d)
    }

    /// Returns `true` iff a node-imposed cutoff fired (cooperative cancellation or `hard_cap`
    /// wall-clock deadline such as an HTTP/P2P caller budget or block production deadline).
    #[inline]
    fn hit_node_cutoff(&self) -> bool {
        self.is_cancelled() || self.hard_cap.is_some_and(|cap| Instant::now() >= cap)
    }

    /// Returns `true` iff a node-imposed cutoff, not the transaction's own budget, is the
    /// limit this deadline stops the transaction at: the transaction was cancelled, or the
    /// hard cap falls strictly before the end of `own_budget_us` of billed time counted from
    /// `tx_start`. A compile pause moves the end of the transaction's budget and leaves the
    /// hard cap where it is.
    ///
    /// The answer comes from the limits and never from the clock, so a trap that is delivered
    /// late cannot turn the node's cutoff into a failure of the transaction. Spring decides
    /// the same way, when it arms the timer and when it resumes it after a pause
    /// (`transaction_context.cpp:220`, `resume_billing_timer`): the block deadline replaces
    /// the transaction's own only when it is strictly earlier.
    fn node_cutoff_binds(&self, tx_start: Instant, own_budget_us: u64) -> bool {
        if self.is_cancelled() {
            return true;
        }
        let Some(cap) = self.hard_cap else {
            return false;
        };
        tx_start
            .checked_add(Duration::from_micros(own_budget_us))
            .and_then(|end| end.checked_add(self.paused))
            .is_none_or(|own_end| cap < own_end)
    }

    #[inline]
    pub(crate) fn remaining_engine_us(&self) -> u64 {
        if self.is_cancelled() {
            return 0;
        }
        match self.deadline {
            None => UNBOUNDED_ENGINE_DEADLINE_US,
            Some(d) => {
                let rem = d.saturating_duration_since(Instant::now()).as_micros();
                u64::try_from(rem).unwrap_or(u64::MAX)
            }
        }
    }

    /// Pauses transaction billing and extends the active deadline by `dur` (clamped by
    /// `hard_cap`, matching Spring `pause_billing_timer` / `resume_billing_timer:561-564`).
    #[inline]
    pub(crate) fn pause_for(&mut self, dur: Duration) {
        self.paused = self.paused.saturating_add(dur);
        if let Some(ref mut d) = self.deadline {
            let extended = d.checked_add(dur).unwrap_or(*d);
            *d = match self.hard_cap {
                Some(cap) if cap < extended => {
                    let cap_limit_us = self.start.map(|s| {
                        u64::try_from(cap.saturating_duration_since(s).as_micros())
                            .unwrap_or(u64::MAX)
                    });
                    self.armed_limit = Some(DeadlineLimit::DeadlineException {
                        limit_us: cap_limit_us,
                    });
                    cap
                }
                Some(cap) => extended.min(cap),
                None => extended,
            };
        }
    }

    /// Elapsed active execution time in microseconds (excluding paused cold-compile windows).
    #[inline]
    fn billed_elapsed_us(&self, tx_start: Instant) -> u64 {
        let active = tx_start.elapsed().saturating_sub(self.paused).as_micros();
        u64::try_from(active).unwrap_or(u64::MAX)
    }
}

/// Why [`PreparedCache::prepare_on_miss_until`] or
/// [`PreparedCache::reprepare_software_bounds_fallback`] returned no module.
enum PrepareMissError {
    Chain(ChainError),
    /// The engine did not finish before the caller's wait limit. Nothing is wrong with the
    /// contract: a compilation of it that was running goes on, and a later transaction
    /// finds it done.
    WaitLimit,
    /// The engine could not start compiling the contract now, and did not wait. Nothing is
    /// wrong with the contract.
    Busy,
}

impl PrepareMissError {
    /// The failure of a transaction that had to stop at `receiver` because of this.
    /// `what` names the compilation: "" for the first one of a contract.
    fn into_tx_error(
        self,
        billing_mode: &TxCpuBillingMode<'_>,
        tx_deadline: &TxDeadline,
        block_num: u32,
        receiver: Name,
        act: &Action,
        what: &str,
    ) -> TxExecError {
        let reason = match self {
            Self::Chain(error) => return TxExecError::NonDeterministic(error),
            Self::WaitLimit => format!(
                "transaction deadline exceeded while {receiver} was being compiled{what} <= {}::{}",
                act.account, act.name
            ),
            // "compiler busy" is what the HTTP API maps to a retryable deadline error.
            Self::Busy => format!(
                "compiler busy: {receiver} is not compiled{what} and no compilation could be started for it <= {}::{}",
                act.account, act.name
            ),
        };
        // Not a failure of the transaction's own making: keep compiler wait/busy reported as
        // `DeadlineExceeded` (`3080006`, HTTP `408`) rather than tx CPU exhaustion while
        // preserving block production's deferral vs self-cap classification.
        match billing_mode {
            TxCpuBillingMode::Producing {
                tx_start,
                tx_self_cap_us,
                own_budget_us,
                greylist_cpu_cap_us,
                subjective_cpu_cap_us,
                remaining_block_cpu_us,
                ..
            } => {
                if tx_deadline.node_cutoff_binds(*tx_start, *own_budget_us)
                    || *remaining_block_cpu_us < *own_budget_us
                {
                    return TxExecError::TransientBudget(ChainError::DeadlineExceeded {
                        block_num,
                        reason,
                    });
                }
                let elapsed_us = tx_deadline.billed_elapsed_us(*tx_start);
                if elapsed_us >= *tx_self_cap_us
                    || subjective_cpu_cap_us.is_some_and(|c| elapsed_us >= c)
                    || greylist_cpu_cap_us.is_some_and(|c| elapsed_us >= c)
                {
                    return TxExecError::Permanent(ChainError::DeadlineExceeded {
                        block_num,
                        reason,
                    });
                }
                TxExecError::TransientBudget(ChainError::DeadlineExceeded { block_num, reason })
            }
            TxCpuBillingMode::SpeculativeSigned { .. } if tx_deadline.hit_node_cutoff() => {
                TxExecError::TransientBudget(ChainError::DeadlineExceeded { block_num, reason })
            }
            _ => TxExecError::Permanent(ChainError::DeadlineExceeded { block_num, reason }),
        }
    }
}

impl From<ChainError> for PrepareMissError {
    fn from(error: ChainError) -> Self {
        Self::Chain(error)
    }
}

fn format_deadline_chain_error(
    limit: DeadlineLimit,
    block_num: u32,
    trx_id: Option<Checksum256>,
    billed_us: u64,
    context: &str,
    cpu_limit_due_to_greylist: bool,
) -> ChainError {
    let id_part = match trx_id {
        Some(id) => format!(" {id}"),
        None => String::new(),
    };
    match limit {
        DeadlineLimit::TxCpuUsageExceeded {
            reason,
            limit_us,
            subjective_cpu_us,
        } => {
            let sub_part = match subjective_cpu_us {
                Some(sub) if sub > 0 => format!(" with a subjective cpu of ({sub} us)"),
                _ => String::new(),
            };
            let suffix = reason.spring_suffix(limit_us);
            // Spring `transaction_context.cpp:525-528`: if `deadline_exception_code ==
            // tx_cpu_usage_exceeded::code_value` and greylist reduced the account CPU limit,
            // throw `greylist_cpu_usage_exceeded` (`3080008`) with `"greylisted "` prepended.
            if cpu_limit_due_to_greylist {
                return ChainError::GreylistCpuUsageExceeded {
                    block_num,
                    reason: format!(
                        "greylisted transaction{id_part} was executing for too long {billed_us}us{sub_part}{suffix}"
                    ),
                };
            }
            ChainError::TxCpuUsageExceeded {
                block_num,
                reason: format!(
                    "transaction{id_part} was executing for too long {billed_us}us{sub_part}{suffix}"
                ),
            }
        }
        DeadlineLimit::GreylistCpuUsageExceeded { limit_us } => {
            ChainError::GreylistCpuUsageExceeded {
                block_num,
                reason: format!(
                    "greylisted transaction{id_part} was executing for too long {billed_us}us reached account cpu limit {limit_us}us"
                ),
            }
        }
        DeadlineLimit::BlockCpuUsageExceeded { limit_us } => ChainError::BlockCpuUsageExceeded {
            block_num,
            reason: format!(
                "not enough time left in block to complete executing transaction {billed_us}us (limit {limit_us}us)"
            ),
        },
        DeadlineLimit::LeewayDeadlineExceeded { limit_us } => ChainError::LeewayDeadlineExceeded {
            block_num,
            reason: format!(
                "the transaction was unable to complete by deadline, but it is possible it could have succeeded if it were allowed to run to completion {billed_us}us (limit {limit_us}us)"
            ),
        },
        DeadlineLimit::DeadlineException { limit_us } => {
            let mut msg = format!("deadline exceeded {billed_us}us");
            if let Some(lim) = limit_us {
                msg.push_str(&format!(" (limit {lim}us)"));
            }
            if !context.is_empty() {
                msg.push_str(": ");
                msg.push_str(context);
            }
            ChainError::DeadlineExceeded {
                block_num,
                reason: msg,
            }
        }
    }
}

/// Names the transaction's own limit that `own_budget_us` came from, for a deadline that was
/// armed without recording one.
fn own_budget_limit(
    own_budget_us: u64,
    subjective_cpu_cap_us: Option<u64>,
    greylist_cpu_cap_us: Option<u64>,
) -> DeadlineLimit {
    let reason = if subjective_cpu_cap_us == Some(own_budget_us) {
        TxCpuLimitReason::AccountCpuLimit
    } else if let Some(limit_us) = greylist_cpu_cap_us.filter(|cap| *cap <= own_budget_us) {
        // Kept without its leeway, so never above the budget it set.
        return DeadlineLimit::GreylistCpuUsageExceeded { limit_us };
    } else {
        TxCpuLimitReason::NodeConfiguredMaxTransactionTime
    };
    DeadlineLimit::TxCpuUsageExceeded {
        reason,
        limit_us: own_budget_us,
        subjective_cpu_us: None,
    }
}

fn classify_deadline_err(
    billing_mode: &TxCpuBillingMode<'_>,
    tx_deadline: &TxDeadline,
    block_num: u32,
    reason: String,
) -> TxExecError {
    let due_to_greylist = tx_deadline.cpu_limit_due_to_greylist;
    if let TxCpuBillingMode::Producing {
        tx_start,
        own_budget_us,
        greylist_cpu_cap_us,
        subjective_cpu_cap_us,
        remaining_block_cpu_us,
        ..
    } = billing_mode
    {
        let elapsed_us = tx_deadline.billed_elapsed_us(*tx_start);
        // A limit of the block, not of the transaction, comes first: the production cutoff
        // or the CPU left in the block. The transaction is deferred however late it was
        // stopped. Spring reports the limit its timer was armed from in the same way
        // (`deadline_exception_code`), and on a tie the transaction's own limit wins.
        if tx_deadline.node_cutoff_binds(*tx_start, (*own_budget_us).min(*remaining_block_cpu_us)) {
            return TxExecError::TransientBudget(format_deadline_chain_error(
                DeadlineLimit::DeadlineException {
                    limit_us: tx_deadline.hard_cap_limit_us(),
                },
                block_num,
                tx_deadline.trx_id,
                elapsed_us,
                &reason,
                due_to_greylist,
            ));
        }
        if *remaining_block_cpu_us < *own_budget_us {
            return TxExecError::TransientBudget(format_deadline_chain_error(
                DeadlineLimit::BlockCpuUsageExceeded {
                    limit_us: *remaining_block_cpu_us,
                },
                block_num,
                tx_deadline.trx_id,
                elapsed_us,
                &reason,
                due_to_greylist,
            ));
        }
        // Neither limit of the block binds, so the deadline was armed from the transaction's own
        // budget and the transaction failed at it. The clock is not asked, so this does not rest on
        // how exactly an engine keeps the deadline.
        let limit = match tx_deadline.armed_limit {
            Some(
                own @ (DeadlineLimit::TxCpuUsageExceeded { .. }
                | DeadlineLimit::GreylistCpuUsageExceeded { .. }
                | DeadlineLimit::LeewayDeadlineExceeded { .. }),
            ) => own,
            _ => own_budget_limit(*own_budget_us, *subjective_cpu_cap_us, *greylist_cpu_cap_us),
        };
        return TxExecError::Permanent(format_deadline_chain_error(
            limit,
            block_num,
            tx_deadline.trx_id,
            elapsed_us,
            &reason,
            due_to_greylist,
        ));
    }
    if let TxCpuBillingMode::SpeculativeSigned {
        tx_start,
        max_time_us,
        greylist_cpu_cap_us,
        subjective_cpu_cap_us,
    } = billing_mode
    {
        let elapsed_us = tx_deadline.billed_elapsed_us(*tx_start);
        if tx_deadline.hit_node_cutoff() {
            return TxExecError::TransientBudget(format_deadline_chain_error(
                DeadlineLimit::DeadlineException {
                    limit_us: tx_deadline.hard_cap_limit_us(),
                },
                block_num,
                tx_deadline.trx_id,
                elapsed_us,
                &reason,
                due_to_greylist,
            ));
        }
        if let Some(armed) = tx_deadline.armed_limit {
            let err = format_deadline_chain_error(
                armed,
                block_num,
                tx_deadline.trx_id,
                elapsed_us,
                &reason,
                due_to_greylist,
            );
            // Block CPU exhaustion is a block-capacity limit, not a failure of the transaction:
            // keep it `TransientBudget` (matching `Producing`) so subjective failure billing never
            // charges the sender while still surfacing `BlockCpuUsageExceeded` (`3080005`).
            return if matches!(armed, DeadlineLimit::BlockCpuUsageExceeded { .. }) {
                TxExecError::TransientBudget(err)
            } else {
                TxExecError::Permanent(err)
            };
        }
        if elapsed_us < *max_time_us
            && let Some(sub_cap) = *subjective_cpu_cap_us
            && elapsed_us >= sub_cap
        {
            return TxExecError::Permanent(format_deadline_chain_error(
                DeadlineLimit::TxCpuUsageExceeded {
                    reason: TxCpuLimitReason::AccountCpuLimit,
                    limit_us: sub_cap,
                    subjective_cpu_us: None,
                },
                block_num,
                tx_deadline.trx_id,
                elapsed_us,
                &reason,
                due_to_greylist,
            ));
        }
        if elapsed_us < *max_time_us
            && let Some(gl_cap) = *greylist_cpu_cap_us
            && elapsed_us >= gl_cap
        {
            return TxExecError::Permanent(format_deadline_chain_error(
                DeadlineLimit::GreylistCpuUsageExceeded { limit_us: gl_cap },
                block_num,
                tx_deadline.trx_id,
                elapsed_us,
                &reason,
                due_to_greylist,
            ));
        }
        return TxExecError::Permanent(format_deadline_chain_error(
            DeadlineLimit::TxCpuUsageExceeded {
                reason: TxCpuLimitReason::NodeConfiguredMaxTransactionTime,
                limit_us: *max_time_us,
                subjective_cpu_us: None,
            },
            block_num,
            tx_deadline.trx_id,
            elapsed_us,
            &reason,
            due_to_greylist,
        ));
    }
    let elapsed_us = tx_deadline
        .start
        .map_or(0, |s| tx_deadline.billed_elapsed_us(s));
    if tx_deadline.hit_node_cutoff() {
        return TxExecError::TransientBudget(format_deadline_chain_error(
            DeadlineLimit::DeadlineException {
                limit_us: tx_deadline.hard_cap_limit_us(),
            },
            block_num,
            tx_deadline.trx_id,
            elapsed_us,
            &reason,
            due_to_greylist,
        ));
    }
    if let Some(armed) = tx_deadline.armed_limit {
        return TxExecError::Permanent(format_deadline_chain_error(
            armed,
            block_num,
            tx_deadline.trx_id,
            elapsed_us,
            &reason,
            due_to_greylist,
        ));
    }
    TxExecError::Permanent(ChainError::DeadlineExceeded { block_num, reason })
}

/// Typed transaction execution failure distinguishing deterministic consensus rejections,
/// genuine transient block-tail deferrals (`PRR-039`), and non-deterministic runtime/state
/// failures that MUST abort block production rather than silently dropping `onblock` (`PRR-087`).
enum TxExecError {
    Permanent(ChainError),
    TransientBudget(ChainError),
    /// Opt-in speculative pending block CPU/NET budget exhausted (never produced during block
    /// validation, scheduled transactions, `onerror`, block production, or default `head` mode).
    SpeculativeBlockFull(ChainError),
    NonDeterministic(ChainError),
    /// Node-stopping local fault (e.g. panic caught inside a profile module override).
    LocalFault(ChainError),
}

impl TxExecError {
    fn into_chain_error(self) -> ChainError {
        match self {
            Self::Permanent(e)
            | Self::TransientBudget(e)
            | Self::SpeculativeBlockFull(e)
            | Self::NonDeterministic(e)
            | Self::LocalFault(e) => e,
        }
    }
}

impl From<ChainError> for TxExecError {
    fn from(err: ChainError) -> Self {
        match err {
            ChainError::LocalFault { .. } => Self::LocalFault(err),
            ChainError::State(_) | ChainError::Spec(_) => Self::NonDeterministic(err),
            other => Self::Permanent(other),
        }
    }
}

impl From<antelope_state::StateError> for TxExecError {
    fn from(err: antelope_state::StateError) -> Self {
        Self::NonDeterministic(ChainError::from(err))
    }
}

/// Spring transaction_context::init fixes the objective NET limits before
/// actions run. Only the eager check includes account leeway. Finalization
/// recomputes account capacity after any resource-limit changes.
/// NET left in the block being built, in bytes: the block NET limit less what the block's
/// transactions were billed so far (Spring `get_block_net_limit`). `rl_state` is the state's
/// `resource_limits_state` row.
fn block_net_left<B: FinalizedBackend>(
    state: &ChainState<B>,
    env: &BlockExecEnv<'_>,
    cfg: &ChainConfig,
    rl_state: Option<antelope_state::types::ResourceLimitsStateRow>,
) -> Result<u64, ChainError> {
    Ok(match (rl_state, env.rl_config(state)?) {
        (Some(rls), Some(rc)) => {
            if env.ignore_pending_block_usage {
                rc.net_limit_parameters.max
            } else {
                rc.net_limit_parameters
                    .max
                    .saturating_sub(rls.pending_net_usage)
            }
        }
        _ => {
            let remaining = env
                .fallback_block_net
                .get()
                .unwrap_or(cfg.max_block_net_usage);
            env.fallback_block_net.set(Some(remaining));
            remaining
        }
    })
}

struct TransactionNetUsage {
    used: u64,
    eager_limit: u64,
    greylist_eager_limit: Option<u64>,
    due_to_block: bool,
    defer_speculative_block_full: bool,
}

impl TransactionNetUsage {
    fn new<B: FinalizedBackend>(
        state: &ChainState<B>,
        env: &BlockExecEnv<'_>,
        cfg: &ChainConfig,
        trx: &Transaction,
        read_only: bool,
        active_greylist: Option<&ResourceGreylist>,
    ) -> Result<Self, ChainError> {
        let rl_state = state.get_resource_limits_state()?;
        let block_remaining = block_net_left(state, env, cfg, rl_state)?;
        let mut transaction_limit = if read_only {
            u64::MAX
        } else {
            u64::from(cfg.max_transaction_net_usage)
        };
        if trx.header.max_net_usage_words.0 != 0 {
            transaction_limit =
                transaction_limit.min(u64::from(trx.header.max_net_usage_words.0) * 8);
        }
        let mut account_limit = u64::MAX;
        let mut greylist_account_limit: Option<u64> = None;
        if !read_only && rl_state.is_some_and(|s| s.total_net_weight != 0) {
            let only_first = env.rule_flags.only_bill_first_authorizer_enabled();
            for auth in trx.actions.iter().flat_map(|a| &a.authorization) {
                let limits = env.rl_limits_cached(state, auth.actor.as_u64())?;
                if let Some(available) = compute_account_net_limit_with_row(
                    state,
                    auth.actor,
                    limits,
                    env.pending_slot.as_u32(),
                    env.block_num,
                )? {
                    account_limit = account_limit.min(available);
                }
                if let Some(gl) = active_greylist
                    && let Some(gl_mult) = gl.effective_multiplier_for(auth.actor)
                    && let Some(gl_available) =
                        compute_account_net_limit_with_row_and_greylist_limit(
                            state,
                            auth.actor,
                            limits,
                            env.pending_slot.as_u32(),
                            env.block_num,
                            gl_mult,
                        )?
                {
                    greylist_account_limit = Some(
                        greylist_account_limit.map_or(gl_available, |prev| prev.min(gl_available)),
                    );
                }
                if only_first {
                    break;
                }
            }
        }
        let account_limit = account_limit.saturating_add(u64::from(cfg.net_usage_leeway));
        let greylist_eager_limit = greylist_account_limit
            .map(|g| g.saturating_add(u64::from(cfg.net_usage_leeway)) / 8 * 8);
        // Chain/header caps win ties with the block limit. Account + leeway
        // must be strictly smaller to change the error class (Spring:132-201).
        let due_to_block = block_remaining < transaction_limit && block_remaining <= account_limit;
        let eager_limit = block_remaining.min(transaction_limit).min(account_limit) / 8 * 8;
        Ok(Self {
            used: 0,
            eager_limit,
            greylist_eager_limit,
            due_to_block,
            defer_speculative_block_full: env.defer_block_budget_exhaustion,
        })
    }

    fn remaining(&self) -> u64 {
        self.eager_limit - self.used
    }

    fn charge(
        &mut self,
        bytes: u64,
        block_num: u32,
        billing_mode: &TxCpuBillingMode<'_>,
    ) -> Result<(), TxExecError> {
        if bytes > self.remaining() {
            let limit = self.eager_limit;
            let attempted = self.used.saturating_add(bytes);
            let reason = if self.due_to_block {
                format!("{BLOCK_NET_EXHAUSTED_REASON} ({attempted} bytes > {limit} bytes)")
            } else {
                format!(
                    "transaction net usage ({attempted} bytes) exceeds objective limit ({limit} bytes)"
                )
            };
            let err = ChainError::ValidationFailed { block_num, reason };
            // Subjective block exhaustion must bypass both scheduled failure
            // handlers. The implicit onblock call has its own rejection rules.
            return Err(if self.due_to_block && self.defer_speculative_block_full {
                TxExecError::SpeculativeBlockFull(err)
            } else if self.due_to_block
                && !matches!(billing_mode, TxCpuBillingMode::ImplicitOnblock)
            {
                TxExecError::TransientBudget(err)
            } else {
                TxExecError::Permanent(err)
            });
        }
        if let Some(gl_limit) = self.greylist_eager_limit {
            let attempted = self.used.saturating_add(bytes);
            if attempted > gl_limit {
                return Err(TxExecError::Permanent(
                    ChainError::GreylistNetUsageExceeded {
                        block_num,
                        reason: format!(
                            "transaction net usage ({attempted} bytes) exceeds greylist limit ({gl_limit} bytes)"
                        ),
                    },
                ));
            }
        }
        self.used += bytes;
        Ok(())
    }
}

enum TxCpuBillingMode<'a> {
    /// Deterministic block validation: receipt header comes directly from the signed block.
    ValidateReceipt(&'a TransactionReceiptHeader),
    /// Deterministic scheduled (`Id` receipt) body attempt (explicit `cpu_usage_us`, PRR-088).
    ValidateScheduledBody { cpu_usage_us: u32 },
    /// Deterministic `eosio::onerror` handler on deferred tx failure (`SoftFail`, PRR-088).
    ValidateOnerror { cpu_usage_us: u32 },
    /// Implicit `eosio::onblock`: billed `cfg.min_transaction_cpu_usage` to `eosio`, `net = 0` (PRR-003).
    ImplicitOnblock,
    /// Speculative signed admission (`push_transaction`): bill measured CPU (`>= min_cpu_us`) and
    /// validate objective & per-account CPU/NET limits against head state (PRR-012).
    SpeculativeSigned {
        tx_start: Instant,
        max_time_us: u64,
        greylist_cpu_cap_us: Option<u64>,
        subjective_cpu_cap_us: Option<u64>,
    },
    /// Speculative read-only execution: zero CPU/NET billing, bounded by shared `TxDeadline` (PRR-012).
    ReadOnly,
    /// Block production: bill measured CPU (`>= min_cpu_us`), enforcing the transaction's own
    /// subjective/objective cap and greylist cap (permanent failure) separately from remaining
    /// block CPU / production deadline (transient deferral, PRR-039).
    Producing {
        tx_start: Instant,
        min_cpu_us: u32,
        tx_self_cap_us: u64,
        /// The billed time the transaction's own limits allow it: the least of
        /// `tx_self_cap_us`, the subjective cap and the greylist cap with its leeway. The
        /// deadline is armed from this, the CPU left in the block and the production cutoff.
        own_budget_us: u64,
        greylist_cpu_cap_us: Option<u64>,
        subjective_cpu_cap_us: Option<u64>,
        remaining_block_cpu_us: u64,
        production_deadline: Option<Instant>,
    },
}

/// Checks top-level transaction actors and actions against local-policy [`TransactionFilterLists`]
/// (called ONLY on speculative signed & locally-produced transactions).
///
/// Matches Spring `apply_context.cpp:86-104`: `check_contract_list` is intentionally NOT called
/// unconditionally here because Spring only checks contract lists when a native handler exists or
/// the receiver account has deployed contract code (`code_hash != 0`).
fn check_transaction_top_level_filters(
    filters: &TransactionFilterLists,
    trx: &Transaction,
    block_num: u32,
) -> Result<(), ChainError> {
    for cfa in &trx.context_free_actions {
        filters.check_action_list(cfa.account, cfa.name, block_num)?;
    }
    for act in &trx.actions {
        for auth in &act.authorization {
            filters.check_actor_list(auth.actor, block_num)?;
        }
        filters.check_action_list(act.account, act.name, block_num)?;
    }
    Ok(())
}

/// Subjective billing lookup parameters for [`compute_min_billed_account_cpu_limit`].
///
/// ## Deliberate Difference from Spring
/// Excluding a candidate transaction's own pending speculative bill (`exclude_trx_id`) and
/// earlier transactions already objectively billed in the same pending block
/// (`already_included_pending_us`) during `produce_block` is a **deliberate difference from
/// Spring**, not Spring parity: Spring's producer calls `get_subjective_bill(first_auth, now)`
/// without exclusion (`producer_plugin.cpp:2598`), so Spring does count a candidate's own
/// speculative bill, whereas this local-only policy intentionally avoids double-counting it
/// during block production. Permanent production failures still preserve `pending_trxs` for
/// parity with Spring (`producer_plugin.cpp:2684` and `subjective_billing.hpp`), where
/// speculative pending entries are cleared only on block inclusion (`on_block`) or transitioned
/// on expiry (`remove_expired`).
struct SubjectiveCpuQuery<'a> {
    engine: &'a SubjectiveBillingEngine,
    lane: SubjectiveBillingLane,
    now_us: i64,
    /// Candidate transaction ID whose own pending speculative bill should be excluded during
    /// block production so a transaction does not compete against its own prior speculative charge.
    exclude_trx_id: Option<Checksum256>,
    /// Per-account pending CPU (µs) of earlier transactions already objectively billed in the
    /// block currently being produced (not yet cleared from `pending_trxs` until block commit).
    already_included_pending_us: Option<&'a BTreeMap<Name, u64>>,
}

/// Computes the minimum objective available CPU budget (microseconds) across all accounts billed
/// by `trx`, honoring block-pending `set_resource_limits` rows (`PRR-002`, `PRR-012`, `PRR-039`),
/// plus an optional greylist-capped CPU limit when `greylist` is active for a billed account,
/// plus an optional subjective-deducted CPU limit when `subjective` has accrued bills for a
/// non-exempt billed account on the given lane.
/// Per-transaction billed-account CPU limits resolved by [`compute_min_billed_account_cpu_limit`].
struct BilledAccountCpuLimits {
    account_cpu_limit: u64,
    greylist_cpu_limit: Option<u64>,
    subjective_cpu_limit: Option<u64>,
    subjective_bill_us: Option<u64>,
}

/// Returns `account_cpu_limit = u64::MAX` (and `None` caps) when all billed accounts have unlimited
/// CPU (`cpu_weight < 0`) or when resource-limit tables are absent.
#[allow(clippy::too_many_arguments)]
fn compute_min_billed_account_cpu_limit<B: FinalizedBackend>(
    state: &ChainState<B>,
    rule_flags: RuleFlags,
    trx: &Transaction,
    pending_slot: u32,
    block_num: u32,
    block_pending_limits: &BTreeMap<u64, antelope_state::types::ResourceLimitsRow>,
    greylist: Option<&ResourceGreylist>,
    subjective: Option<SubjectiveCpuQuery<'_>>,
) -> Result<BilledAccountCpuLimits, ChainError> {
    let active_greylist = greylist.filter(|gl| gl.is_active());
    let mut min_avail = u64::MAX;
    let mut min_greylist_avail: Option<u64> = None;
    let mut min_subjective_avail: Option<u64> = None;
    let mut min_subjective_bill: Option<u64> = None;
    let resolve_row =
        |owner: u64| -> Result<Option<antelope_state::types::ResourceLimitsRow>, ChainError> {
            if let Some(&row) = block_pending_limits.get(&owner) {
                Ok(Some(row))
            } else {
                Ok(state.get_resource_limits(owner)?)
            }
        };
    let mut check_acct = |acct: Name| -> Result<(), ChainError> {
        let row = resolve_row(acct.as_u64())?;
        if let Some(avail) =
            compute_account_cpu_limit_with_row(state, acct, row, pending_slot, block_num)?
        {
            min_avail = min_avail.min(avail);
            if let Some(ref sub) = subjective {
                let already_included = sub
                    .already_included_pending_us
                    .and_then(|map| map.get(&acct).copied())
                    .unwrap_or(0);
                let sub_bill = sub.engine.get_subjective_bill_for_lane_excluding(
                    sub.lane,
                    acct,
                    sub.now_us,
                    sub.exclude_trx_id,
                    already_included,
                );
                if sub_bill > 0 {
                    // Spring `transaction_context.cpp:229`:
                    // `account_cpu_limit - subjective_cpu_bill_us + leeway` ("Add leeway to allow powerup").
                    let leeway = sub.engine.subjective_cpu_leeway_us();
                    let after_sub_with_leeway =
                        (i128::from(avail) - i128::from(sub_bill) + i128::from(leeway)).max(0);
                    let capped = u64::try_from(after_sub_with_leeway).unwrap_or(u64::MAX);
                    if min_subjective_avail.is_none_or(|prev| capped < prev) {
                        min_subjective_avail = Some(capped);
                        min_subjective_bill = Some(sub_bill);
                    }
                }
            }
        }
        if let Some(gl) = active_greylist
            && let Some(gl_mult) = gl.effective_multiplier_for(acct)
            && let Some(gl_avail) = compute_account_cpu_limit_with_row_and_greylist_limit(
                state,
                acct,
                row,
                pending_slot,
                block_num,
                gl_mult,
            )?
        {
            min_greylist_avail =
                Some(min_greylist_avail.map_or(gl_avail, |prev| prev.min(gl_avail)));
        }
        Ok(())
    };
    if rule_flags.only_bill_first_authorizer_enabled() {
        if let Some(first) = trx.first_authorizer() {
            check_acct(first)?;
        }
    } else {
        let mut seen = BTreeSet::new();
        for act in &trx.actions {
            for auth in &act.authorization {
                if seen.insert(auth.actor) {
                    check_acct(auth.actor)?;
                }
            }
        }
    }
    Ok(BilledAccountCpuLimits {
        account_cpu_limit: min_avail,
        greylist_cpu_limit: min_greylist_avail,
        subjective_cpu_limit: min_subjective_avail,
        subjective_bill_us: min_subjective_bill,
    })
}

/// Receipt leaves in execution order (which can differ from action ordinal order).
/// Legacy leaves are only needed when replaying legacy or transitional blocks.
struct ActionReceiptDigests {
    savanna: Vec<Checksum256>,
    legacy: Vec<Checksum256>,
}

impl ActionReceiptDigests {
    fn with_capacity(capacity: usize, collect_legacy: bool) -> Self {
        Self {
            savanna: Vec::with_capacity(capacity),
            legacy: Vec::with_capacity(if collect_legacy { capacity } else { 0 }),
        }
    }

    fn extend(&mut self, other: Self) {
        self.savanna.extend(other.savanna);
        self.legacy.extend(other.legacy);
    }
}

// Delayed inputs charge RAM on the transaction, separate from individual action traces.
type ExecutedTxOutput = (
    TransactionTrace,
    ActionReceiptDigests,
    TxPolicyProposals,
    BTreeMap<u64, antelope_state::types::ResourceLimitsRow>,
    Option<(Name, i64)>,
);

#[allow(clippy::too_many_arguments)]
fn execute_packed_input_transaction<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    wasm_cache: &mut PreparedCache,
    env: &BlockExecEnv<'_>,
    chain_id: &Checksum256,
    packed: &PackedTransaction,
    tx_index: usize,
    pre_recovered: Option<&PreRecoveredBlock>,
    block_pre_matched: bool,
    expected_receipt: &TransactionReceiptHeader,
    capture_tx_access_log: bool,
) -> Result<(ExecutedTxOutput, Option<TxAccessRecord>), ChainError> {
    // Cryptographically verify any supplied `PreRecoveredTx` against `(chain_id, spec, packed_trx_sha256)`.
    // When `block_pre_matched` is true, `apply_parsed_block_inner` already verified exact structural
    // equality of `block.transactions`, avoiding a redundant per-tx SHA-256 while still verifying
    // `(chain_id, spec)` fail-closed!
    let matched_pre = if block_pre_matched {
        pre_recovered.and_then(|pb| pb.lookup_block_matched(tx_index, chain_id, env.spec))
    } else {
        pre_recovered.and_then(|pb| pb.lookup_verified(tx_index, chain_id, env.spec, packed))
    };
    let sync_unpacked = if matched_pre.is_none() {
        let trx = packed
            .unpack_transaction()
            .map_err(|e| ChainError::ValidationFailed {
                block_num: env.block_num,
                reason: format!("failed unpacking packed_transaction: {e}"),
            })?;
        let context_free_data =
            packed
                .unpack_context_free_data()
                .map_err(|e| ChainError::ValidationFailed {
                    block_num: env.block_num,
                    reason: format!("failed unpacking packed_context_free_data: {e}"),
                })?;
        let trx_id = trx.id().map_err(|e| ChainError::ValidationFailed {
            block_num: env.block_num,
            reason: format!("failed computing transaction id: {e}"),
        })?;
        Some((trx, context_free_data, trx_id))
    } else {
        None
    };
    let (trx, context_free_data, trx_id) = match (matched_pre, &sync_unpacked) {
        (Some(pre), _) => (pre.transaction(), pre.context_free_data(), pre.tx_id()),
        (None, Some((trx, cfd, trx_id))) => (trx, cfd.as_slice(), *trx_id),
        (None, None) => unreachable!("sync_unpacked populated whenever matched_pre is None"),
    };

    if env.rule_flags.disable_deferred_trxs_stage1_enabled() && trx.header.delay_sec.0 != 0 {
        return Err(ChainError::ValidationFailed {
            block_num: env.block_num,
            reason: format!(
                "delayed transaction {trx_id} disallowed after DISABLE_DEFERRED_TRXS_STAGE_1"
            ),
        });
    }
    if !trx.transaction_extensions.is_empty() {
        return Err(ChainError::ValidationFailed {
            block_num: env.block_num,
            reason: format!("disallowed transaction extensions on {trx_id}"),
        });
    }

    let cfg = env.chain_config(state)?;
    validate_transaction_expiration(
        trx,
        env.pending_block_time_us,
        cfg.max_transaction_lifetime,
        env.block_num,
    )?;
    env.validate_tapos_cached(state, trx)?;
    record_input_transaction(state, &trx_id, trx.header.expiration, env.block_num)?;
    env.validate_referenced_accounts_cached(state, trx, false)?;

    // Recover/verify signing keys (strictly gated by `ChainSpec.extensions.key_types`) and
    // verify all action authorizations (`SB-08`: explicit gate!).
    let lookup = CachedPermissionLookup { state, env };
    let sync_recovered_keys;
    let recovered_keys: &BTreeSet<WirePublicKey> = if let Some(pre) = matched_pre
        && pre.pq_bindings_still_valid(&lookup, cfg.max_authority_depth)
    {
        pre.recovered_keys()
    } else {
        sync_recovered_keys = resolve_transaction_keys_for_spec(
            &lookup,
            trx,
            &packed.signatures,
            chain_id,
            context_free_data,
            false,
            cfg.max_authority_depth,
            env.spec,
            env.block_num,
        )?;
        &sync_recovered_keys
    };
    let auth_cfg = AuthCheckConfig {
        max_authority_depth: cfg.max_authority_depth,
        max_transaction_delay_sec: cfg.max_transaction_delay,
        provided_delay_us: i64::from(trx.header.delay_sec.0).saturating_mul(1_000_000),
        allow_unused_keys: false,
        fix_linkauth_restriction_activated: env.rule_flags.fix_linkauth_restriction_enabled(),
        block_num: env.block_num,
    };
    check_actions_authorization_for_system(
        &lookup,
        &trx.actions,
        recovered_keys,
        &BTreeSet::new(),
        &BTreeSet::new(),
        &auth_cfg,
        env.system_accounts,
    )?;
    let authorization_verified = true;
    debug_assert!(authorization_verified);

    let net_cfg = NetBillingConfig {
        base_per_transaction_net_usage: cfg.base_per_transaction_net_usage,
        context_free_discount_net_usage_num: cfg.context_free_discount_net_usage_num,
        context_free_discount_net_usage_den: cfg.context_free_discount_net_usage_den,
    };
    let initial_net_usage = calculate_initial_net_usage(packed, trx, &net_cfg, env.block_num)?;

    let mut collector = capture_tx_access_log.then(TxAccessCollector::new);
    let out = execute_transaction_body(
        state,
        wasm_cache,
        env,
        trx,
        context_free_data,
        Some(trx_id),
        false, // not implicit
        false, // not scheduled
        false, // not read-only
        initial_net_usage,
        // Spring block validation (`explicit_billed_cpu_time == true`):
        // consensus validity never depends on local wall-clock speed.
        &mut TxDeadline::unbounded(),
        TxCpuBillingMode::ValidateReceipt(expected_receipt),
        collector.as_mut(),
    )
    .map_err(TxExecError::into_chain_error)?;
    let access_record = collector.map(|c| {
        let billed =
            collect_billed_accounts(trx, env.rule_flags.only_bill_first_authorizer_enabled());
        c.into_record(
            env.block_num,
            tx_index as u32,
            trx_id,
            expected_receipt.status,
            expected_receipt.cpu_usage_us,
            expected_receipt.net_usage_words.0,
            trx.first_authorizer(),
            &billed,
        )
    });
    Ok((out, access_record))
}

/// Maps an undone priority-lane execution error to [`LaneAttemptEnd`] so
/// [`lane_attempt_was_own_doing`] classifies cap stops by the armed limit / error kind rather
/// than wall-clock `attempt_us >= cap_us`.
fn classify_lane_attempt_end(err: &TxExecError) -> LaneAttemptEnd {
    match err {
        TxExecError::Permanent(_) => LaneAttemptEnd::Failed,
        TxExecError::TransientBudget(ChainError::BlockCpuUsageExceeded { .. }) => {
            LaneAttemptEnd::BlockCpuExceeded
        }
        TxExecError::TransientBudget(_) => LaneAttemptEnd::TransientOther,
        TxExecError::SpeculativeBlockFull(_) | TxExecError::NonDeterministic(_) => {
            LaneAttemptEnd::Other
        }
        TxExecError::LocalFault(_) => unreachable!("LocalFault is returned before lane handling"),
    }
}

/// `true` iff a transaction undone in block production could not fit in the block: it was
/// stopped by the CPU left in the block or needs more NET than the block has left. The
/// production deadline, the transaction's own limits and every other failure are not that.
fn is_block_exhausted_failure(err: &TxExecError) -> bool {
    match err {
        TxExecError::TransientBudget(ChainError::BlockCpuUsageExceeded { .. })
        | TxExecError::SpeculativeBlockFull(_) => true,
        TxExecError::TransientBudget(ChainError::ValidationFailed { reason, .. }) => {
            reason.starts_with(BLOCK_NET_EXHAUSTED_REASON)
        }
        _ => false,
    }
}

/// An undone producer priority lane attempt to charge to its accounts' subjective CPU once the
/// block has run every candidate.
struct LaneAttemptCharge {
    origin: SubjectiveBillingLane,
    accounts: Vec<Name>,
    attempt_us: u64,
    authorization_verified: bool,
}

/// Failure outcome surfaced from [`execute_packed_input_transaction_producing`] carrying the
/// SB-08 `authorization_verified` gate so local production NEVER bills subjective failure CPU or
/// increments failure counters for unauthenticated transactions.
struct ProducingTxFailure {
    err: TxExecError,
    authorization_verified: bool,
    elapsed_us: u64,
    min_cpu_us: u32,
    /// Objective CPU limit (µs) of the billed accounts when the attempt was admitted, once known;
    /// lets the caller count a failed attempt's run beyond it as leeway debt.
    objective_account_cpu_limit_us: Option<u64>,
}

/// Executes a candidate mempool [`PackedTransaction`] while producing a block, enforcing a single
/// per-transaction wall-clock deadline (`min(max_transaction_time, max_transaction_cpu_usage,
/// trx.max_cpu_usage_ms, account_cpu_limit, remaining_block_cpu, production_deadline)`) across
/// all actions, notifications, and inline actions (`PRR-039`), and returning a typed
/// [`ProducingTxFailure`] distinguishing permanent rejections from transient block-tail deferrals
/// and preserving the SB-08 `authorization_verified` invariant.
#[allow(clippy::too_many_arguments)]
fn execute_packed_input_transaction_producing<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    wasm_cache: &mut PreparedCache,
    env: &BlockExecEnv<'_>,
    chain_id: &Checksum256,
    packed: &PackedTransaction,
    trx: &Transaction,
    trx_id: Checksum256,
    pre_recovered: Option<&PreRecoveredTx>,
    pre_digest: Option<Checksum256>,
    initial_net_usage: u64,
    remaining_block_cpu_us: u64,
    production_deadline: Option<Instant>,
    subjective_billing: &SubjectiveBillingEngine,
    tx_lane: SubjectiveBillingLane,
    block_included_pending_us: &BTreeMap<Name, u64>,
) -> Result<ExecutedTxOutput, ProducingTxFailure> {
    let tx_start = Instant::now();
    // SB-08: explicitly reset `authorization_verified = false` at the start of every attempt;
    // flip `true` ONLY after `check_actions_authorization_for_system` succeeds.
    let mut authorization_verified = false;
    let mut min_cpu_us = 0u32;
    let objective_account_cpu_limit_us = std::cell::Cell::new(None::<u64>);
    let make_fail = |err: TxExecError, auth_ok: bool, min_cpu: u32| ProducingTxFailure {
        err,
        authorization_verified: auth_ok,
        elapsed_us: u64::try_from(tx_start.elapsed().as_micros()).unwrap_or(u64::MAX),
        min_cpu_us: min_cpu,
        objective_account_cpu_limit_us: objective_account_cpu_limit_us.get(),
    };

    let verified_pre = pre_recovered.filter(|pre| match pre_digest {
        Some(digest) => pre.matches_prehashed(chain_id, spec_key_types_mask(env.spec), &digest),
        None => pre.matches(chain_id, env.spec, packed),
    });
    let sync_cfd = if verified_pre.is_none() {
        Some(packed.unpack_context_free_data().map_err(|e| {
            make_fail(
                TxExecError::Permanent(ChainError::ValidationFailed {
                    block_num: env.block_num,
                    reason: format!("failed unpacking packed_context_free_data: {e}"),
                }),
                authorization_verified,
                min_cpu_us,
            )
        })?)
    } else {
        None
    };
    let context_free_data: &[Vec<u8>] = match (verified_pre, &sync_cfd) {
        (Some(pre), _) => pre.context_free_data(),
        (None, Some(cfd)) => cfd.as_slice(),
        (None, None) => unreachable!("sync_cfd populated whenever verified_pre is None"),
    };
    if env.rule_flags.disable_deferred_trxs_stage1_enabled() && trx.header.delay_sec.0 != 0 {
        return Err(make_fail(
            TxExecError::Permanent(ChainError::ValidationFailed {
                block_num: env.block_num,
                reason: format!(
                    "delayed transaction {trx_id} disallowed after DISABLE_DEFERRED_TRXS_STAGE_1"
                ),
            }),
            authorization_verified,
            min_cpu_us,
        ));
    }
    if !trx.transaction_extensions.is_empty() {
        return Err(make_fail(
            TxExecError::Permanent(ChainError::ValidationFailed {
                block_num: env.block_num,
                reason: format!("disallowed transaction extensions on {trx_id}"),
            }),
            authorization_verified,
            min_cpu_us,
        ));
    }

    let cfg = env
        .chain_config(state)
        .map_err(|e| make_fail(e.into(), authorization_verified, min_cpu_us))?;
    min_cpu_us = cfg.min_transaction_cpu_usage;
    validate_transaction_expiration(
        trx,
        env.pending_block_time_us,
        cfg.max_transaction_lifetime,
        env.block_num,
    )
    .map_err(|e| make_fail(e.into(), authorization_verified, min_cpu_us))?;
    env.validate_tapos_cached(state, trx)
        .map_err(|e| make_fail(e.into(), authorization_verified, min_cpu_us))?;
    record_input_transaction(state, &trx_id, trx.header.expiration, env.block_num)
        .map_err(|e| make_fail(e.into(), authorization_verified, min_cpu_us))?;
    env.validate_referenced_accounts_cached(state, trx, false)
        .map_err(|e| make_fail(e.into(), authorization_verified, min_cpu_us))?;

    if let Some(filters) = env.filter_lists.filter(|fl| !fl.is_empty()) {
        check_transaction_top_level_filters(filters, trx, env.block_num).map_err(|e| {
            make_fail(
                TxExecError::Permanent(e),
                authorization_verified,
                min_cpu_us,
            )
        })?;
    }

    let lookup = CachedPermissionLookup { state, env };
    let sync_recovered_keys;
    let recovered_keys: &BTreeSet<WirePublicKey> = if let Some(pre) = verified_pre
        && pre.pq_bindings_still_valid(&lookup, cfg.max_authority_depth)
    {
        pre.recovered_keys()
    } else {
        sync_recovered_keys = resolve_transaction_keys_for_spec(
            &lookup,
            trx,
            &packed.signatures,
            chain_id,
            context_free_data,
            false,
            cfg.max_authority_depth,
            env.spec,
            env.block_num,
        )
        .map_err(|e| make_fail(e.into(), authorization_verified, min_cpu_us))?;
        &sync_recovered_keys
    };
    let auth_cfg = AuthCheckConfig {
        max_authority_depth: cfg.max_authority_depth,
        max_transaction_delay_sec: cfg.max_transaction_delay,
        provided_delay_us: i64::from(trx.header.delay_sec.0).saturating_mul(1_000_000),
        allow_unused_keys: false,
        fix_linkauth_restriction_activated: env.rule_flags.fix_linkauth_restriction_enabled(),
        block_num: env.block_num,
    };
    check_actions_authorization_for_system(
        &lookup,
        &trx.actions,
        recovered_keys,
        &BTreeSet::new(),
        &BTreeSet::new(),
        &auth_cfg,
        env.system_accounts,
    )
    .map_err(|e| make_fail(e.into(), authorization_verified, min_cpu_us))?;
    // SB-08: authorization verified! Any non-transient failure from here onward may be billed.
    authorization_verified = true;

    // Compute per-transaction self cap (`min(max_transaction_time, max_transaction_cpu_usage,
    // trx.max_cpu_usage_ms, billed account CPU limit + leeway)`) vs transient block/slot limits
    // (PRR-039).
    let mut tx_self_cap_us = env
        .deadline_us
        .min(u64::from(cfg.max_transaction_cpu_usage));
    if trx.header.max_cpu_usage_ms > 0 {
        tx_self_cap_us =
            tx_self_cap_us.min(u64::from(trx.header.max_cpu_usage_ms).saturating_mul(1_000));
    }
    let BilledAccountCpuLimits {
        account_cpu_limit: acct_cpu_limit,
        greylist_cpu_limit,
        subjective_cpu_limit,
        subjective_bill_us,
    } = compute_min_billed_account_cpu_limit(
        state,
        env.rule_flags,
        trx,
        env.pending_slot.as_u32(),
        env.block_num,
        &env.block_pending_limits.borrow(),
        env.resource_greylist,
        Some(SubjectiveCpuQuery {
            engine: subjective_billing,
            lane: tx_lane,
            now_us: env.pending_block_time_us,
            exclude_trx_id: Some(trx_id),
            already_included_pending_us: (!block_included_pending_us.is_empty())
                .then_some(block_included_pending_us),
        }),
    )
    .map_err(|e| make_fail(e.into(), authorization_verified, min_cpu_us))?;
    objective_account_cpu_limit_us.set(Some(acct_cpu_limit));
    let effective_subjective_cap = subjective_cpu_limit.map(|s| s.min(tx_self_cap_us));
    let min_cpu = u64::from(cfg.min_transaction_cpu_usage);
    // Spring gives the billed accounts the subjective leeway up front (transaction_context.cpp:205
    // and :227, "Add leeway to allow powerup"): an account with no CPU left may rent some in this
    // very transaction. The objective limits are checked again once the actions have run, against
    // the limits they left.
    //
    // The leeway is an allowance, not a fresh grant per attempt: what the billed accounts already
    // used up in failed transactions is taken off it (leeway debt, local policy).
    let leeway_us = subjective_billing.effective_leeway_us(
        &collect_billed_accounts(trx, env.rule_flags.only_bill_first_authorizer_enabled()),
        env.pending_block_time_us,
    );
    let leeway_debt_us = subjective_billing
        .subjective_cpu_leeway_us()
        .saturating_sub(leeway_us);
    let account_cap_us = acct_cpu_limit.saturating_add(leeway_us);
    if account_cap_us < min_cpu {
        return Err(make_fail(
            TxExecError::Permanent(ChainError::ValidationFailed {
                block_num: env.block_num,
                reason: leeway_refusal_reason(
                    trx_id,
                    acct_cpu_limit,
                    leeway_us,
                    leeway_debt_us,
                    min_cpu,
                ),
            }),
            authorization_verified,
            min_cpu_us,
        ));
    }
    if let Some(sub_cpu) = effective_subjective_cap
        && sub_cpu < min_cpu
    {
        return Err(make_fail(
            TxExecError::Permanent(ChainError::TxCpuUsageExceeded {
                block_num: env.block_num,
                reason: format!(
                    "transaction {trx_id} account CPU limit after subjective billing ({sub_cpu}us) is below minimum ({min_cpu}us)"
                ),
            }),
            authorization_verified,
            min_cpu_us,
        ));
    }
    if let Some(gl_cpu) = greylist_cpu_limit
        && gl_cpu < min_cpu
    {
        return Err(make_fail(
            TxExecError::Permanent(ChainError::GreylistCpuUsageExceeded {
                block_num: env.block_num,
                reason: format!(
                    "transaction {trx_id} greylisted account CPU limit ({gl_cpu}us) is below minimum ({min_cpu}us)"
                ),
            }),
            authorization_verified,
            min_cpu_us,
        ));
    }
    tx_self_cap_us = tx_self_cap_us.min(account_cap_us);

    let elapsed_us = u64::try_from(tx_start.elapsed().as_micros()).unwrap_or(u64::MAX);
    let initial_cpu = elapsed_us.max(min_cpu);
    if initial_cpu > tx_self_cap_us {
        return Err(make_fail(
            TxExecError::Permanent(ChainError::ValidationFailed {
                block_num: env.block_num,
                reason: format!(
                    "transaction {trx_id} exceeds per-transaction CPU limit ({initial_cpu}us > {tx_self_cap_us}us)"
                ),
            }),
            authorization_verified,
            min_cpu_us,
        ));
    }
    if let Some(sub_cpu) = effective_subjective_cap
        && initial_cpu > sub_cpu
    {
        return Err(make_fail(
            TxExecError::Permanent(ChainError::TxCpuUsageExceeded {
                block_num: env.block_num,
                reason: format!(
                    "transaction {trx_id} exceeds subjective CPU limit ({initial_cpu}us > {sub_cpu}us)"
                ),
            }),
            authorization_verified,
            min_cpu_us,
        ));
    }
    if let Some(gl_cpu) = greylist_cpu_limit
        && initial_cpu > gl_cpu
    {
        return Err(make_fail(
            TxExecError::Permanent(ChainError::GreylistCpuUsageExceeded {
                block_num: env.block_num,
                reason: format!(
                    "transaction {trx_id} exceeds greylist CPU limit ({initial_cpu}us > {gl_cpu}us)"
                ),
            }),
            authorization_verified,
            min_cpu_us,
        ));
    }
    if initial_cpu > remaining_block_cpu_us {
        return Err(make_fail(
            TxExecError::TransientBudget(ChainError::BlockCpuUsageExceeded {
                block_num: env.block_num,
                reason: format!(
                    "transaction {trx_id} exceeds remaining block CPU budget ({initial_cpu}us > {remaining_block_cpu_us}us)"
                ),
            }),
            authorization_verified,
            min_cpu_us,
        ));
    }
    let remaining_prod_us = match production_deadline {
        Some(cutoff) => {
            let rem = cutoff.saturating_duration_since(tx_start).as_micros();
            if rem == 0 {
                return Err(make_fail(
                    TxExecError::TransientBudget(ChainError::ValidationFailed {
                        block_num: env.block_num,
                        reason: format!("transaction {trx_id} reached block production deadline"),
                    }),
                    authorization_verified,
                    min_cpu_us,
                ));
            }
            u64::try_from(rem).unwrap_or(u64::MAX)
        }
        None => u64::MAX,
    };

    // The transaction's own limits first, kept apart from the block's: which of the two the
    // deadline was armed from decides whether a stop defers the transaction or fails it.
    let mut own_budget_us = tx_self_cap_us;
    // `effective_subjective_cap` already includes `+ leeway_us` (Spring transaction_context.cpp:229).
    if let Some(sub_cap) = effective_subjective_cap {
        own_budget_us = own_budget_us.min(sub_cap);
    }
    if let Some(gl_cpu) = greylist_cpu_limit {
        own_budget_us = own_budget_us.min(gl_cpu.saturating_add(leeway_us));
    }
    // Record which limit armed `TxDeadline` following Spring v1.2.2 precedence
    // (`transaction_context.cpp:123-249`) without altering any computed budget.
    let mut armed_budget = remaining_block_cpu_us;
    let mut armed_limit = DeadlineLimit::BlockCpuUsageExceeded {
        limit_us: remaining_block_cpu_us,
    };
    let on_chain_max = u64::from(cfg.max_transaction_cpu_usage);
    if on_chain_max <= armed_budget {
        armed_budget = on_chain_max;
        armed_limit = DeadlineLimit::TxCpuUsageExceeded {
            reason: TxCpuLimitReason::OnChainMaxTransactionCpuUsage,
            limit_us: on_chain_max,
            subjective_cpu_us: None,
        };
    }
    if trx.header.max_cpu_usage_ms > 0 {
        let user_us = u64::from(trx.header.max_cpu_usage_ms).saturating_mul(1_000);
        if user_us <= armed_budget {
            armed_budget = user_us;
            armed_limit = DeadlineLimit::TxCpuUsageExceeded {
                reason: TxCpuLimitReason::UserSpecifiedMaxCpuUsageMs,
                limit_us: user_us,
                subjective_cpu_us: None,
            };
        }
    }
    if account_cap_us <= armed_budget {
        armed_budget = account_cap_us;
        // Spring `transaction_context.cpp:205-208`: any `(account_cpu_limit + leeway)` cap arms
        // `leeway_deadline_exception` (`3081001`) regardless of whether `leeway_us == 0` or `> 0`.
        armed_limit = DeadlineLimit::LeewayDeadlineExceeded {
            limit_us: account_cap_us,
        };
    }
    if env.deadline_us <= armed_budget {
        armed_budget = env.deadline_us;
        armed_limit = DeadlineLimit::TxCpuUsageExceeded {
            reason: TxCpuLimitReason::NodeConfiguredMaxTransactionTime,
            limit_us: env.deadline_us,
            subjective_cpu_us: None,
        };
    }
    if let Some(sub_cap) = effective_subjective_cap
        && (sub_cap < armed_budget
            || (sub_cap == armed_budget
                && matches!(armed_limit, DeadlineLimit::BlockCpuUsageExceeded { .. })))
    {
        armed_budget = sub_cap;
        armed_limit = DeadlineLimit::TxCpuUsageExceeded {
            reason: TxCpuLimitReason::AccountCpuLimit,
            limit_us: sub_cap,
            subjective_cpu_us: subjective_bill_us,
        };
    }
    // Spring `transaction_context.cpp:189-191, 205-208` folds greylist into `account_cpu_limit`
    // and takes the same `leeway_deadline_exception` (`3081001`) arm.
    if let Some(gl_cpu) = greylist_cpu_limit {
        let gl_cap = gl_cpu.saturating_add(leeway_us);
        if gl_cap < armed_budget
            || (gl_cap == armed_budget
                && matches!(armed_limit, DeadlineLimit::BlockCpuUsageExceeded { .. }))
        {
            armed_budget = gl_cap;
            armed_limit = DeadlineLimit::LeewayDeadlineExceeded { limit_us: gl_cap };
        }
    }
    if let Some(cutoff) = production_deadline {
        let pre_cutoff_end = tx_start
            .checked_add(Duration::from_micros(armed_budget))
            .unwrap_or(tx_start + Duration::from_secs(86_400));
        if cutoff < pre_cutoff_end {
            armed_limit = DeadlineLimit::DeadlineException {
                limit_us: Some(remaining_prod_us),
            };
        }
    }
    let effective_budget_us = own_budget_us
        .min(remaining_block_cpu_us)
        .min(remaining_prod_us)
        .max(1);
    let cpu_limit_due_to_greylist = greylist_cpu_limit.is_some_and(|gl| gl < acct_cpu_limit);
    let mut tx_deadline = TxDeadline::from_budget_with_cancel_and_limit(
        tx_start,
        effective_budget_us,
        production_deadline,
        None,
        Some(armed_limit),
    )
    .with_trx_id(trx_id)
    .with_cpu_limit_due_to_greylist(cpu_limit_due_to_greylist);

    execute_transaction_body(
        state,
        wasm_cache,
        env,
        trx,
        context_free_data,
        Some(trx_id),
        false,
        false,
        false,
        initial_net_usage,
        &mut tx_deadline,
        TxCpuBillingMode::Producing {
            tx_start,
            min_cpu_us: cfg.min_transaction_cpu_usage,
            tx_self_cap_us,
            own_budget_us,
            greylist_cpu_cap_us: greylist_cpu_limit,
            subjective_cpu_cap_us: effective_subjective_cap,
            remaining_block_cpu_us,
            production_deadline,
        },
        None,
    )
    .map_err(|err| ProducingTxFailure {
        err,
        authorization_verified,
        // Deliberate divergence from Spring: exclude paused cold-compile windows on failure
        // consistently with subjective success billing and `SpeculativeTrxEnv::run`.
        elapsed_us: tx_deadline.billed_elapsed_us(tx_start),
        min_cpu_us,
        objective_account_cpu_limit_us: objective_account_cpu_limit_us.get(),
    })
}

fn ship_extras_for_success(
    trace: &TransactionTrace,
    elapsed: Duration,
    partial_header: Option<(TransactionHeader, Vec<antelope_primitives::Extension>)>,
    account_ram_delta: Option<(Name, i64)>,
) -> ShipTraceExtras {
    let action_count = trace.action_traces.len();
    ShipTraceExtras {
        partial_header,
        account_ram_delta,
        except: None,
        error_code: None,
        failed_dtrx_trace: None,
        action_errors: vec![(None, None); action_count],
        elapsed_us: i64::try_from(elapsed.as_micros()).unwrap_or(i64::MAX),
        action_elapsed_us: trace
            .action_traces
            .iter()
            .map(|a| i64::try_from(a.elapsed_us).unwrap_or(i64::MAX))
            .collect(),
    }
}

/// Whether Spring's `transaction_context::init` rejects an explicit CPU bill for a
/// scheduled transaction with `tx_cpu_usage_exceeded`, which happens before the billed
/// accounts are recorded (`transaction_context.cpp:118-170`, `583-620`).
///
/// The objective limit starts at the CPU left in the block. It becomes a transaction
/// cap only when `max_transaction_cpu_usage` or the header's `max_cpu_usage_ms` is at
/// or below it. A bill above a limit that is still the block's own is
/// `block_cpu_usage_exceeded`, which Spring treats as subjective and which the block
/// charge rejects, so it is not reported here.
fn scheduled_cpu_bill_exceeds_transaction_cap(
    cfg: &ChainConfig,
    rl_cfg: Option<&antelope_state::types::ResourceLimitsConfigRow>,
    rl_state: Option<&antelope_state::types::ResourceLimitsStateRow>,
    trx: &Transaction,
    billed_cpu_us: u64,
) -> bool {
    if billed_cpu_us == 0 {
        return false;
    }
    let mut limit = match (rl_state, rl_cfg) {
        (Some(rls), Some(rc)) => rc
            .cpu_limit_parameters
            .max
            .saturating_sub(rls.pending_cpu_usage),
        _ => u64::from(cfg.max_block_cpu_usage),
    };
    let mut limited_by_transaction = false;
    let max_transaction_cpu = u64::from(cfg.max_transaction_cpu_usage);
    if max_transaction_cpu <= limit {
        limit = max_transaction_cpu;
        limited_by_transaction = true;
    }
    if trx.header.max_cpu_usage_ms > 0 {
        let header_cpu = u64::from(trx.header.max_cpu_usage_ms).saturating_mul(1_000);
        if header_cpu <= limit {
            limit = header_cpu;
            limited_by_transaction = true;
        }
    }
    limited_by_transaction && billed_cpu_us > limit
}

/// Wording of the up-front refusal for a transaction whose billed accounts cannot cover the
/// minimum CPU even with the leeway they currently get.
fn leeway_refusal_reason(
    trx_id: Checksum256,
    acct_cpu_limit: u64,
    leeway_us: u64,
    leeway_debt_us: u64,
    min_cpu: u64,
) -> String {
    let account_cap_us = acct_cpu_limit.saturating_add(leeway_us);
    let mut reason = format!(
        "transaction {trx_id} billed account CPU limit ({acct_cpu_limit}us + {leeway_us}us leeway = {account_cap_us}us) is below minimum ({min_cpu}us)"
    );
    if leeway_debt_us > 0 {
        reason.push_str(&format!(
            "; {leeway_debt_us}us of the leeway is used up by earlier failed transactions billed to the account and returns as that debt decays"
        ));
    }
    reason
}

fn collect_billed_accounts(trx: &Transaction, only_bill_first_authorizer: bool) -> Vec<Name> {
    if only_bill_first_authorizer {
        trx.first_authorizer().into_iter().collect()
    } else {
        let mut set = BTreeSet::new();
        for act in &trx.actions {
            for auth in &act.authorization {
                set.insert(auth.actor);
            }
        }
        set.into_iter().collect()
    }
}

/// Store delayed input inside the current transaction undo session. The
/// retirement NET charge is already included by calculate_initial_net_usage.
fn schedule_delayed_input<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    env: &BlockExecEnv<'_>,
    trx: &Transaction,
    id: &Checksum256,
) -> Result<(Name, i64), ChainError> {
    let invalid = |reason: &str| ChainError::ValidationFailed {
        block_num: env.block_num,
        reason: format!("delayed transaction {id}: {reason}"),
    };
    let payer = trx
        .first_authorizer()
        .ok_or_else(|| invalid("missing first authorizer"))?;
    let sender_id = crate::native::delayed_sender_id(id);
    if state.get_generated_transaction(id.as_bytes())?.is_some()
        || state
            .get_generated_transaction_by_sender_id(0, sender_id)?
            .is_some()
    {
        return Err(invalid("duplicate generated transaction"));
    }
    let delay_until = env.pending_block_time_us + i64::from(trx.header.delay_sec.0) * 1_000_000;
    let window = env.chain_config(state)?.deferred_trx_expiration_window;
    let packed_trx = trx.to_fc_bytes().map_err(|e| invalid(&e.to_string()))?;
    let delta = generated_trx_billable_size(packed_trx.len()) as i64;
    state.put_generated_transaction(&antelope_state::types::GeneratedTransactionRow {
        trx_id: *id.as_bytes(),
        sender: 0,
        sender_id,
        payer: payer.as_u64(),
        published: env.pending_block_time_us,
        delay_until,
        expiration: delay_until + i64::from(window) * 1_000_000,
        packed_trx,
    })?;
    add_pending_ram_usage(state, payer, delta, env.block_num)?;
    Ok((payer, delta))
}

/// Builds the implicit eosio::onerror transaction sent to a failed deferred transaction's sender.
pub fn build_onerror_transaction(
    sender: Name,
    sender_id: u128,
    packed_trx: &[u8],
    no_duplicate_deferred_id: bool,
    pending_block_time_us: i64,
    prev_block_id: &Checksum256,
    block_num: u32,
) -> Result<Transaction, ChainError> {
    build_onerror_transaction_for(
        EOSIO_ACCOUNT,
        sender,
        sender_id,
        packed_trx,
        no_duplicate_deferred_id,
        pending_block_time_us,
        prev_block_id,
        block_num,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_onerror_transaction_for(
    system_account: Name,
    sender: Name,
    sender_id: u128,
    packed_trx: &[u8],
    no_duplicate_deferred_id: bool,
    pending_block_time_us: i64,
    prev_block_id: &Checksum256,
    block_num: u32,
) -> Result<Transaction, ChainError> {
    let mut data_w = FcWriter::new();
    sender_id
        .fc_encode(&mut data_w)
        .map_err(|e| ChainError::ValidationFailed {
            block_num,
            reason: format!("encode onerror sender_id: {e}"),
        })?;
    data_w
        .write_bytes(packed_trx)
        .map_err(|e| ChainError::ValidationFailed {
            block_num,
            reason: format!("encode onerror sent_trx: {e}"),
        })?;

    let mut header = TransactionHeader::default();
    if !no_duplicate_deferred_id {
        let exp_sec = (pending_block_time_us.saturating_add(999_999)) / 1_000_000;
        header.expiration = u32::try_from(exp_sec.max(0)).unwrap_or(u32::MAX);
        header.set_reference_block(prev_block_id);
    }

    Ok(Transaction {
        header,
        context_free_actions: Vec::new(),
        actions: vec![Action {
            account: system_account,
            name: well_known_name("onerror"),
            authorization: vec![PermissionLevel {
                actor: sender,
                permission: well_known_name("active"),
            }],
            data: data_w.into_bytes(),
        }],
        transaction_extensions: Vec::new(),
    })
}

#[allow(clippy::too_many_arguments)]
fn execute_transaction_body<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    wasm_cache: &mut PreparedCache,
    env: &BlockExecEnv<'_>,
    trx: &Transaction,
    context_free_data: &[Vec<u8>],
    precomputed_trx_id: Option<Checksum256>,
    is_implicit: bool,
    is_scheduled: bool,
    read_only: bool,
    initial_net_usage: u64,
    tx_deadline: &mut TxDeadline,
    billing_mode: TxCpuBillingMode<'_>,
    access_log: Option<&mut TxAccessCollector>,
) -> Result<ExecutedTxOutput, TxExecError> {
    execute_transaction_body_with_overrides(
        state,
        wasm_cache,
        env,
        trx,
        context_free_data,
        precomputed_trx_id,
        is_implicit,
        is_scheduled,
        read_only,
        initial_net_usage,
        tx_deadline,
        billing_mode,
        None,
        None,
        access_log,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_transaction_body_with_overrides<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    wasm_cache: &mut PreparedCache,
    env: &BlockExecEnv<'_>,
    trx: &Transaction,
    context_free_data: &[Vec<u8>],
    precomputed_trx_id: Option<Checksum256>,
    is_implicit: bool,
    is_scheduled: bool,
    read_only: bool,
    initial_net_usage: u64,
    tx_deadline: &mut TxDeadline,
    billing_mode: TxCpuBillingMode<'_>,
    publication_time_us_override: Option<i64>,
    initial_receiver_override: Option<Name>,
    mut access_log: Option<&mut TxAccessCollector>,
) -> Result<ExecutedTxOutput, TxExecError> {
    let trx_id = match precomputed_trx_id {
        Some(id) => id,
        None => trx.id().map_err(|e| ChainError::ValidationFailed {
            block_num: env.block_num,
            reason: format!("compute trx id: {e}"),
        })?,
    };
    let publication_time_us = publication_time_us_override.unwrap_or(env.pending_block_time_us);

    let delayed = !is_implicit && !is_scheduled && trx.header.delay_sec.0 != 0;
    // Spring executes context-free actions once, on input. On retirement
    // only the ordinary actions run, regardless of the original delay_sec.
    let cfa_len = if is_scheduled {
        0
    } else {
        trx.context_free_actions.len()
    };
    let act_len = if delayed { 0 } else { trx.actions.len() };
    let initial_cfg = env.chain_config(state)?;
    let active_greylist = env.active_resource_greylist(&billing_mode);
    let mut net_usage =
        TransactionNetUsage::new(state, env, &initial_cfg, trx, read_only, active_greylist)?;
    net_usage.charge(initial_net_usage, env.block_num, &billing_mode)?;
    let top_level_count = cfa_len.saturating_add(act_len);
    // Spring `transaction_context::exec` (`transaction_context.cpp:347-383`, PRR-020):
    // pre-schedule ALL context-free actions (1..=C) and ALL top-level actions (C+1..=C+A)
    // up front so notifications/inlines receive ordinals strictly after top-level actions,
    // and store completed traces at index `(action_ordinal - 1)`.
    let mut action_traces: Vec<Option<ActionTrace>> = vec![None; top_level_count];
    let mut receipt_digests = ActionReceiptDigests::with_capacity(
        top_level_count.max(1),
        env.legacy_producer_proposals.is_some(),
    );
    let mut validate_ram_usage = BTreeSet::new();
    let mut proposals = TxPolicyProposals::default();
    let mut tx_pending_limits: BTreeMap<u64, antelope_state::types::ResourceLimitsRow> =
        BTreeMap::new();

    // Spring `transaction_context::init` (`transaction_context.cpp:171-185`) decays the billed
    // accounts' usage before any action runs; SHiP row order depends on this write.
    if !read_only && let Some(rl_cfg) = env.rl_config(state)? {
        let only_bill_first = env.rule_flags.only_bill_first_authorizer_enabled();
        update_account_usage(
            state,
            &rl_cfg,
            &collect_billed_accounts(trx, only_bill_first),
            env.pending_slot.as_u32(),
            env.block_num,
        )?;
    }

    // 1. Execute pre-scheduled context-free actions first (ordinals `1..=cfa_len`).
    for (idx, act) in trx.context_free_actions[..cfa_len].iter().enumerate() {
        let first_ordinal = (idx as u32) + 1;
        execute_action_tree(
            state,
            wasm_cache,
            env,
            trx,
            context_free_data,
            &trx_id,
            Cow::Borrowed(act),
            act.account,
            Name::EMPTY,
            ActionEntryKind::ContextFree,
            true,
            read_only,
            publication_time_us,
            first_ordinal,
            0,
            0,
            0,
            tx_deadline,
            &billing_mode,
            &mut action_traces,
            &mut receipt_digests,
            &mut validate_ram_usage,
            &mut proposals,
            &mut net_usage,
            &mut tx_pending_limits,
            access_log.as_deref_mut(),
        )?;
    }

    // 2. Execute pre-scheduled top-level actions (ordinals `cfa_len+1..=cfa_len+act_len`).
    let top_level_entry_kind = match billing_mode {
        TxCpuBillingMode::ImplicitOnblock => ActionEntryKind::OnBlock,
        TxCpuBillingMode::ValidateOnerror { .. } => ActionEntryKind::OnError,
        _ if is_scheduled => ActionEntryKind::Deferred,
        _ => ActionEntryKind::Input,
    };
    for (idx, act) in trx.actions[..act_len].iter().enumerate() {
        let first_ordinal = (cfa_len.saturating_add(idx) as u32) + 1;
        let receiver = initial_receiver_override.unwrap_or(act.account);
        execute_action_tree(
            state,
            wasm_cache,
            env,
            trx,
            context_free_data,
            &trx_id,
            Cow::Borrowed(act),
            receiver,
            Name::EMPTY,
            top_level_entry_kind,
            false,
            read_only,
            publication_time_us,
            first_ordinal,
            0,
            0,
            0,
            tx_deadline,
            &billing_mode,
            &mut action_traces,
            &mut receipt_digests,
            &mut validate_ram_usage,
            &mut proposals,
            &mut net_usage,
            &mut tx_pending_limits,
            access_log.as_deref_mut(),
        )?;
    }

    let input_ram_delta = if delayed {
        let (payer, delta) = schedule_delayed_input(state, env, trx, &trx_id)?;
        validate_ram_usage.insert(payer);
        Some((payer, delta))
    } else {
        None
    };

    // 3. Transaction finalization (`transaction_context.cpp:396-448`).
    if !is_implicit && !is_scheduled && !read_only {
        for act in &trx.actions {
            for auth in &act.authorization {
                state.put_permission_usage(
                    auth.actor.as_u64(),
                    auth.permission.as_u64(),
                    env.pending_block_time_us,
                )?;
            }
        }
    }

    if !read_only {
        let block_pending = env.block_pending_limits.borrow();
        for acct in &validate_ram_usage {
            let pending_row = tx_pending_limits
                .get(&acct.as_u64())
                .or_else(|| block_pending.get(&acct.as_u64()));
            verify_account_ram_usage_with_pending(state, *acct, pending_row, env.block_num)?;
        }
    }

    let rounded_net_usage = net_usage.used.div_ceil(8) * 8;
    let input_status = if delayed {
        TransactionStatus::Delayed
    } else {
        TransactionStatus::Executed
    };
    let computed_words = bytes_to_net_usage_words(rounded_net_usage);

    let (receipt, check_min_cpu, should_bill) = match billing_mode {
        TxCpuBillingMode::ValidateReceipt(exp) => {
            if exp.status != input_status {
                return Err(TxExecError::Permanent(ChainError::ValidationFailed {
                    block_num: env.block_num,
                    reason: format!(
                        "transaction {trx_id} produced status {input_status:?} but block receipt status is {:?}",
                        exp.status
                    ),
                }));
            }
            if exp.net_usage_words != computed_words {
                return Err(TxExecError::Permanent(ChainError::ValidationFailed {
                    block_num: env.block_num,
                    reason: format!(
                        "transaction {trx_id} net_usage_words mismatch: expected {} != computed {}",
                        exp.net_usage_words.0, computed_words.0
                    ),
                }));
            }
            (*exp, true, !read_only)
        }
        TxCpuBillingMode::ValidateScheduledBody { cpu_usage_us } => (
            TransactionReceiptHeader {
                status: TransactionStatus::Executed,
                cpu_usage_us,
                net_usage_words: computed_words,
            },
            true,
            true,
        ),
        TxCpuBillingMode::ValidateOnerror { cpu_usage_us } => (
            TransactionReceiptHeader {
                status: TransactionStatus::SoftFail,
                cpu_usage_us,
                net_usage_words: computed_words,
            },
            true,
            true,
        ),
        TxCpuBillingMode::ImplicitOnblock => {
            // Spring `controller.cpp:3365-3375` + `transaction_context.cpp:444-447` (PRR-003):
            // implicit `eosio::onblock` is explicitly billed `cfg.min_transaction_cpu_usage`
            // against `eosio` (and `resource_limits_state.pending_cpu_usage`) with `net = 0`.
            let cfg = env.chain_config(state)?;
            (
                TransactionReceiptHeader {
                    status: TransactionStatus::Executed,
                    cpu_usage_us: cfg.min_transaction_cpu_usage,
                    net_usage_words: VarUint32(0),
                },
                true,
                true,
            )
        }
        TxCpuBillingMode::SpeculativeSigned {
            tx_start,
            max_time_us,
            greylist_cpu_cap_us,
            subjective_cpu_cap_us,
        } => {
            let cfg = env.chain_config(state)?;
            let elapsed_us = tx_deadline.billed_elapsed_us(tx_start);
            let billed_us = elapsed_us.max(u64::from(cfg.min_transaction_cpu_usage));
            if billed_us > max_time_us {
                return Err(TxExecError::Permanent(ChainError::ValidationFailed {
                    block_num: env.block_num,
                    reason: format!(
                        "speculative transaction {trx_id} exceeded max transaction time ({billed_us}us > {max_time_us}us)"
                    ),
                }));
            }
            if let Some(sub_cap) = subjective_cpu_cap_us
                && billed_us > sub_cap
            {
                return Err(TxExecError::Permanent(ChainError::TxCpuUsageExceeded {
                    block_num: env.block_num,
                    reason: format!(
                        "speculative transaction {trx_id} exceeded subjective CPU limit ({billed_us}us > {sub_cap}us)"
                    ),
                }));
            }
            if let Some(gl_cap) = greylist_cpu_cap_us
                && billed_us > gl_cap
            {
                return Err(TxExecError::Permanent(
                    ChainError::GreylistCpuUsageExceeded {
                        block_num: env.block_num,
                        reason: format!(
                            "speculative transaction {trx_id} exceeded greylist CPU limit ({billed_us}us > {gl_cap}us)"
                        ),
                    },
                ));
            }
            let billed_u32 =
                u32::try_from(billed_us).map_err(|_| ChainError::ValidationFailed {
                    block_num: env.block_num,
                    reason: format!("transaction {trx_id} billed CPU {billed_us}us overflows u32"),
                })?;
            (
                TransactionReceiptHeader {
                    status: input_status,
                    cpu_usage_us: billed_u32,
                    net_usage_words: computed_words,
                },
                true,
                true,
            )
        }
        TxCpuBillingMode::ReadOnly => (
            TransactionReceiptHeader {
                status: TransactionStatus::Executed,
                cpu_usage_us: 0,
                net_usage_words: computed_words,
            },
            false,
            false,
        ),
        TxCpuBillingMode::Producing {
            tx_start,
            min_cpu_us,
            tx_self_cap_us,
            own_budget_us: _,
            greylist_cpu_cap_us,
            subjective_cpu_cap_us,
            remaining_block_cpu_us,
            production_deadline,
        } => {
            let elapsed_us = tx_deadline.billed_elapsed_us(tx_start);
            let billed_us = elapsed_us.max(u64::from(min_cpu_us));
            if billed_us > tx_self_cap_us {
                return Err(TxExecError::Permanent(ChainError::ValidationFailed {
                    block_num: env.block_num,
                    reason: format!(
                        "transaction {trx_id} exceeded per-transaction CPU limit ({billed_us}us > {tx_self_cap_us}us)"
                    ),
                }));
            }
            if let Some(sub_cap) = subjective_cpu_cap_us
                && billed_us > sub_cap
            {
                return Err(TxExecError::Permanent(ChainError::TxCpuUsageExceeded {
                    block_num: env.block_num,
                    reason: format!(
                        "transaction {trx_id} exceeded subjective CPU limit ({billed_us}us > {sub_cap}us)"
                    ),
                }));
            }
            if let Some(gl_cap) = greylist_cpu_cap_us
                && billed_us > gl_cap
            {
                return Err(TxExecError::Permanent(
                    ChainError::GreylistCpuUsageExceeded {
                        block_num: env.block_num,
                        reason: format!(
                            "transaction {trx_id} exceeded greylist CPU limit ({billed_us}us > {gl_cap}us)"
                        ),
                    },
                ));
            }
            if billed_us > remaining_block_cpu_us {
                return Err(TxExecError::TransientBudget(
                    ChainError::BlockCpuUsageExceeded {
                        block_num: env.block_num,
                        reason: format!(
                            "transaction {trx_id} exceeded remaining block CPU budget ({billed_us}us > {remaining_block_cpu_us}us)"
                        ),
                    },
                ));
            }
            if production_deadline.is_some_and(|cutoff| Instant::now() >= cutoff) {
                return Err(TxExecError::TransientBudget(ChainError::ValidationFailed {
                    block_num: env.block_num,
                    reason: format!("transaction {trx_id} reached block production deadline"),
                }));
            }
            let billed_u32 =
                u32::try_from(billed_us).map_err(|_| ChainError::ValidationFailed {
                    block_num: env.block_num,
                    reason: format!("transaction {trx_id} billed CPU {billed_us}us overflows u32"),
                })?;
            (
                TransactionReceiptHeader {
                    status: input_status,
                    cpu_usage_us: billed_u32,
                    net_usage_words: computed_words,
                },
                true,
                true,
            )
        }
    };

    if should_bill && !read_only {
        let mut cfg = env.chain_config(state)?;
        cfg.max_block_net_usage = initial_cfg.max_block_net_usage;
        cfg.max_transaction_net_usage = initial_cfg.max_transaction_net_usage;
        let rl_cfg = env.rl_config(state)?;
        let get_effective_limits = |st: &ChainState<B>, owner: u64| {
            if let Some(&row) = tx_pending_limits.get(&owner) {
                return Ok(Some(row));
            }
            env.rl_limits_cached(st, owner)
        };
        let map_billing_err = |err: ResourceBillingError| match err {
            ResourceBillingError::BlockBudgetExhausted(e) if env.defer_block_budget_exhaustion => {
                TxExecError::SpeculativeBlockFull(e)
            }
            ResourceBillingError::BlockBudgetExhausted(e) | ResourceBillingError::Other(e) => {
                TxExecError::from(e)
            }
        };
        if env.rule_flags.only_bill_first_authorizer_enabled() {
            let billed_arr: [Name; 1];
            let billed_slice: &[Name] = if let Some(first) = trx.first_authorizer() {
                billed_arr = [first];
                &billed_arr
            } else {
                &[]
            };
            validate_and_bill_transaction_resources_cached(
                state,
                &cfg,
                rl_cfg.as_ref(),
                get_effective_limits,
                trx,
                billed_slice,
                u64::from(receipt.cpu_usage_us),
                check_min_cpu,
                rounded_net_usage,
                env.pending_slot.as_u32(),
                env.block_num,
                active_greylist,
                env.ignore_pending_block_usage,
            )
            .map_err(map_billing_err)?;
        } else {
            let mut set = BTreeSet::new();
            for act in &trx.actions {
                for auth in &act.authorization {
                    set.insert(auth.actor);
                }
            }
            let billed: Vec<Name> = set.into_iter().collect();
            validate_and_bill_transaction_resources_cached(
                state,
                &cfg,
                rl_cfg.as_ref(),
                get_effective_limits,
                trx,
                &billed,
                u64::from(receipt.cpu_usage_us),
                check_min_cpu,
                rounded_net_usage,
                env.pending_slot.as_u32(),
                env.block_num,
                active_greylist,
                env.ignore_pending_block_usage,
            )
            .map_err(map_billing_err)?;
        }
        if let Some(remaining) = env.fallback_block_net.get() {
            env.fallback_block_net
                .set(Some(remaining - rounded_net_usage));
        }
    }

    let ordered_traces: Vec<ActionTrace> = action_traces.into_iter().flatten().collect();

    Ok((
        TransactionTrace {
            id: trx_id,
            block_num: env.block_num,
            block_time: env.pending_slot,
            receipt: Some(receipt),
            net_usage: rounded_net_usage,
            scheduled: is_scheduled,
            action_traces: ordered_traces,
        },
        receipt_digests,
        proposals,
        tx_pending_limits,
        input_ram_delta,
    ))
}

#[inline]
fn is_read_only_disallowed_native_action(name: Name) -> bool {
    CoreNativeAction::from_name(name).is_some_and(|native| native.spec().disallowed_in_read_only)
}

/// Executes one prepared WASM contract slot inside a dedicated non-inlined frame so
/// `execute_action_tree` does not materialize duplicate `ApplyHostBackend`/`HostRuntime`
/// locals on recursive debug stacks.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_wasm_apply_slot<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    iterator_caches: &mut ActionIteratorCaches,
    wasm_cache: &mut PreparedCache,
    env: &BlockExecEnv<'_>,
    cfg: &antelope_state::types::ChainConfig,
    trx: &Transaction,
    packed_trx_id: Option<Checksum256>,
    remaining_net: u64,
    context_free_data: &[Vec<u8>],
    act: &Action,
    cur_receiver: Name,
    cur_sender: Name,
    context_free: bool,
    privileged: bool,
    read_only: bool,
    publication_time_us: i64,
    num_key_types: u32,
    notified_names: &[Name],
    tx_pending_limits: &mut BTreeMap<u64, antelope_state::types::ResourceLimitsRow>,
    tx_deadline: &mut TxDeadline,
    slot_idx: usize,
    code_hash: Checksum256,
    vm_type: u8,
    vm_version: u8,
    allow_modern_profile: bool,
    invocation: &ApplyInvocation,
    was_hit: bool,
    access_log: Option<&mut TxAccessCollector>,
) -> Result<(ExecutionOutcome, crate::host_adapter::ApplyHostOutputs), TxExecError> {
    let pinned = wasm_cache
        .pin_cached_slot(
            slot_idx,
            code_hash,
            vm_type,
            vm_version,
            allow_modern_profile,
            env.block_num,
            was_hit,
        )
        .map_err(TxExecError::NonDeterministic)?;
    let backend = ApplyHostBackend::with_caches(
        state,
        iterator_caches,
        ApplyActionParams {
            features: env.features,
            timing: env.timing,
            active_producers: env.active_producers,
            last_proposed_producers: env.last_proposed_producers,
            next_proposer_version: env.next_proposer_version,
            receiver: cur_receiver,
            act,
            sender: cur_sender,
            context_free,
            privileged,
            read_only,
            block_num: env.block_num,
            pending_block_time_us: env.pending_block_time_us,
            publication_time_us,
            trx,
            context_free_data,
            max_action_return_value_size: cfg.max_action_return_value_size,
            max_inline_action_size: cfg.max_inline_action_size,
            max_authority_depth: cfg.max_authority_depth,
            max_transaction_delay_sec: cfg.max_transaction_delay,
            contracts_console: env.contracts_console,
            is_speculative_block: env.is_speculative_block,
            already_notified: BTreeSet::new(),
        },
    )
    .with_rule_flags(env.rule_flags)
    .with_system_accounts(env.system_accounts)
    .with_remaining_net(remaining_net)
    .with_num_supported_key_types(num_key_types)
    .with_legacy_producer_proposals(
        env.legacy_producer_proposals
            .as_ref()
            .map(std::cell::Cell::get),
    )
    .with_custom_intrinsics(&env.spec.extensions.custom_intrinsics)
    .with_spec_key_types_mask(env.spec_key_types_mask)
    .with_bls_count_size_check(env.spec.extensions.bls_count_size_check)
    .with_already_notified_slice(notified_names)
    .with_auth_cache(&env.auth_cache)
    .with_pending_limits_cell(tx_pending_limits, &env.block_pending_limits)
    .with_access_log(access_log);
    let backend = match packed_trx_id {
        Some(id) => backend.with_enclosing_transaction_id(id),
        None => backend,
    }
    .with_tx_deadline(tx_deadline);
    let mut runtime = match wasm_cache.host_dispatch_table() {
        Some(tbl) => HostRuntime::new(backend).with_dispatch_table(Arc::clone(tbl)),
        None => HostRuntime::new(backend),
    };
    let e_t0 = Instant::now();
    let res = pinned.execute_raw(invocation, &mut runtime);
    wasm_cache.record_exec_stats(e_t0.elapsed().as_micros() as u64);
    let outcome = match res {
        Ok(outcome) => outcome,
        Err((
            tier_name,
            antelope_wasm_engine::EngineError::LockstepSecondaryTimeout {
                primary,
                secondary,
                detail,
                primary_outcome,
            },
        )) => {
            if !env.is_speculative_block {
                // Applying someone else's block: never reject a valid block because the secondary
                // lockstep engine missed its local wall-clock deadline. Accept primary's
                // deterministic outcome, record the unverified counter, and emit a loud warning.
                wasm_cache.record_lockstep_unverified();
                tracing::warn!(
                    block_num = env.block_num,
                    tx_id = %packed_trx_id.unwrap_or(Checksum256::ZERO),
                    receiver = %cur_receiver,
                    account = %act.account,
                    action = %act.name,
                    tier = tier_name,
                    primary = %primary,
                    secondary = %secondary,
                    detail = %detail,
                    "lockstep secondary engine timed out during block validation; accepting primary outcome unverified"
                );
                primary_outcome
            } else {
                // Speculative push or block production: treat secondary-only timeout as a
                // transient local refusal (unbilled, not counted toward failure limits, retryable).
                return Err(TxExecError::TransientBudget(ChainError::ValidationFailed {
                    block_num: env.block_num,
                    reason: format!(
                        "WASM lockstep secondary timeout ({tier_name}, primary={primary}, secondary={secondary}) on {cur_receiver} <= {}::{}: {detail}",
                        act.account, act.name
                    ),
                }));
            }
        }
        Err((tier_name, err)) => {
            return Err(TxExecError::NonDeterministic(
                ChainError::ValidationFailed {
                    block_num: env.block_num,
                    reason: format!(
                        "WASM engine ({tier_name}) error on {cur_receiver} <= {}::{}: {err}",
                        act.account, act.name
                    ),
                },
            ));
        }
    };
    let out = runtime.into_backend().into_outputs();
    Ok((outcome, out))
}

#[allow(clippy::too_many_arguments)]
fn execute_action_tree<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    wasm_cache: &mut PreparedCache,
    env: &BlockExecEnv<'_>,
    trx: &Transaction,
    context_free_data: &[Vec<u8>],
    trx_id: &Checksum256,
    act: Cow<'_, Action>,
    initial_receiver: Name,
    sender: Name,
    initial_entry_kind: ActionEntryKind,
    context_free: bool,
    read_only: bool,
    publication_time_us: i64,
    first_ordinal: u32,
    creator_ordinal: u32,
    closest_unnotified_ordinal: u32,
    recurse_depth: u16,
    tx_deadline: &mut TxDeadline,
    billing_mode: &TxCpuBillingMode<'_>,
    action_traces: &mut Vec<Option<ActionTrace>>,
    receipt_digests: &mut ActionReceiptDigests,
    validate_ram_usage: &mut BTreeSet<Name>,
    proposals: &mut TxPolicyProposals,
    net_usage: &mut TransactionNetUsage,
    tx_pending_limits: &mut BTreeMap<u64, antelope_state::types::ResourceLimitsRow>,
    mut access_log: Option<&mut TxAccessCollector>,
) -> Result<(), TxExecError> {
    // Spring uses packed_trx.id() for the generation context. A legacy
    // replacement may retain a receipt ID different from its current bytes.
    // In that case let the host hash the unpacked scheduled body on demand.
    let packed_trx_id = (!matches!(billing_mode, TxCpuBillingMode::ValidateScheduledBody { .. }))
        .then_some(*trx_id);
    // Stack-inline notification queue & deduplication list (zero heap allocation for <= 4
    // recipients, covering 99.9%+ of Antelope actions including `eosio.token::transfer`).
    // Tuple: `(receiver, action_ordinal, creator_action_ordinal, closest_unnotified_ancestor, sender)`.
    type NotifiedItem = (Name, u32, u32, u32, Name);
    const INLINE_NOTIFY_CAP: usize = 4;
    enum InlineNotifiedQueue {
        Inline {
            buf: [NotifiedItem; INLINE_NOTIFY_CAP],
            len: usize,
        },
        Heap(Vec<NotifiedItem>),
    }
    impl InlineNotifiedQueue {
        #[inline]
        fn len(&self) -> usize {
            match self {
                Self::Inline { len, .. } => *len,
                Self::Heap(v) => v.len(),
            }
        }
        #[inline]
        fn get(&self, idx: usize) -> NotifiedItem {
            match self {
                Self::Inline { buf, .. } => buf[idx],
                Self::Heap(v) => v[idx],
            }
        }
        #[inline]
        fn push(&mut self, item: NotifiedItem) {
            match self {
                Self::Inline { buf, len } if *len < INLINE_NOTIFY_CAP => {
                    buf[*len] = item;
                    *len += 1;
                }
                Self::Inline { buf, len } => {
                    let mut v = Vec::with_capacity(*len + 4);
                    v.extend_from_slice(&buf[..*len]);
                    v.push(item);
                    *self = Self::Heap(v);
                }
                Self::Heap(v) => v.push(item),
            }
        }
    }
    enum InlineNames {
        Inline {
            buf: [Name; INLINE_NOTIFY_CAP],
            len: usize,
        },
        Heap(Vec<Name>),
    }
    impl InlineNames {
        #[inline]
        fn as_slice(&self) -> &[Name] {
            match self {
                Self::Inline { buf, len } => &buf[..*len],
                Self::Heap(v) => v.as_slice(),
            }
        }
        #[inline]
        fn contains(&self, name: &Name) -> bool {
            self.as_slice().contains(name)
        }
        #[inline]
        fn push(&mut self, name: Name) {
            match self {
                Self::Inline { buf, len } if *len < INLINE_NOTIFY_CAP => {
                    buf[*len] = name;
                    *len += 1;
                }
                Self::Inline { buf, len } => {
                    let mut v = Vec::with_capacity(*len + 4);
                    v.extend_from_slice(&buf[..*len]);
                    v.push(name);
                    *self = Self::Heap(v);
                }
                Self::Heap(v) => v.push(name),
            }
        }
    }

    let mut notified_queue = InlineNotifiedQueue::Inline {
        buf: [
            (
                initial_receiver,
                first_ordinal,
                creator_ordinal,
                closest_unnotified_ordinal,
                sender,
            ),
            (Name::EMPTY, 0, 0, 0, Name::EMPTY),
            (Name::EMPTY, 0, 0, 0, Name::EMPTY),
            (Name::EMPTY, 0, 0, 0, Name::EMPTY),
        ],
        len: 1,
    };
    let mut notified_names = InlineNames::Inline {
        buf: [initial_receiver, Name::EMPTY, Name::EMPTY, Name::EMPTY],
        len: 1,
    };
    let mut base_act_digest_cache: Option<Checksum256> = None;
    let mut first_receiver_seqs: Option<(u32, u32)> = None;

    // One shared iterator cache per `apply_context`, reused across the primary receiver
    // and every `require_recipient` notification (`apply_context.cpp:44-61, 206-214`),
    // borrowed from `BlockExecEnv`'s reusable pool (zero HashMap/Vec allocs per action!).
    struct IterCacheGuard<'e> {
        env: &'e BlockExecEnv<'e>,
        caches: Option<ActionIteratorCaches>,
    }
    impl Drop for IterCacheGuard<'_> {
        fn drop(&mut self) {
            if let Some(c) = self.caches.take() {
                self.env.return_iter_caches(c);
            }
        }
    }
    let mut iter_guard = IterCacheGuard {
        env,
        caches: Some(env.take_iter_caches()),
    };
    let iterator_caches = iter_guard.caches.as_mut().expect("pool cache available");

    // Queued inline actions with pre-assigned Spring ordinals:
    // `(action, sender, action_ordinal, creator_action_ordinal, closest_unnotified_ancestor)`.
    let mut cfa_inline_queue: Vec<(Action, Name, u32, u32, u32)> = Vec::new();
    let mut inline_queue: Vec<(Action, Name, u32, u32, u32)> = Vec::new();

    // Exact Spring `apply_context::exec` FIFO notification loop (`apply_context.cpp:208-213`).
    let mut act_slot = Some(act);
    let mut idx = 0usize;
    while idx < notified_queue.len() {
        let act: &Action = act_slot
            .as_ref()
            .expect("action remains live for all notified recipients")
            .as_ref();
        let action_t0 = Instant::now();
        let (cur_receiver, cur_ordinal, cur_creator, cur_closest_unnotified, cur_sender) =
            notified_queue.get(idx);
        idx += 1;
        if let Some(log) = access_log.as_deref_mut() {
            log.record_contract(cur_receiver.as_u64());
        }

        if tx_deadline.is_expired() {
            return Err(classify_deadline_err(
                billing_mode,
                tx_deadline,
                env.block_num,
                format!(
                    "transaction deadline exceeded before executing {cur_receiver} <= {}::{}",
                    act.account, act.name
                ),
            ));
        }

        // Spring `apply_context::exec_one`: enforce local-policy actor & action filter lists on
        // speculative signed & locally-produced actions (including inline actions and
        // notifications), NEVER on peer-received blocks, replay, implicit `eosio::onblock`, or
        // read-only txs. Contract list checks run ONLY when a native handler exists or the
        // receiver has deployed WASM code (`apply_context.cpp:86-104`).
        let active_filters = env.active_filter_lists(billing_mode);
        if let Some(filters) = active_filters {
            if idx == 1 {
                filters
                    .check_actors_list(act.authorization.iter().map(|a| a.actor), env.block_num)
                    .map_err(TxExecError::Permanent)?;
            }
            filters
                .check_action_list(act.account, act.name, env.block_num)
                .map_err(TxExecError::Permanent)?;
        }

        let mut executed_wasm = false;

        let receiver_meta = state
            .get_account_metadata(cur_receiver.as_u64())?
            .ok_or_else(|| ChainError::ValidationFailed {
                block_num: env.block_num,
                reason: format!("receiver account {cur_receiver} metadata missing"),
            })?;
        let privileged = (receiver_meta.flags & ACCOUNT_FLAG_PRIVILEGED) != 0;

        let mut action_ram_deltas: BTreeMap<Name, i64> = BTreeMap::new();
        let mut return_value: Vec<u8> = Vec::new();
        let mut console = String::new();

        // 1. Native system handler runs BEFORE WASM ONLY when `cur_receiver == system_account &&
        //    act.account == system_account` (`apply_context.cpp:84-93`). Lazily load `setcode`
        //    validation metadata ONLY for `<system>::setcode` (never on regular token/AMM actions!).
        let system_account = env.system_accounts.system_account;
        let is_native_eosio = cur_receiver == system_account && act.account == system_account;
        if is_native_eosio && read_only && is_read_only_disallowed_native_action(act.name) {
            return Err(TxExecError::Permanent(ChainError::ValidationFailed {
                block_num: env.block_num,
                reason: format!("{} not allowed in read-only transaction", act.name),
            }));
        }
        let cur_entry_kind = if idx == 1 {
            initial_entry_kind
        } else {
            ActionEntryKind::Notification
        };
        // Pre-dispatch profile action admission hook: single null-pointer test on Spring (zero
        // dynamic call, zero closure, zero lookup). Runs after core pre-checks and strictly before
        // native/WASM dispatch; can only restrict, never admit what core refuses.
        if let Some(admission_hook) = env.action_admission_registry.admission_hook() {
            env.action_admission_registry.run_admission(
                admission_hook,
                state,
                act,
                cur_receiver,
                cur_sender,
                cur_entry_kind,
                context_free,
                cur_ordinal,
                cur_creator,
                recurse_depth,
                *trx_id,
                env.block_num,
                env.pending_slot,
                env.pending_block_time_us,
                env.rule_flags,
                env.features.registry(),
                env.system_accounts,
            )?;
        }
        let has_native_handler = has_native_action_handler(env.system_accounts, cur_receiver, act);
        if has_native_handler && let Some(filters) = active_filters {
            filters
                .check_contract_list(cur_receiver, env.block_num)
                .map_err(TxExecError::Permanent)?;
        }
        let mut skip_wasm = false;
        let receiver_meta_post_native = if is_native_eosio {
            let is_setcode = act.name == NATIVE_ACTION_SETCODE;
            let native_out = if is_setcode {
                let wasm_cfg_for_setcode = env.global_props(state)?.1;
                let custom_intrinsics_refs = env.effective_custom_intrinsics();
                let active_feature_digests = if wasm_cache.has_module_host_functions() {
                    env.features.activated_digests()
                } else {
                    Vec::new()
                };
                let setcode_profile = peek_setcode_profile(act, system_account);
                let setcode_frontend = wasm_cache.setcode_frontend();
                let policy = HostActivationPolicy {
                    enabled_custom_intrinsics: &custom_intrinsics_refs,
                    active_feature_digests: &active_feature_digests,
                };
                env.ensure_whitelisted_intrinsics(state)?;
                env.with_cached_whitelisted_intrinsics(|wl_refs| {
                    let validator = |code: &[u8]| -> Result<(), ChainError> {
                        let hash = antelope_crypto::sha256(code);
                        setcode_frontend
                            .validate_for_profile_with_policy(
                                setcode_profile,
                                hash,
                                code,
                                ValidationMode::Setcode,
                                &wasm_cfg_for_setcode,
                                wl_refs,
                                &policy,
                            )
                            .map(|_| ())
                            .map_err(|e| ChainError::ValidationFailed {
                                block_num: env.block_num,
                                reason: format!("setcode WASM validation failed: {e}"),
                            })
                    };
                    let mut native_ctx = NativeActionCtx {
                        state,
                        features: env.features,
                        rule_flags: env.rule_flags,
                        block_num: env.block_num,
                        pending_block_time_us: env.pending_block_time_us,
                        pending_block_slot: env.pending_slot.as_u32(),
                        wasm_validator: Some(&validator),
                    };
                    dispatch_native_action_for_spec_and_system(
                        &mut native_ctx,
                        env.spec,
                        env.system_accounts,
                        cur_receiver,
                        act,
                        active_filters,
                        env.native_action_registry,
                    )
                })?
            } else {
                let mut native_ctx = NativeActionCtx {
                    state,
                    features: env.features,
                    rule_flags: env.rule_flags,
                    block_num: env.block_num,
                    pending_block_time_us: env.pending_block_time_us,
                    pending_block_slot: env.pending_slot.as_u32(),
                    wasm_validator: None,
                };
                dispatch_native_action_for_spec_and_system(
                    &mut native_ctx,
                    env.spec,
                    env.system_accounts,
                    cur_receiver,
                    act,
                    active_filters,
                    env.native_action_registry,
                )?
            };
            skip_wasm = native_out.skip_wasm;
            // Native `eosio` actions (`newaccount`/`updateauth`/`deleteauth`/`linkauth`/`unlinkauth`)
            // can mutate permissions, permission links, and initial resource limits.
            env.invalidate_permission_caches();
            env.invalidate_resource_caches();
            for (acct, delta) in native_out.ram_deltas {
                add_pending_ram_usage(state, acct, delta, env.block_num)?;
                let entry = action_ram_deltas.entry(acct).or_insert(0);
                *entry = entry
                    .checked_add(delta)
                    .ok_or_else(|| ChainError::ValidationFailed {
                        block_num: env.block_num,
                        reason: format!("action RAM delta overflow for account {acct}"),
                    })?;
                if delta > 0 {
                    validate_ram_usage.insert(acct);
                }
            }
            // Re-fetch receiver metadata only if `eosio::setcode` could have updated `code_hash`.
            if is_setcode {
                state
                    .get_account_metadata(cur_receiver.as_u64())?
                    .ok_or_else(|| ChainError::ValidationFailed {
                        block_num: env.block_num,
                        reason: format!("receiver account {cur_receiver} metadata missing"),
                    })?
            } else {
                receiver_meta
            }
        } else {
            receiver_meta
        };

        // 2. Contract WASM execution (`apply_context.cpp:95-109`).
        //    Zero-copy fast path: probe `wasm_cache` ONCE BEFORE touching `state.get_code` or
        //    `whitelisted_intrinsics`, resolving both the LRU slot and `needs_savepoint` in a
        //    single lookup so cache hits allocate ZERO WASM bytes and ZERO intrinsic `String`s!
        if !skip_wasm && receiver_meta_post_native.code_hash != [0u8; 32] {
            if !has_native_handler && let Some(filters) = active_filters {
                filters
                    .check_contract_list(cur_receiver, env.block_num)
                    .map_err(TxExecError::Permanent)?;
            }
            executed_wasm = true;
            let code_hash = Checksum256::from_bytes(receiver_meta_post_native.code_hash);
            let (cfg, wasm_cfg) = env.global_props(state)?;
            let allow_modern_profile = env.allow_modern_profile;

            let (slot_idx, needs_savepoint, was_hit) = if let Some((slot, savepoint)) = wasm_cache
                .lookup_cached_slot(
                    code_hash,
                    receiver_meta_post_native.vm_type,
                    receiver_meta_post_native.vm_version,
                    &wasm_cfg,
                ) {
                (slot, savepoint, true)
            } else {
                // Not worth loading code or starting a compilation for: the check after it would
                // fail the transaction in the same way.
                if tx_deadline.is_expired() {
                    return Err(classify_deadline_err(
                        billing_mode,
                        tx_deadline,
                        env.block_num,
                        format!(
                            "transaction deadline exceeded before compiling {cur_receiver} <= {}::{}",
                            act.account, act.name
                        ),
                    ));
                }
                let compile_t0 = Instant::now();
                let code_row = match state.get_code(
                    &receiver_meta_post_native.code_hash,
                    receiver_meta_post_native.vm_type,
                    receiver_meta_post_native.vm_version,
                ) {
                    Ok(Some(row)) => row,
                    Ok(None) => {
                        tx_deadline.pause_for(compile_t0.elapsed());
                        return Err(TxExecError::Permanent(ChainError::ValidationFailed {
                            block_num: env.block_num,
                            reason: format!(
                                "missing code_object for {cur_receiver} hash={code_hash}"
                            ),
                        }));
                    }
                    Err(e) => return Err(e.into()),
                };
                let custom_refs = env.effective_custom_intrinsics();
                // A transaction with a hard cap does not wait for a compilation past it.
                // Speculative execution has one, and so does block production (its
                // production deadline). Applying a block has none and is unchanged.
                let wait_until = tx_deadline.hard_cap;
                let active_feature_digests = if wasm_cache.has_module_host_functions() {
                    env.features.activated_digests()
                } else {
                    Vec::new()
                };
                let prepared_res =
                    env.with_whitelisted_intrinsics(state, |wl_refs| {
                        match wasm_cache.prepare_on_miss_until(
                            code_hash,
                            receiver_meta_post_native.vm_type,
                            receiver_meta_post_native.vm_version,
                            &code_row.code,
                            &wasm_cfg,
                            wl_refs,
                            &custom_refs,
                            &active_feature_digests,
                            allow_modern_profile,
                            env.spec.extensions.profile.as_str(),
                            env.block_num,
                            wait_until,
                        ) {
                            Ok(prepared) => Ok(Ok(prepared)),
                            Err(PrepareMissError::Chain(error)) => Err(error),
                            Err(stopped) => Ok(Err(stopped)),
                        }
                    });
                tx_deadline.pause_for(compile_t0.elapsed());
                let prepared = prepared_res.map_err(TxExecError::NonDeterministic)?;
                let (slot, savepoint) = match prepared {
                    Ok(prepared) => prepared,
                    Err(stopped) => {
                        return Err(stopped.into_tx_error(
                            billing_mode,
                            tx_deadline,
                            env.block_num,
                            cur_receiver,
                            act,
                            "",
                        ));
                    }
                };
                (slot, savepoint, false)
            };

            if tx_deadline.is_expired() {
                return Err(classify_deadline_err(
                    billing_mode,
                    tx_deadline,
                    env.block_num,
                    format!(
                        "transaction deadline exceeded before WASM apply on {cur_receiver} <= {}::{}",
                        act.account, act.name
                    ),
                ));
            }
            let invocation_deadline_us = tx_deadline.remaining_engine_us();
            let invocation = ApplyInvocation {
                receiver: cur_receiver,
                code: act.account,
                action: act.name,
                max_pages: wasm_cfg.max_pages,
                max_call_depth: wasm_cfg.max_call_depth,
                deadline_us: invocation_deadline_us,
            };

            // Open a frame savepoint ONLY when this cached module can trigger
            // `NegativeMemoryGrowFallback` (PRR-019, sync_call Appendix A.6).
            // An action that makes no calls and cannot shrink memory opens zero undo sessions.
            let savepoint = if needs_savepoint {
                FrameSavepoint::open(state, Some(tx_pending_limits), Some(iterator_caches))
            } else {
                FrameSavepoint::none()
            };

            let num_key_types = env.num_supported_key_types(state);
            let (exec_res, outputs) = {
                let res = run_wasm_apply_slot(
                    state,
                    iterator_caches,
                    wasm_cache,
                    env,
                    &cfg,
                    trx,
                    packed_trx_id,
                    net_usage.remaining(),
                    context_free_data,
                    act,
                    cur_receiver,
                    cur_sender,
                    context_free,
                    privileged,
                    read_only,
                    publication_time_us,
                    num_key_types,
                    notified_names.as_slice(),
                    tx_pending_limits,
                    tx_deadline,
                    slot_idx,
                    code_hash,
                    receiver_meta_post_native.vm_type,
                    receiver_meta_post_native.vm_version,
                    allow_modern_profile,
                    &invocation,
                    was_hit,
                    access_log.as_deref_mut(),
                );
                match res {
                    Ok(pair) => pair,
                    Err(e) => {
                        if savepoint.is_active() {
                            let _ = savepoint.rollback(
                                state,
                                Some(tx_pending_limits),
                                Some(iterator_caches),
                            );
                            env.invalidate_all_caches();
                        }
                        return Err(e);
                    }
                }
            };

            let (exec_res, outputs) = if matches!(
                exec_res,
                ExecutionOutcome::Trapped(
                    antelope_wasm_engine::TrapKind::NegativeMemoryGrowFallback
                )
            ) {
                savepoint.rollback(state, Some(tx_pending_limits), Some(iterator_caches))?;
                env.invalidate_all_caches();
                if tx_deadline.is_expired() {
                    return Err(classify_deadline_err(
                        billing_mode,
                        tx_deadline,
                        env.block_num,
                        format!(
                            "transaction deadline exceeded before fallback compile on {cur_receiver} <= {}::{}",
                            act.account, act.name
                        ),
                    ));
                }
                let fb_compile_t0 = Instant::now();
                let code_row = match state.get_code(
                    &receiver_meta_post_native.code_hash,
                    receiver_meta_post_native.vm_type,
                    receiver_meta_post_native.vm_version,
                ) {
                    Ok(Some(row)) => row,
                    Ok(None) => {
                        tx_deadline.pause_for(fb_compile_t0.elapsed());
                        return Err(TxExecError::Permanent(ChainError::ValidationFailed {
                            block_num: env.block_num,
                            reason: format!(
                                "missing code_object for {cur_receiver} hash={code_hash}"
                            ),
                        }));
                    }
                    Err(e) => return Err(e.into()),
                };
                let custom_refs = env.effective_custom_intrinsics();
                let active_feature_digests = if wasm_cache.has_module_host_functions() {
                    env.features.activated_digests()
                } else {
                    Vec::new()
                };
                let fb_slot_res =
                    env.with_whitelisted_intrinsics(state, |wl_refs| {
                        match wasm_cache.reprepare_software_bounds_fallback(
                            code_hash,
                            receiver_meta_post_native.vm_type,
                            receiver_meta_post_native.vm_version,
                            &code_row.code,
                            &wasm_cfg,
                            wl_refs,
                            &custom_refs,
                            &active_feature_digests,
                            env.spec.extensions.profile.as_str(),
                            env.block_num,
                            tx_deadline.hard_cap,
                        ) {
                            Ok(slot) => Ok(Ok(slot)),
                            Err(PrepareMissError::Chain(error)) => Err(error),
                            Err(stopped) => Ok(Err(stopped)),
                        }
                    });
                tx_deadline.pause_for(fb_compile_t0.elapsed());
                let fb_slot = fb_slot_res.map_err(TxExecError::NonDeterministic)?;
                let fb_slot = match fb_slot {
                    Ok(slot) => slot,
                    Err(stopped) => {
                        return Err(stopped.into_tx_error(
                            billing_mode,
                            tx_deadline,
                            env.block_num,
                            cur_receiver,
                            act,
                            " for its fallback retry",
                        ));
                    }
                };
                if tx_deadline.is_expired() {
                    return Err(classify_deadline_err(
                        billing_mode,
                        tx_deadline,
                        env.block_num,
                        format!(
                            "transaction deadline exceeded before fallback retry on {cur_receiver} <= {}::{}",
                            act.account, act.name
                        ),
                    ));
                }
                let retry_deadline_us = tx_deadline.remaining_engine_us();
                let retry_invocation = ApplyInvocation {
                    deadline_us: retry_deadline_us,
                    ..invocation
                };
                run_wasm_apply_slot(
                    state,
                    iterator_caches,
                    wasm_cache,
                    env,
                    &cfg,
                    trx,
                    packed_trx_id,
                    net_usage.remaining(),
                    context_free_data,
                    act,
                    cur_receiver,
                    cur_sender,
                    context_free,
                    privileged,
                    read_only,
                    publication_time_us,
                    num_key_types,
                    notified_names.as_slice(),
                    tx_pending_limits,
                    tx_deadline,
                    fb_slot,
                    code_hash,
                    receiver_meta_post_native.vm_type,
                    receiver_meta_post_native.vm_version,
                    allow_modern_profile,
                    &retry_invocation,
                    true,
                    access_log.as_deref_mut(),
                )?
            } else {
                savepoint.commit(state)?;
                (exec_res, outputs)
            };

            if privileged {
                // A privileged contract may call `set_blockchain_parameters_packed`,
                // `set_wasm_parameters_packed`, `set_resource_limits`, or protocol feature hooks.
                env.invalidate_global_props();
                env.invalidate_resource_caches();
                env.invalidate_whitelisted_intrinsics();
            }

            // Check the attempted charge even on a WASM trap, before deciding
            // whether a scheduled body may invoke onerror or become HardFail.
            net_usage.charge(
                outputs
                    .rejected_deferred_net_usage
                    .unwrap_or(outputs.deferred_net_usage),
                env.block_num,
                billing_mode,
            )?;
            match exec_res {
                ExecutionOutcome::Completed | ExecutionOutcome::Exited { .. } => {}
                ExecutionOutcome::Trapped(antelope_wasm_engine::TrapKind::DeadlineExceeded) => {
                    return Err(classify_deadline_err(
                        billing_mode,
                        tx_deadline,
                        env.block_num,
                        format!(
                            "WASM trap on {cur_receiver} <= {}::{}: DeadlineExceeded",
                            act.account, act.name
                        ),
                    ));
                }
                ExecutionOutcome::Trapped(trap) => {
                    return Err(TxExecError::Permanent(ChainError::ValidationFailed {
                        block_num: env.block_num,
                        reason: format!(
                            "WASM trap on {cur_receiver} <= {}::{}: {trap:?}",
                            act.account, act.name
                        ),
                    }));
                }
            }

            return_value = outputs.return_value;
            console = outputs.console;
            for entry in outputs.ram_deltas.as_slice() {
                *action_ram_deltas
                    .entry(Name::from_raw(entry.account))
                    .or_insert(0) += entry.delta;
            }
            validate_ram_usage.extend(outputs.validate_ram_usage);
            if let Some(sched) = outputs.proposed_schedule {
                proposals.proposed_schedule = Some(sched);
            }
            if let Some(fin) = outputs.proposed_finalizers {
                proposals.proposed_finalizers = Some(fin);
            }

            // Assign action ordinals in EXACT Spring chronological call order across interleaved
            // `require_recipient`, `send_context_free_inline`, and `send_inline` calls (PRR-020).
            for event in outputs.scheduled_events {
                match event {
                    ScheduledHostEvent::Notify(rec) => {
                        if !notified_names.contains(&rec) {
                            notified_names.push(rec);
                            let ord = (action_traces.len() as u32) + 1;
                            action_traces.push(None);
                            notified_queue.push((
                                rec,
                                ord,
                                cur_ordinal,
                                first_ordinal,
                                cur_receiver,
                            ));
                        }
                    }
                    ScheduledHostEvent::CfaInline(cfa) => {
                        let ord = (action_traces.len() as u32) + 1;
                        action_traces.push(None);
                        cfa_inline_queue.push((cfa, cur_receiver, ord, cur_ordinal, first_ordinal));
                    }
                    ScheduledHostEvent::Inline(inl) => {
                        let ord = (action_traces.len() as u32) + 1;
                        action_traces.push(None);
                        inline_queue.push((inl, cur_receiver, ord, cur_ordinal, first_ordinal));
                    }
                }
            }
        }

        // 3. Enforce `RAM_RESTRICTIONS` (`apply_context.cpp:111-132`).
        if !privileged && env.rule_flags.ram_restrictions_enabled() {
            let not_in_notify = cur_receiver == act.account;
            for (&acct, &delta) in &action_ram_deltas {
                if delta > 0 && acct != cur_receiver {
                    if !not_in_notify {
                        return Err(TxExecError::Permanent(ChainError::ValidationFailed {
                            block_num: env.block_num,
                            reason: format!(
                                "unprivileged contract {cur_receiver} cannot increase RAM of {acct} in notify context"
                            ),
                        }));
                    }
                    if !act.authorization.iter().any(|a| a.actor == acct) {
                        return Err(TxExecError::Permanent(ChainError::ValidationFailed {
                            block_num: env.block_num,
                            reason: format!(
                                "unprivileged contract {cur_receiver} cannot increase RAM of unauthorized account {acct}"
                            ),
                        }));
                    }
                }
            }
        }

        // 4. Compute exact `act_digest` (`apply_context.cpp:136-140`), caching the empty-return
        //    digest across all `require_recipient` notifications of the same action.
        let act_digest = if return_value.is_empty() {
            if let Some(cached) = base_act_digest_cache {
                cached
            } else {
                let d = if env.rule_flags.action_return_value_enabled() {
                    act.digest(&[])
                } else {
                    act.digest_legacy()
                }
                .map_err(|e| ChainError::ValidationFailed {
                    block_num: env.block_num,
                    reason: format!("compute act_digest: {e}"),
                })?;
                base_act_digest_cache = Some(d);
                d
            }
        } else if env.rule_flags.action_return_value_enabled() {
            act.digest(&return_value)
                .map_err(|e| ChainError::ValidationFailed {
                    block_num: env.block_num,
                    reason: format!("compute act_digest: {e}"),
                })?
        } else {
            act.digest_legacy()
                .map_err(|e| ChainError::ValidationFailed {
                    block_num: env.block_num,
                    reason: format!("compute act_digest: {e}"),
                })?
        };

        // 5. Emit exact `ActionReceipt` (`apply_context.cpp:161-181, 1037-1060`).
        // CRITICAL: `code_sequence` & `abi_sequence` always come from `act.account` (first_receiver)!
        // In read-only transactions, `global_sequence` & `recv_sequence` are hard-coded to `0`
        // without mutating DGP or receiver metadata (`apply_context.cpp:1039-1054`).
        let (global_sequence, recv_sequence) = if read_only {
            (0, 0)
        } else {
            (
                state.next_global_action_sequence()?,
                state.next_recv_sequence(cur_receiver.as_u64())?,
            )
        };
        let (first_code_seq, first_abi_seq) = if let Some(seqs) = first_receiver_seqs
            && !is_native_eosio
        {
            seqs
        } else if cur_receiver == act.account && !is_native_eosio {
            let seqs = (
                receiver_meta_post_native.code_sequence as u32,
                receiver_meta_post_native.abi_sequence as u32,
            );
            first_receiver_seqs = Some(seqs);
            seqs
        } else {
            let first_receiver_meta = state
                .get_account_metadata(act.account.as_u64())?
                .ok_or_else(|| ChainError::ValidationFailed {
                    block_num: env.block_num,
                    reason: format!("first receiver {} metadata missing", act.account),
                })?;
            let seqs = (
                first_receiver_meta.code_sequence as u32,
                first_receiver_meta.abi_sequence as u32,
            );
            first_receiver_seqs = Some(seqs);
            seqs
        };
        let mut auth_sequence = BTreeMap::new();
        for auth in &act.authorization {
            let seq = state.next_auth_sequence(auth.actor.as_u64())?;
            auth_sequence.insert(auth.actor, seq);
        }

        let receipt = ActionReceipt {
            receiver: cur_receiver,
            act_digest,
            global_sequence,
            recv_sequence,
            auth_sequence,
            code_sequence: VarUint32(first_code_seq),
            abi_sequence: VarUint32(first_abi_seq),
        };
        // Post-execution profile receipt extension hook: single null-pointer test on Spring.
        // Strictly additive, length-bounded, domain-separated; never alters core receipt fields.
        let receipt_extension =
            if let Some(receipt_hook) = env.action_admission_registry.receipt_extension_hook() {
                env.action_admission_registry.run_receipt_extension(
                    receipt_hook,
                    state,
                    act,
                    cur_receiver,
                    cur_sender,
                    cur_entry_kind,
                    context_free,
                    cur_ordinal,
                    cur_creator,
                    recurse_depth,
                    *trx_id,
                    env.block_num,
                    env.pending_slot,
                    env.pending_block_time_us,
                    env.rule_flags,
                    env.features.registry(),
                    env.system_accounts,
                    &receipt,
                    &return_value,
                    &action_ram_deltas,
                )?
            } else {
                None
            };
        let trace_act = if idx == notified_queue.len() {
            act_slot
                .take()
                .expect("action live for final recipient")
                .into_owned()
        } else {
            act.clone()
        };
        let trace = ActionTrace {
            action_ordinal: cur_ordinal,
            creator_action_ordinal: cur_creator,
            closest_unnotified_ancestor_action_ordinal: cur_closest_unnotified,
            receipt: Some(receipt),
            receipt_extension,
            receiver: cur_receiver,
            act: trace_act,
            context_free,
            console,
            trx_id: *trx_id,
            block_num: env.block_num,
            block_time: env.pending_slot,
            account_ram_deltas: action_ram_deltas,
            return_value,
            elapsed_us: action_t0.elapsed().as_micros() as u64,
            executed_wasm,
        };
        receipt_digests.savanna.push(trace.digest_savanna()?);
        if env.legacy_producer_proposals.is_some() {
            receipt_digests.legacy.push(trace.digest_legacy()?);
        }
        let slot_index = (cur_ordinal - 1) as usize;
        if slot_index < action_traces.len() {
            action_traces[slot_index] = Some(trace);
        } else {
            action_traces.push(Some(trace));
        }
    }

    // Return iterator caches to the pool BEFORE recursing into inline actions so inline
    // actions immediately reuse the exact same buffers at depth + 1!
    drop(iter_guard);

    // 6. Execute queued CFA inline actions, then regular inline actions DFS (`apply_context.cpp:215-226`).
    if !cfa_inline_queue.is_empty() || !inline_queue.is_empty() {
        let max_depth = env.chain_config(state)?.max_inline_action_depth;
        if recurse_depth >= max_depth {
            return Err(TxExecError::Permanent(ChainError::ValidationFailed {
                block_num: env.block_num,
                reason: format!("max inline action depth ({max_depth}) exceeded"),
            }));
        }
        for (cfa_act, cfa_sender, cfa_ordinal, cfa_creator, cfa_closest_unnotified) in
            cfa_inline_queue
        {
            let cfa_account = cfa_act.account;
            execute_action_tree(
                state,
                wasm_cache,
                env,
                trx,
                context_free_data,
                trx_id,
                Cow::Owned(cfa_act),
                cfa_account,
                cfa_sender,
                ActionEntryKind::ContextFreeInline,
                true,
                read_only,
                publication_time_us,
                cfa_ordinal,
                cfa_creator,
                cfa_closest_unnotified,
                recurse_depth + 1,
                tx_deadline,
                billing_mode,
                action_traces,
                receipt_digests,
                validate_ram_usage,
                proposals,
                net_usage,
                tx_pending_limits,
                access_log.as_deref_mut(),
            )?;
        }
        for (inl_act, inl_sender, inl_ordinal, inl_creator, inl_closest_unnotified) in inline_queue
        {
            let inl_account = inl_act.account;
            execute_action_tree(
                state,
                wasm_cache,
                env,
                trx,
                context_free_data,
                trx_id,
                Cow::Owned(inl_act),
                inl_account,
                inl_sender,
                ActionEntryKind::Inline,
                false,
                read_only,
                publication_time_us,
                inl_ordinal,
                inl_creator,
                inl_closest_unnotified,
                recurse_depth + 1,
                tx_deadline,
                billing_mode,
                action_traces,
                receipt_digests,
                validate_ram_usage,
                proposals,
                net_usage,
                tx_pending_limits,
                access_log.as_deref_mut(),
            )?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use core::str::FromStr;

    use super::*;

    /// A transaction that had to stop because its contract is not compiled has done
    /// nothing wrong: block production defers it, and only a transaction that had already
    /// used up its own CPU cap fails for good.
    #[test]
    fn a_transaction_stopped_at_a_compilation_is_deferred_by_block_production() {
        let alice = Name::from_str("alice").expect("name");
        let act = Action {
            account: alice,
            name: Name::from_str("write").expect("name"),
            authorization: vec![],
            data: vec![],
        };
        let start = Instant::now();
        let deadline = TxDeadline::from_budget(start, 1_000_000, None);
        let producing = |tx_self_cap_us| TxCpuBillingMode::Producing {
            tx_start: start,
            min_cpu_us: 100,
            tx_self_cap_us,
            own_budget_us: tx_self_cap_us,
            greylist_cpu_cap_us: None,
            subjective_cpu_cap_us: None,
            remaining_block_cpu_us: 1_000_000,
            production_deadline: None,
        };
        let producing_greylisted = TxCpuBillingMode::Producing {
            tx_start: start,
            min_cpu_us: 100,
            tx_self_cap_us: 1_000_000,
            own_budget_us: 0,
            greylist_cpu_cap_us: Some(0),
            subjective_cpu_cap_us: None,
            remaining_block_cpu_us: 1_000_000,
            production_deadline: None,
        };
        let speculative = TxCpuBillingMode::SpeculativeSigned {
            tx_start: start,
            max_time_us: 1_000_000,
            greylist_cpu_cap_us: None,
            subjective_cpu_cap_us: None,
        };
        let stopped = || [PrepareMissError::Busy, PrepareMissError::WaitLimit];
        let texts = ["compiler busy: alice is not compiled", "was being compiled"];

        for (stopped, text) in stopped().into_iter().zip(texts) {
            match stopped.into_tx_error(&producing(1_000_000), &deadline, 7, alice, &act, "") {
                TxExecError::TransientBudget(e) => {
                    assert!(e.to_string().contains(text), "{e}");
                }
                _ => panic!("block production must defer the transaction"),
            }
        }
        // Greylist CPU cap expiry during block production MUST classify as Permanent
        // GreylistCpuUsageExceeded (3080008), NEVER TransientBudget (prevents mempool retry loop).
        match classify_deadline_err(
            &producing_greylisted,
            &deadline,
            7,
            "greylisted tx deadline exceeded".into(),
        ) {
            TxExecError::Permanent(ChainError::GreylistCpuUsageExceeded { .. }) => {}
            other => panic!(
                "expected Permanent(GreylistCpuUsageExceeded), got {}",
                other.into_chain_error()
            ),
        }
        for stopped in stopped() {
            assert!(matches!(
                stopped.into_tx_error(&producing(0), &deadline, 7, alice, &act, ""),
                TxExecError::Permanent(_)
            ));
        }
        for (stopped, text) in stopped().into_iter().zip(texts) {
            match stopped.into_tx_error(&speculative, &deadline, 7, alice, &act, " again") {
                TxExecError::Permanent(e) => {
                    assert!(e.to_string().contains(text), "{e}");
                    assert!(e.to_string().contains(" again"), "{e}");
                }
                _ => panic!("a speculative transaction fails"),
            }
        }
        let other = PrepareMissError::Chain(ChainError::ValidationFailed {
            block_num: 7,
            reason: "rewrite failed".into(),
        });
        assert!(matches!(
            other.into_tx_error(&speculative, &deadline, 7, alice, &act, ""),
            TxExecError::NonDeterministic(_)
        ));
    }

    /// Block production decides what stopped a transaction from the limits its deadline was
    /// armed from. Every case here classifies the stop long after every limit has passed,
    /// as happens when a trap is delivered late on a busy machine.
    #[test]
    fn block_production_classifies_a_late_stop_by_the_limit_that_was_armed() {
        const LATE: Duration = Duration::from_millis(500);
        let tx_start = Instant::now()
            .checked_sub(LATE)
            .expect("the clock has run for half a second");
        let at = |us| tx_start + Duration::from_micros(us);
        let producing = |own_budget_us, subjective, remaining_block_cpu_us, cutoff| {
            TxCpuBillingMode::Producing {
                tx_start,
                min_cpu_us: 100,
                tx_self_cap_us: 30_000,
                own_budget_us,
                greylist_cpu_cap_us: None,
                subjective_cpu_cap_us: subjective,
                remaining_block_cpu_us,
                production_deadline: cutoff,
            }
        };
        let classify = |mode: &TxCpuBillingMode<'_>, deadline: &TxDeadline| {
            classify_deadline_err(mode, deadline, 7, "DeadlineExceeded".into())
        };
        let deferred = |e: TxExecError| matches!(e, TxExecError::TransientBudget(_));
        let failed = |e: TxExecError| matches!(e, TxExecError::Permanent(_));

        // The production cutoff comes before the transaction's own 30 ms: deferred, although
        // by now the transaction has also run past its own cap.
        let cutoff = Some(at(5_000));
        let deadline = TxDeadline::from_budget(tx_start, 5_000, cutoff);
        assert!(deferred(classify(
            &producing(30_000, None, 1_000_000, cutoff),
            &deadline
        )));

        // The CPU left in the block comes first, and there is no cutoff: deferred.
        let deadline = TxDeadline::from_budget(tx_start, 5_000, None);
        assert!(deferred(classify(
            &producing(30_000, None, 5_000, None),
            &deadline
        )));

        // The transaction's subjective cap comes before the cutoff: it fails, although the
        // cutoff has passed as well by the time the stop is classified.
        let cutoff = Some(at(12_000));
        let deadline = TxDeadline::from_budget(tx_start, 10_000, cutoff);
        assert!(failed(classify(
            &producing(10_000, Some(10_000), 1_000_000, cutoff),
            &deadline
        )));

        // A tie goes to the transaction's own limit, as in Spring.
        let cutoff = Some(at(10_000));
        let deadline = TxDeadline::from_budget(tx_start, 10_000, cutoff);
        assert!(failed(classify(
            &producing(10_000, Some(10_000), 10_000, cutoff),
            &deadline
        )));

        // A compile pause moves the end of the transaction's budget past the cutoff, which
        // stays where it is: deferred.
        let cutoff = Some(at(12_000));
        let mut deadline = TxDeadline::from_budget(tx_start, 10_000, cutoff);
        deadline.pause_for(Duration::from_micros(5_000));
        assert!(deferred(classify(
            &producing(10_000, Some(10_000), 1_000_000, cutoff),
            &deadline
        )));

        // A cancelled transaction is deferred whatever its limits are.
        let cancelled = Arc::new(AtomicBool::new(true));
        let deadline = TxDeadline::from_budget_with_cancel(tx_start, 10_000, None, Some(cancelled));
        assert!(deferred(classify(
            &producing(10_000, Some(10_000), 1_000_000, None),
            &deadline
        )));
    }

    /// The classification does not rest on how exactly an engine keeps the deadline. Every case
    /// here classifies the stop with almost none of the budget used: a limit of the transaction's
    /// own still fails it, a limit of the block still defers it.
    #[test]
    fn block_production_classifies_an_early_stop_by_the_limit_that_was_armed() {
        const BUDGET_US: u64 = 60_000_000;
        const MORE_US: u64 = 2 * BUDGET_US;
        let tx_start = Instant::now();
        let stop = |tx_self_cap_us, subjective, greylist, remaining_block_cpu_us, armed| {
            let mode = TxCpuBillingMode::Producing {
                tx_start,
                min_cpu_us: 100,
                tx_self_cap_us,
                own_budget_us: BUDGET_US,
                greylist_cpu_cap_us: greylist,
                subjective_cpu_cap_us: subjective,
                remaining_block_cpu_us,
                production_deadline: None,
            };
            let deadline = TxDeadline::from_budget_with_cancel_and_limit(
                tx_start, BUDGET_US, None, None, armed,
            );
            classify_deadline_err(&mode, &deadline, 7, "DeadlineExceeded".into())
        };
        let tx_cpu = |reason| {
            Some(DeadlineLimit::TxCpuUsageExceeded {
                reason,
                limit_us: BUDGET_US,
                subjective_cpu_us: None,
            })
        };
        let leeway = Some(DeadlineLimit::LeewayDeadlineExceeded {
            limit_us: BUDGET_US,
        });
        let node_max = tx_cpu(TxCpuLimitReason::NodeConfiguredMaxTransactionTime);
        let account = tx_cpu(TxCpuLimitReason::AccountCpuLimit);

        // The transaction's own cap, with and without a record of what armed the deadline.
        for armed in [node_max, None] {
            assert!(matches!(
                stop(BUDGET_US, None, None, MORE_US, armed),
                TxExecError::Permanent(ChainError::TxCpuUsageExceeded { .. })
            ));
        }
        // The account's CPU limit with its leeway.
        assert!(matches!(
            stop(BUDGET_US, None, None, MORE_US, leeway),
            TxExecError::Permanent(ChainError::LeewayDeadlineExceeded { .. })
        ));
        // The subjective cap.
        for armed in [account, None] {
            let TxExecError::Permanent(ChainError::TxCpuUsageExceeded { reason, .. }) =
                stop(MORE_US, Some(BUDGET_US), None, MORE_US, armed)
            else {
                panic!("a stop at the subjective cap fails the transaction");
            };
            assert!(reason.contains("account cpu limit"), "{reason}");
        }
        // The greylist cap, which is kept without the leeway that the budget includes.
        let greylist = Some(BUDGET_US - 5_000);
        assert!(matches!(
            stop(MORE_US, None, greylist, MORE_US, leeway),
            TxExecError::Permanent(ChainError::LeewayDeadlineExceeded { .. })
        ));
        assert!(matches!(
            stop(MORE_US, None, greylist, MORE_US, None),
            TxExecError::Permanent(ChainError::GreylistCpuUsageExceeded { .. })
        ));
        // The CPU left in the block.
        let left_us = BUDGET_US / 2;
        let block = Some(DeadlineLimit::BlockCpuUsageExceeded { limit_us: left_us });
        assert!(matches!(
            stop(BUDGET_US, None, None, left_us, block),
            TxExecError::TransientBudget(ChainError::BlockCpuUsageExceeded { .. })
        ));
    }

    /// Block production tells a transaction that needs more NET than the block has left from
    /// the other transient failures by the start of its reason. The failure
    /// [`TransactionNetUsage::charge`] really returns must be read as block exhaustion, and its
    /// other outcomes must not.
    #[test]
    fn block_net_exhaustion_from_the_net_meter_is_read_as_block_exhaustion() {
        let meter = |due_to_block: bool, defer_speculative_block_full: bool| TransactionNetUsage {
            used: 0,
            eager_limit: 64,
            greylist_eager_limit: None,
            due_to_block,
            defer_speculative_block_full,
        };
        let producing = TxCpuBillingMode::ValidateScheduledBody { cpu_usage_us: 100 };

        // The block has too little NET left: what block production sees.
        let err = meter(true, false)
            .charge(128, 7, &producing)
            .expect_err("128 bytes do not fit in 64");
        match &err {
            TxExecError::TransientBudget(ChainError::ValidationFailed { reason, .. }) => {
                assert!(reason.starts_with(BLOCK_NET_EXHAUSTED_REASON), "{reason}");
            }
            _ => panic!("expected a transient block NET failure"),
        }
        assert!(is_block_exhausted_failure(&err));
        // The same on an open speculative block.
        let err = meter(true, true)
            .charge(128, 7, &producing)
            .expect_err("128 bytes do not fit in 64");
        assert!(matches!(err, TxExecError::SpeculativeBlockFull(_)));
        assert!(is_block_exhausted_failure(&err));

        // The transaction's own NET limit is its own failure, not the block's.
        let err = meter(false, false)
            .charge(128, 7, &producing)
            .expect_err("128 bytes do not fit in 64");
        assert!(matches!(err, TxExecError::Permanent(_)));
        assert!(!is_block_exhausted_failure(&err));

        // Other transient failures that are a `ValidationFailed` are not block exhaustion.
        for reason in [
            "transaction reached block production deadline",
            "WASM lockstep secondary timeout",
        ] {
            assert!(!is_block_exhausted_failure(&TxExecError::TransientBudget(
                ChainError::ValidationFailed {
                    block_num: 7,
                    reason: reason.into(),
                }
            )));
        }
        assert!(is_block_exhausted_failure(&TxExecError::TransientBudget(
            ChainError::BlockCpuUsageExceeded {
                block_num: 7,
                reason: String::new(),
            }
        )));
        assert!(!is_block_exhausted_failure(&TxExecError::TransientBudget(
            ChainError::DeadlineExceeded {
                block_num: 7,
                reason: String::new(),
            }
        )));
    }

    #[test]
    fn lane_attempt_classification_uses_armed_limit_error_kind() {
        let own_doing = |err: TxExecError, lane_cap_us: Option<u64>, prod_deadline_hit: bool| {
            lane_attempt_was_own_doing(
                classify_lane_attempt_end(&err),
                lane_cap_us,
                prod_deadline_hit,
            )
        };
        let tx_cpu_err = TxExecError::Permanent(ChainError::TxCpuUsageExceeded {
            block_num: 7,
            reason: "own cap".into(),
        });
        let contract_err = TxExecError::Permanent(ChainError::ValidationFailed {
            block_num: 7,
            reason: "assertion failed".into(),
        });
        let block_cpu_err = || {
            TxExecError::TransientBudget(ChainError::BlockCpuUsageExceeded {
                block_num: 7,
                reason: "not enough time left in block".into(),
            })
        };
        let deadline_err = || {
            TxExecError::TransientBudget(ChainError::DeadlineExceeded {
                block_num: 7,
                reason: "compile wait or production deadline".into(),
            })
        };
        let block_net_err = TxExecError::TransientBudget(ChainError::ValidationFailed {
            block_num: 7,
            reason: "block NET budget exhausted".into(),
        });
        let spec_full_err = TxExecError::SpeculativeBlockFull(ChainError::BlockCpuUsageExceeded {
            block_num: 7,
            reason: "speculative block full".into(),
        });
        let non_det_err = TxExecError::NonDeterministic(ChainError::ValidationFailed {
            block_num: 7,
            reason: "engine fault".into(),
        });

        // Permanent errors (contract failure or tx's own armed CPU limit) -> own doing.
        assert!(own_doing(tx_cpu_err, Some(5_000), false));
        assert!(own_doing(contract_err, None, false));
        // BlockCpuUsageExceeded with lane_cap_us = Some -> own doing (even if elapsed < cap_us).
        assert!(own_doing(block_cpu_err(), Some(5_000), false));
        // BlockCpuUsageExceeded with lane_cap_us = None (remaining block CPU bound) -> not own doing.
        assert!(!own_doing(block_cpu_err(), None, false));
        // Production deadline hit overrides everything.
        assert!(!own_doing(block_cpu_err(), Some(5_000), true));
        // DeadlineExceeded (compile wait / compiler busy / production deadline) -> not own doing.
        assert!(!own_doing(deadline_err(), Some(5_000), false));
        assert!(!own_doing(deadline_err(), None, false));
        // ValidationFailed (block NET / deadline) / SpeculativeBlockFull / NonDeterministic -> not own doing.
        assert!(!own_doing(block_net_err, Some(5_000), false));
        assert!(!own_doing(spec_full_err, Some(5_000), false));
        assert!(!own_doing(non_det_err, Some(5_000), false));

        // When production_deadline is later than lane_cap_us (remaining_block_cpu_us) but earlier
        // than own_budget_us, classify_deadline_err must still report BlockCpuUsageExceeded.
        let tx_start = Instant::now();
        let cutoff = Some(tx_start + Duration::from_micros(20_000));
        let mode = TxCpuBillingMode::Producing {
            tx_start,
            min_cpu_us: 100,
            tx_self_cap_us: 30_000,
            own_budget_us: 30_000,
            greylist_cpu_cap_us: None,
            subjective_cpu_cap_us: None,
            remaining_block_cpu_us: 5_000,
            production_deadline: cutoff,
        };
        let deadline = TxDeadline::from_budget_with_cancel_and_limit(
            tx_start,
            5_000,
            cutoff,
            None,
            Some(DeadlineLimit::BlockCpuUsageExceeded { limit_us: 5_000 }),
        );
        let classified = classify_deadline_err(&mode, &deadline, 7, "DeadlineExceeded".into());
        assert!(matches!(
            classified,
            TxExecError::TransientBudget(ChainError::BlockCpuUsageExceeded { .. })
        ));
        assert!(own_doing(classified, Some(5_000), false));
    }

    #[test]
    fn winch_fallback_warning_is_rate_limited() {
        let t0 = Instant::now();
        assert!(winch_fallback_interval_elapsed(None, t0));
        assert!(!winch_fallback_interval_elapsed(
            Some(t0),
            t0 + Duration::from_millis(29_999)
        ));
        assert!(winch_fallback_interval_elapsed(
            Some(t0),
            t0 + Duration::from_secs(30)
        ));
    }

    #[test]
    fn execution_tier_parses_formats_and_defaults_to_wasmi() {
        assert_eq!(ExecutionTier::default(), ExecutionTier::Wasmi);
        for (input, expected) in [
            ("wasmi", ExecutionTier::Wasmi),
            ("WINCH", ExecutionTier::Winch),
            ("  cranelift ", ExecutionTier::Cranelift),
            ("tiered", ExecutionTier::Tiered),
            ("  TIERED ", ExecutionTier::Tiered),
            ("Lockstep", ExecutionTier::Lockstep),
        ] {
            let parsed = ExecutionTier::from_str(input).expect("valid tier");
            assert_eq!(parsed, expected);
            assert_eq!(parsed.to_string(), expected.as_str());
        }
        assert!(ExecutionTier::from_str("llvm").is_err());
    }

    #[test]
    fn prepared_cache_initializes_and_dynamically_resizes_for_vaulta_1024_depth() {
        let default_cfg = WasmConfig::SPRING_DEFAULT;
        let vaulta_cfg = WasmConfig {
            max_call_depth: 1_024,
            ..WasmConfig::SPRING_DEFAULT
        };
        let cache_dir = PathBuf::from("test-cranelift-cache-dir");

        for tier in [
            ExecutionTier::Wasmi,
            ExecutionTier::Winch,
            ExecutionTier::Cranelift,
            ExecutionTier::Tiered,
            ExecutionTier::Lockstep,
        ] {
            let mut cache = PreparedCache::new(tier, &default_cfg, Some(cache_dir.clone()))
                .expect("init default tier");
            assert_eq!(cache.tier, tier);
            assert_eq!(cache.active_wasm_cfg, default_cfg);
            assert_eq!(
                cache.cranelift_cache_dir.as_deref(),
                Some(cache_dir.as_path())
            );

            // Dynamic on-chain `setwasmparams` raising `max_call_depth` to Vaulta's 1,024 must
            // cleanly resize Wasmtime's `max_wasm_stack_bytes` & `async_stack_size_bytes` while
            // preserving `cranelift_cache_dir`.
            cache
                .ensure_wasm_config(&vaulta_cfg)
                .expect("dynamic resize to max_call_depth=1024");
            assert_eq!(cache.active_wasm_cfg, vaulta_cfg);
            assert_eq!(
                cache.cranelift_cache_dir.as_deref(),
                Some(cache_dir.as_path())
            );
        }
    }

    #[test]
    fn produce_block_round_trips_peer_apply_isolates_bad_txs_and_pops_head_cleanly() {
        use crate::authority::well_known_name;
        use crate::state_adapter::wire_pubkey_to_state;
        use antelope_crypto::{
            LocalKeyStore, PrivateKey, bls_public_key_from_secret, bls_secret_key_from_seed,
        };
        use antelope_finality::{
            AggregatingQc, BlsSecretKey, FinalizerAuthority, VoteMessage, bls_sign_vote,
        };
        use antelope_primitives::{
            BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, CompressionType,
            FinalityExtension, KeyWeight, PermissionLevel, SignedTransaction, TransactionHeader,
            VarUint32,
        };
        use antelope_state::ReversibleLimits;
        use antelope_state::types::{
            AccountMetadataRow, AccountRow, Authority as StateAuth, DynamicGlobalPropertyRow,
            GlobalPropertyRow, KeyWeight as StateKeyWeight, PermissionRow, ProtocolStateRow,
            ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow,
        };

        let prod_a = well_known_name("proda");
        let prod_b = well_known_name("prodb");
        let alice = well_known_name("alice");
        let bob = well_known_name("bob");

        let sk_a = PrivateKey::from_k1_bytes([0x11u8; 32]).unwrap();
        let sk_b = PrivateKey::from_k1_bytes([0x22u8; 32]).unwrap();
        let sk_alice = PrivateKey::from_k1_bytes([0x33u8; 32]).unwrap();
        let sk_wrong = PrivateKey::from_k1_bytes([0x44u8; 32]).unwrap();

        let fin_sks: Vec<BlsSecretKey> = (1u8..=3)
            .map(|i| BlsSecretKey::from_seed(&[i.wrapping_mul(19); 32]).unwrap())
            .collect();
        let fin_pol = FinalizerPolicy {
            generation: 1,
            threshold: 2,
            finalizers: fin_sks
                .iter()
                .enumerate()
                .map(|(i, sk)| FinalizerAuthority {
                    description: format!("fin-{i}"),
                    weight: 1,
                    public_key: sk.public_key(),
                })
                .collect(),
        };
        let mk_prod = |name: Name, sk: &PrivateKey| ProducerAuthority {
            producer_name: name,
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: sk.public_key(),
                    weight: 1,
                }],
            }),
        };
        let schedule = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![mk_prod(prod_a, &sk_a), mk_prod(prod_b, &sk_b)],
        };

        let mut prev_id = [0u8; 32];
        prev_id[0..4].copy_from_slice(&99u32.to_be_bytes());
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
        let gen_header = BlockHeader {
            timestamp: BlockSlot(100),
            producer: prod_a,
            confirmed: 0,
            previous: Checksum256(prev_id),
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
        let gen_hs =
            SavannaBlockHeaderState::from_savanna_genesis(gen_header, BTreeSet::new(), schedule)
                .unwrap();
        let gen_leaf = FinalityLeafNode {
            major_version: LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
            minor_version: LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
            block_num: 100,
            timestamp: BlockSlot(100),
            parent_timestamp: BlockSlot(0),
            finality_digest: gen_hs.strong_digest(),
            action_mroot: Checksum256::ZERO,
        };
        let mut val_tree = antelope_primitives::IncrementalMerkleTree::default();
        val_tree.append(gen_leaf.digest().unwrap());
        let gen_valid = SavannaValidState {
            validation_mroots: vec![val_tree.root()],
            validation_tree: val_tree,
        };
        let chain_id = Checksum256([0x77u8; 32]);
        let spec = ChainSpec {
            network: antelope_primitives::NetworkSpec {
                name: "phase5-unit".to_owned(),
                chain_id,
            },
            timing: antelope_primitives::TimingSpec::ANTELOPE_500MS,
            identity: antelope_primitives::IdentitySpec {
                system_account: EOSIO_ACCOUNT,
                system_account_prefix: "eosio.".to_owned(),
                default_key_prefix: "EOS".to_owned(),
            },
            extensions: antelope_primitives::ForkExtensions::default(),
        };

        let build_controller = || {
            let mut state = ChainState::new_in_memory(ReversibleLimits::default());
            let mut blk = state.open_block_session().unwrap();
            let gp = GlobalPropertyRow {
                chain_id: *chain_id.as_bytes(),
                configuration: ChainConfig {
                    max_block_net_usage: 1_048_576,
                    target_block_net_usage_pct: 1_000,
                    max_transaction_net_usage: 524_288,
                    base_per_transaction_net_usage: 12,
                    net_usage_leeway: 500,
                    context_free_discount_net_usage_num: 20,
                    context_free_discount_net_usage_den: 100,
                    max_block_cpu_usage: 200_000,
                    target_block_cpu_usage_pct: 1_000,
                    max_transaction_cpu_usage: 150_000,
                    min_transaction_cpu_usage: 100,
                    max_transaction_lifetime: 3_600,
                    deferred_trx_expiration_window: 600,
                    max_transaction_delay: 3_888_000,
                    max_inline_action_size: 524_288,
                    max_inline_action_depth: 6,
                    max_authority_depth: 6,
                    max_action_return_value_size: 256,
                },
                ..GlobalPropertyRow::default()
            };
            blk.put_global_property(&gp).unwrap();
            blk.put_dynamic_global_property(&DynamicGlobalPropertyRow::default())
                .unwrap();
            blk.put_protocol_state(&ProtocolStateRow::default())
                .unwrap();
            let rl_cfg = ResourceLimitsConfigRow {
                cpu_limit_parameters: antelope_state::types::ElasticLimitParameters {
                    target: 20_000,
                    max: 200_000,
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: antelope_state::types::Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: antelope_state::types::Ratio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                net_limit_parameters: antelope_state::types::ElasticLimitParameters {
                    target: 104_857,
                    max: 1_048_576,
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: antelope_state::types::Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: antelope_state::types::Ratio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                account_cpu_usage_average_window: 172_800,
                account_net_usage_average_window: 172_800,
            };
            blk.put_resource_limits_config(&rl_cfg).unwrap();
            let rls = ResourceLimitsStateRow {
                virtual_cpu_limit: 200_000,
                virtual_net_limit: 1_048_576,
                ..ResourceLimitsStateRow::default()
            };
            blk.put_resource_limits_state(&rls).unwrap();
            blk.record_block_summary(100, *gen_hs.block_id().as_bytes())
                .unwrap();
            for (acct, key_opt) in [
                (EOSIO_ACCOUNT, None),
                (well_known_name("eosio.prods"), None),
                (prod_a, Some(sk_a.public_key())),
                (prod_b, Some(sk_b.public_key())),
                (alice, Some(sk_alice.public_key())),
                (bob, None),
            ] {
                blk.put_account(&AccountRow {
                    name: acct.as_u64(),
                    creation_date: 0,
                    abi: Vec::new(),
                })
                .unwrap();
                blk.put_account_metadata(&AccountMetadataRow {
                    name: acct.as_u64(),
                    recv_sequence: 0,
                    auth_sequence: 0,
                    code_sequence: 0,
                    abi_sequence: 0,
                    code_hash: [0u8; 32],
                    last_code_update: 0,
                    flags: if acct == EOSIO_ACCOUNT {
                        ACCOUNT_FLAG_PRIVILEGED
                    } else {
                        0
                    },
                    vm_type: 0,
                    vm_version: 0,
                })
                .unwrap();
                blk.put_resource_limits(&ResourceLimitsRow {
                    owner: acct.as_u64(),
                    net_weight: -1,
                    cpu_weight: -1,
                    ram_bytes: -1,
                })
                .unwrap();
                if let Some(pk) = key_opt {
                    let state_pk = wire_pubkey_to_state(&pk);
                    let auth = StateAuth {
                        threshold: 1,
                        keys: vec![StateKeyWeight {
                            key: state_pk,
                            weight: 1,
                        }],
                        accounts: Vec::new(),
                        waits: Vec::new(),
                    };
                    for perm in [well_known_name("owner"), well_known_name("active")] {
                        blk.put_permission(&PermissionRow {
                            parent: if perm == well_known_name("owner") {
                                0
                            } else {
                                well_known_name("owner").as_u64()
                            },
                            owner: acct.as_u64(),
                            name: perm.as_u64(),
                            last_updated: 0,
                            last_used: 0,
                            auth: auth.clone(),
                        })
                        .unwrap();
                    }
                }
            }
            // Encode exact v8 block_state section.
            let bs = gen_hs.to_bootstrap();
            let mut w = FcWriter::new();
            false.fc_encode(&mut w).unwrap();
            true.fc_encode(&mut w).unwrap();
            bs.block_id.fc_encode(&mut w).unwrap();
            bs.header.fc_encode(&mut w).unwrap();
            let feats: Vec<Checksum256> = bs.activated_protocol_features.into_iter().collect();
            Some(feats).fc_encode(&mut w).unwrap();
            bs.core.fc_encode(&mut w).unwrap();
            Some(bs.active_finalizer_policy).fc_encode(&mut w).unwrap();
            Some(bs.active_proposer_policy).fc_encode(&mut w).unwrap();
            bs.latest_proposed_proposer_policy
                .fc_encode(&mut w)
                .unwrap();
            bs.latest_pending_proposer_policy.fc_encode(&mut w).unwrap();
            Vec::<(u32, Option<FinalizerPolicy>)>::new()
                .fc_encode(&mut w)
                .unwrap();
            Option::<(u32, Option<FinalizerPolicy>)>::None
                .fc_encode(&mut w)
                .unwrap();
            Option::<FinalizerPolicy>::None.fc_encode(&mut w).unwrap();
            bs.finalizer_policy_generation.fc_encode(&mut w).unwrap();
            bs.last_pending_finalizer_policy_digest
                .fc_encode(&mut w)
                .unwrap();
            bs.last_pending_finalizer_policy_start_timestamp
                .fc_encode(&mut w)
                .unwrap();
            true.fc_encode(&mut w).unwrap();
            gen_valid.validation_tree.mask.fc_encode(&mut w).unwrap();
            gen_valid.validation_tree.trees.fc_encode(&mut w).unwrap();
            gen_valid.validation_mroots.fc_encode(&mut w).unwrap();
            blk.put_slot(
                antelope_state::StorageSlot::BlockState,
                antelope_state::SINGLETON_KEY.to_vec(),
                w.into_bytes(),
            )
            .unwrap();
            blk.commit_block(100, gen_hs.block_id()).unwrap();
            state.commit_irreversible(100).unwrap();
            SavannaChainController::from_chain_state(spec.clone(), state).unwrap()
        };

        let mut producer_ctrl = build_controller();
        let mut peer_ctrl = build_controller();
        let _ = (bls_public_key_from_secret, bls_secret_key_from_seed);

        let mut signer = LocalKeyStore::new();
        signer.insert_block_key(sk_a.clone());
        signer.insert_block_key(sk_b.clone());

        // Build one valid `eosio::newaccount` or no-op `bob::ping` tx signed by alice, plus one bad-sig tx!
        let ref_prefix =
            u32::from_le_bytes(gen_hs.block_id().as_bytes()[8..12].try_into().unwrap());
        let exp_sec =
            (spec.timing.slot_to_timestamp_us(BlockSlot(101)).unwrap() / 1_000_000 + 60) as u32;
        let mk_packed = |sign_key: &PrivateKey, data: Vec<u8>| {
            let trx = Transaction {
                header: TransactionHeader {
                    expiration: exp_sec,
                    ref_block_num: 100,
                    ref_block_prefix: ref_prefix,
                    max_net_usage_words: VarUint32(0),
                    max_cpu_usage_ms: 0,
                    delay_sec: VarUint32(0),
                },
                context_free_actions: Vec::new(),
                actions: vec![Action {
                    account: bob,
                    name: well_known_name("ping"),
                    authorization: vec![PermissionLevel {
                        actor: alice,
                        permission: well_known_name("active"),
                    }],
                    data,
                }],
                transaction_extensions: Vec::new(),
            };
            let digest = trx.sig_digest(&chain_id, &[]).unwrap();
            let sig = sign_key.sign_digest(&digest).unwrap();
            PackedTransaction::from_signed_transaction(
                &SignedTransaction {
                    transaction: trx,
                    signatures: vec![sig],
                    context_free_data: Vec::new(),
                },
                CompressionType::None,
            )
            .unwrap()
        };

        let good_tx = mk_packed(&sk_alice, b"hello-phase5".to_vec());
        let bad_tx = mk_packed(&sk_wrong, b"bad-sig".to_vec());

        // Produce block #101 (slot 101 -> prod_a) with [bad_tx, good_tx].
        let prod101 = producer_ctrl
            .produce_block(
                ProduceBlockRequest {
                    slot: BlockSlot(101),
                    expected_producer: Some(prod_a),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![bad_tx, good_tx],
                    additional_protocol_feature_activations: Vec::new(),
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &signer,
                None,
            )
            .expect("produce block 101");

        assert_eq!(prod101.detailed.outcome.block_num, 101);
        assert_eq!(prod101.included_trx_ids.len(), 1);
        assert_eq!(prod101.rejected_transactions.len(), 1);
        assert!(prod101.rejected_transactions[0].permanent);

        // Fresh peer applies `raw_signed_block` -> BIT-FOR-BIT IDENTICAL consensus results!
        let peer101 = peer_ctrl
            .apply_block_detailed(&prod101.raw_signed_block)
            .expect("peer apply produced block 101");
        assert_eq!(peer101.outcome.block_id, prod101.detailed.outcome.block_id);
        assert_eq!(peer101.strong_digest, prod101.detailed.strong_digest);
        assert_eq!(
            peer101.outcome.action_mroot,
            prod101.detailed.outcome.action_mroot
        );
        assert_eq!(peer101.validation_mroot, prod101.detailed.validation_mroot);
        assert_eq!(peer101.finality_data, prod101.detailed.finality_data);
        assert_eq!(peer101.ship_deltas, prod101.detailed.ship_deltas);

        // Build a real BLS12-381 Strong QC on block #101 and embed it in block #102!
        let mut agg101 = AggregatingQc::new(
            prod101.detailed.strong_digest,
            std::sync::Arc::new(fin_pol.clone()),
            None,
        )
        .unwrap();
        for sk in &fin_sks[0..2] {
            let sig = bls_sign_vote(sk, &prod101.detailed.strong_digest, true).unwrap();
            agg101
                .ingest_vote(&VoteMessage {
                    block_id: prod101.detailed.outcome.block_id,
                    strong: true,
                    finalizer_key: sk.public_key(),
                    sig,
                })
                .unwrap();
        }
        let (qc101, qc101_proof) = agg101
            .get_best_qc_with_proof(101)
            .unwrap()
            .expect("strong qc 101 with proof");
        let prod102 = producer_ctrl
            .produce_block(
                ProduceBlockRequest {
                    slot: BlockSlot(102),
                    expected_producer: Some(prod_a),
                    qc: Some(qc101),
                    qc_proof: Some(qc101_proof.clone()),
                    candidate_transactions: Vec::new(),
                    additional_protocol_feature_activations: Vec::new(),
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &signer,
                None,
            )
            .expect("produce block 102 with QC");
        assert!(prod102.detailed.qc_verified);
        let peer102 = peer_ctrl
            .apply_block_detailed_with_verified_qc(&prod102.raw_signed_block, Some(&qc101_proof))
            .expect("peer apply block 102 with VerifiedQcProof");
        assert!(peer102.qc_verified);
        assert_eq!(peer102.strong_digest, prod102.detailed.strong_digest);

        // Pop reversible block #102 on producer_ctrl -> reverts cleanly to #101!
        let popped = producer_ctrl
            .pop_head_block()
            .expect("pop head 102")
            .expect("some popped");
        assert_eq!(popped, (102, prod102.detailed.outcome.block_id));
        assert_eq!(producer_ctrl.head().block_num, 101);
        assert_eq!(
            producer_ctrl.head().block_id,
            prod101.detailed.outcome.block_id
        );
        // Re-applying block #102 after pop reproduces identical head & digests!
        let reapplied = producer_ctrl
            .apply_block_detailed(&prod102.raw_signed_block)
            .expect("reapply 102 after pop");
        assert_eq!(reapplied.strong_digest, prod102.detailed.strong_digest);

        // Regression test: `emit_ship_deltas = false` with an installed `StateCommitmentHook`
        // MUST still materialize non-empty `write_set.mutations` and emit the exact same rolling
        // commitment as a SHiP-enabled node (`emit_ship_deltas = true`) when LIB advances.
        let mut agg102 = AggregatingQc::new(
            prod102.detailed.strong_digest,
            std::sync::Arc::new(fin_pol),
            None,
        )
        .unwrap();
        for sk in &fin_sks[0..2] {
            let sig = bls_sign_vote(sk, &prod102.detailed.strong_digest, true).unwrap();
            agg102
                .ingest_vote(&VoteMessage {
                    block_id: prod102.detailed.outcome.block_id,
                    strong: true,
                    finalizer_key: sk.public_key(),
                    sig,
                })
                .unwrap();
        }
        let (qc102, qc102_proof) = agg102
            .get_best_qc_with_proof(102)
            .unwrap()
            .expect("strong qc 102 with proof");
        let prod103 = producer_ctrl
            .produce_block(
                ProduceBlockRequest {
                    slot: BlockSlot(103),
                    expected_producer: Some(prod_a),
                    qc: Some(qc102),
                    qc_proof: Some(qc102_proof.clone()),
                    candidate_transactions: Vec::new(),
                    additional_protocol_feature_activations: Vec::new(),
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &signer,
                None,
            )
            .expect("produce block 103 with 2-chain QC advancing LIB to 101");

        struct RecordingHook(
            std::sync::Arc<std::sync::Mutex<Vec<(u32, usize, Checksum256)>>>,
            Checksum256,
        );
        impl StateCommitmentHook for RecordingHook {
            fn on_irreversible_write_set(
                &mut self,
                write_set: &BlockWriteSet,
            ) -> Result<Option<Checksum256>, antelope_state::StateError> {
                let mut buf = Vec::new();
                buf.extend_from_slice(self.1.as_bytes());
                buf.extend_from_slice(&write_set.block_num.to_le_bytes());
                buf.extend_from_slice(&(write_set.mutations.len() as u64).to_le_bytes());
                for m in &write_set.mutations {
                    match m {
                        antelope_state::TableMutation::Upsert { table, key, value } => {
                            buf.push(1);
                            buf.push(*table as u8);
                            buf.extend_from_slice(key);
                            buf.extend_from_slice(value);
                        }
                        antelope_state::TableMutation::Delete { table, key } => {
                            buf.push(0);
                            buf.push(*table as u8);
                            buf.extend_from_slice(key);
                        }
                    }
                }
                let digest = antelope_crypto::sha256(&buf);
                self.1 = digest;
                self.0.lock().unwrap().push((
                    write_set.block_num,
                    write_set.mutations.len(),
                    digest,
                ));
                Ok(Some(digest))
            }
        }
        let log_ship = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log_noship = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut ctrl_ship = build_controller();
        ctrl_ship.set_emit_ship_deltas(true);
        ctrl_ship.set_commitment_hook(Some(Box::new(RecordingHook(
            std::sync::Arc::clone(&log_ship),
            Checksum256::ZERO,
        ))));
        let mut ctrl_noship = build_controller();
        ctrl_noship.set_emit_ship_deltas(false);
        ctrl_noship.set_commitment_hook(Some(Box::new(RecordingHook(
            std::sync::Arc::clone(&log_noship),
            Checksum256::ZERO,
        ))));
        let out_ship_101 = ctrl_ship
            .apply_block_detailed(&prod101.raw_signed_block)
            .expect("ship ctrl 101");
        let out_noship_101 = ctrl_noship
            .apply_block_detailed(&prod101.raw_signed_block)
            .expect("noship ctrl 101");
        assert!(!out_ship_101.write_set.mutations.is_empty());
        assert_eq!(out_noship_101.write_set, out_ship_101.write_set);
        let out_ship_102 = ctrl_ship
            .apply_block_detailed_with_verified_qc(&prod102.raw_signed_block, Some(&qc101_proof))
            .expect("ship ctrl 102");
        let out_noship_102 = ctrl_noship
            .apply_block_detailed_with_verified_qc(&prod102.raw_signed_block, Some(&qc101_proof))
            .expect("noship ctrl 102");
        assert!(!out_ship_102.write_set.mutations.is_empty());
        assert_eq!(out_noship_102.write_set, out_ship_102.write_set);
        let out_ship_103 = ctrl_ship
            .apply_block_detailed_with_verified_qc(&prod103.raw_signed_block, Some(&qc102_proof))
            .expect("ship ctrl 103");
        let out_noship_103 = ctrl_noship
            .apply_block_detailed_with_verified_qc(&prod103.raw_signed_block, Some(&qc102_proof))
            .expect("noship ctrl 103");
        assert!(!out_ship_103.write_set.mutations.is_empty());
        assert_eq!(out_noship_103.write_set, out_ship_103.write_set);
        let fired_ship = log_ship.lock().unwrap();
        let fired_noship = log_noship.lock().unwrap();
        assert!(
            !fired_noship.is_empty(),
            "commitment hook must fire when LIB advances on block 103"
        );
        assert!(
            fired_noship.iter().all(|(_, count, _)| *count > 0),
            "commitment hook must receive non-empty mutations even with emit_ship_deltas=false"
        );
        assert_eq!(*fired_noship, *fired_ship);
    }

    #[test]
    fn prepared_module_lru_enforces_cap_evicts_lru_order_and_handles_shrink() {
        // Capacity 1 boundary (including zero clamping -> 1).
        let mut lru1: PreparedModuleLru<u32, u32> = PreparedModuleLru::new(0);
        assert_eq!(lru1.capacity(), 1);
        let (s1, ev1) = lru1.insert(1, 10);
        assert!(ev1.is_none());
        assert_eq!(lru1.get_slot_promote(s1, &1), Some(&10));
        let (s2, ev2) = lru1.insert(2, 20);
        assert_eq!(ev2, Some((1, 10)));
        assert_eq!(lru1.len(), 1);
        assert_eq!(lru1.evictions(), 1);
        assert!(!lru1.contains_key(&1));
        assert_eq!(lru1.get_slot_promote(s2, &2), Some(&20));

        // Capacity 3: verify LRU order, promotion on get/slot lookup, replace without eviction, and shrink.
        let mut lru: PreparedModuleLru<u32, u32> = PreparedModuleLru::new(3);
        let (slot_a, _) = lru.insert(10, 100);
        let (_slot_b, _) = lru.insert(20, 200);
        let (_slot_c, _) = lru.insert(30, 300);
        assert_eq!(lru.len(), 3);
        assert_eq!(lru.evictions(), 0);

        // Promote key 10 to MRU -> LRU order is now [10 (MRU), 30, 20 (LRU)].
        assert_eq!(lru.get_slot_promote(slot_a, &10), Some(&100));

        // Inserting 40 must evict 20 (the LRU tail), keeping 10 and 30!
        let (_slot_d, ev) = lru.insert(40, 400);
        assert_eq!(ev, Some((20, 200)));
        assert_eq!(lru.len(), 3);
        assert_eq!(lru.evictions(), 1);
        assert!(!lru.contains_key(&20));
        assert!(lru.contains_key(&10));
        assert!(lru.contains_key(&30));
        assert!(lru.contains_key(&40));

        // Replacing existing key 30 updates value & promotes to MRU without evicting.
        let (_, ev_rep) = lru.insert(30, 301);
        assert!(ev_rep.is_none());
        assert_eq!(lru.evictions(), 1);
        assert_eq!(lru.get_promote(&30), Some(&301));

        // Order is now [30 (MRU), 40, 10 (LRU)]. Shrinking capacity to 1 must evict 10 and 40!
        lru.set_capacity(1);
        assert_eq!(lru.capacity(), 1);
        assert_eq!(lru.len(), 1);
        assert_eq!(lru.evictions(), 3);
        assert!(lru.contains_key(&30));
        assert!(!lru.contains_key(&40));
        assert!(!lru.contains_key(&10));
    }

    fn build_stateful_tag_wasm(tag: u32) -> Vec<u8> {
        let mut wasm = vec![0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];
        let push_section = |out: &mut Vec<u8>, id: u8, payload: &[u8]| {
            out.push(id);
            let mut len = payload.len();
            loop {
                let mut byte = (len & 0x7F) as u8;
                len >>= 7;
                if len != 0 {
                    byte |= 0x80;
                }
                out.push(byte);
                if len == 0 {
                    break;
                }
            }
            out.extend_from_slice(payload);
        };
        let push_str = |out: &mut Vec<u8>, s: &str| {
            out.push(s.len() as u8);
            out.extend_from_slice(s.as_bytes());
        };

        // Section 1: Type
        // 0: (i32, i32) -> ()                            [set_action_return_value]
        // 1: (i64, i64, i64, i64, i32, i32) -> i32       [db_store_i64]
        // 2: (i64, i64, i64) -> ()                       [apply]
        let type_sec = vec![
            3, 0x60, 2, 0x7F, 0x7F, 0, 0x60, 6, 0x7E, 0x7E, 0x7E, 0x7E, 0x7F, 0x7F, 1, 0x7F, 0x60,
            3, 0x7E, 0x7E, 0x7E, 0,
        ];
        push_section(&mut wasm, 1, &type_sec);

        // Section 2: Import
        let mut imp_sec = vec![2];
        push_str(&mut imp_sec, "env");
        push_str(&mut imp_sec, "set_action_return_value");
        imp_sec.extend_from_slice(&[0x00, 0]);
        push_str(&mut imp_sec, "env");
        push_str(&mut imp_sec, "db_store_i64");
        imp_sec.extend_from_slice(&[0x00, 1]);
        push_section(&mut wasm, 2, &imp_sec);

        // Section 3: Function (fn 2 = apply -> type 2)
        push_section(&mut wasm, 3, &[1, 2]);

        // Section 5: Memory (min 1, max 2)
        push_section(&mut wasm, 5, &[1, 0x01, 1, 2]);

        // Section 7: Export ("apply" = func 2, "memory" = mem 0)
        let mut exp_sec = vec![2];
        push_str(&mut exp_sec, "apply");
        exp_sec.extend_from_slice(&[0x00, 2]);
        push_str(&mut exp_sec, "memory");
        exp_sec.extend_from_slice(&[0x02, 0]);
        push_section(&mut wasm, 7, &exp_sec);

        // Section 10: Code
        // db_store_i64(scope=receiver, table=1, payer=receiver, id=action, ptr=0, len=4); drop;
        // set_action_return_value(0, 4);
        let body: Vec<u8> = vec![
            0, // 0 local decls
            0x20, 0x00, // local.get 0 (receiver)
            0x42, 0x01, // i64.const 1 (table)
            0x20, 0x00, // local.get 0 (payer = receiver)
            0x20, 0x02, // local.get 2 (action = primary key)
            0x41, 0x00, // i32.const 0 (ptr)
            0x41, 0x04, // i32.const 4 (len)
            0x10, 0x01, // call 1 (db_store_i64)
            0x1A, // drop
            0x41, 0x00, // i32.const 0
            0x41, 0x04, // i32.const 4
            0x10, 0x00, // call 0 (set_action_return_value)
            0x0B, // end
        ];
        let mut code_sec = vec![1, body.len() as u8];
        code_sec.extend_from_slice(&body);
        push_section(&mut wasm, 10, &code_sec);

        // Section 11: Data (active segment at mem[0..4] = tag.to_le_bytes())
        let mut data_sec = vec![1, 0x00, 0x41, 0x00, 0x0B, 4];
        data_sec.extend_from_slice(&tag.to_le_bytes());
        push_section(&mut wasm, 11, &data_sec);

        wasm
    }

    #[test]
    fn bounded_wasm_cache_lru_evicts_at_cap_and_reexecutes_with_identical_state_root() {
        use crate::authority::well_known_name;
        use crate::state_adapter::wire_pubkey_to_state;
        use antelope_crypto::{LocalKeyStore, PrivateKey};
        use antelope_finality::{BlsSecretKey, FinalizerAuthority};
        use antelope_primitives::{
            BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, CompressionType,
            FinalityExtension, KeyWeight, PermissionLevel, SignedTransaction, TransactionHeader,
            VarUint32,
        };
        use antelope_state::ReversibleLimits;
        use antelope_state::types::{
            AccountMetadataRow, AccountRow, Authority as StateAuth, CodeRow,
            DynamicGlobalPropertyRow, GlobalPropertyRow, KeyWeight as StateKeyWeight,
            PermissionRow, ProtocolStateRow, ResourceLimitsConfigRow, ResourceLimitsRow,
            ResourceLimitsStateRow, ResourceUsageRow, UsageAccumulator,
        };

        let prod_a = well_known_name("proda");
        let alice = well_known_name("alice");
        let contract_names = [
            well_known_name("c1"),
            well_known_name("c2"),
            well_known_name("c3"),
            well_known_name("c4"),
            well_known_name("c5"),
        ];
        let contract_wasms: Vec<(Name, Vec<u8>, Checksum256)> = contract_names
            .iter()
            .enumerate()
            .map(|(i, &name)| {
                let bytes = build_stateful_tag_wasm(0xC0DE_0001 + i as u32);
                let hash = antelope_crypto::sha256(&bytes);
                (name, bytes, hash)
            })
            .collect();

        let sk_a = PrivateKey::from_k1_bytes([0x11u8; 32]).unwrap();
        let sk_alice = PrivateKey::from_k1_bytes([0x33u8; 32]).unwrap();

        let fin_sk = BlsSecretKey::from_seed(&[0x5Au8; 32]).unwrap();
        let fin_pol = FinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![FinalizerAuthority {
                description: "fin-0".to_owned(),
                weight: 1,
                public_key: fin_sk.public_key(),
            }],
        };
        let schedule = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![ProducerAuthority {
                producer_name: prod_a,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: sk_a.public_key(),
                        weight: 1,
                    }],
                }),
            }],
        };

        let mut prev_id = [0u8; 32];
        prev_id[0..4].copy_from_slice(&99u32.to_be_bytes());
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
        let gen_header = BlockHeader {
            timestamp: BlockSlot(100),
            producer: prod_a,
            confirmed: 0,
            previous: Checksum256(prev_id),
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
        let gen_hs =
            SavannaBlockHeaderState::from_savanna_genesis(gen_header, BTreeSet::new(), schedule)
                .unwrap();
        let gen_leaf = FinalityLeafNode {
            major_version: LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
            minor_version: LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
            block_num: 100,
            timestamp: BlockSlot(100),
            parent_timestamp: BlockSlot(0),
            finality_digest: gen_hs.strong_digest(),
            action_mroot: Checksum256::ZERO,
        };
        let mut val_tree = antelope_primitives::IncrementalMerkleTree::default();
        val_tree.append(gen_leaf.digest().unwrap());
        let gen_valid = SavannaValidState {
            validation_mroots: vec![val_tree.root()],
            validation_tree: val_tree,
        };
        let chain_id = Checksum256([0x88u8; 32]);
        let spec = ChainSpec {
            network: antelope_primitives::NetworkSpec {
                name: "lru-cache-unit".to_owned(),
                chain_id,
            },
            timing: antelope_primitives::TimingSpec::ANTELOPE_500MS,
            identity: antelope_primitives::IdentitySpec {
                system_account: EOSIO_ACCOUNT,
                system_account_prefix: "eosio.".to_owned(),
                default_key_prefix: "EOS".to_owned(),
            },
            extensions: antelope_primitives::ForkExtensions::default(),
        };

        let bs_bytes = encode_v8_block_state_for(&gen_hs, &gen_valid).unwrap();

        let build_controller = |tier: ExecutionTier, cache_dir: Option<PathBuf>| {
            let mut state = ChainState::new_in_memory(ReversibleLimits::default());
            let mut blk = state.open_block_session().unwrap();
            let wdef = WasmConfig::SPRING_DEFAULT;
            let gp = GlobalPropertyRow {
                chain_id: *chain_id.as_bytes(),
                configuration: default_chain_config(),
                wasm_configuration: antelope_state::types::WasmConfig {
                    max_mutable_global_bytes: wdef.max_mutable_global_bytes,
                    max_table_elements: wdef.max_table_elements,
                    max_section_elements: wdef.max_section_elements,
                    max_linear_memory_init: wdef.max_linear_memory_init,
                    max_func_local_bytes: wdef.max_func_local_bytes,
                    max_nested_structures: wdef.max_nested_structures,
                    max_symbol_bytes: wdef.max_symbol_bytes,
                    max_module_bytes: wdef.max_module_bytes,
                    max_code_bytes: wdef.max_code_bytes,
                    max_pages: wdef.max_pages,
                    max_call_depth: wdef.max_call_depth,
                },
                ..GlobalPropertyRow::default()
            };
            blk.put_global_property(&gp).unwrap();
            blk.put_dynamic_global_property(&DynamicGlobalPropertyRow::default())
                .unwrap();
            blk.put_protocol_state(&ProtocolStateRow::default())
                .unwrap();
            let rl_cfg = ResourceLimitsConfigRow {
                cpu_limit_parameters: antelope_state::types::ElasticLimitParameters {
                    target: 20_000,
                    max: 200_000,
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: antelope_state::types::Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: antelope_state::types::Ratio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                net_limit_parameters: antelope_state::types::ElasticLimitParameters {
                    target: 104_857,
                    max: 1_048_576,
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: antelope_state::types::Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: antelope_state::types::Ratio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                account_cpu_usage_average_window: 172_800,
                account_net_usage_average_window: 172_800,
            };
            blk.put_resource_limits_config(&rl_cfg).unwrap();
            blk.put_resource_limits_state(&ResourceLimitsStateRow {
                virtual_cpu_limit: 200_000,
                virtual_net_limit: 1_048_576,
                ..ResourceLimitsStateRow::default()
            })
            .unwrap();
            blk.record_block_summary(100, *gen_hs.block_id().as_bytes())
                .unwrap();

            for (acct, key_opt, code_opt) in [
                (EOSIO_ACCOUNT, None, None),
                (well_known_name("eosio.prods"), None, None),
                (prod_a, Some(sk_a.public_key()), None),
                (alice, Some(sk_alice.public_key()), None),
            ]
            .into_iter()
            .chain(
                contract_wasms
                    .iter()
                    .map(|(n, bytes, hash)| (*n, None, Some((bytes.as_slice(), *hash)))),
            ) {
                blk.put_account(&AccountRow {
                    name: acct.as_u64(),
                    creation_date: 0,
                    abi: Vec::new(),
                })
                .unwrap();
                let (code_hash, code_seq) = match code_opt {
                    Some((bytes, hash)) => {
                        blk.put_code(&CodeRow {
                            code_hash: *hash.as_bytes(),
                            vm_type: 0,
                            vm_version: 0,
                            code: bytes.to_vec(),
                            code_ref_count: 1,
                            first_block_used: 100,
                        })
                        .unwrap();
                        (*hash.as_bytes(), 1u64)
                    }
                    None => ([0u8; 32], 0u64),
                };
                blk.put_account_metadata(&AccountMetadataRow {
                    name: acct.as_u64(),
                    recv_sequence: 0,
                    auth_sequence: 0,
                    code_sequence: code_seq,
                    abi_sequence: 0,
                    code_hash,
                    last_code_update: 0,
                    flags: if acct == EOSIO_ACCOUNT {
                        ACCOUNT_FLAG_PRIVILEGED
                    } else {
                        0
                    },
                    vm_type: 0,
                    vm_version: 0,
                })
                .unwrap();
                blk.put_resource_limits(&ResourceLimitsRow {
                    owner: acct.as_u64(),
                    net_weight: -1,
                    cpu_weight: -1,
                    ram_bytes: -1,
                })
                .unwrap();
                blk.put_resource_usage(&ResourceUsageRow {
                    owner: acct.as_u64(),
                    net_usage: UsageAccumulator::default(),
                    cpu_usage: UsageAccumulator::default(),
                    ram_usage: 0,
                })
                .unwrap();
                if let Some(pk) = key_opt {
                    let state_pk = wire_pubkey_to_state(&pk);
                    let auth = StateAuth {
                        threshold: 1,
                        keys: vec![StateKeyWeight {
                            key: state_pk,
                            weight: 1,
                        }],
                        accounts: Vec::new(),
                        waits: Vec::new(),
                    };
                    for perm in [well_known_name("owner"), well_known_name("active")] {
                        blk.put_permission(&PermissionRow {
                            parent: if perm == well_known_name("owner") {
                                0
                            } else {
                                well_known_name("owner").as_u64()
                            },
                            owner: acct.as_u64(),
                            name: perm.as_u64(),
                            last_updated: 0,
                            last_used: 0,
                            auth: auth.clone(),
                        })
                        .unwrap();
                    }
                }
            }
            blk.put_slot(
                antelope_state::StorageSlot::BlockState,
                antelope_state::SINGLETON_KEY.to_vec(),
                bs_bytes.clone(),
            )
            .unwrap();
            blk.commit_block(100, gen_hs.block_id()).unwrap();
            state.commit_irreversible(100).unwrap();
            SavannaChainController::from_chain_state_with_tier_and_cache_dir(
                spec.clone(),
                state,
                tier,
                cache_dir,
            )
            .unwrap()
        };

        let mut signer = LocalKeyStore::new();
        signer.insert_block_key(sk_a.clone());
        let ref_prefix =
            u32::from_le_bytes(gen_hs.block_id().as_bytes()[8..12].try_into().unwrap());
        let exp_sec =
            (spec.timing.slot_to_timestamp_us(BlockSlot(101)).unwrap() / 1_000_000 + 60) as u32;
        let mk_tx = |contract: Name, act_name: &str| {
            let trx = Transaction {
                header: TransactionHeader {
                    expiration: exp_sec,
                    ref_block_num: 100,
                    ref_block_prefix: ref_prefix,
                    max_net_usage_words: VarUint32(0),
                    max_cpu_usage_ms: 0,
                    delay_sec: VarUint32(0),
                },
                context_free_actions: Vec::new(),
                actions: vec![Action {
                    account: contract,
                    name: well_known_name(act_name),
                    authorization: vec![PermissionLevel {
                        actor: alice,
                        permission: well_known_name("active"),
                    }],
                    data: Vec::new(),
                }],
                transaction_extensions: Vec::new(),
            };
            let digest = trx.sig_digest(&chain_id, &[]).unwrap();
            let sig = sk_alice.sign_digest(&digest).unwrap();
            PackedTransaction::from_signed_transaction(
                &SignedTransaction {
                    transaction: trx,
                    signatures: vec![sig],
                    context_free_data: Vec::new(),
                },
                CompressionType::None,
            )
            .unwrap()
        };

        // Produce 2 reference blocks on an unbounded-cap Wasmi producer:
        // Block 101: invokes all 5 distinct contracts [c1, c2, c3, c4, c5].
        // Block 102: re-invokes evicted contracts [c1, c2, c3] + repeated hot hits [c1, c3].
        let mut producer = build_controller(ExecutionTier::Wasmi, None);
        assert_eq!(
            producer.wasm_cache_capacity(),
            DEFAULT_PREPARED_MODULE_CACHE_CAP
        );
        let blk101 = producer
            .produce_block(
                ProduceBlockRequest {
                    slot: BlockSlot(101),
                    expected_producer: Some(prod_a),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![
                        mk_tx(contract_names[0], "r1a"),
                        mk_tx(contract_names[1], "r1b"),
                        mk_tx(contract_names[2], "r1c"),
                        mk_tx(contract_names[3], "r1d"),
                        mk_tx(contract_names[4], "r1e"),
                    ],
                    additional_protocol_feature_activations: Vec::new(),
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &signer,
                None,
            )
            .expect("produce block 101");
        assert_eq!(
            blk101.included_trx_ids.len(),
            5,
            "rejected={:?}",
            blk101.rejected_transactions
        );
        assert_eq!(producer.wasm_cache_stats().cached_modules, 5);
        assert_eq!(producer.wasm_cache_evictions(), 0);

        let blk102 = producer
            .produce_block(
                ProduceBlockRequest {
                    slot: BlockSlot(102),
                    expected_producer: Some(prod_a),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![
                        mk_tx(contract_names[0], "r2a"),
                        mk_tx(contract_names[1], "r2b"),
                        mk_tx(contract_names[2], "r2c"),
                        mk_tx(contract_names[0], "r2d"),
                        mk_tx(contract_names[2], "r2e"),
                    ],
                    additional_protocol_feature_activations: Vec::new(),
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &signer,
                None,
            )
            .expect("produce block 102");
        assert_eq!(blk102.included_trx_ids.len(), 5);
        assert_eq!(producer.wasm_cache_stats().misses, 5);
        assert_eq!(producer.wasm_cache_stats().hits, 5);

        struct TempCacheDir(PathBuf);
        impl Drop for TempCacheDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let tiered_cache_dir = TempCacheDir(std::env::temp_dir().join(format!(
            "antelope_chain_lru_tiered_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        )));
        std::fs::create_dir_all(&tiered_cache_dir.0).expect("create temp aclr cache dir");

        // Apply the exact same 2 blocks on tight cap=2 bounded-LRU controllers across ALL tiers
        // (Wasmi, Winch, Tiered with on-disk `.aclr` cache_dir, Lockstep): verify strict cap
        // enforcement, LRU evictions, transparent re-prepare on evicted contracts, AND bit-exact
        // consensus & state-root parity!
        for tier in [
            ExecutionTier::Wasmi,
            ExecutionTier::Winch,
            ExecutionTier::Tiered,
            ExecutionTier::Lockstep,
        ] {
            let cache_dir = (tier == ExecutionTier::Tiered).then(|| tiered_cache_dir.0.clone());
            let mut bounded = build_controller(tier, cache_dir);
            bounded.set_wasm_cache_capacity(2);
            assert_eq!(bounded.wasm_cache_capacity(), 2);

            let out101 = bounded
                .apply_block_detailed(&blk101.raw_signed_block)
                .unwrap_or_else(|e| panic!("tier {tier} block 101 failed: {e}"));
            assert_eq!(out101.outcome.block_id, blk101.detailed.outcome.block_id);
            assert_eq!(
                out101.outcome.action_mroot,
                blk101.detailed.outcome.action_mroot
            );
            assert_eq!(out101.strong_digest, blk101.detailed.strong_digest);
            assert_eq!(out101.validation_mroot, blk101.detailed.validation_mroot);
            assert_eq!(out101.write_set, blk101.detailed.write_set);
            assert_eq!(out101.ship_deltas, blk101.detailed.ship_deltas);
            assert_eq!(bounded.wasm_cache_stats().cached_modules, 2);
            assert_eq!(bounded.wasm_cache_stats().misses, 5);
            assert_eq!(bounded.wasm_cache_evictions(), 3);

            // After block 101 ([c1..c5] with cap=2), cache holds [c5 (MRU), c4 (LRU)].
            // Block 102 runs [c1 (miss, evict c4), c2 (miss, evict c5), c3 (miss, evict c1),
            // c1 (miss, evict c2), c3 (HIT!)] -> 4 misses, 1 hit, 4 more evictions (total 7)!
            let out102 = bounded
                .apply_block_detailed(&blk102.raw_signed_block)
                .unwrap_or_else(|e| panic!("tier {tier} block 102 failed: {e}"));
            assert_eq!(out102.outcome.block_id, blk102.detailed.outcome.block_id);
            assert_eq!(
                out102.outcome.action_mroot,
                blk102.detailed.outcome.action_mroot
            );
            assert_eq!(out102.strong_digest, blk102.detailed.strong_digest);
            assert_eq!(out102.validation_mroot, blk102.detailed.validation_mroot);
            assert_eq!(out102.write_set, blk102.detailed.write_set);
            assert_eq!(out102.ship_deltas, blk102.detailed.ship_deltas);
            assert_eq!(bounded.wasm_cache_stats().cached_modules, 2);
            assert_eq!(bounded.wasm_cache_stats().misses, 9);
            assert_eq!(bounded.wasm_cache_stats().hits, 1);
            assert_eq!(bounded.wasm_cache_evictions(), 7);
        }
    }

    #[test]
    fn apply_block_accepts_zlib_empty_context_free_data_and_rejects_truncated_checksum() {
        use crate::authority::well_known_name;
        use crate::prerecover::{PreRecoveredTx, PreRecoveryPool};
        use crate::state_adapter::wire_pubkey_to_state;
        use antelope_crypto::{LocalKeyStore, PrivateKey};
        use antelope_finality::{BlsSecretKey, FinalizerAuthority};
        use antelope_primitives::{
            BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, CompressionType,
            FinalityExtension, KeyWeight, PermissionLevel, SignedTransaction, TransactionHeader,
            TransactionReceiptTrx, VarUint32,
        };
        use antelope_state::ReversibleLimits;
        use antelope_state::types::{
            AccountMetadataRow, AccountRow, Authority as StateAuth, DynamicGlobalPropertyRow,
            GlobalPropertyRow, KeyWeight as StateKeyWeight, PermissionRow, ProtocolStateRow,
            ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow,
        };

        let prod_a = well_known_name("proda");
        let alice = well_known_name("alice");
        let bob = well_known_name("bob");

        let sk_a = PrivateKey::from_k1_bytes([0x11u8; 32]).unwrap();
        let sk_alice = PrivateKey::from_k1_bytes([0x33u8; 32]).unwrap();

        let fin_sks: Vec<BlsSecretKey> = (1u8..=3)
            .map(|i| BlsSecretKey::from_seed(&[i.wrapping_mul(19); 32]).unwrap())
            .collect();
        let fin_pol = FinalizerPolicy {
            generation: 1,
            threshold: 2,
            finalizers: fin_sks
                .iter()
                .enumerate()
                .map(|(i, sk)| FinalizerAuthority {
                    description: format!("fin-{i}"),
                    weight: 1,
                    public_key: sk.public_key(),
                })
                .collect(),
        };
        let schedule = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![ProducerAuthority {
                producer_name: prod_a,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: sk_a.public_key(),
                        weight: 1,
                    }],
                }),
            }],
        };

        let mut prev_id = [0u8; 32];
        prev_id[0..4].copy_from_slice(&99u32.to_be_bytes());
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
        let gen_header = BlockHeader {
            timestamp: BlockSlot(100),
            producer: prod_a,
            confirmed: 0,
            previous: Checksum256(prev_id),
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
        let gen_hs =
            SavannaBlockHeaderState::from_savanna_genesis(gen_header, BTreeSet::new(), schedule)
                .unwrap();
        let gen_leaf = FinalityLeafNode {
            major_version: LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
            minor_version: LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
            block_num: 100,
            timestamp: BlockSlot(100),
            parent_timestamp: BlockSlot(0),
            finality_digest: gen_hs.strong_digest(),
            action_mroot: Checksum256::ZERO,
        };
        let mut val_tree = antelope_primitives::IncrementalMerkleTree::default();
        val_tree.append(gen_leaf.digest().unwrap());
        let gen_valid = SavannaValidState {
            validation_mroots: vec![val_tree.root()],
            validation_tree: val_tree,
        };
        let chain_id = Checksum256([0x77u8; 32]);
        let spec = ChainSpec {
            network: antelope_primitives::NetworkSpec {
                name: "zlib-cfd-unit".to_owned(),
                chain_id,
            },
            timing: antelope_primitives::TimingSpec::ANTELOPE_500MS,
            identity: antelope_primitives::IdentitySpec {
                system_account: EOSIO_ACCOUNT,
                system_account_prefix: "eosio.".to_owned(),
                default_key_prefix: "EOS".to_owned(),
            },
            extensions: antelope_primitives::ForkExtensions::default(),
        };

        let build_controller = || {
            let mut state = ChainState::new_in_memory(ReversibleLimits::default());
            let mut blk = state.open_block_session().unwrap();
            let gp = GlobalPropertyRow {
                chain_id: *chain_id.as_bytes(),
                configuration: ChainConfig {
                    max_block_net_usage: 1_048_576,
                    target_block_net_usage_pct: 1_000,
                    max_transaction_net_usage: 524_288,
                    base_per_transaction_net_usage: 12,
                    net_usage_leeway: 500,
                    context_free_discount_net_usage_num: 20,
                    context_free_discount_net_usage_den: 100,
                    max_block_cpu_usage: 200_000,
                    target_block_cpu_usage_pct: 1_000,
                    max_transaction_cpu_usage: 150_000,
                    min_transaction_cpu_usage: 100,
                    max_transaction_lifetime: 3_600,
                    deferred_trx_expiration_window: 600,
                    max_transaction_delay: 3_888_000,
                    max_inline_action_size: 524_288,
                    max_inline_action_depth: 6,
                    max_authority_depth: 6,
                    max_action_return_value_size: 256,
                },
                ..GlobalPropertyRow::default()
            };
            blk.put_global_property(&gp).unwrap();
            blk.put_dynamic_global_property(&DynamicGlobalPropertyRow::default())
                .unwrap();
            blk.put_protocol_state(&ProtocolStateRow::default())
                .unwrap();
            let rl_cfg = ResourceLimitsConfigRow {
                cpu_limit_parameters: antelope_state::types::ElasticLimitParameters {
                    target: 20_000,
                    max: 200_000,
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: antelope_state::types::Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: antelope_state::types::Ratio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                net_limit_parameters: antelope_state::types::ElasticLimitParameters {
                    target: 104_857,
                    max: 1_048_576,
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: antelope_state::types::Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: antelope_state::types::Ratio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                account_cpu_usage_average_window: 172_800,
                account_net_usage_average_window: 172_800,
            };
            blk.put_resource_limits_config(&rl_cfg).unwrap();
            let rls = ResourceLimitsStateRow {
                virtual_cpu_limit: 200_000,
                virtual_net_limit: 1_048_576,
                ..ResourceLimitsStateRow::default()
            };
            blk.put_resource_limits_state(&rls).unwrap();
            blk.record_block_summary(100, *gen_hs.block_id().as_bytes())
                .unwrap();
            for (acct, key_opt) in [
                (EOSIO_ACCOUNT, None),
                (well_known_name("eosio.prods"), None),
                (prod_a, Some(sk_a.public_key())),
                (alice, Some(sk_alice.public_key())),
                (bob, None),
            ] {
                blk.put_account(&AccountRow {
                    name: acct.as_u64(),
                    creation_date: 0,
                    abi: Vec::new(),
                })
                .unwrap();
                blk.put_account_metadata(&AccountMetadataRow {
                    name: acct.as_u64(),
                    recv_sequence: 0,
                    auth_sequence: 0,
                    code_sequence: 0,
                    abi_sequence: 0,
                    code_hash: [0u8; 32],
                    last_code_update: 0,
                    flags: if acct == EOSIO_ACCOUNT {
                        ACCOUNT_FLAG_PRIVILEGED
                    } else {
                        0
                    },
                    vm_type: 0,
                    vm_version: 0,
                })
                .unwrap();
                blk.put_resource_limits(&ResourceLimitsRow {
                    owner: acct.as_u64(),
                    net_weight: -1,
                    cpu_weight: -1,
                    ram_bytes: -1,
                })
                .unwrap();
                if let Some(pk) = key_opt {
                    let state_pk = wire_pubkey_to_state(&pk);
                    let auth = StateAuth {
                        threshold: 1,
                        keys: vec![StateKeyWeight {
                            key: state_pk,
                            weight: 1,
                        }],
                        accounts: Vec::new(),
                        waits: Vec::new(),
                    };
                    for perm in [well_known_name("owner"), well_known_name("active")] {
                        blk.put_permission(&PermissionRow {
                            parent: if perm == well_known_name("owner") {
                                0
                            } else {
                                well_known_name("owner").as_u64()
                            },
                            owner: acct.as_u64(),
                            name: perm.as_u64(),
                            last_updated: 0,
                            last_used: 0,
                            auth: auth.clone(),
                        })
                        .unwrap();
                    }
                }
            }
            let bs = gen_hs.to_bootstrap();
            let mut w = FcWriter::new();
            false.fc_encode(&mut w).unwrap();
            true.fc_encode(&mut w).unwrap();
            bs.block_id.fc_encode(&mut w).unwrap();
            bs.header.fc_encode(&mut w).unwrap();
            let feats: Vec<Checksum256> = bs.activated_protocol_features.into_iter().collect();
            Some(feats).fc_encode(&mut w).unwrap();
            bs.core.fc_encode(&mut w).unwrap();
            Some(bs.active_finalizer_policy).fc_encode(&mut w).unwrap();
            Some(bs.active_proposer_policy).fc_encode(&mut w).unwrap();
            bs.latest_proposed_proposer_policy
                .fc_encode(&mut w)
                .unwrap();
            bs.latest_pending_proposer_policy.fc_encode(&mut w).unwrap();
            Vec::<(u32, Option<FinalizerPolicy>)>::new()
                .fc_encode(&mut w)
                .unwrap();
            Option::<(u32, Option<FinalizerPolicy>)>::None
                .fc_encode(&mut w)
                .unwrap();
            Option::<FinalizerPolicy>::None.fc_encode(&mut w).unwrap();
            bs.finalizer_policy_generation.fc_encode(&mut w).unwrap();
            bs.last_pending_finalizer_policy_digest
                .fc_encode(&mut w)
                .unwrap();
            bs.last_pending_finalizer_policy_start_timestamp
                .fc_encode(&mut w)
                .unwrap();
            true.fc_encode(&mut w).unwrap();
            gen_valid.validation_tree.mask.fc_encode(&mut w).unwrap();
            gen_valid.validation_tree.trees.fc_encode(&mut w).unwrap();
            gen_valid.validation_mroots.fc_encode(&mut w).unwrap();
            blk.put_slot(
                antelope_state::StorageSlot::BlockState,
                antelope_state::SINGLETON_KEY.to_vec(),
                w.into_bytes(),
            )
            .unwrap();
            blk.commit_block(100, gen_hs.block_id()).unwrap();
            state.commit_irreversible(100).unwrap();
            SavannaChainController::from_chain_state(spec.clone(), state).unwrap()
        };

        let mut producer_ctrl = build_controller();
        let mut peer_ctrl = build_controller();
        let mut pre_peer_ctrl = build_controller();
        let mut tamper_ctrl = build_controller();

        let mut signer = LocalKeyStore::new();
        signer.insert_block_key(sk_a.clone());

        let ref_prefix =
            u32::from_le_bytes(gen_hs.block_id().as_bytes()[8..12].try_into().unwrap());
        let exp_sec =
            (spec.timing.slot_to_timestamp_us(BlockSlot(101)).unwrap() / 1_000_000 + 60) as u32;
        let trx = Transaction {
            header: TransactionHeader {
                expiration: exp_sec,
                ref_block_num: 100,
                ref_block_prefix: ref_prefix,
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: Vec::new(),
            actions: vec![Action {
                account: bob,
                name: well_known_name("ping"),
                authorization: vec![PermissionLevel {
                    actor: alice,
                    permission: well_known_name("active"),
                }],
                data: b"zlib-empty-cfd".to_vec(),
            }],
            transaction_extensions: Vec::new(),
        };
        // Sign over the zero-CFD digest, compress with zlib, and set `packed_context_free_data`
        // to the valid 8-byte zlib stream of 0 uncompressed bytes (`78da030000000001`).
        let digest = trx.sig_digest(&chain_id, &[]).unwrap();
        let sig = sk_alice.sign_digest(&digest).unwrap();
        let mut zlib_empty_cfd_tx = PackedTransaction::from_signed_transaction(
            &SignedTransaction {
                transaction: trx,
                signatures: vec![sig],
                context_free_data: Vec::new(),
            },
            CompressionType::Zlib,
        )
        .unwrap();
        let zlib_zero_bytes = hex::decode("78da030000000001").unwrap();
        zlib_empty_cfd_tx.packed_context_free_data = zlib_zero_bytes.clone();

        // Produce signed block #101 containing the zlib-empty-CFD tx (matching transaction_mroot & action_mroot).
        let prod101 = producer_ctrl
            .produce_block(
                ProduceBlockRequest {
                    slot: BlockSlot(101),
                    expected_producer: Some(prod_a),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![zlib_empty_cfd_tx.clone()],
                    additional_protocol_feature_activations: Vec::new(),
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &signer,
                None,
            )
            .expect("produce block 101 with zlib empty cfd");
        assert_eq!(prod101.included_trx_ids.len(), 1);
        assert!(prod101.rejected_transactions.is_empty());

        let signed_block = SignedBlock::from_fc_bytes(&prod101.raw_signed_block).unwrap();
        assert_eq!(signed_block.transactions.len(), 1);
        match &signed_block.transactions[0].trx {
            TransactionReceiptTrx::Packed(p) => {
                assert_eq!(p.compression, CompressionType::Zlib);
                assert_eq!(p.packed_context_free_data, zlib_zero_bytes);
            }
            other => panic!("expected Packed transaction receipt, got {other:?}"),
        }

        // 1. Apply directly through SavannaChainController::apply_block.
        let outcome = peer_ctrl
            .apply_block(&prod101.raw_signed_block)
            .expect("peer apply_block must accept zlib-empty-cfd transaction");
        assert_eq!(outcome.block_id, prod101.detailed.outcome.block_id);
        assert_eq!(outcome.action_mroot, prod101.detailed.outcome.action_mroot);

        // 2. Also verify off-thread prerecover + apply_block_detailed_with_hints path.
        let pre_tx = PreRecoveredTx::recover(chain_id, &spec, &zlib_empty_cfd_tx)
            .expect("PreRecoveredTx::recover must accept zlib-empty-cfd");
        assert!(pre_tx.context_free_data().is_empty());

        let pre_block = PreRecoveryPool::new(1)
            .pre_recover_block_raw(chain_id, &spec, &prod101.raw_signed_block)
            .expect("pre_recover_block_raw");
        assert_eq!(pre_block.recovered_count(), 1);
        let pre_out = pre_peer_ctrl
            .apply_block_detailed_with_hints(&prod101.raw_signed_block, None, Some(&pre_block))
            .expect("apply_block_detailed_with_hints must accept zlib-empty-cfd");
        assert_eq!(pre_out.outcome.block_id, prod101.detailed.outcome.block_id);
        assert_eq!(
            pre_out.outcome.action_mroot,
            prod101.detailed.outcome.action_mroot
        );
        assert_eq!(pre_out.strong_digest, prod101.detailed.strong_digest);
        assert_eq!(pre_out.validation_mroot, prod101.detailed.validation_mroot);

        // 3. Tamper/truncate the zlib Adler-32 checksum (78da0300000000), recompute valid
        //    transaction_mroot and re-sign header so block validation fails specifically on CFD unpack.
        let mut tampered_block = signed_block;
        let tampered_packed = match &mut tampered_block.transactions[0].trx {
            TransactionReceiptTrx::Packed(p) => {
                p.packed_context_free_data = hex::decode("78da0300000000").unwrap();
                (**p).clone()
            }
            other => panic!("expected Packed transaction receipt, got {other:?}"),
        };
        assert!(
            PreRecoveredTx::recover(chain_id, &spec, &tampered_packed).is_err(),
            "PreRecoveredTx::recover must reject truncated zlib checksum"
        );
        tampered_block.signed_header.header.transaction_mroot =
            compute_savanna_transaction_mroot(&tampered_block.transactions, 101).unwrap();
        let tampered_id = tampered_block.signed_header.header.block_id().unwrap();
        tampered_block.signed_header.producer_signature = sk_a.sign_digest(&tampered_id).unwrap();
        let tampered_raw = tampered_block.to_fc_bytes().unwrap();

        let err = tamper_ctrl.apply_block(&tampered_raw).expect_err(
            "truncated zlib checksum in packed_context_free_data must fail block validation",
        );
        assert!(
            matches!(
                &err,
                ChainError::ValidationFailed { reason, .. }
                    if reason.contains("packed_context_free_data")
            ),
            "expected ValidationFailed on packed_context_free_data, got {err:?}"
        );
    }

    #[test]
    fn tx_access_log_captures_primary_secondary_scans_contracts_and_respects_toggle() {
        use crate::authority::well_known_name;
        use crate::state_adapter::wire_pubkey_to_state;
        use antelope_crypto::{LocalKeyStore, PrivateKey};
        use antelope_finality::{BlsSecretKey, FinalizerAuthority};
        use antelope_primitives::{
            BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, CompressionType,
            FinalityExtension, KeyWeight, PermissionLevel, SignedTransaction, TransactionHeader,
            VarUint32,
        };
        use antelope_state::ReversibleLimits;
        use antelope_state::types::{
            AccountMetadataRow, AccountRow, Authority as StateAuth, CodeRow,
            DynamicGlobalPropertyRow, GlobalPropertyRow, KeyWeight as StateKeyWeight,
            PermissionRow, ProtocolStateRow, ResourceLimitsConfigRow, ResourceLimitsRow,
            ResourceLimitsStateRow, ResourceUsageRow, UsageAccumulator,
        };

        let prod_a = well_known_name("proda");
        let alice = well_known_name("alice");
        let bob = well_known_name("bob");
        let dex = well_known_name("dex");
        let items = well_known_name("items");
        let orders = well_known_name("orders");
        let act_seed = well_known_name("seed");
        let act_mutate = well_known_name("mutate");

        // Action `seed`: stores KV rows (10, 20) in `items` and idx64 rows (100->500, 200->700) in `orders`.
        // Action `mutate`: exercises db_find_i64 (hit 10 + miss 999), db_lowerbound_i64 (15 -> hit 20),
        // db_update_i64 (10), db_remove_i64 (20), db_idx64_find_primary (hit 100 + miss 888),
        // db_idx64_lowerbound (600 -> hit 200), and require_recipient(bob).
        let wat_src = format!(
            r#"(module
                (import "env" "db_store_i64" (func $db_store (param i64 i64 i64 i64 i32 i32) (result i32)))
                (import "env" "db_update_i64" (func $db_update (param i32 i64 i32 i32)))
                (import "env" "db_remove_i64" (func $db_remove (param i32)))
                (import "env" "db_find_i64" (func $db_find (param i64 i64 i64 i64) (result i32)))
                (import "env" "db_lowerbound_i64" (func $db_lb (param i64 i64 i64 i64) (result i32)))
                (import "env" "db_idx64_store" (func $idx_store (param i64 i64 i64 i64 i32) (result i32)))
                (import "env" "db_idx64_find_primary" (func $idx_find_pk (param i64 i64 i64 i32 i64) (result i32)))
                (import "env" "db_idx64_lowerbound" (func $idx_lb (param i64 i64 i64 i32 i32) (result i32)))
                (import "env" "require_recipient" (func $req_rec (param i64)))
                (memory (export "memory") 1)
                (func (export "apply") (param $receiver i64) (param $code i64) (param $action i64)
                    (local $itr10 i32)
                    (local $itr20 i32)
                    (i32.store (i32.const 0) (i32.const 305419896))
                    (if (i64.eq (local.get $action) (i64.const {seed}))
                        (then
                            (drop (call $db_store (local.get $receiver) (i64.const {items}) (local.get $receiver) (i64.const 10) (i32.const 0) (i32.const 4)))
                            (drop (call $db_store (local.get $receiver) (i64.const {items}) (local.get $receiver) (i64.const 20) (i32.const 0) (i32.const 4)))
                            (i64.store (i32.const 16) (i64.const 500))
                            (drop (call $idx_store (local.get $receiver) (i64.const {orders}) (local.get $receiver) (i64.const 100) (i32.const 16)))
                            (i64.store (i32.const 24) (i64.const 700))
                            (drop (call $idx_store (local.get $receiver) (i64.const {orders}) (local.get $receiver) (i64.const 200) (i32.const 24)))
                        )
                    )
                    (if (i64.eq (local.get $action) (i64.const {mutate}))
                        (then
                            (local.set $itr10 (call $db_find (local.get $receiver) (local.get $receiver) (i64.const {items}) (i64.const 10)))
                            (drop (call $db_find (local.get $receiver) (local.get $receiver) (i64.const {items}) (i64.const 999)))
                            (local.set $itr20 (call $db_lb (local.get $receiver) (local.get $receiver) (i64.const {items}) (i64.const 15)))
                            (call $db_update (local.get $itr10) (local.get $receiver) (i32.const 0) (i32.const 4))
                            (call $db_remove (local.get $itr20))
                            (drop (call $idx_find_pk (local.get $receiver) (local.get $receiver) (i64.const {orders}) (i32.const 32) (i64.const 100)))
                            (drop (call $idx_find_pk (local.get $receiver) (local.get $receiver) (i64.const {orders}) (i32.const 32) (i64.const 888)))
                            (i64.store (i32.const 40) (i64.const 600))
                            (drop (call $idx_lb (local.get $receiver) (local.get $receiver) (i64.const {orders}) (i32.const 40) (i32.const 48)))
                            (call $req_rec (i64.const {bob}))
                        )
                    )
                )
            )"#,
            seed = act_seed.as_u64() as i64,
            mutate = act_mutate.as_u64() as i64,
            items = items.as_u64() as i64,
            orders = orders.as_u64() as i64,
            bob = bob.as_u64() as i64,
        );
        let dex_wasm = wat::parse_str(&wat_src).expect("valid WAT");
        let dex_hash = antelope_crypto::sha256(&dex_wasm);

        let sk_a = PrivateKey::from_k1_bytes([0x11u8; 32]).unwrap();
        let sk_alice = PrivateKey::from_k1_bytes([0x33u8; 32]).unwrap();
        let fin_sk = BlsSecretKey::from_seed(&[0x5Au8; 32]).unwrap();
        let fin_pol = FinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![FinalizerAuthority {
                description: "fin-0".to_owned(),
                weight: 1,
                public_key: fin_sk.public_key(),
            }],
        };
        let schedule = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![ProducerAuthority {
                producer_name: prod_a,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: sk_a.public_key(),
                        weight: 1,
                    }],
                }),
            }],
        };

        let mut prev_id = [0u8; 32];
        prev_id[0..4].copy_from_slice(&99u32.to_be_bytes());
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
        let gen_header = BlockHeader {
            timestamp: BlockSlot(100),
            producer: prod_a,
            confirmed: 0,
            previous: Checksum256(prev_id),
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
        let gen_hs =
            SavannaBlockHeaderState::from_savanna_genesis(gen_header, BTreeSet::new(), schedule)
                .unwrap();
        let gen_leaf = FinalityLeafNode {
            major_version: LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
            minor_version: LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
            block_num: 100,
            timestamp: BlockSlot(100),
            parent_timestamp: BlockSlot(0),
            finality_digest: gen_hs.strong_digest(),
            action_mroot: Checksum256::ZERO,
        };
        let mut val_tree = antelope_primitives::IncrementalMerkleTree::default();
        val_tree.append(gen_leaf.digest().unwrap());
        let gen_valid = SavannaValidState {
            validation_mroots: vec![val_tree.root()],
            validation_tree: val_tree,
        };
        let chain_id = Checksum256([0x77u8; 32]);
        let spec = ChainSpec {
            network: antelope_primitives::NetworkSpec {
                name: "access-log-unit".to_owned(),
                chain_id,
            },
            timing: antelope_primitives::TimingSpec::ANTELOPE_500MS,
            identity: antelope_primitives::IdentitySpec {
                system_account: EOSIO_ACCOUNT,
                system_account_prefix: "eosio.".to_owned(),
                default_key_prefix: "EOS".to_owned(),
            },
            extensions: antelope_primitives::ForkExtensions::default(),
        };
        let bs_bytes = encode_v8_block_state_for(&gen_hs, &gen_valid).unwrap();

        let build_controller = || {
            let mut state = ChainState::new_in_memory(ReversibleLimits::default());
            let mut blk = state.open_block_session().unwrap();
            let wdef = WasmConfig::SPRING_DEFAULT;
            let gp = GlobalPropertyRow {
                chain_id: *chain_id.as_bytes(),
                configuration: default_chain_config(),
                wasm_configuration: antelope_state::types::WasmConfig {
                    max_mutable_global_bytes: wdef.max_mutable_global_bytes,
                    max_table_elements: wdef.max_table_elements,
                    max_section_elements: wdef.max_section_elements,
                    max_linear_memory_init: wdef.max_linear_memory_init,
                    max_func_local_bytes: wdef.max_func_local_bytes,
                    max_nested_structures: wdef.max_nested_structures,
                    max_symbol_bytes: wdef.max_symbol_bytes,
                    max_module_bytes: wdef.max_module_bytes,
                    max_code_bytes: wdef.max_code_bytes,
                    max_pages: wdef.max_pages,
                    max_call_depth: wdef.max_call_depth,
                },
                ..GlobalPropertyRow::default()
            };
            blk.put_global_property(&gp).unwrap();
            blk.put_dynamic_global_property(&DynamicGlobalPropertyRow::default())
                .unwrap();
            blk.put_protocol_state(&ProtocolStateRow::default())
                .unwrap();
            let rl_cfg = ResourceLimitsConfigRow {
                cpu_limit_parameters: antelope_state::types::ElasticLimitParameters {
                    target: 20_000,
                    max: 200_000,
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: antelope_state::types::Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: antelope_state::types::Ratio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                net_limit_parameters: antelope_state::types::ElasticLimitParameters {
                    target: 104_857,
                    max: 1_048_576,
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: antelope_state::types::Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: antelope_state::types::Ratio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                account_cpu_usage_average_window: 172_800,
                account_net_usage_average_window: 172_800,
            };
            blk.put_resource_limits_config(&rl_cfg).unwrap();
            blk.put_resource_limits_state(&ResourceLimitsStateRow {
                virtual_cpu_limit: 200_000,
                virtual_net_limit: 1_048_576,
                ..ResourceLimitsStateRow::default()
            })
            .unwrap();
            blk.record_block_summary(100, *gen_hs.block_id().as_bytes())
                .unwrap();

            for (acct, key_opt, code_opt) in [
                (EOSIO_ACCOUNT, None, None),
                (well_known_name("eosio.prods"), None, None),
                (prod_a, Some(sk_a.public_key()), None),
                (alice, Some(sk_alice.public_key()), None),
                (bob, None, None),
                (dex, None, Some((dex_wasm.as_slice(), dex_hash))),
            ] {
                blk.put_account(&AccountRow {
                    name: acct.as_u64(),
                    creation_date: 0,
                    abi: Vec::new(),
                })
                .unwrap();
                let (code_hash, code_seq) = match code_opt {
                    Some((bytes, hash)) => {
                        blk.put_code(&CodeRow {
                            code_hash: *hash.as_bytes(),
                            vm_type: 0,
                            vm_version: 0,
                            code: bytes.to_vec(),
                            code_ref_count: 1,
                            first_block_used: 100,
                        })
                        .unwrap();
                        (*hash.as_bytes(), 1u64)
                    }
                    None => ([0u8; 32], 0u64),
                };
                blk.put_account_metadata(&AccountMetadataRow {
                    name: acct.as_u64(),
                    recv_sequence: 0,
                    auth_sequence: 0,
                    code_sequence: code_seq,
                    abi_sequence: 0,
                    code_hash,
                    last_code_update: 0,
                    flags: if acct == EOSIO_ACCOUNT {
                        ACCOUNT_FLAG_PRIVILEGED
                    } else {
                        0
                    },
                    vm_type: 0,
                    vm_version: 0,
                })
                .unwrap();
                blk.put_resource_limits(&ResourceLimitsRow {
                    owner: acct.as_u64(),
                    net_weight: -1,
                    cpu_weight: -1,
                    ram_bytes: -1,
                })
                .unwrap();
                blk.put_resource_usage(&ResourceUsageRow {
                    owner: acct.as_u64(),
                    net_usage: UsageAccumulator::default(),
                    cpu_usage: UsageAccumulator::default(),
                    ram_usage: 0,
                })
                .unwrap();
                if let Some(pk) = key_opt {
                    let state_pk = wire_pubkey_to_state(&pk);
                    let auth = StateAuth {
                        threshold: 1,
                        keys: vec![StateKeyWeight {
                            key: state_pk,
                            weight: 1,
                        }],
                        accounts: Vec::new(),
                        waits: Vec::new(),
                    };
                    for perm in [well_known_name("owner"), well_known_name("active")] {
                        blk.put_permission(&PermissionRow {
                            parent: if perm == well_known_name("owner") {
                                0
                            } else {
                                well_known_name("owner").as_u64()
                            },
                            owner: acct.as_u64(),
                            name: perm.as_u64(),
                            last_updated: 0,
                            last_used: 0,
                            auth: auth.clone(),
                        })
                        .unwrap();
                    }
                }
            }
            blk.put_slot(
                antelope_state::StorageSlot::BlockState,
                antelope_state::SINGLETON_KEY.to_vec(),
                bs_bytes.clone(),
            )
            .unwrap();
            blk.commit_block(100, gen_hs.block_id()).unwrap();
            state.commit_irreversible(100).unwrap();
            SavannaChainController::from_chain_state(spec.clone(), state).unwrap()
        };

        let mut signer = LocalKeyStore::new();
        signer.insert_block_key(sk_a.clone());
        let ref_prefix =
            u32::from_le_bytes(gen_hs.block_id().as_bytes()[8..12].try_into().unwrap());
        let exp_sec =
            (spec.timing.slot_to_timestamp_us(BlockSlot(101)).unwrap() / 1_000_000 + 60) as u32;
        let mk_tx = |act_name: Name| {
            let trx = Transaction {
                header: TransactionHeader {
                    expiration: exp_sec,
                    ref_block_num: 100,
                    ref_block_prefix: ref_prefix,
                    max_net_usage_words: VarUint32(0),
                    max_cpu_usage_ms: 0,
                    delay_sec: VarUint32(0),
                },
                context_free_actions: Vec::new(),
                actions: vec![Action {
                    account: dex,
                    name: act_name,
                    authorization: vec![PermissionLevel {
                        actor: alice,
                        permission: well_known_name("active"),
                    }],
                    data: Vec::new(),
                }],
                transaction_extensions: Vec::new(),
            };
            let id = trx.id().unwrap();
            let digest = trx.sig_digest(&chain_id, &[]).unwrap();
            let sig = sk_alice.sign_digest(&digest).unwrap();
            let packed = PackedTransaction::from_signed_transaction(
                &SignedTransaction {
                    transaction: trx,
                    signatures: vec![sig],
                    context_free_data: Vec::new(),
                },
                CompressionType::None,
            )
            .unwrap();
            (id, packed)
        };

        let (seed_id, seed_tx) = mk_tx(act_seed);
        let (mutate_id, mutate_tx) = mk_tx(act_mutate);

        let mut producer = build_controller();
        let prod101 = producer
            .produce_block(
                ProduceBlockRequest {
                    slot: BlockSlot(101),
                    expected_producer: Some(prod_a),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![seed_tx, mutate_tx],
                    additional_protocol_feature_activations: Vec::new(),
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &signer,
                None,
            )
            .unwrap();
        assert_eq!(prod101.signed_block.transactions.len(), 2);

        // 1. Default capture_tx_access_log == false emits zero records.
        let mut validator_off = build_controller();
        assert!(!validator_off.capture_tx_access_log());
        let out_off = validator_off
            .apply_block_detailed(&prod101.raw_signed_block)
            .unwrap();
        assert!(out_off.tx_access_records.is_empty());

        // 2. Opt-in capture_tx_access_log == true captures exact reads/writes/scans/contracts.
        let mut validator_on = build_controller();
        validator_on.set_capture_tx_access_log(true);
        assert!(validator_on.capture_tx_access_log());
        let out_on = validator_on
            .apply_block_detailed(&prod101.raw_signed_block)
            .unwrap();
        assert_eq!(out_on.tx_access_records.len(), 2);

        let r0 = &out_on.tx_access_records[0];
        assert_eq!(r0.block_num, 101);
        assert_eq!(r0.tx_index, 0);
        assert_eq!(r0.trx_id, seed_id.to_string());
        assert_eq!(r0.status, "executed");
        assert_eq!(
            r0.cpu_usage_us,
            out_on.transaction_traces[0].receipt.unwrap().cpu_usage_us
        );
        assert!(r0.cpu_usage_us > 0);
        assert_eq!(
            r0.net_usage_words,
            out_on.transaction_traces[0]
                .receipt
                .unwrap()
                .net_usage_words
                .0
        );
        assert_eq!(r0.first_authorizer, "alice");
        assert_eq!(r0.billed_accounts, vec!["alice".to_owned()]);
        assert_eq!(r0.contracts, vec!["dex".to_owned()]);
        assert!(r0.reads.is_empty());
        assert!(r0.table_scans.is_empty());
        assert_eq!(
            r0.writes,
            vec![
                ("dex".to_owned(), "dex".to_owned(), "items".to_owned(), 10),
                ("dex".to_owned(), "dex".to_owned(), "items".to_owned(), 20),
                ("dex".to_owned(), "dex".to_owned(), "orders".to_owned(), 100),
                ("dex".to_owned(), "dex".to_owned(), "orders".to_owned(), 200),
            ]
        );

        let r1 = &out_on.tx_access_records[1];
        assert_eq!(r1.block_num, 101);
        assert_eq!(r1.tx_index, 1);
        assert_eq!(r1.trx_id, mutate_id.to_string());
        assert_eq!(r1.status, "executed");
        assert_eq!(
            r1.cpu_usage_us,
            out_on.transaction_traces[1].receipt.unwrap().cpu_usage_us
        );
        assert_eq!(r1.first_authorizer, "alice");
        assert_eq!(r1.billed_accounts, vec!["alice".to_owned()]);
        assert_eq!(r1.contracts, vec!["bob".to_owned(), "dex".to_owned()]);
        assert_eq!(
            r1.reads,
            vec![
                ("dex".to_owned(), "dex".to_owned(), "items".to_owned(), 10),
                ("dex".to_owned(), "dex".to_owned(), "items".to_owned(), 20),
                ("dex".to_owned(), "dex".to_owned(), "items".to_owned(), 999),
                ("dex".to_owned(), "dex".to_owned(), "orders".to_owned(), 100),
                ("dex".to_owned(), "dex".to_owned(), "orders".to_owned(), 200),
                ("dex".to_owned(), "dex".to_owned(), "orders".to_owned(), 888),
            ]
        );
        assert_eq!(
            r1.writes,
            vec![
                ("dex".to_owned(), "dex".to_owned(), "items".to_owned(), 10),
                ("dex".to_owned(), "dex".to_owned(), "items".to_owned(), 20),
            ]
        );
        assert_eq!(
            r1.table_scans,
            vec![
                ("dex".to_owned(), "dex".to_owned(), "items".to_owned()),
                ("dex".to_owned(), "dex".to_owned(), "orders".to_owned()),
            ]
        );

        // Verify JSON round-trip matches the exact NDJSON wire schema.
        let json = serde_json::to_string(r1).unwrap();
        let decoded: TxAccessRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(&decoded, r1);
    }

    #[test]
    fn prepared_cache_set_execution_host_enforces_fingerprint_match_and_routes_validation() {
        use antelope_host::HostDispatchTableBuilder;
        use antelope_wasm_frontend::{
            HostActivation, LegacyProfile, ModuleHostFunctionSpec, RegistryExecutionProfile,
            WasmValType,
        };

        let table = Arc::new(
            HostDispatchTableBuilder::new()
                .register(
                    ModuleHostFunctionSpec::new(
                        "test_v0_chain_probe",
                        vec![WasmValType::I64],
                        vec![WasmValType::I64],
                        HostActivation::ProfileGenesis,
                    ),
                    |ctx| Ok(Some(ctx.args[0].wrapping_add(1))),
                )
                .build()
                .expect("custom dispatch table"),
        );

        let mut cache = PreparedCache::new(ExecutionTier::Wasmi, &WasmConfig::SPRING_DEFAULT, None)
            .expect("prepared cache");
        let binding = CodeCacheBinding::new("test_v0", "chain-probe", "0.1.0", table.fingerprint())
            .expect("binding");

        // Mismatched profile (Spring LegacyProfile) vs custom dispatch table MUST fail closed!
        let err = cache
            .set_execution_host(Arc::new(LegacyProfile), Arc::clone(&table), binding.clone())
            .expect_err("fingerprint mismatch must fail closed");
        assert!(
            err.to_string().contains("fingerprint"),
            "unexpected error: {err}"
        );

        // Matched profile + dispatch table succeeds and wires setcode_frontend to the custom registry.
        let profile: Arc<dyn ExecutionProfile> = Arc::new(RegistryExecutionProfile::new(
            ProfileId::LEGACY,
            table.registry_arc(),
        ));

        // A binding naming another host registry than the profile's MUST fail closed too.
        let err = cache
            .set_execution_host(
                Arc::clone(&profile),
                Arc::clone(&table),
                CodeCacheBinding::spring_builtin(),
            )
            .expect_err("binding fingerprint mismatch must fail closed");
        assert!(
            err.to_string().contains("compiled-code binding"),
            "unexpected error: {err}"
        );

        cache
            .set_execution_host(profile, Arc::clone(&table), binding)
            .expect("matched execution host succeeds");
        assert_eq!(
            cache
                .setcode_frontend()
                .profile()
                .host_registry()
                .fingerprint(),
            table.fingerprint()
        );
        assert!(cache.has_module_host_functions());
    }

    /// A module importing `env.pr4_gated`, a module host function linkable only while the
    /// protocol feature `PR4_GATE_DIGEST` is active.
    const PR4_GATED_WAT: &str = r#"(module
        (import "env" "pr4_gated" (func $g (param i64) (result i64)))
        (memory 1)
        (export "memory" (memory 0))
        (func (export "apply") (param i64 i64 i64)
            (drop (call $g (local.get 2)))))"#;
    const PR4_GATE_DIGEST: [u8; 32] = [0x5a; 32];

    fn pr4_gated_host() -> (Arc<dyn ExecutionProfile>, Arc<HostDispatchTable>) {
        use antelope_host::HostDispatchTableBuilder;
        use antelope_wasm_frontend::{
            HostActivation, ModuleHostFunctionSpec, RegistryExecutionProfile, WasmValType,
        };
        let table = Arc::new(
            HostDispatchTableBuilder::new()
                .register(
                    ModuleHostFunctionSpec::new(
                        "pr4_gated",
                        vec![WasmValType::I64],
                        vec![WasmValType::I64],
                        HostActivation::ProtocolFeature(Checksum256::from_bytes(PR4_GATE_DIGEST)),
                    ),
                    |ctx| Ok(Some(ctx.args[0])),
                )
                .build()
                .expect("gated dispatch table"),
        );
        let profile: Arc<dyn ExecutionProfile> = Arc::new(RegistryExecutionProfile::new(
            ProfileId::LEGACY,
            table.registry_arc(),
        ));
        (profile, table)
    }

    #[test]
    fn step3_pr4_interned_binding_ids_are_stable_and_distinct_per_bound_field() {
        let base = CodeCacheBinding::new("test_v0", "mod-a", "1", Checksum256::from_bytes([1; 32]))
            .expect("binding");
        let id = intern_code_binding(&base);
        assert_eq!(
            intern_code_binding(&base.clone()),
            id,
            "equal bindings share an ID"
        );

        let variants = [
            CodeCacheBinding::new("test_v1", "mod-a", "1", Checksum256::from_bytes([1; 32])),
            CodeCacheBinding::new("test_v0", "mod-b", "1", Checksum256::from_bytes([1; 32])),
            CodeCacheBinding::new("test_v0", "mod-a", "2", Checksum256::from_bytes([1; 32])),
            CodeCacheBinding::new("test_v0", "mod-a", "1", Checksum256::from_bytes([2; 32])),
        ];
        let mut seen = vec![id];
        for variant in variants {
            let variant_id = intern_code_binding(&variant.expect("binding"));
            assert!(
                !seen.contains(&variant_id),
                "a binding differing in one field must get its own ID"
            );
            seen.push(variant_id);
        }

        // The bound key alone keeps two bindings apart, with no cache rebuild in between.
        let mut lru: PreparedModuleLru<PreparedModuleKey, u8> = PreparedModuleLru::new(4);
        let code_hash = Checksum256::from_bytes([9; 32]);
        lru.insert(PreparedModuleKey::new(code_hash, 0, 0, seen[0]), 1);
        assert!(
            lru.lookup_slot(&PreparedModuleKey::new(code_hash, 0, 0, seen[0]))
                .is_some()
        );
        for other in &seen[1..] {
            assert!(
                lru.lookup_slot(&PreparedModuleKey::new(code_hash, 0, 0, *other))
                    .is_none()
            );
        }
    }

    #[test]
    fn step3_pr4_set_execution_host_rebuilds_cache_and_rebinds_key() {
        let cfg = WasmConfig::SPRING_DEFAULT;
        let digests = [Checksum256::from_bytes(PR4_GATE_DIGEST)];
        let wasm = wat::parse_str(PR4_GATED_WAT).expect("wat");
        let code_hash = Checksum256::from_bytes([0x44; 32]);
        let (profile, table) = pr4_gated_host();
        let mut cache = PreparedCache::new(ExecutionTier::Wasmi, &cfg, None).expect("cache");
        assert_eq!(
            cache.code_binding_id,
            intern_code_binding(&CodeCacheBinding::spring_builtin()),
            "a cache starts bound to the built-in Spring module and registry"
        );

        let first =
            CodeCacheBinding::new("test_v0", "pr4-a", "1", table.fingerprint()).expect("binding");
        cache
            .set_execution_host(Arc::clone(&profile), Arc::clone(&table), first)
            .expect("first host");
        let first_key = cache.module_key(code_hash, 0, 0);
        cache
            .prepare_on_miss_until(
                code_hash,
                0,
                0,
                &wasm,
                &cfg,
                &[],
                &[],
                &digests,
                false,
                "test_v0",
                1,
                None,
            )
            .map_err(|_| "prepare")
            .expect("prepare under first host");
        assert_eq!(cache.stats().cached_modules, 1);
        assert!(cache.lookup_cached_slot(code_hash, 0, 0, &cfg).is_some());

        // Same profile and registry, another module version: the cache is rebuilt AND the
        // key changes, so neither guard depends on the other.
        let second =
            CodeCacheBinding::new("test_v0", "pr4-a", "2", table.fingerprint()).expect("binding");
        cache
            .set_execution_host(profile, table, second)
            .expect("second host");
        assert_eq!(
            cache.stats().cached_modules,
            0,
            "set_execution_host rebuilds"
        );
        assert_ne!(cache.module_key(code_hash, 0, 0), first_key);
        assert!(cache.lookup_cached_slot(code_hash, 0, 0, &cfg).is_none());
    }

    #[test]
    fn step3_pr4_failed_prepare_is_not_cached_across_feature_activation() {
        let cfg = WasmConfig::SPRING_DEFAULT;
        let wasm = wat::parse_str(PR4_GATED_WAT).expect("wat");
        let code_hash = Checksum256::from_bytes([0x44; 32]);
        let (profile, table) = pr4_gated_host();
        let binding = CodeCacheBinding::new("test_v0", "pr4-gate", "1", table.fingerprint())
            .expect("binding");
        let mut cache = PreparedCache::new(ExecutionTier::Wasmi, &cfg, None).expect("cache");
        cache
            .set_execution_host(profile, table, binding)
            .expect("host");

        // Feature inactive: the import is not linkable and nothing is cached.
        for block_num in [10, 11] {
            let failed = cache.prepare_on_miss_until(
                code_hash,
                0,
                0,
                &wasm,
                &cfg,
                &[],
                &[],
                &[],
                false,
                "test_v0",
                block_num,
                None,
            );
            assert!(failed.is_err(), "inactive feature must refuse the import");
            assert_eq!(cache.stats().cached_modules, 0);
            assert!(cache.lookup_cached_slot(code_hash, 0, 0, &cfg).is_none());
        }

        // The next block activates the feature: the same key prepares, because the earlier
        // failure was never recorded against it.
        cache
            .prepare_on_miss_until(
                code_hash,
                0,
                0,
                &wasm,
                &cfg,
                &[],
                &[],
                &[Checksum256::from_bytes(PR4_GATE_DIGEST)],
                false,
                "test_v0",
                12,
                None,
            )
            .map_err(|_| "prepare")
            .expect("prepare after activation");
        assert_eq!(cache.stats().cached_modules, 1);
    }

    #[test]
    fn step3_pr4_unbound_non_spring_spec_refuses_to_prepare() {
        let cfg = WasmConfig::SPRING_DEFAULT;
        let wasm = wat::parse_str(
            r#"(module (memory 1) (export "memory" (memory 0)) (func (export "apply") (param i64 i64 i64)))"#,
        )
        .expect("wat");
        let code_hash = Checksum256::from_bytes([0x55; 32]);
        // A freshly constructed cache defaults to `spring_builtin()`.
        let mut cache = PreparedCache::new(ExecutionTier::Wasmi, &cfg, None).expect("cache");
        let err = cache
            .prepare_on_miss_until(
                code_hash,
                0,
                0,
                &wasm,
                &cfg,
                &[],
                &[],
                &[],
                false,
                "test_v0",
                1,
                None,
            )
            .expect_err("unbound cache must refuse non-Spring spec profile");
        match err {
            PrepareMissError::Chain(ChainError::ValidationFailed { reason, .. }) => {
                assert!(
                    reason.contains("spring") && reason.contains("test_v0"),
                    "unexpected error: {reason}"
                );
            }
            _ => panic!("expected ValidationFailed on profile mismatch"),
        }
        assert_eq!(cache.stats().cached_modules, 0);
    }

    #[test]
    fn step3_pr9b_intra_block_module_write_and_rollback_determinism_across_produce_and_validate() {
        use crate::action_admission::{
            ActionAdmissionContext, ActionAdmissionError, ActionAdmissionRefusal,
            ActionAdmissionRegistry, ActionReceiptExtensionContext, ActionReceiptExtensionError,
            ProfileActionHooks,
        };
        use crate::native::{
            NativeActionContext, NativeActionOutput, NativeActionOverride, NativeActionRegistry,
            ProfileNativeActionOverrides,
        };
        use crate::{Authority, ChainPermissionRow, put_chain_permission};
        use antelope_crypto::{LocalKeyStore, PrivateKey};
        use antelope_finality::FinalityCore;
        use antelope_primitives::{
            Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot,
            ChainSpec, Checksum256, CompressionType, FcDecode, FcEncode, FcReader, FcWriter,
            KeyWeight, Name, PROFILE_INTERFACE_VERSION, PackedTransaction, PermissionLevel,
            PersistedIdentity, ProducerAuthority, ProducerAuthoritySchedule, ProposerPolicy,
            SignedBlock, Transaction, TransactionHeader, TransactionReceipt,
            TransactionReceiptHeader, TransactionReceiptTrx, TransactionStatus, VarUint32,
        };
        use antelope_state::{
            ChainState, MemBackend, ModuleTableDeclaration, ReversibleLimits, SlotMap,
            types::{
                AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow,
                ChainConfig, DynamicGlobalPropertyRow, ElasticLimitParameters,
                GeneratedTransactionRow, GlobalPropertyRow, ProtocolStateRow, Ratio,
                ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow,
                ResourceUsageRow, UsageAccumulator, WasmConfig as StateWasmConfig,
            },
        };

        fn n(s: &str) -> Name {
            Name::from_raw(Name::encode_unchecked(s))
        }

        fn setabi_module_writer_override(
            ctx: &mut NativeActionContext<'_>,
            act: &Action,
        ) -> Result<NativeActionOutput, ChainError> {
            let mut r = FcReader::new(&act.data);
            let account = Name::fc_decode(&mut r).map_err(|e| ChainError::ValidationFailed {
                block_num: ctx.block_num(),
                reason: format!("bad setabi account: {e}"),
            })?;
            let abi = Vec::<u8>::fc_decode(&mut r).map_err(|e| ChainError::ValidationFailed {
                block_num: ctx.block_num(),
                reason: format!("bad setabi bytes: {e}"),
            })?;
            ctx.require_actor_auth(act, account)?;
            if let Some(val) = abi.strip_prefix(b"WRITE:") {
                ctx.state_mut().put_module_table_row_for_test(
                    "test_v0_state",
                    b"intra_key",
                    val.to_vec(),
                )?;
                return Ok(NativeActionOutput::default());
            }
            if abi.starts_with(b"ROLLBACK:") {
                ctx.state_mut().put_module_table_row_for_test(
                    "test_v0_state",
                    b"rolled_back_key",
                    b"ghost".to_vec(),
                )?;
                ctx.state_mut().put_module_table_row_for_test(
                    "test_v0_state",
                    b"intra_key",
                    b"corrupted".to_vec(),
                )?;
                return Err(ChainError::ValidationFailed {
                    block_num: ctx.block_num(),
                    reason: "intentional rollback after module write".into(),
                });
            }
            ctx.invoke_core_handler(act)
        }

        fn verify_intra_block_admission(
            ctx: &ActionAdmissionContext<'_>,
        ) -> Result<(), ActionAdmissionError> {
            if ctx.action().name != n("probe") {
                return Ok(());
            }
            if ctx
                .tables()
                .get_row("test_v0_state", b"rolled_back_key")?
                .is_some()
            {
                return Err(ActionAdmissionError::Refused(ActionAdmissionRefusal::new(
                    9901,
                    "rolled-back module row leaked into subsequent tx",
                )));
            }
            let by_name = ctx.tables().get_row("test_v0_state", b"intra_key")?;
            let by_slot = ctx.tables().get_row_by_slot(64, b"intra_key")?;
            if by_name.as_deref() != Some(b"from_tx1".as_slice()) || by_slot != by_name {
                return Err(ActionAdmissionError::Refused(ActionAdmissionRefusal::new(
                    9902,
                    format!("unexpected intra_key: by_name={by_name:?} by_slot={by_slot:?}"),
                )));
            }
            let mut rows = Vec::new();
            ctx.tables().for_each_row("test_v0_state", &mut |k, v| {
                rows.push((k.to_vec(), v.to_vec()));
                Ok(())
            })?;
            if rows != vec![(b"intra_key".to_vec(), b"from_tx1".to_vec())] {
                return Err(ActionAdmissionError::Refused(ActionAdmissionRefusal::new(
                    9903,
                    format!("unexpected for_each_row contents: {rows:?}"),
                )));
            }
            Ok(())
        }

        fn emit_intra_block_receipt_ext(
            ctx: &ActionReceiptExtensionContext<'_>,
        ) -> Result<Option<Vec<u8>>, ActionReceiptExtensionError> {
            if ctx.action().name != n("probe") {
                return Ok(None);
            }
            Ok(ctx.tables().get_row("test_v0_state", b"intra_key")?)
        }

        let prod_key = PrivateKey::from_k1_bytes([0x31; 32]).unwrap();
        let alice_key = PrivateKey::from_k1_bytes([0x32; 32]).unwrap();
        let mut signer = LocalKeyStore::new();
        signer.insert_block_key(prod_key.clone());

        let spec = ChainSpec::from_toml_str(
            r#"
[network]
name = "pr9b-intra-block"
chain_id = "0909090909090909090909090909090909090909090909090909090909090909"

[timing]
block_interval_ms = 500
blocks_per_round = 12
epoch_ms = 946684800000

[identity]
system_account = "eosio"
system_account_prefix = "eosio."
default_key_prefix = "EOS"

[extensions]
profile = "test_v0"
key_types = ["K1", "R1", "WA", "BLS"]
custom_intrinsics = []
custom_features = []
"#,
        )
        .unwrap();

        let slot_map =
            SlotMap::from_declarations(&[ModuleTableDeclaration::new("test_v0_state")]).unwrap();
        let identity = PersistedIdentity {
            chain_id: spec.network.chain_id,
            profile_id: "test_v0".to_owned(),
            module_name: "antelope-profile-test-v0".to_owned(),
            module_version: "0.1.0".to_owned(),
            interface_version: PROFILE_INTERFACE_VERSION,
            storage_schema_version: 1,
        };

        const OVERRIDES: &[NativeActionOverride] = &[NativeActionOverride::new(
            "setabi",
            setabi_module_writer_override,
        )];
        let native_reg = Arc::new(
            NativeActionRegistry::from_profile_overrides(
                "test_v0",
                "0.1.0",
                ProfileNativeActionOverrides {
                    declared_overrides: &["setabi"],
                    overrides: OVERRIDES,
                },
            )
            .unwrap(),
        );
        let admission_reg = Arc::new(
            ActionAdmissionRegistry::from_profile_hooks(
                "test_v0",
                "0.1.0",
                slot_map.clone(),
                ProfileActionHooks {
                    admission: Some(verify_intra_block_admission),
                    receipt_extension: Some(emit_intra_block_receipt_ext),
                },
            )
            .unwrap(),
        );
        let feature_reg = ProtocolFeatureRegistry::spring_shared();
        let binding = CodeCacheBinding::new(
            "test_v0",
            "antelope-profile-test-v0",
            "0.1.0",
            antelope_wasm_frontend::HostFunctionRegistry::builtin().fingerprint(),
        )
        .unwrap();

        let genesis_slot = BlockSlot(2_000_000);
        let slot2 = BlockSlot(genesis_slot.0 + 1);
        let slot2_us = spec.timing.slot_to_timestamp_us(slot2).unwrap();

        let build_state = |with_deferred: bool| -> (ChainState<MemBackend>, Checksum256) {
            let mut state = ChainState::new_in_memory(ReversibleLimits::default());
            state
                .verify_or_stamp_identity_and_activate_slot_map(&identity, &slot_map)
                .unwrap();

            let prod_pub = prod_key.public_key();
            let alice_pub = alice_key.public_key();
            let fin_sk = antelope_finality::BlsSecretKey::from_seed(&[0x5A; 32]).unwrap();
            let finalizers = FinalizerPolicy {
                generation: 1,
                threshold: 1,
                finalizers: vec![antelope_finality::FinalizerAuthority {
                    description: "fin0".into(),
                    weight: 1,
                    public_key: fin_sk.public_key(),
                }],
            };
            let proposers = ProposerPolicy {
                proposal_time: genesis_slot,
                proposer_schedule: ProducerAuthoritySchedule {
                    version: 1,
                    producers: vec![ProducerAuthority {
                        producer_name: EOSIO_ACCOUNT,
                        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                            threshold: 1,
                            keys: vec![KeyWeight {
                                key: prod_pub.clone(),
                                weight: 1,
                            }],
                        }),
                    }],
                },
            };
            let genesis_header = BlockHeader {
                timestamp: genesis_slot,
                producer: EOSIO_ACCOUNT,
                confirmed: 0,
                previous: Checksum256::ZERO,
                transaction_mroot: Checksum256::ZERO,
                action_mroot: Checksum256::ZERO,
                schedule_version: 1 << 31,
                new_producers: None,
                header_extensions: vec![
                    HeaderExtension::Finality(antelope_primitives::FinalityExtension {
                        qc_claim: antelope_primitives::QcClaim {
                            block_num: 1,
                            is_strong_qc: false,
                        },
                        new_finalizer_policy_diff: None,
                        new_proposer_policy_diff: None,
                    })
                    .to_extension()
                    .unwrap(),
                ],
            };
            let genesis_id = genesis_header.block_id().unwrap();
            let initial_digests: Vec<Checksum256> = ProtocolFeature::ALL
                .into_iter()
                .filter(|f| {
                    !with_deferred
                        || !matches!(
                            f,
                            ProtocolFeature::DisableDeferredTrxsStage1
                                | ProtocolFeature::DisableDeferredTrxsStage2
                        )
                })
                .map(ProtocolFeature::default_digest)
                .collect();
            let mut whitelisted: Vec<String> =
                antelope_wasm_frontend::whitelisted_intrinsics_for_mask(
                    antelope_wasm_frontend::FEAT_ALL,
                )
                .into_iter()
                .map(str::to_owned)
                .collect();
            whitelisted.sort_unstable();

            let valid_state = SavannaValidState::default()
                .advance(
                    1,
                    1,
                    &FinalityLeafNode::new(
                        1,
                        genesis_slot,
                        BlockSlot(0),
                        Checksum256::ZERO,
                        Checksum256::ZERO,
                    ),
                )
                .unwrap();
            let mut bs_writer = FcWriter::new();
            bs_writer.write_raw(&[0, 1]);
            genesis_id.fc_encode(&mut bs_writer).unwrap();
            genesis_header.fc_encode(&mut bs_writer).unwrap();
            Some(initial_digests.clone())
                .fc_encode(&mut bs_writer)
                .unwrap();
            FinalityCore::create_for_genesis_block(genesis_id, genesis_slot)
                .fc_encode(&mut bs_writer)
                .unwrap();
            let policy_digest = finalizers.digest().unwrap();
            Some(finalizers).fc_encode(&mut bs_writer).unwrap();
            Some(proposers).fc_encode(&mut bs_writer).unwrap();
            bs_writer.write_raw(&[0; 5]);
            1u32.fc_encode(&mut bs_writer).unwrap();
            policy_digest.fc_encode(&mut bs_writer).unwrap();
            genesis_slot.fc_encode(&mut bs_writer).unwrap();
            Some(valid_state).fc_encode(&mut bs_writer).unwrap();
            state.set_block_state_raw(bs_writer.into_bytes()).unwrap();

            state
                .put_dynamic_global_property(&DynamicGlobalPropertyRow {
                    global_action_sequence: 100,
                })
                .unwrap();
            state
                .put_global_property(&GlobalPropertyRow {
                    proposed_schedule_block_num: None,
                    proposed_schedule: Default::default(),
                    configuration: ChainConfig {
                        max_block_net_usage: 1_048_576,
                        target_block_net_usage_pct: 1000,
                        max_transaction_net_usage: 524_288,
                        base_per_transaction_net_usage: 12,
                        net_usage_leeway: 500,
                        context_free_discount_net_usage_num: 20,
                        context_free_discount_net_usage_den: 100,
                        max_block_cpu_usage: 200_000,
                        target_block_cpu_usage_pct: 1000,
                        max_transaction_cpu_usage: 150_000,
                        min_transaction_cpu_usage: 100,
                        max_transaction_lifetime: 3600,
                        deferred_trx_expiration_window: 600,
                        max_transaction_delay: 3_888_000,
                        max_inline_action_size: 524_287,
                        max_inline_action_depth: 6,
                        max_authority_depth: 6,
                        max_action_return_value_size: 256,
                    },
                    wasm_configuration: StateWasmConfig {
                        max_mutable_global_bytes: 1024,
                        max_table_elements: 1024,
                        max_section_elements: 8192,
                        max_linear_memory_init: 65536,
                        max_func_local_bytes: 8192,
                        max_nested_structures: 1024,
                        max_symbol_bytes: 8192,
                        max_module_bytes: 20 * 1024 * 1024,
                        max_code_bytes: 20 * 1024 * 1024,
                        max_pages: 528,
                        max_call_depth: 251,
                    },
                    chain_id: *spec.network.chain_id.as_bytes(),
                })
                .unwrap();
            state
                .put_resource_limits_config(&ResourceLimitsConfigRow {
                    cpu_limit_parameters: ElasticLimitParameters {
                        target: 20_000,
                        max: 200_000,
                        periods: 120,
                        max_multiplier: 1000,
                        contract_rate: Ratio {
                            numerator: 99,
                            denominator: 100,
                        },
                        expand_rate: Ratio {
                            numerator: 1000,
                            denominator: 999,
                        },
                    },
                    net_limit_parameters: ElasticLimitParameters {
                        target: 104_857,
                        max: 1_048_576,
                        periods: 120,
                        max_multiplier: 1000,
                        contract_rate: Ratio {
                            numerator: 99,
                            denominator: 100,
                        },
                        expand_rate: Ratio {
                            numerator: 1000,
                            denominator: 999,
                        },
                    },
                    account_cpu_usage_average_window: 86_400 * 2,
                    account_net_usage_average_window: 86_400 * 2,
                })
                .unwrap();
            state
                .put_resource_limits_state(&ResourceLimitsStateRow {
                    average_block_net_usage: UsageAccumulator::default(),
                    average_block_cpu_usage: UsageAccumulator::default(),
                    pending_net_usage: 0,
                    pending_cpu_usage: 0,
                    total_net_weight: 300_000,
                    total_cpu_weight: 300_000,
                    total_ram_bytes: 10_000_000,
                    virtual_net_limit: 1_048_576 * 1000,
                    virtual_cpu_limit: 200_000 * 1000,
                })
                .unwrap();
            state
                .put_block_summary(
                    1,
                    &BlockSummaryRow {
                        block_id: *genesis_id.as_bytes(),
                    },
                )
                .unwrap();
            state
                .put_protocol_state(&ProtocolStateRow {
                    activated_protocol_features: initial_digests
                        .iter()
                        .map(|d| ActivatedProtocolFeature {
                            feature_digest: d.0,
                            activation_block_num: 1,
                        })
                        .collect(),
                    preactivated_protocol_features: Vec::new(),
                    whitelisted_intrinsics: whitelisted,
                    num_supported_key_types: 3,
                })
                .unwrap();
            for (acct, pk, priv_flag) in [
                (EOSIO_ACCOUNT, prod_pub.clone(), ACCOUNT_FLAG_PRIVILEGED),
                (n("alice"), alice_pub.clone(), 0u32),
            ] {
                state
                    .put_account(&AccountRow {
                        name: acct.as_u64(),
                        creation_date: genesis_slot.0,
                        abi: Vec::new(),
                    })
                    .unwrap();
                state
                    .put_account_metadata(&AccountMetadataRow {
                        name: acct.as_u64(),
                        recv_sequence: 0,
                        auth_sequence: 0,
                        code_sequence: 0,
                        abi_sequence: 0,
                        code_hash: [0u8; 32],
                        last_code_update: 0,
                        flags: priv_flag,
                        vm_type: 0,
                        vm_version: 0,
                    })
                    .unwrap();
                state
                    .put_resource_limits(&ResourceLimitsRow {
                        owner: acct.as_u64(),
                        net_weight: 100_000,
                        cpu_weight: 100_000,
                        ram_bytes: 1_000_000,
                    })
                    .unwrap();
                state
                    .put_resource_usage(&ResourceUsageRow {
                        owner: acct.as_u64(),
                        net_usage: UsageAccumulator::default(),
                        cpu_usage: UsageAccumulator::default(),
                        ram_usage: 10_000,
                    })
                    .unwrap();
                let auth = Authority {
                    threshold: 1,
                    keys: vec![KeyWeight { key: pk, weight: 1 }],
                    accounts: Vec::new(),
                    waits: Vec::new(),
                };
                put_chain_permission(
                    &mut state,
                    &ChainPermissionRow {
                        parent: 0,
                        owner: acct.as_u64(),
                        name: n("owner").as_u64(),
                        last_updated: 0,
                        last_used: 0,
                        auth: auth.clone(),
                    },
                )
                .unwrap();
                put_chain_permission(
                    &mut state,
                    &ChainPermissionRow {
                        parent: n("owner").as_u64(),
                        owner: acct.as_u64(),
                        name: n("active").as_u64(),
                        last_updated: 0,
                        last_used: 0,
                        auth,
                    },
                )
                .unwrap();
            }
            state.flush_uncommitted_to_finalized().unwrap();
            (state, genesis_id)
        };

        let make_ctrl = |state: ChainState<MemBackend>| {
            let mut ctrl = SavannaChainController::from_chain_state_with_feature_registry(
                spec.clone(),
                state,
                ExecutionTier::Wasmi,
                None,
                Arc::clone(&feature_reg),
            )
            .unwrap();
            ctrl.set_native_action_registry(Arc::clone(&native_reg))
                .unwrap();
            ctrl.set_action_admission_registry(Arc::clone(&admission_reg))
                .unwrap();
            ctrl.set_code_cache_binding(binding.clone()).unwrap();
            ctrl.set_emit_ship_deltas(false);
            ctrl
        };

        let make_setabi_action = |abi: &[u8]| -> Action {
            let mut w = FcWriter::new();
            n("alice").fc_encode(&mut w).unwrap();
            w.write_bytes(abi).unwrap();
            Action {
                account: EOSIO_ACCOUNT,
                name: n("setabi"),
                authorization: vec![PermissionLevel {
                    actor: n("alice"),
                    permission: n("active"),
                }],
                data: w.into_bytes(),
            }
        };

        let sign_tx = |genesis_id: Checksum256, actions: Vec<Action>, exp_off: u32| {
            let trx = Transaction {
                header: TransactionHeader {
                    expiration: (slot2_us / 1_000_000) as u32 + 60 + exp_off,
                    ref_block_num: 1,
                    ref_block_prefix: u32::from_le_bytes(
                        genesis_id.as_bytes()[8..12].try_into().unwrap(),
                    ),
                    max_net_usage_words: VarUint32(0),
                    max_cpu_usage_ms: 0,
                    delay_sec: VarUint32(0),
                },
                context_free_actions: Vec::new(),
                actions,
                transaction_extensions: Vec::new(),
            };
            let digest = trx.sig_digest(&spec.network.chain_id, &[]).unwrap();
            let sig = alice_key.sign_digest(&digest).unwrap();
            PackedTransaction {
                signatures: vec![sig],
                compression: CompressionType::None,
                packed_context_free_data: Vec::new(),
                packed_trx: trx.to_fc_bytes().unwrap(),
            }
        };

        // Part A: Real `produce_block` + `apply_block_detailed` with intra-block module write
        // (`tx1`) + undone candidate transaction (`tx2`) + reader/extension transaction (`tx3`).
        let (prod_state, genesis_id) = build_state(false);
        let tx1 = sign_tx(genesis_id, vec![make_setabi_action(b"WRITE:from_tx1")], 1);
        let tx2_rollback = sign_tx(genesis_id, vec![make_setabi_action(b"ROLLBACK:boom")], 2);
        let tx3_probe = sign_tx(
            genesis_id,
            vec![Action {
                account: n("alice"),
                name: n("probe"),
                authorization: vec![PermissionLevel {
                    actor: n("alice"),
                    permission: n("active"),
                }],
                data: Vec::new(),
            }],
            3,
        );

        let mut prod_ctrl = make_ctrl(prod_state);
        let produced = prod_ctrl
            .produce_block(
                ProduceBlockRequest {
                    slot: slot2,
                    expected_producer: Some(EOSIO_ACCOUNT),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![tx1.clone(), tx2_rollback, tx3_probe.clone()],
                    additional_protocol_feature_activations: Vec::new(),
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &signer,
                None,
            )
            .expect("produce_block must succeed with tx1 + undone tx2 + tx3");
        assert_eq!(produced.rejected_transactions.len(), 1);
        assert_eq!(produced.detailed.transaction_traces.len(), 2);
        assert_eq!(
            produced.detailed.transaction_traces[1].action_traces[0]
                .receipt_extension
                .as_ref()
                .expect("tx3 must emit intra-block module row into receipt extension")
                .payload,
            b"from_tx1"
        );

        // Fresh validator replays the produced block: MUST observe the exact same intra-block row
        // written by `tx1` and recompute the exact same receipt extension & `action_mroot`.
        let (val_state, _) = build_state(false);
        let mut val_ctrl = make_ctrl(val_state);
        let validated = val_ctrl
            .apply_block_detailed(&produced.raw_signed_block)
            .expect("validator must observe identical intra-block row and match action_mroot");
        assert_eq!(
            validated.outcome.action_mroot,
            produced.detailed.outcome.action_mroot
        );
        assert_eq!(
            validated.transaction_traces[1].action_traces[0].receipt_extension,
            produced.detailed.transaction_traces[1].action_traces[0].receipt_extension
        );

        // Part B: Rolled-back deferred transaction inside a single validated block (`apply_block_detailed`):
        // deferred tx writes `rolled_back_key` + corrupts `intra_key` then fails (`inner.undo()?`),
        // followed in the SAME block by `tx1` + `tx3_probe` which must see zero trace of the undone
        // deferred write!
        let (mut def_state, def_genesis_id) = build_state(true);
        let dtrx = Transaction {
            header: TransactionHeader {
                expiration: (slot2_us / 1_000_000) as u32 + 60,
                ref_block_num: 1,
                ref_block_prefix: 0,
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: Vec::new(),
            actions: vec![make_setabi_action(b"ROLLBACK:deferred_boom")],
            transaction_extensions: Vec::new(),
        };
        let dtrx_id = dtrx.id().unwrap();
        def_state
            .put_generated_transaction(&GeneratedTransactionRow {
                trx_id: *dtrx_id.as_bytes(),
                sender: n("alice").as_u64(),
                sender_id: 77,
                payer: n("alice").as_u64(),
                delay_until: slot2_us - 1_000_000,
                expiration: slot2_us + 60_000_000,
                published: slot2_us - 2_000_000,
                packed_trx: dtrx.to_fc_bytes().unwrap(),
            })
            .unwrap();
        def_state.flush_uncommitted_to_finalized().unwrap();

        let tx1_def = sign_tx(
            def_genesis_id,
            vec![make_setabi_action(b"WRITE:from_tx1")],
            10,
        );
        let tx3_def = sign_tx(
            def_genesis_id,
            vec![Action {
                account: n("alice"),
                name: n("probe"),
                authorization: vec![PermissionLevel {
                    actor: n("alice"),
                    permission: n("active"),
                }],
                data: Vec::new(),
            }],
            11,
        );
        // Build a valid Savanna block #2 template containing `[tx1_def, tx3_def]` with exact billed
        // `net_usage_words`, then prepend the `SoftFail` deferred receipt before `tx1_def`.
        let (tmpl_state, _) = build_state(true);
        let mut tmpl_ctrl = make_ctrl(tmpl_state);
        let tmpl_blk = tmpl_ctrl
            .produce_block(
                ProduceBlockRequest {
                    slot: slot2,
                    expected_producer: Some(EOSIO_ACCOUNT),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![tx1_def, tx3_def],
                    additional_protocol_feature_activations: Vec::new(),
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &signer,
                None,
            )
            .unwrap();
        let mut sb = SignedBlock::from_fc_bytes(&tmpl_blk.raw_signed_block).unwrap();
        sb.transactions.insert(
            0,
            TransactionReceipt {
                header: TransactionReceiptHeader {
                    status: TransactionStatus::SoftFail,
                    cpu_usage_us: 100,
                    net_usage_words: VarUint32(0),
                },
                trx: TransactionReceiptTrx::Id(dtrx_id),
            },
        );
        sb.signed_header.header.transaction_mroot = sb.compute_transaction_mroot().unwrap();
        let sb_id = sb.signed_header.header.block_id().unwrap();
        sb.signed_header.producer_signature = prod_key.sign_digest(&sb_id).unwrap();
        let mut def_val_ctrl = make_ctrl(def_state);
        let def_val_out = def_val_ctrl
            .apply_block_detailed(&sb.to_fc_bytes().unwrap())
            .expect(
                "rolled-back deferred tx write must not leak to subsequent txs during validation",
            );
        assert_eq!(def_val_out.transaction_traces.len(), 3);
        assert_eq!(
            def_val_out.transaction_traces[0].receipt.unwrap().status,
            TransactionStatus::SoftFail
        );
        assert_eq!(
            def_val_out.transaction_traces[2].action_traces[0]
                .receipt_extension
                .as_ref()
                .expect("tx3 after undone deferred tx must emit clean tx1 value")
                .payload,
            b"from_tx1"
        );
    }

    /// Issue #192: An infinite `current_time()` host-call loop under `ExecutionTier::Lockstep`
    /// MUST report a normal `DeadlineExceeded` timeout (matching `Wasmi` and `Winch`), NEVER
    /// `LockstepDivergence`, and MUST charge subjective billing and increment failure counts when
    /// `disable_subjective_api_billing == false`.
    #[test]
    fn issue_192_lockstep_host_call_loop_deadline_matches_wasmi_and_winch_with_subjective_billing()
    {
        use crate::state_adapter::wire_pubkey_to_state;
        use antelope_crypto::{LocalKeyStore, PrivateKey};
        use antelope_finality::{BlsSecretKey, FinalizerAuthority};
        use antelope_primitives::{
            BlockSigningAuthority, BlockSigningAuthorityV0, CompressionType, FinalityExtension,
            KeyWeight, SignedTransaction,
        };
        use antelope_state::types::{
            AccountMetadataRow, AccountRow, Authority as StateAuth, CodeRow,
            DynamicGlobalPropertyRow, GlobalPropertyRow, KeyWeight as StateKeyWeight,
            PermissionRow, ProtocolStateRow, ResourceLimitsConfigRow, ResourceLimitsRow,
            ResourceLimitsStateRow, ResourceUsageRow, UsageAccumulator,
        };
        use antelope_state::{ChainState, ReversibleLimits};

        let loop_wasm = wat::parse_str(
            r#"(module
                (import "env" "current_time" (func $current_time (result i64)))
                (func (export "apply") (param i64 i64 i64)
                    (loop $l
                        (drop (call $current_time))
                        (br $l))))"#,
        )
        .expect("parse loop wat");
        let loop_hash = antelope_crypto::sha256(&loop_wasm);

        let prod_a = well_known_name("proda");
        let alice = well_known_name("alice");
        let looper = well_known_name("looper");
        let sk_a = PrivateKey::from_k1_bytes([0x41u8; 32]).unwrap();
        let sk_alice = PrivateKey::from_k1_bytes([0x42u8; 32]).unwrap();
        let fin_sk = BlsSecretKey::from_seed(&[0x43u8; 32]).unwrap();
        let fin_pol = FinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![FinalizerAuthority {
                description: "fin-0".to_owned(),
                weight: 1,
                public_key: fin_sk.public_key(),
            }],
        };
        let schedule = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![ProducerAuthority {
                producer_name: prod_a,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: sk_a.public_key(),
                        weight: 1,
                    }],
                }),
            }],
        };
        let mut prev_id = [0u8; 32];
        prev_id[0..4].copy_from_slice(&99u32.to_be_bytes());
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
        let gen_header = BlockHeader {
            timestamp: BlockSlot(100),
            producer: prod_a,
            confirmed: 0,
            previous: Checksum256(prev_id),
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
        let gen_hs =
            SavannaBlockHeaderState::from_savanna_genesis(gen_header, BTreeSet::new(), schedule)
                .unwrap();
        let gen_leaf = FinalityLeafNode {
            major_version: LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
            minor_version: LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
            block_num: 100,
            timestamp: BlockSlot(100),
            parent_timestamp: BlockSlot(0),
            finality_digest: gen_hs.strong_digest(),
            action_mroot: Checksum256::ZERO,
        };
        let mut val_tree = antelope_primitives::IncrementalMerkleTree::default();
        val_tree.append(gen_leaf.digest().unwrap());
        let gen_valid = SavannaValidState {
            validation_mroots: vec![val_tree.root()],
            validation_tree: val_tree,
        };
        let chain_id = Checksum256([0x92u8; 32]);
        let spec = ChainSpec {
            network: antelope_primitives::NetworkSpec {
                name: "issue-192-unit".to_owned(),
                chain_id,
            },
            timing: antelope_primitives::TimingSpec::ANTELOPE_500MS,
            identity: antelope_primitives::IdentitySpec {
                system_account: EOSIO_ACCOUNT,
                system_account_prefix: "eosio.".to_owned(),
                default_key_prefix: "EOS".to_owned(),
            },
            extensions: antelope_primitives::ForkExtensions::default(),
        };
        let bs_bytes = encode_v8_block_state_for(&gen_hs, &gen_valid).unwrap();

        let build_ctrl = |tier: ExecutionTier| {
            let mut state = ChainState::new_in_memory(ReversibleLimits::default());
            let mut blk = state.open_block_session().unwrap();
            let wdef = WasmConfig::SPRING_DEFAULT;
            let gp = GlobalPropertyRow {
                chain_id: *chain_id.as_bytes(),
                configuration: default_chain_config(),
                wasm_configuration: antelope_state::types::WasmConfig {
                    max_mutable_global_bytes: wdef.max_mutable_global_bytes,
                    max_table_elements: wdef.max_table_elements,
                    max_section_elements: wdef.max_section_elements,
                    max_linear_memory_init: wdef.max_linear_memory_init,
                    max_func_local_bytes: wdef.max_func_local_bytes,
                    max_nested_structures: wdef.max_nested_structures,
                    max_symbol_bytes: wdef.max_symbol_bytes,
                    max_module_bytes: wdef.max_module_bytes,
                    max_code_bytes: wdef.max_code_bytes,
                    max_pages: wdef.max_pages,
                    max_call_depth: wdef.max_call_depth,
                },
                ..GlobalPropertyRow::default()
            };
            blk.put_global_property(&gp).unwrap();
            blk.put_dynamic_global_property(&DynamicGlobalPropertyRow::default())
                .unwrap();
            blk.put_protocol_state(&ProtocolStateRow::default())
                .unwrap();
            let rl_cfg = ResourceLimitsConfigRow {
                cpu_limit_parameters: antelope_state::types::ElasticLimitParameters {
                    target: 20_000,
                    max: 200_000,
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: antelope_state::types::Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: antelope_state::types::Ratio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                net_limit_parameters: antelope_state::types::ElasticLimitParameters {
                    target: 104_857,
                    max: 1_048_576,
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: antelope_state::types::Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: antelope_state::types::Ratio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                account_cpu_usage_average_window: 172_800,
                account_net_usage_average_window: 172_800,
            };
            blk.put_resource_limits_config(&rl_cfg).unwrap();
            blk.put_resource_limits_state(&ResourceLimitsStateRow {
                virtual_cpu_limit: 200_000,
                virtual_net_limit: 1_048_576,
                ..ResourceLimitsStateRow::default()
            })
            .unwrap();
            blk.record_block_summary(100, *gen_hs.block_id().as_bytes())
                .unwrap();

            for (acct, key_opt, code_opt) in [
                (EOSIO_ACCOUNT, None, None),
                (well_known_name("eosio.prods"), None, None),
                (prod_a, Some(sk_a.public_key()), None),
                (alice, Some(sk_alice.public_key()), None),
                (looper, None, Some((loop_wasm.as_slice(), loop_hash))),
            ] {
                blk.put_account(&AccountRow {
                    name: acct.as_u64(),
                    creation_date: 0,
                    abi: Vec::new(),
                })
                .unwrap();
                let (code_hash, code_seq) = match code_opt {
                    Some((bytes, hash)) => {
                        blk.put_code(&CodeRow {
                            code_hash: *hash.as_bytes(),
                            vm_type: 0,
                            vm_version: 0,
                            code: bytes.to_vec(),
                            code_ref_count: 1,
                            first_block_used: 100,
                        })
                        .unwrap();
                        (*hash.as_bytes(), 1u64)
                    }
                    None => ([0u8; 32], 0u64),
                };
                blk.put_account_metadata(&AccountMetadataRow {
                    name: acct.as_u64(),
                    recv_sequence: 0,
                    auth_sequence: 0,
                    code_sequence: code_seq,
                    abi_sequence: 0,
                    code_hash,
                    last_code_update: 0,
                    flags: if acct == EOSIO_ACCOUNT {
                        ACCOUNT_FLAG_PRIVILEGED
                    } else {
                        0
                    },
                    vm_type: 0,
                    vm_version: 0,
                })
                .unwrap();
                blk.put_resource_limits(&ResourceLimitsRow {
                    owner: acct.as_u64(),
                    net_weight: -1,
                    cpu_weight: -1,
                    ram_bytes: -1,
                })
                .unwrap();
                blk.put_resource_usage(&ResourceUsageRow {
                    owner: acct.as_u64(),
                    net_usage: UsageAccumulator::default(),
                    cpu_usage: UsageAccumulator::default(),
                    ram_usage: 0,
                })
                .unwrap();
                if let Some(pk) = key_opt {
                    let auth = StateAuth {
                        threshold: 1,
                        keys: vec![StateKeyWeight {
                            key: wire_pubkey_to_state(&pk),
                            weight: 1,
                        }],
                        accounts: Vec::new(),
                        waits: Vec::new(),
                    };
                    for perm in [well_known_name("owner"), well_known_name("active")] {
                        blk.put_permission(&PermissionRow {
                            parent: if perm == well_known_name("owner") {
                                0
                            } else {
                                well_known_name("owner").as_u64()
                            },
                            owner: acct.as_u64(),
                            name: perm.as_u64(),
                            last_updated: 0,
                            last_used: 0,
                            auth: auth.clone(),
                        })
                        .unwrap();
                    }
                }
            }
            blk.put_slot(
                antelope_state::StorageSlot::BlockState,
                antelope_state::SINGLETON_KEY.to_vec(),
                bs_bytes.clone(),
            )
            .unwrap();
            blk.commit_block(100, gen_hs.block_id()).unwrap();
            state.commit_irreversible(100).unwrap();

            let mut ctrl = SavannaChainController::from_chain_state_with_tier_and_cache_dir(
                spec.clone(),
                state,
                tier,
                None,
            )
            .unwrap();
            ctrl.set_max_transaction_time_us(20_000);
            ctrl.set_subjective_billing_config(SubjectiveBillingConfig {
                disable_subjective_billing: false,
                disable_subjective_api_billing: false,
                disable_subjective_p2p_billing: false,
                subjective_account_max_failures_window_size: 10,
                ..SubjectiveBillingConfig::default()
            })
            .unwrap();
            ctrl
        };

        let ref_prefix =
            u32::from_le_bytes(gen_hs.block_id().as_bytes()[8..12].try_into().unwrap());
        let exp_sec =
            (spec.timing.slot_to_timestamp_us(BlockSlot(101)).unwrap() / 1_000_000 + 60) as u32;
        let trx = Transaction {
            header: TransactionHeader {
                expiration: exp_sec,
                ref_block_num: 100,
                ref_block_prefix: ref_prefix,
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: Vec::new(),
            actions: vec![Action {
                account: looper,
                name: well_known_name("spin"),
                authorization: vec![PermissionLevel {
                    actor: alice,
                    permission: well_known_name("active"),
                }],
                data: Vec::new(),
            }],
            transaction_extensions: Vec::new(),
        };
        let digest = trx.sig_digest(&chain_id, &[]).unwrap();
        let sig = sk_alice.sign_digest(&digest).unwrap();
        let packed = PackedTransaction::from_signed_transaction(
            &SignedTransaction {
                transaction: trx,
                signatures: vec![sig],
                context_free_data: Vec::new(),
            },
            CompressionType::None,
        )
        .unwrap();

        for (label, tier) in [
            ("Wasmi", ExecutionTier::Wasmi),
            ("Winch", ExecutionTier::Winch),
            ("Lockstep", ExecutionTier::Lockstep),
        ] {
            let mut ctrl = build_ctrl(tier);
            let err = ctrl
                .push_transaction_speculative(&packed, false)
                .expect_err("infinite current_time() loop must time out");
            let msg = err.to_string();
            assert!(
                !msg.contains("lockstep divergence") && !msg.contains("LockstepDivergence"),
                "{label}: timeout must NEVER be reported as lockstep divergence: {msg}"
            );
            assert!(
                matches!(err, ChainError::TxCpuUsageExceeded { .. })
                    && msg.contains("reached node configured max-transaction-time 20000us"),
                "{label}: expected TxCpuUsageExceeded for max_transaction_time_us=20000, got: {msg}"
            );
            let snap = ctrl.subjective_billing_snapshot(Some(alice));
            let acct = snap
                .account
                .expect("alice must be tracked in subjective billing after deadline failure");
            assert!(
                acct.decayed_failure_cpu_us > 0,
                "{label}: alice must be billed failure CPU on deadline timeout, got {acct:?}"
            );
            assert_eq!(
                acct.failures_in_window, 1,
                "{label}: alice failure counter must increment on deadline timeout"
            );
        }

        // Also verify block production on Lockstep classifies the looping tx as a permanent
        // deadline failure (billed, counted, never LockstepDivergence).
        let mut prod = build_ctrl(ExecutionTier::Lockstep);
        let mut signer = LocalKeyStore::new();
        signer.insert_block_key(sk_a);
        let produced = prod
            .produce_block(
                ProduceBlockRequest {
                    slot: BlockSlot(101),
                    expected_producer: Some(prod_a),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![packed],
                    additional_protocol_feature_activations: Vec::new(),
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: Some(20_000),
                    production_deadline: None,
                },
                &signer,
                None,
            )
            .expect("produce_block must succeed while rejecting looping tx");
        assert!(produced.included_trx_ids.is_empty());
        assert_eq!(produced.rejected_transactions.len(), 1);
        assert!(
            produced.rejected_transactions[0].permanent,
            "deadline-exceeded looping tx must be permanently rejected from mempool"
        );
        assert!(
            !produced.rejected_transactions[0]
                .reason
                .contains("lockstep divergence"),
            "rejection reason must not claim lockstep divergence: {}",
            produced.rejected_transactions[0].reason
        );
        let acct = prod
            .subjective_billing_snapshot(Some(alice))
            .account
            .expect("alice failure must be recorded during block production");
        assert!(acct.decayed_failure_cpu_us > 0);
        assert_eq!(acct.failures_in_window, 1);
    }

    /// Issue #192: When the lockstep primary finishes deterministically and ONLY the secondary
    /// times out (`EngineError::LockstepSecondaryTimeout`):
    /// 1. Speculative push refuses transiently (unbilled, failure count unchanged, retryable).
    /// 2. Block production defers transiently (`permanent == false`, unbilled, state undone).
    /// 3. Block validation (`apply_block_detailed` AND `LegacyBlockExecutor`) NEVER rejects the
    ///    block — accepts primary's outcome, increments `lockstep_unverified_total`, and preserves
    ///    exact `action_mroot` / console capture (also regressing the swapped `contracts_console`
    ///    and `is_speculative_block` arguments in `LegacyBlockExecutor::execute`).
    #[test]
    fn issue_192_lockstep_secondary_timeout_speculative_produce_and_block_apply() {
        use crate::state_adapter::wire_pubkey_to_state;
        use antelope_crypto::{LocalKeyStore, PrivateKey};
        use antelope_finality::{BlsSecretKey, FinalizerAuthority};
        use antelope_primitives::{
            BlockSigningAuthority, BlockSigningAuthorityV0, CompressionType, FinalityExtension,
            KeyWeight, SignedTransaction,
        };
        use antelope_state::types::{
            AccountMetadataRow, AccountRow, Authority as StateAuth, CodeRow,
            DynamicGlobalPropertyRow, GlobalPropertyRow, KeyWeight as StateKeyWeight,
            PermissionRow, ProtocolStateRow, ResourceLimitsConfigRow, ResourceLimitsRow,
            ResourceLimitsStateRow, ResourceUsageRow, UsageAccumulator,
        };
        use antelope_state::{ChainState, ReversibleLimits};

        // Contract: writes one DB row (`table=memo, scope=alice, pk=1, val=b"hi"`) and prints "ok".
        let contract_wasm = wat::parse_str(
            r#"(module
                (import "env" "db_store_i64" (func $db_store (param i64 i64 i64 i64 i32 i32) (result i32)))
                (import "env" "prints" (func $prints (param i32)))
                (memory (export "memory") 1)
                (data (i32.const 0) "ok\00hi")
                (func (export "apply") (param $recv i64) (param $code i64) (param $act i64)
                    (call $prints (i32.const 0))
                    (drop (call $db_store
                        (local.get $recv)
                        (local.get $act)
                        (local.get $recv)
                        (i64.const 1)
                        (i32.const 3)
                        (i32.const 2)))))"#,
        )
        .expect("parse writer wat");
        let contract_hash = antelope_crypto::sha256(&contract_wasm);

        let prod_a = well_known_name("proda");
        let alice = well_known_name("alice");
        let sk_a = PrivateKey::from_k1_bytes([0x51u8; 32]).unwrap();
        let sk_alice = PrivateKey::from_k1_bytes([0x52u8; 32]).unwrap();
        let fin_sk = BlsSecretKey::from_seed(&[0x53u8; 32]).unwrap();
        let fin_pol = FinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![FinalizerAuthority {
                description: "fin-0".to_owned(),
                weight: 1,
                public_key: fin_sk.public_key(),
            }],
        };
        let schedule = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![ProducerAuthority {
                producer_name: prod_a,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: sk_a.public_key(),
                        weight: 1,
                    }],
                }),
            }],
        };
        let mut prev_id = [0u8; 32];
        prev_id[0..4].copy_from_slice(&99u32.to_be_bytes());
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
        let gen_header = BlockHeader {
            timestamp: BlockSlot(100),
            producer: prod_a,
            confirmed: 0,
            previous: Checksum256(prev_id),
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
        let gen_hs = SavannaBlockHeaderState::from_savanna_genesis(
            gen_header.clone(),
            BTreeSet::new(),
            schedule.clone(),
        )
        .unwrap();
        let gen_leaf = FinalityLeafNode {
            major_version: LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
            minor_version: LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
            block_num: 100,
            timestamp: BlockSlot(100),
            parent_timestamp: BlockSlot(0),
            finality_digest: gen_hs.strong_digest(),
            action_mroot: Checksum256::ZERO,
        };
        let mut val_tree = antelope_primitives::IncrementalMerkleTree::default();
        val_tree.append(gen_leaf.digest().unwrap());
        let gen_valid = SavannaValidState {
            validation_mroots: vec![val_tree.root()],
            validation_tree: val_tree,
        };
        let chain_id = Checksum256([0x93u8; 32]);
        let spec = ChainSpec {
            network: antelope_primitives::NetworkSpec {
                name: "issue-192-secondary-timeout".to_owned(),
                chain_id,
            },
            timing: antelope_primitives::TimingSpec::ANTELOPE_500MS,
            identity: antelope_primitives::IdentitySpec {
                system_account: EOSIO_ACCOUNT,
                system_account_prefix: "eosio.".to_owned(),
                default_key_prefix: "EOS".to_owned(),
            },
            extensions: antelope_primitives::ForkExtensions::default(),
        };
        let bs_bytes = encode_v8_block_state_for(&gen_hs, &gen_valid).unwrap();

        let build_state = || {
            let mut state = ChainState::new_in_memory(ReversibleLimits::default());
            let mut blk = state.open_block_session().unwrap();
            let wdef = WasmConfig::SPRING_DEFAULT;
            let gp = GlobalPropertyRow {
                chain_id: *chain_id.as_bytes(),
                configuration: default_chain_config(),
                wasm_configuration: antelope_state::types::WasmConfig {
                    max_mutable_global_bytes: wdef.max_mutable_global_bytes,
                    max_table_elements: wdef.max_table_elements,
                    max_section_elements: wdef.max_section_elements,
                    max_linear_memory_init: wdef.max_linear_memory_init,
                    max_func_local_bytes: wdef.max_func_local_bytes,
                    max_nested_structures: wdef.max_nested_structures,
                    max_symbol_bytes: wdef.max_symbol_bytes,
                    max_module_bytes: wdef.max_module_bytes,
                    max_code_bytes: wdef.max_code_bytes,
                    max_pages: wdef.max_pages,
                    max_call_depth: wdef.max_call_depth,
                },
                ..GlobalPropertyRow::default()
            };
            blk.put_global_property(&gp).unwrap();
            blk.put_dynamic_global_property(&DynamicGlobalPropertyRow::default())
                .unwrap();
            blk.put_protocol_state(&ProtocolStateRow::default())
                .unwrap();
            let rl_cfg = ResourceLimitsConfigRow {
                cpu_limit_parameters: antelope_state::types::ElasticLimitParameters {
                    target: 20_000,
                    max: 200_000,
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: antelope_state::types::Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: antelope_state::types::Ratio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                net_limit_parameters: antelope_state::types::ElasticLimitParameters {
                    target: 104_857,
                    max: 1_048_576,
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: antelope_state::types::Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: antelope_state::types::Ratio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                account_cpu_usage_average_window: 172_800,
                account_net_usage_average_window: 172_800,
            };
            blk.put_resource_limits_config(&rl_cfg).unwrap();
            blk.put_resource_limits_state(&ResourceLimitsStateRow {
                virtual_cpu_limit: 200_000,
                virtual_net_limit: 1_048_576,
                ..ResourceLimitsStateRow::default()
            })
            .unwrap();
            blk.record_block_summary(100, *gen_hs.block_id().as_bytes())
                .unwrap();

            for (acct, key_opt, code_opt) in [
                (EOSIO_ACCOUNT, None, None),
                (well_known_name("eosio.prods"), None, None),
                (prod_a, Some(sk_a.public_key()), None),
                (
                    alice,
                    Some(sk_alice.public_key()),
                    Some((contract_wasm.as_slice(), contract_hash)),
                ),
            ] {
                blk.put_account(&AccountRow {
                    name: acct.as_u64(),
                    creation_date: 0,
                    abi: Vec::new(),
                })
                .unwrap();
                let (code_hash, code_seq) = match code_opt {
                    Some((bytes, hash)) => {
                        blk.put_code(&CodeRow {
                            code_hash: *hash.as_bytes(),
                            vm_type: 0,
                            vm_version: 0,
                            code: bytes.to_vec(),
                            code_ref_count: 1,
                            first_block_used: 100,
                        })
                        .unwrap();
                        (*hash.as_bytes(), 1u64)
                    }
                    None => ([0u8; 32], 0u64),
                };
                blk.put_account_metadata(&AccountMetadataRow {
                    name: acct.as_u64(),
                    recv_sequence: 0,
                    auth_sequence: 0,
                    code_sequence: code_seq,
                    abi_sequence: 0,
                    code_hash,
                    last_code_update: 0,
                    flags: if acct == EOSIO_ACCOUNT {
                        ACCOUNT_FLAG_PRIVILEGED
                    } else {
                        0
                    },
                    vm_type: 0,
                    vm_version: 0,
                })
                .unwrap();
                blk.put_resource_limits(&ResourceLimitsRow {
                    owner: acct.as_u64(),
                    net_weight: -1,
                    cpu_weight: -1,
                    ram_bytes: -1,
                })
                .unwrap();
                blk.put_resource_usage(&ResourceUsageRow {
                    owner: acct.as_u64(),
                    net_usage: UsageAccumulator::default(),
                    cpu_usage: UsageAccumulator::default(),
                    ram_usage: 0,
                })
                .unwrap();
                if let Some(pk) = key_opt {
                    let auth = StateAuth {
                        threshold: 1,
                        keys: vec![StateKeyWeight {
                            key: wire_pubkey_to_state(&pk),
                            weight: 1,
                        }],
                        accounts: Vec::new(),
                        waits: Vec::new(),
                    };
                    for perm in [well_known_name("owner"), well_known_name("active")] {
                        blk.put_permission(&PermissionRow {
                            parent: if perm == well_known_name("owner") {
                                0
                            } else {
                                well_known_name("owner").as_u64()
                            },
                            owner: acct.as_u64(),
                            name: perm.as_u64(),
                            last_updated: 0,
                            last_used: 0,
                            auth: auth.clone(),
                        })
                        .unwrap();
                    }
                }
            }
            blk.put_slot(
                antelope_state::StorageSlot::BlockState,
                antelope_state::SINGLETON_KEY.to_vec(),
                bs_bytes.clone(),
            )
            .unwrap();
            blk.commit_block(100, gen_hs.block_id()).unwrap();
            state.commit_irreversible(100).unwrap();
            state
        };

        let build_ctrl = || {
            let mut ctrl = SavannaChainController::from_chain_state_with_tier_and_cache_dir(
                spec.clone(),
                build_state(),
                ExecutionTier::Lockstep,
                None,
            )
            .unwrap();
            ctrl.set_contracts_console(true);
            ctrl.set_subjective_billing_config(SubjectiveBillingConfig {
                disable_subjective_billing: false,
                disable_subjective_api_billing: false,
                disable_subjective_p2p_billing: false,
                subjective_account_max_failures_window_size: 10,
                ..SubjectiveBillingConfig::default()
            })
            .unwrap();
            ctrl
        };

        let ref_prefix =
            u32::from_le_bytes(gen_hs.block_id().as_bytes()[8..12].try_into().unwrap());
        let exp_sec =
            (spec.timing.slot_to_timestamp_us(BlockSlot(101)).unwrap() / 1_000_000 + 60) as u32;
        let trx = Transaction {
            header: TransactionHeader {
                expiration: exp_sec,
                ref_block_num: 100,
                ref_block_prefix: ref_prefix,
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: Vec::new(),
            actions: vec![Action {
                account: alice,
                name: well_known_name("write"),
                authorization: vec![PermissionLevel {
                    actor: alice,
                    permission: well_known_name("active"),
                }],
                data: Vec::new(),
            }],
            transaction_extensions: Vec::new(),
        };
        let digest = trx.sig_digest(&chain_id, &[]).unwrap();
        let sig = sk_alice.sign_digest(&digest).unwrap();
        let packed = PackedTransaction::from_signed_transaction(
            &SignedTransaction {
                transaction: trx,
                signatures: vec![sig],
                context_free_data: Vec::new(),
            },
            CompressionType::None,
        )
        .unwrap();

        // 1. Speculative push: secondary-only timeout is a transient refusal (NOT billed,
        //    NOT counted toward failures, NOT reported as divergence, retryable).
        {
            let mut ctrl = build_ctrl();
            ctrl.inject_lockstep_secondary_timeouts(1);
            let err = ctrl
                .push_transaction_speculative(&packed, false)
                .expect_err("speculative push must refuse on secondary-only timeout");
            let msg = err.to_string();
            assert!(
                msg.contains("lockstep secondary timeout"),
                "expected secondary timeout reason, got: {msg}"
            );
            assert!(!msg.contains("lockstep divergence"), "{msg}");
            assert_eq!(ctrl.wasm_cache_stats().lockstep_unverified_total, 0);
            let snap = ctrl.subjective_billing_snapshot(Some(alice));
            if let Some(acct) = snap.account {
                assert_eq!(
                    acct.subjective_cpu_bill_us, 0,
                    "secondary-only timeout must not charge subjective CPU"
                );
                assert_eq!(
                    acct.failures_in_window, 0,
                    "secondary-only timeout must not increment failure counter"
                );
            }
            // Retry succeeds once the transient secondary timeout clears.
            let trace = ctrl
                .push_transaction_speculative(&packed, false)
                .expect("retry after secondary timeout must succeed");
            assert_eq!(trace.action_traces[0].console, "ok");
        }

        // 2. Block production: secondary-only timeout defers transiently (`permanent == false`,
        //    unbilled, state rolled back), then next block includes and commits cleanly.
        let mut signer = LocalKeyStore::new();
        signer.insert_block_key(sk_a.clone());
        let mut producer = build_ctrl();
        producer.inject_lockstep_secondary_timeouts(1);
        let blk101 = producer
            .produce_block(
                ProduceBlockRequest {
                    slot: BlockSlot(101),
                    expected_producer: Some(prod_a),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![packed.clone()],
                    additional_protocol_feature_activations: Vec::new(),
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &signer,
                None,
            )
            .expect("produce_block must defer tx cleanly on secondary timeout");
        assert!(blk101.included_trx_ids.is_empty());
        assert_eq!(blk101.rejected_transactions.len(), 1);
        assert!(
            !blk101.rejected_transactions[0].permanent,
            "secondary-only timeout during block production must be transient (retryable)"
        );
        assert!(
            blk101.rejected_transactions[0]
                .reason
                .contains("lockstep secondary timeout"),
            "{}",
            blk101.rejected_transactions[0].reason
        );
        assert_eq!(producer.wasm_cache_stats().lockstep_unverified_total, 0);
        if let Some(acct) = producer.subjective_billing_snapshot(Some(alice)).account {
            assert_eq!(acct.decayed_failure_cpu_us, 0);
            assert_eq!(acct.failures_in_window, 0);
        }

        let blk102 = producer
            .produce_block(
                ProduceBlockRequest {
                    slot: BlockSlot(102),
                    expected_producer: Some(prod_a),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![packed],
                    additional_protocol_feature_activations: Vec::new(),
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &signer,
                None,
            )
            .expect("retry in next block must include and commit tx");
        assert_eq!(blk102.included_trx_ids.len(), 1);
        assert_eq!(
            blk102.detailed.transaction_traces[0].action_traces[0].console,
            "ok"
        );

        // 3. Savanna block validation (`apply_block_detailed`): secondary-only timeout MUST NOT
        //    reject the peer's block — accepts primary's outcome, matches `action_mroot`, and
        //    increments `lockstep_unverified_total`.
        let mut validator = build_ctrl();
        validator
            .apply_block_detailed(&blk101.raw_signed_block)
            .expect("apply empty block 101");
        validator.inject_lockstep_secondary_timeouts(1);
        let validated = validator
            .apply_block_detailed(&blk102.raw_signed_block)
            .expect("block validation must accept primary outcome when secondary times out");
        assert_eq!(
            validated.outcome.action_mroot,
            blk102.detailed.outcome.action_mroot
        );
        assert_eq!(validated.outcome.block_id, blk102.detailed.outcome.block_id);
        assert_eq!(
            validated.transaction_traces[0].action_traces[0].console,
            "ok"
        );
        assert_eq!(validator.wasm_cache_stats().lockstep_unverified_total, 1);

        // 4. Legacy DPoS validation (`LegacyBlockExecutor`) with `contracts_console = true`:
        //    must both capture console output AND treat validation as non-speculative (accepting
        //    primary on secondary-only timeout and incrementing `lockstep_unverified_total`).
        let mut legacy_state = build_state();
        let mut legacy_exec =
            LegacyBlockExecutor::new(ExecutionTier::Lockstep, &WasmConfig::SPRING_DEFAULT, None)
                .unwrap();
        legacy_exec.set_contracts_console(true);
        legacy_exec.inject_lockstep_secondary_timeouts(1);
        let mut legacy_block = blk102.signed_block.clone();
        legacy_block.signed_header.header.timestamp = BlockSlot(101);
        legacy_block.signed_header.header.previous = gen_hs.block_id();
        legacy_block.signed_header.header.header_extensions.clear();
        let mut blk = legacy_state.open_block_session().unwrap();
        let legacy_out = legacy_exec
            .execute(
                &mut blk,
                &spec,
                &FeatureSet::default(),
                &legacy_block,
                &gen_header,
                &schedule,
                &schedule,
                false,
            )
            .expect("legacy block validation with contracts_console=true must accept primary on secondary timeout");
        assert_eq!(
            legacy_out.traces.transaction_traces[0].action_traces[0].console, "ok",
            "contracts_console=true must capture prints during legacy block execution"
        );
        assert_eq!(legacy_exec.wasm_cache_stats().lockstep_unverified_total, 1);
    }

    #[test]
    fn issue_237_cold_get_code_delay_is_paused_and_expired_deadline_skips_storage_read() {
        use crate::state_adapter::wire_pubkey_to_state;
        use antelope_crypto::PrivateKey;
        use antelope_finality::{BlsSecretKey, FinalizerAuthority};
        use antelope_primitives::{
            BlockSigningAuthority, BlockSigningAuthorityV0, CompressionType, FinalityExtension,
            KeyWeight, SignedTransaction,
        };
        use antelope_state::types::{
            AccountMetadataRow, AccountRow, Authority as StateAuth, CodeRow,
            DynamicGlobalPropertyRow, GlobalPropertyRow, KeyWeight as StateKeyWeight,
            PermissionRow, ProtocolStateRow, ResourceLimitsConfigRow, ResourceLimitsRow,
            ResourceLimitsStateRow, ResourceUsageRow, UsageAccumulator,
        };
        use antelope_state::{
            ChainState, DurabilityMode, FinalizedBackend, KeyValuePair, MemBackend,
            PersistedIdentity, ReversibleLimits, SlotMap, SlotVisitor, StateError, StorageSlot,
            StorageWriteOp,
        };
        use std::sync::atomic::AtomicUsize;

        struct DelayedCodeBackend {
            inner: MemBackend,
            delay_enabled: Arc<AtomicBool>,
            code_delay: Duration,
            code_get_calls: Arc<AtomicUsize>,
            cancel_on_meta_read: Option<Arc<AtomicBool>>,
        }

        impl FinalizedBackend for DelayedCodeBackend {
            fn get(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
                if slot == StorageSlot::AccountMetadata
                    && self.delay_enabled.load(Ordering::SeqCst)
                    && let Some(ref cancel) = self.cancel_on_meta_read
                {
                    cancel.store(true, Ordering::SeqCst);
                }
                if slot == StorageSlot::Code && self.delay_enabled.load(Ordering::SeqCst) {
                    self.code_get_calls.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(self.code_delay);
                }
                self.inner.get(slot, key)
            }

            fn lower_bound(
                &self,
                slot: StorageSlot,
                target: &[u8],
            ) -> Result<Option<KeyValuePair>, StateError> {
                self.inner.lower_bound(slot, target)
            }

            fn upper_bound(
                &self,
                slot: StorageSlot,
                target: &[u8],
            ) -> Result<Option<KeyValuePair>, StateError> {
                self.inner.upper_bound(slot, target)
            }

            fn prev_before(
                &self,
                slot: StorageSlot,
                target: &[u8],
            ) -> Result<Option<KeyValuePair>, StateError> {
                self.inner.prev_before(slot, target)
            }

            fn prev_le(
                &self,
                slot: StorageSlot,
                target: &[u8],
            ) -> Result<Option<KeyValuePair>, StateError> {
                self.inner.prev_le(slot, target)
            }

            fn slot_len(&self, slot: StorageSlot) -> Result<u64, StateError> {
                self.inner.slot_len(slot)
            }

            fn for_each_in_slot(
                &self,
                slot: StorageSlot,
                f: SlotVisitor<'_>,
            ) -> Result<(), StateError> {
                self.inner.for_each_in_slot(slot, f)
            }

            fn apply_batch(
                &self,
                ops: &[StorageWriteOp],
                durability_override: Option<DurabilityMode>,
            ) -> Result<(), StateError> {
                self.inner.apply_batch(ops, durability_override)
            }

            fn clear_all(&self) -> Result<(), StateError> {
                self.inner.clear_all()
            }

            fn sync(&self) -> Result<(), StateError> {
                self.inner.sync()
            }

            fn disk_bytes(&self) -> u64 {
                self.inner.disk_bytes()
            }

            fn read_persisted_identity(&self) -> Result<Option<PersistedIdentity>, StateError> {
                self.inner.read_persisted_identity()
            }

            fn write_persisted_identity(
                &self,
                identity: &PersistedIdentity,
            ) -> Result<(), StateError> {
                self.inner.write_persisted_identity(identity)
            }

            fn is_empty_finalized(&self) -> Result<bool, StateError> {
                self.inner.is_empty_finalized()
            }

            fn has_non_empty_reserved_wire_slots(&self) -> Result<bool, StateError> {
                self.inner.has_non_empty_reserved_wire_slots()
            }

            fn read_persisted_slot_map(&self) -> Result<Option<SlotMap>, StateError> {
                self.inner.read_persisted_slot_map()
            }

            fn write_persisted_identity_and_slot_map(
                &self,
                identity: &PersistedIdentity,
                slot_map: &SlotMap,
            ) -> Result<(), StateError> {
                self.inner
                    .write_persisted_identity_and_slot_map(identity, slot_map)
            }
        }

        let fail_act = well_known_name("fail").as_u64() as i64;
        let contract_wasm = wat::parse_str(format!(
            r#"(module
                (import "env" "eosio_assert" (func $eosio_assert (param i32 i32)))
                (memory (export "memory") 1)
                (data (i32.const 0) "boom\00")
                (func (export "apply") (param i64 i64 i64)
                    (if (i64.eq (local.get 2) (i64.const {fail_act}))
                        (then
                            (call $eosio_assert (i32.const 0) (i32.const 0))))))"#
        ))
        .expect("parse contract wat");
        let contract_hash = antelope_crypto::sha256(&contract_wasm);

        let prod_a = well_known_name("proda");
        let alice = well_known_name("alice");
        let sk_a = PrivateKey::from_k1_bytes([0x61u8; 32]).unwrap();
        let sk_alice = PrivateKey::from_k1_bytes([0x62u8; 32]).unwrap();
        let fin_sk = BlsSecretKey::from_seed(&[0x63u8; 32]).unwrap();
        let fin_pol = FinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![FinalizerAuthority {
                description: "fin-0".to_owned(),
                weight: 1,
                public_key: fin_sk.public_key(),
            }],
        };
        let schedule = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![ProducerAuthority {
                producer_name: prod_a,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: sk_a.public_key(),
                        weight: 1,
                    }],
                }),
            }],
        };
        let mut prev_id = [0u8; 32];
        prev_id[0..4].copy_from_slice(&99u32.to_be_bytes());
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
        let gen_header = BlockHeader {
            timestamp: BlockSlot(100),
            producer: prod_a,
            confirmed: 0,
            previous: Checksum256(prev_id),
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
        let gen_hs =
            SavannaBlockHeaderState::from_savanna_genesis(gen_header, BTreeSet::new(), schedule)
                .unwrap();
        let gen_leaf = FinalityLeafNode {
            major_version: LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
            minor_version: LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
            block_num: 100,
            timestamp: BlockSlot(100),
            parent_timestamp: BlockSlot(0),
            finality_digest: gen_hs.strong_digest(),
            action_mroot: Checksum256::ZERO,
        };
        let mut val_tree = antelope_primitives::IncrementalMerkleTree::default();
        val_tree.append(gen_leaf.digest().unwrap());
        let gen_valid = SavannaValidState {
            validation_mroots: vec![val_tree.root()],
            validation_tree: val_tree,
        };
        let chain_id = Checksum256::from_bytes([0x99u8; 32]);
        let spec = antelope_primitives::ChainSpec {
            network: antelope_primitives::NetworkSpec {
                name: "issue-237-test".to_owned(),
                chain_id,
            },
            timing: antelope_primitives::TimingSpec::ANTELOPE_500MS,
            identity: antelope_primitives::IdentitySpec {
                system_account: EOSIO_ACCOUNT,
                system_account_prefix: "eosio.".to_owned(),
                default_key_prefix: "EOS".to_owned(),
            },
            extensions: antelope_primitives::ForkExtensions::default(),
        };
        let bs_bytes = encode_v8_block_state_for(&gen_hs, &gen_valid).unwrap();

        let build_ctrl = |code_delay: Duration, cancel_on_meta_read: Option<Arc<AtomicBool>>| {
            let delay_enabled = Arc::new(AtomicBool::new(false));
            let code_get_calls = Arc::new(AtomicUsize::new(0));
            let backend = DelayedCodeBackend {
                inner: MemBackend::new(),
                delay_enabled: Arc::clone(&delay_enabled),
                code_delay,
                code_get_calls: Arc::clone(&code_get_calls),
                cancel_on_meta_read,
            };
            let mut state = ChainState::with_backend(backend, ReversibleLimits::default());
            let mut blk = state.open_block_session().unwrap();
            let wdef = WasmConfig::SPRING_DEFAULT;
            let gp = GlobalPropertyRow {
                chain_id: *chain_id.as_bytes(),
                configuration: default_chain_config(),
                wasm_configuration: antelope_state::types::WasmConfig {
                    max_mutable_global_bytes: wdef.max_mutable_global_bytes,
                    max_table_elements: wdef.max_table_elements,
                    max_section_elements: wdef.max_section_elements,
                    max_linear_memory_init: wdef.max_linear_memory_init,
                    max_func_local_bytes: wdef.max_func_local_bytes,
                    max_nested_structures: wdef.max_nested_structures,
                    max_symbol_bytes: wdef.max_symbol_bytes,
                    max_module_bytes: wdef.max_module_bytes,
                    max_code_bytes: wdef.max_code_bytes,
                    max_pages: wdef.max_pages,
                    max_call_depth: wdef.max_call_depth,
                },
                ..GlobalPropertyRow::default()
            };
            blk.put_global_property(&gp).unwrap();
            blk.put_dynamic_global_property(&DynamicGlobalPropertyRow::default())
                .unwrap();
            blk.put_protocol_state(&ProtocolStateRow::default())
                .unwrap();
            let rl_cfg = ResourceLimitsConfigRow {
                cpu_limit_parameters: antelope_state::types::ElasticLimitParameters {
                    target: 20_000,
                    max: 200_000,
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: antelope_state::types::Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: antelope_state::types::Ratio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                net_limit_parameters: antelope_state::types::ElasticLimitParameters {
                    target: 104_857,
                    max: 1_048_576,
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: antelope_state::types::Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: antelope_state::types::Ratio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                account_cpu_usage_average_window: 172_800,
                account_net_usage_average_window: 172_800,
            };
            blk.put_resource_limits_config(&rl_cfg).unwrap();
            blk.put_resource_limits_state(&ResourceLimitsStateRow {
                virtual_cpu_limit: 200_000,
                virtual_net_limit: 1_048_576,
                ..ResourceLimitsStateRow::default()
            })
            .unwrap();
            blk.record_block_summary(100, *gen_hs.block_id().as_bytes())
                .unwrap();
            for (acct, key_opt, code_opt) in [
                (EOSIO_ACCOUNT, None, None),
                (well_known_name("eosio.prods"), None, None),
                (prod_a, Some(sk_a.public_key()), None),
                (
                    alice,
                    Some(sk_alice.public_key()),
                    Some((contract_wasm.as_slice(), contract_hash)),
                ),
            ] {
                blk.put_account(&AccountRow {
                    name: acct.as_u64(),
                    creation_date: 0,
                    abi: Vec::new(),
                })
                .unwrap();
                let (code_hash, code_seq) = match code_opt {
                    Some((bytes, hash)) => {
                        blk.put_code(&CodeRow {
                            code_hash: *hash.as_bytes(),
                            vm_type: 0,
                            vm_version: 0,
                            code: bytes.to_vec(),
                            code_ref_count: 1,
                            first_block_used: 100,
                        })
                        .unwrap();
                        (*hash.as_bytes(), 1u64)
                    }
                    None => ([0u8; 32], 0u64),
                };
                blk.put_account_metadata(&AccountMetadataRow {
                    name: acct.as_u64(),
                    recv_sequence: 0,
                    auth_sequence: 0,
                    code_sequence: code_seq,
                    abi_sequence: 0,
                    code_hash,
                    last_code_update: 0,
                    flags: if acct == EOSIO_ACCOUNT {
                        ACCOUNT_FLAG_PRIVILEGED
                    } else {
                        0
                    },
                    vm_type: 0,
                    vm_version: 0,
                })
                .unwrap();
                blk.put_resource_limits(&ResourceLimitsRow {
                    owner: acct.as_u64(),
                    net_weight: -1,
                    cpu_weight: -1,
                    ram_bytes: -1,
                })
                .unwrap();
                blk.put_resource_usage(&ResourceUsageRow {
                    owner: acct.as_u64(),
                    net_usage: UsageAccumulator::default(),
                    cpu_usage: UsageAccumulator::default(),
                    ram_usage: 0,
                })
                .unwrap();
                if let Some(pk) = key_opt {
                    let auth = StateAuth {
                        threshold: 1,
                        keys: vec![StateKeyWeight {
                            key: wire_pubkey_to_state(&pk),
                            weight: 1,
                        }],
                        accounts: Vec::new(),
                        waits: Vec::new(),
                    };
                    for perm in [well_known_name("owner"), well_known_name("active")] {
                        blk.put_permission(&PermissionRow {
                            parent: if perm == well_known_name("owner") {
                                0
                            } else {
                                well_known_name("owner").as_u64()
                            },
                            owner: acct.as_u64(),
                            name: perm.as_u64(),
                            last_updated: 0,
                            last_used: 0,
                            auth: auth.clone(),
                        })
                        .unwrap();
                    }
                }
            }
            blk.put_slot(
                StorageSlot::BlockState,
                antelope_state::SINGLETON_KEY.to_vec(),
                bs_bytes.clone(),
            )
            .unwrap();
            blk.commit_block(100, gen_hs.block_id()).unwrap();
            state.commit_irreversible(100).unwrap();
            delay_enabled.store(true, Ordering::SeqCst);

            let mut ctrl = SavannaChainController::from_chain_state_with_tier_and_cache_dir(
                spec.clone(),
                state,
                ExecutionTier::Wasmi,
                None,
            )
            .unwrap();
            ctrl.set_max_transaction_time_us(50_000);
            ctrl.set_subjective_billing_config(SubjectiveBillingConfig {
                disable_subjective_billing: false,
                disable_subjective_api_billing: false,
                disable_subjective_p2p_billing: false,
                subjective_account_max_failures_window_size: 10,
                ..SubjectiveBillingConfig::default()
            })
            .unwrap();
            (ctrl, code_get_calls)
        };

        let ref_prefix =
            u32::from_le_bytes(gen_hs.block_id().as_bytes()[8..12].try_into().unwrap());
        let exp_sec =
            (spec.timing.slot_to_timestamp_us(BlockSlot(101)).unwrap() / 1_000_000 + 60) as u32;
        let sign_action = |act_name: &str| {
            let trx = Transaction {
                header: TransactionHeader {
                    expiration: exp_sec,
                    ref_block_num: 100,
                    ref_block_prefix: ref_prefix,
                    max_net_usage_words: VarUint32(0),
                    max_cpu_usage_ms: 0,
                    delay_sec: VarUint32(0),
                },
                context_free_actions: Vec::new(),
                actions: vec![Action {
                    account: alice,
                    name: well_known_name(act_name),
                    authorization: vec![PermissionLevel {
                        actor: alice,
                        permission: well_known_name("active"),
                    }],
                    data: Vec::new(),
                }],
                transaction_extensions: Vec::new(),
            };
            let digest = trx.sig_digest(&chain_id, &[]).unwrap();
            let sig = sk_alice.sign_digest(&digest).unwrap();
            PackedTransaction::from_signed_transaction(
                &SignedTransaction {
                    transaction: trx,
                    signatures: vec![sig],
                    context_free_data: Vec::new(),
                },
                CompressionType::None,
            )
            .unwrap()
        };

        let ok_packed = sign_action("ok");
        let fail_packed = sign_action("fail");

        // 1. Already-expired deadline MUST fail BEFORE `state.get_code(...)` is called.
        //    Arm `cancel` on the `AccountMetadata` lookup immediately preceding the cold cache
        //    miss so execution reaches `execute_action_tree` with `tx_deadline.is_expired() == true`.
        {
            let cancel = Arc::new(AtomicBool::new(false));
            let (mut ctrl, code_get_calls) =
                build_ctrl(Duration::from_millis(120), Some(Arc::clone(&cancel)));
            let err = ctrl
                .push_transaction_speculative_with_options(
                    &ok_packed,
                    None,
                    &SpeculativeTrxOptions {
                        cancel: Some(cancel),
                        ..SpeculativeTrxOptions::default()
                    },
                )
                .expect_err("already-expired deadline must fail before reading code");
            assert!(
                err.to_string()
                    .contains("deadline exceeded before compiling"),
                "unexpected error: {err}"
            );
            assert_eq!(
                code_get_calls.load(Ordering::SeqCst),
                0,
                "expired transaction must not invoke state.get_code"
            );
        }

        // 2. Cold `state.get_code` delay (120 ms > 50 ms budget) sits inside the pause window:
        //    succeeds without tripping the 50 ms budget, and both receipt CPU and subjective
        //    success billing exclude the 120 ms cold read/compile pause.
        {
            let (mut ctrl, code_get_calls) = build_ctrl(Duration::from_millis(120), None);
            let trace = ctrl
                .push_transaction_speculative(&ok_packed, false)
                .expect("cold get_code delay must be paused and not trip 50ms budget");
            assert_eq!(code_get_calls.load(Ordering::SeqCst), 1);
            let billed_us = trace.receipt.expect("receipt").cpu_usage_us;
            assert!(
                billed_us < 50_000,
                "cold get_code delay must be excluded from billed CPU, got {billed_us}us"
            );
            let acct = ctrl
                .subjective_billing_snapshot(Some(alice))
                .account
                .expect("subjective account status");
            assert_eq!(
                acct.pending_cpu_us,
                u64::from(billed_us),
                "subjective success billing must match pause-excluded receipt CPU"
            );
        }

        // 3. Subjective failure billing on `SpeculativeTrxEnv::run` excludes cold `get_code` /
        //    compile pause consistently with subjective success billing.
        {
            let (mut ctrl, code_get_calls) = build_ctrl(Duration::from_millis(120), None);
            let err = ctrl
                .push_transaction_speculative(&fail_packed, false)
                .expect_err("fail action must abort");
            assert!(err.to_string().contains("boom"), "unexpected error: {err}");
            assert_eq!(code_get_calls.load(Ordering::SeqCst), 1);
            let acct = ctrl
                .subjective_billing_snapshot(Some(alice))
                .account
                .expect("subjective account status after failure");
            assert_eq!(acct.failures_in_window, 1);
            assert!(
                acct.decayed_failure_cpu_us < 50_000,
                "subjective failure billing must exclude 120ms cold get_code/compile pause, got {}us",
                acct.decayed_failure_cpu_us
            );
        }

        // 4. Subjective failure billing on `produce_block` (`execute_packed_input_transaction_producing`)
        //    likewise excludes the 120 ms cold `get_code`/compile pause.
        {
            let (mut ctrl, code_get_calls) = build_ctrl(Duration::from_millis(120), None);
            let mut signer = antelope_crypto::LocalKeyStore::new();
            signer.insert_block_key(sk_a);
            let produced = ctrl
                .produce_block(
                    ProduceBlockRequest {
                        slot: BlockSlot(101),
                        expected_producer: Some(prod_a),
                        qc: None,
                        qc_proof: None,
                        candidate_transactions: vec![fail_packed],
                        additional_protocol_feature_activations: Vec::new(),
                        max_block_cpu_budget_us: None,
                        max_transaction_time_us: Some(50_000),
                        production_deadline: None,
                    },
                    &signer,
                    None,
                )
                .expect("produce_block");
            assert_eq!(code_get_calls.load(Ordering::SeqCst), 1);
            assert_eq!(produced.rejected_transactions.len(), 1);
            assert!(produced.rejected_transactions[0].permanent);
            assert!(
                produced.rejected_transactions[0].reason.contains("boom"),
                "unexpected reject reason: {}",
                produced.rejected_transactions[0].reason
            );
            let acct = ctrl
                .subjective_billing_snapshot(Some(alice))
                .account
                .expect("subjective account status after producing failure");
            assert_eq!(acct.failures_in_window, 1);
            assert!(
                acct.decayed_failure_cpu_us < 50_000,
                "producing subjective failure billing must exclude 120ms cold get_code/compile pause, got {}us",
                acct.decayed_failure_cpu_us
            );
        }
    }

    #[test]
    fn issue_237_apply_host_backend_pause_billing_updates_tx_deadline_and_check_deadline() {
        use antelope_state::{ChainState, ReversibleLimits};
        use antelope_wasm_engine::{HostContext, TrapKind};

        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let features = FeatureSet::default();
        let act = Action {
            account: well_known_name("alice"),
            name: well_known_name("noop"),
            authorization: Vec::new(),
            data: Vec::new(),
        };
        let trx = Transaction {
            header: TransactionHeader {
                expiration: 0,
                ref_block_num: 0,
                ref_block_prefix: 0,
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: Vec::new(),
            actions: vec![act.clone()],
            transaction_extensions: Vec::new(),
        };
        let tx_start = Instant::now();
        let mut tx_deadline = TxDeadline::from_budget(tx_start, 20_000, None);
        let backend = ApplyHostBackend::new(
            &mut state,
            ApplyActionParams {
                features: &features,
                timing: antelope_primitives::TimingSpec::ANTELOPE_500MS,
                active_producers: &[],
                last_proposed_producers: &[],
                next_proposer_version: 1,
                receiver: well_known_name("alice"),
                act: &act,
                sender: Name::EMPTY,
                context_free: false,
                privileged: false,
                read_only: false,
                block_num: 1,
                pending_block_time_us: 0,
                publication_time_us: 0,
                trx: &trx,
                context_free_data: &[],
                max_action_return_value_size: 256,
                max_inline_action_size: 4096,
                max_authority_depth: 6,
                max_transaction_delay_sec: 0,
                contracts_console: false,
                is_speculative_block: true,
                already_notified: BTreeSet::new(),
            },
        )
        .with_tx_deadline(&mut tx_deadline);
        let mut runtime = HostRuntime::new(backend);

        std::thread::sleep(Duration::from_millis(35));
        assert_eq!(runtime.check_deadline(), Err(TrapKind::DeadlineExceeded));

        let remaining = runtime
            .pause_billing_for(Duration::from_millis(80))
            .expect("ApplyHostBackend with TxDeadline must return refreshed deadline_us");
        assert!(
            remaining > 0,
            "pausing past the elapsed window must restore positive remaining deadline_us"
        );
        assert_eq!(
            runtime.check_deadline(),
            Ok(()),
            "check_deadline must immediately observe the extended TxDeadline"
        );
        drop(runtime);
        let billed_us = tx_deadline.billed_elapsed_us(tx_start);
        assert!(
            billed_us < 20_000,
            "paused duration must be excluded from tx_deadline.billed_elapsed_us, got {billed_us}us"
        );
    }

    /// Issue #241 unit coverage: verifies every `DeadlineLimit` variant, `pause_for` clamping by
    /// `hard_cap` (Spring `resume_billing_timer:561-564`), `PrepareMissError::Busy`/`WaitLimit`
    /// staying `DeadlineExceeded` (`3080006`), and unchanged `TransientBudget` vs `Permanent`
    /// retry classification.
    #[test]
    fn issue_241_deadline_limit_classification_and_pause_hard_cap_switch() {
        let tx_start = Instant::now()
            .checked_sub(Duration::from_millis(50))
            .expect("clock elapsed");
        let trx_id = Checksum256([0x41u8; 32]);
        let alice = well_known_name("alice");
        let act = Action {
            account: alice,
            name: well_known_name("spin"),
            authorization: vec![],
            data: vec![],
        };

        // 1. Speculative signed: every armed limit maps to its typed ChainError + Spring template.
        let spec_mode = TxCpuBillingMode::SpeculativeSigned {
            tx_start,
            max_time_us: 30_000,
            greylist_cpu_cap_us: None,
            subjective_cpu_cap_us: None,
        };
        let cases = [
            (
                DeadlineLimit::TxCpuUsageExceeded {
                    reason: TxCpuLimitReason::OnChainMaxTransactionCpuUsage,
                    limit_us: 30_000,
                    subjective_cpu_us: None,
                },
                "reached on chain max_transaction_cpu_usage 30000us",
            ),
            (
                DeadlineLimit::TxCpuUsageExceeded {
                    reason: TxCpuLimitReason::UserSpecifiedMaxCpuUsageMs,
                    limit_us: 10_000,
                    subjective_cpu_us: None,
                },
                "reached trx specified max_cpu_usage_ms 10000us",
            ),
            (
                DeadlineLimit::TxCpuUsageExceeded {
                    reason: TxCpuLimitReason::NodeConfiguredMaxTransactionTime,
                    limit_us: 15_000,
                    subjective_cpu_us: None,
                },
                "reached node configured max-transaction-time 15000us",
            ),
            (
                DeadlineLimit::TxCpuUsageExceeded {
                    reason: TxCpuLimitReason::AccountCpuLimit,
                    limit_us: 8_000,
                    subjective_cpu_us: Some(2_500),
                },
                "with a subjective cpu of (2500 us) reached account cpu limit 8000us",
            ),
        ];
        for (limit, expected_substr) in cases {
            let dl = TxDeadline::from_budget_with_cancel_and_limit(
                tx_start,
                20_000,
                None,
                None,
                Some(limit),
            )
            .with_trx_id(trx_id);
            match classify_deadline_err(&spec_mode, &dl, 101, "WASM trap: DeadlineExceeded".into())
            {
                TxExecError::Permanent(ChainError::TxCpuUsageExceeded { reason, .. }) => {
                    assert!(
                        reason.contains(&trx_id.to_string()),
                        "missing trx_id: {reason}"
                    );
                    assert!(
                        reason.contains(expected_substr),
                        "expected {expected_substr:?} in {reason:?}"
                    );
                }
                other => panic!(
                    "expected Permanent(TxCpuUsageExceeded), got {}",
                    other.into_chain_error()
                ),
            }
        }

        // 2. Leeway deadline -> Permanent(LeewayDeadlineExceeded) (3081001).
        let dl_leeway = TxDeadline::from_budget_with_cancel_and_limit(
            tx_start,
            12_000,
            None,
            None,
            Some(DeadlineLimit::LeewayDeadlineExceeded { limit_us: 12_000 }),
        )
        .with_trx_id(trx_id);
        match classify_deadline_err(&spec_mode, &dl_leeway, 101, "DeadlineExceeded".into()) {
            TxExecError::Permanent(ChainError::LeewayDeadlineExceeded { reason, .. }) => {
                assert!(
                    reason.contains("the transaction was unable to complete by deadline")
                        && reason.contains("12000us"),
                    "{reason}"
                );
            }
            other => panic!(
                "expected Permanent(LeewayDeadlineExceeded), got {}",
                other.into_chain_error()
            ),
        }

        // 3. Greylist limit -> Permanent(GreylistCpuUsageExceeded) (3080008).
        let dl_gl = TxDeadline::from_budget_with_cancel_and_limit(
            tx_start,
            9_000,
            None,
            None,
            Some(DeadlineLimit::GreylistCpuUsageExceeded { limit_us: 9_000 }),
        )
        .with_trx_id(trx_id);
        match classify_deadline_err(&spec_mode, &dl_gl, 101, "DeadlineExceeded".into()) {
            TxExecError::Permanent(ChainError::GreylistCpuUsageExceeded { reason, .. }) => {
                assert!(
                    reason.starts_with("greylisted transaction ")
                        && reason.contains("reached account cpu limit 9000us"),
                    "{reason}"
                );
            }
            other => panic!(
                "expected Permanent(GreylistCpuUsageExceeded), got {}",
                other.into_chain_error()
            ),
        }

        // 4. `pause_for` clamped by `hard_cap` switches armed limit from `TxCpuUsageExceeded`
        //    to `DeadlineException` (3080006), matching Spring `resume_billing_timer:561-564`.
        let now = Instant::now();
        let cutoff = now + Duration::from_micros(12_000);
        let mut dl_pause = TxDeadline::from_budget_with_cancel_and_limit(
            now,
            10_000,
            Some(cutoff),
            None,
            Some(DeadlineLimit::TxCpuUsageExceeded {
                reason: TxCpuLimitReason::NodeConfiguredMaxTransactionTime,
                limit_us: 10_000,
                subjective_cpu_us: None,
            }),
        );
        assert!(matches!(
            dl_pause.armed_limit,
            Some(DeadlineLimit::TxCpuUsageExceeded { .. })
        ));
        // Pause smaller than gap (2ms -> 12ms == cutoff): tie stays TxCpuUsageExceeded.
        dl_pause.pause_for(Duration::from_micros(2_000));
        assert!(matches!(
            dl_pause.armed_limit,
            Some(DeadlineLimit::TxCpuUsageExceeded { .. })
        ));
        // Additional pause pushes past `hard_cap` (`cap < extended`): switches to DeadlineException!
        dl_pause.pause_for(Duration::from_micros(1_000));
        assert!(matches!(
            dl_pause.armed_limit,
            Some(DeadlineLimit::DeadlineException { .. })
        ));
        assert_eq!(dl_pause.deadline, Some(cutoff));

        // 5. Block production: remaining_block_cpu_us < own_budget_us -> TransientBudget(BlockCpuUsageExceeded).
        let prod_block = TxCpuBillingMode::Producing {
            tx_start,
            min_cpu_us: 100,
            tx_self_cap_us: 30_000,
            own_budget_us: 30_000,
            greylist_cpu_cap_us: None,
            subjective_cpu_cap_us: None,
            remaining_block_cpu_us: 5_000,
            production_deadline: None,
        };
        let dl_block = TxDeadline::from_budget_with_cancel_and_limit(
            tx_start,
            5_000,
            None,
            None,
            Some(DeadlineLimit::BlockCpuUsageExceeded { limit_us: 5_000 }),
        );
        match classify_deadline_err(&prod_block, &dl_block, 101, "DeadlineExceeded".into()) {
            TxExecError::TransientBudget(ChainError::BlockCpuUsageExceeded { reason, .. }) => {
                assert!(
                    reason.contains(
                        "not enough time left in block to complete executing transaction"
                    ) && reason.contains("5000us"),
                    "{reason}"
                );
            }
            other => panic!(
                "expected TransientBudget(BlockCpuUsageExceeded), got {}",
                other.into_chain_error()
            ),
        }

        // 6. PrepareMissError::Busy / WaitLimit in speculative mode stay DeadlineExceeded (3080006),
        //    even when `TxDeadline` was armed on a tx CPU limit!
        let dl_tx_cpu = TxDeadline::from_budget_with_cancel_and_limit(
            now,
            20_000,
            None,
            None,
            Some(DeadlineLimit::TxCpuUsageExceeded {
                reason: TxCpuLimitReason::NodeConfiguredMaxTransactionTime,
                limit_us: 20_000,
                subjective_cpu_us: None,
            }),
        );
        for stopped in [PrepareMissError::Busy, PrepareMissError::WaitLimit] {
            match stopped.into_tx_error(&spec_mode, &dl_tx_cpu, 101, alice, &act, "") {
                TxExecError::Permanent(ChainError::DeadlineExceeded { .. }) => {}
                other => panic!(
                    "PrepareMissError must stay DeadlineExceeded (3080006), got {}",
                    other.into_chain_error()
                ),
            }
        }
    }

    /// Issue #241 end-to-end controller test across every CPU/deadline limit type:
    /// - `3080004` (`TxCpuUsageExceeded`): on-chain `max_transaction_cpu_usage`, user
    ///   `trx.header.max_cpu_usage_ms` (signed + read-only), node `max_transaction_time_us` /
    ///   `read_only_max_transaction_time_us`, and subjective account CPU cap
    /// - `3081001` (`LeewayDeadlineExceeded`): account CPU limit (`leeway == 0` and `leeway > 0`)
    ///   and greylist-capped account CPU (speculative + production, `permanent == true`)
    /// - `3080005` (`BlockCpuUsageExceeded`): remaining block CPU budget in `produce_block`
    /// - `3080006` (`DeadlineExceeded`): node `hard_deadline`, cooperative `cancel`, `production_deadline`
    #[test]
    fn issue_241_end_to_end_cpu_limit_errors_across_all_limit_types() {
        use crate::filter_lists::ResourceGreylist;
        use crate::state_adapter::wire_pubkey_to_state;
        use antelope_crypto::{LocalKeyStore, PrivateKey};
        use antelope_finality::{BlsSecretKey, FinalizerAuthority};
        use antelope_primitives::{
            BlockSigningAuthority, BlockSigningAuthorityV0, CompressionType, FinalityExtension,
            KeyWeight, SignedTransaction,
        };
        use antelope_state::types::{
            AccountMetadataRow, AccountRow, Authority as StateAuth, CodeRow,
            DynamicGlobalPropertyRow, GlobalPropertyRow, KeyWeight as StateKeyWeight,
            PermissionRow, ProtocolStateRow, ResourceLimitsConfigRow, ResourceLimitsRow,
            ResourceLimitsStateRow, ResourceUsageRow, UsageAccumulator,
        };
        use antelope_state::{ChainState, ReversibleLimits};

        let loop_wasm = wat::parse_str(
            r#"(module
                (import "env" "current_time" (func $ct (result i64)))
                (memory (export "memory") 1)
                (func (export "apply") (param i64 i64 i64)
                    (loop $l
                        (drop (call $ct))
                        (br $l))))"#,
        )
        .expect("valid loop wat");
        let loop_hash = antelope_crypto::sha256(&loop_wasm);

        let prod_a = well_known_name("proda");
        let alice = well_known_name("alice");
        let looper = well_known_name("looper");

        let sk_a = PrivateKey::from_k1_bytes([0x41u8; 32]).unwrap();
        let sk_alice = PrivateKey::from_k1_bytes([0x42u8; 32]).unwrap();
        let bls_a = BlsSecretKey::from_seed(b"issue-241-bls-seed-00000000000001").unwrap();

        let fin_pol = FinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![FinalizerAuthority {
                description: "proda".into(),
                weight: 1,
                public_key: bls_a.public_key(),
            }],
        };
        let schedule = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![ProducerAuthority {
                producer_name: prod_a,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: sk_a.public_key(),
                        weight: 1,
                    }],
                }),
            }],
        };
        let mut prev_id = [0u8; 32];
        prev_id[0..4].copy_from_slice(&99u32.to_be_bytes());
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
        let gen_header = BlockHeader {
            timestamp: BlockSlot(100),
            producer: prod_a,
            confirmed: 0,
            previous: Checksum256(prev_id),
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
        let gen_hs =
            SavannaBlockHeaderState::from_savanna_genesis(gen_header, BTreeSet::new(), schedule)
                .unwrap();
        let gen_leaf = FinalityLeafNode {
            major_version: LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
            minor_version: LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
            block_num: 100,
            timestamp: BlockSlot(100),
            parent_timestamp: BlockSlot(0),
            finality_digest: gen_hs.strong_digest(),
            action_mroot: Checksum256::ZERO,
        };
        let mut val_tree = antelope_primitives::IncrementalMerkleTree::default();
        val_tree.append(gen_leaf.digest().unwrap());
        let gen_valid = SavannaValidState {
            validation_mroots: vec![val_tree.root()],
            validation_tree: val_tree,
        };
        let chain_id = Checksum256([0x41u8; 32]);
        let spec = ChainSpec {
            network: antelope_primitives::NetworkSpec {
                name: "issue-241-unit".to_owned(),
                chain_id,
            },
            timing: antelope_primitives::TimingSpec::ANTELOPE_500MS,
            identity: antelope_primitives::IdentitySpec {
                system_account: EOSIO_ACCOUNT,
                system_account_prefix: "eosio.".to_owned(),
                default_key_prefix: "EOS".to_owned(),
            },
            extensions: antelope_primitives::ForkExtensions::default(),
        };
        let bs_bytes = encode_v8_block_state_for(&gen_hs, &gen_valid).unwrap();

        let build_ctrl = |max_tx_cpu_us: u32, alice_cpu_weight: i64, virtual_cpu_limit: u64| {
            let mut state = ChainState::new_in_memory(ReversibleLimits::default());
            let mut blk = state.open_block_session().unwrap();
            let wdef = WasmConfig::SPRING_DEFAULT;
            let mut cfg = default_chain_config();
            cfg.max_transaction_cpu_usage = max_tx_cpu_us;
            let gp = GlobalPropertyRow {
                chain_id: *chain_id.as_bytes(),
                configuration: cfg,
                wasm_configuration: antelope_state::types::WasmConfig {
                    max_mutable_global_bytes: wdef.max_mutable_global_bytes,
                    max_table_elements: wdef.max_table_elements,
                    max_section_elements: wdef.max_section_elements,
                    max_linear_memory_init: wdef.max_linear_memory_init,
                    max_func_local_bytes: wdef.max_func_local_bytes,
                    max_nested_structures: wdef.max_nested_structures,
                    max_symbol_bytes: wdef.max_symbol_bytes,
                    max_module_bytes: wdef.max_module_bytes,
                    max_code_bytes: wdef.max_code_bytes,
                    max_pages: wdef.max_pages,
                    max_call_depth: wdef.max_call_depth,
                },
                ..GlobalPropertyRow::default()
            };
            blk.put_global_property(&gp).unwrap();
            blk.put_dynamic_global_property(&DynamicGlobalPropertyRow::default())
                .unwrap();
            blk.put_protocol_state(&ProtocolStateRow::default())
                .unwrap();
            let rl_cfg = ResourceLimitsConfigRow {
                cpu_limit_parameters: antelope_state::types::ElasticLimitParameters {
                    target: 20_000,
                    max: 50_000,
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: antelope_state::types::Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: antelope_state::types::Ratio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                net_limit_parameters: antelope_state::types::ElasticLimitParameters {
                    target: 104_857,
                    max: 1_048_576,
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: antelope_state::types::Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: antelope_state::types::Ratio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                // Window = 1 slot so `account_cpu_limit = virtual_cpu_limit * weight / total_weight`
                // directly, and greylist (`limit = 1`) caps `eff_virtual` at `cpu_limit_parameters.max` (50_000).
                account_cpu_usage_average_window: 1,
                account_net_usage_average_window: 1,
            };
            blk.put_resource_limits_config(&rl_cfg).unwrap();
            let total_cpu_weight: u64 = if alice_cpu_weight > 0 {
                // `total_cpu_weight = 10 * alice_cpu_weight` -> alice gets 10% of `virtual_cpu_limit`.
                u64::try_from(alice_cpu_weight).unwrap().saturating_mul(10)
            } else {
                1000
            };
            blk.put_resource_limits_state(&ResourceLimitsStateRow {
                virtual_cpu_limit,
                virtual_net_limit: 1_048_576,
                total_cpu_weight,
                total_net_weight: 1000,
                ..ResourceLimitsStateRow::default()
            })
            .unwrap();
            blk.record_block_summary(100, *gen_hs.block_id().as_bytes())
                .unwrap();

            for (acct, key_opt, code_opt, cpu_w) in [
                (EOSIO_ACCOUNT, None, None, -1i64),
                (well_known_name("eosio.prods"), None, None, -1i64),
                (prod_a, Some(sk_a.public_key()), None, -1i64),
                (alice, Some(sk_alice.public_key()), None, alice_cpu_weight),
                (looper, None, Some((loop_wasm.as_slice(), loop_hash)), -1i64),
            ] {
                blk.put_account(&AccountRow {
                    name: acct.as_u64(),
                    creation_date: 0,
                    abi: Vec::new(),
                })
                .unwrap();
                let (code_hash, code_seq) = match code_opt {
                    Some((bytes, hash)) => {
                        blk.put_code(&CodeRow {
                            code_hash: *hash.as_bytes(),
                            vm_type: 0,
                            vm_version: 0,
                            code: bytes.to_vec(),
                            code_ref_count: 1,
                            first_block_used: 100,
                        })
                        .unwrap();
                        (*hash.as_bytes(), 1u64)
                    }
                    None => ([0u8; 32], 0u64),
                };
                blk.put_account_metadata(&AccountMetadataRow {
                    name: acct.as_u64(),
                    recv_sequence: 0,
                    auth_sequence: 0,
                    code_sequence: code_seq,
                    abi_sequence: 0,
                    code_hash,
                    last_code_update: 0,
                    flags: if acct == EOSIO_ACCOUNT {
                        ACCOUNT_FLAG_PRIVILEGED
                    } else {
                        0
                    },
                    vm_type: 0,
                    vm_version: 0,
                })
                .unwrap();
                blk.put_resource_limits(&ResourceLimitsRow {
                    owner: acct.as_u64(),
                    net_weight: -1,
                    cpu_weight: cpu_w,
                    ram_bytes: -1,
                })
                .unwrap();
                blk.put_resource_usage(&ResourceUsageRow {
                    owner: acct.as_u64(),
                    net_usage: UsageAccumulator::default(),
                    cpu_usage: UsageAccumulator::default(),
                    ram_usage: 0,
                })
                .unwrap();
                if let Some(pk) = key_opt {
                    let auth = StateAuth {
                        threshold: 1,
                        keys: vec![StateKeyWeight {
                            key: wire_pubkey_to_state(&pk),
                            weight: 1,
                        }],
                        accounts: Vec::new(),
                        waits: Vec::new(),
                    };
                    for perm in [well_known_name("owner"), well_known_name("active")] {
                        blk.put_permission(&PermissionRow {
                            parent: if perm == well_known_name("owner") {
                                0
                            } else {
                                well_known_name("owner").as_u64()
                            },
                            owner: acct.as_u64(),
                            name: perm.as_u64(),
                            last_updated: 0,
                            last_used: 0,
                            auth: auth.clone(),
                        })
                        .unwrap();
                    }
                }
            }
            blk.put_slot(
                antelope_state::StorageSlot::BlockState,
                antelope_state::SINGLETON_KEY.to_vec(),
                bs_bytes.clone(),
            )
            .unwrap();
            blk.commit_block(100, gen_hs.block_id()).unwrap();
            state.commit_irreversible(100).unwrap();

            SavannaChainController::from_chain_state_with_tier_and_cache_dir(
                spec.clone(),
                state,
                ExecutionTier::Wasmi,
                None,
            )
            .unwrap()
        };

        let ref_prefix =
            u32::from_le_bytes(gen_hs.block_id().as_bytes()[8..12].try_into().unwrap());
        let exp_sec =
            (spec.timing.slot_to_timestamp_us(BlockSlot(101)).unwrap() / 1_000_000 + 60) as u32;
        let make_spin = |max_cpu_usage_ms: u8, read_only: bool, nonce: u32| {
            let trx = Transaction {
                header: TransactionHeader {
                    expiration: exp_sec + nonce,
                    ref_block_num: 100,
                    ref_block_prefix: ref_prefix,
                    max_net_usage_words: VarUint32(0),
                    max_cpu_usage_ms,
                    delay_sec: VarUint32(0),
                },
                context_free_actions: Vec::new(),
                actions: vec![Action {
                    account: looper,
                    name: well_known_name("spin"),
                    authorization: if read_only {
                        Vec::new()
                    } else {
                        vec![PermissionLevel {
                            actor: alice,
                            permission: well_known_name("active"),
                        }]
                    },
                    data: Vec::new(),
                }],
                transaction_extensions: Vec::new(),
            };
            let sigs = if read_only {
                Vec::new()
            } else {
                let digest = trx.sig_digest(&chain_id, &[]).unwrap();
                vec![sk_alice.sign_digest(&digest).unwrap()]
            };
            PackedTransaction::from_signed_transaction(
                &SignedTransaction {
                    transaction: trx,
                    signatures: sigs,
                    context_free_data: Vec::new(),
                },
                CompressionType::None,
            )
            .unwrap()
        };

        // 1. On-chain `cfg.max_transaction_cpu_usage` (15ms < node 50ms) -> 3080004.
        {
            let mut ctrl = build_ctrl(15_000, -1, 200_000);
            ctrl.set_max_transaction_time_us(50_000);
            let err = ctrl
                .push_transaction_speculative(&make_spin(0, false, 1), false)
                .expect_err("must hit on-chain max_transaction_cpu_usage");
            assert!(
                matches!(err, ChainError::TxCpuUsageExceeded { ref reason, .. }
                    if reason.contains("reached on chain max_transaction_cpu_usage 15000us")),
                "unexpected error: {err}"
            );
        }

        // 2. User-specified `trx.header.max_cpu_usage_ms` (10ms) — both signed and read-only -> 3080004.
        {
            let mut ctrl = build_ctrl(50_000, -1, 200_000);
            ctrl.set_max_transaction_time_us(50_000);
            ctrl.set_read_only_max_transaction_time_us(50_000);
            let err_signed = ctrl
                .push_transaction_speculative(&make_spin(10, false, 2), false)
                .expect_err("signed tx must hit user max_cpu_usage_ms");
            assert!(
                matches!(err_signed, ChainError::TxCpuUsageExceeded { ref reason, .. }
                    if reason.contains("reached trx specified max_cpu_usage_ms 10000us")),
                "unexpected signed error: {err_signed}"
            );
            let err_ro = ctrl
                .push_transaction_speculative(&make_spin(10, true, 3), true)
                .expect_err("read-only tx must hit user max_cpu_usage_ms");
            assert!(
                matches!(err_ro, ChainError::TxCpuUsageExceeded { ref reason, .. }
                    if reason.contains("reached trx specified max_cpu_usage_ms 10000us")),
                "unexpected read-only error: {err_ro}"
            );
        }

        // 3. Node-configured `max_transaction_time_us` (12ms) & `read_only_max_transaction_time_us` (12ms) -> 3080004.
        {
            let mut ctrl = build_ctrl(50_000, -1, 200_000);
            ctrl.set_max_transaction_time_us(12_000);
            ctrl.set_read_only_max_transaction_time_us(12_000);
            let err_signed = ctrl
                .push_transaction_speculative(&make_spin(0, false, 4), false)
                .expect_err("signed tx must hit node max_transaction_time");
            assert!(
                matches!(err_signed, ChainError::TxCpuUsageExceeded { ref reason, .. }
                    if reason.contains("reached node configured max-transaction-time 12000us")),
                "unexpected error: {err_signed}"
            );
            let err_ro = ctrl
                .push_transaction_speculative(&make_spin(0, true, 5), true)
                .expect_err("read-only tx must hit node read_only_max_transaction_time");
            assert!(
                matches!(err_ro, ChainError::TxCpuUsageExceeded { ref reason, .. }
                    if reason.contains("reached node configured max-transaction-time 12000us")),
                "unexpected error: {err_ro}"
            );
        }

        // 4. Account CPU limit (`leeway == 0`) -> 3081001 (`LeewayDeadlineExceeded`), matching
        //    Spring `transaction_context.cpp:205-208` (no `leeway > 0` guard).
        //    alice has 10% of virtual_cpu_limit (150_000) => 15_000us account CPU limit.
        {
            let mut ctrl = build_ctrl(50_000, 100, 150_000);
            ctrl.set_max_transaction_time_us(50_000);
            ctrl.set_subjective_billing_config(SubjectiveBillingConfig {
                subjective_cpu_leeway_us: 0,
                ..SubjectiveBillingConfig::default()
            })
            .unwrap();
            let err = ctrl
                .push_transaction_speculative(&make_spin(0, false, 6), false)
                .expect_err("must hit account cpu limit");
            assert!(
                matches!(err, ChainError::LeewayDeadlineExceeded { ref reason, .. }
                    if reason.contains("the transaction was unable to complete by deadline")
                        && reason.contains("15000us")),
                "unexpected error: {err}"
            );
        }

        // 5. Leeway deadline (`leeway > 0`): account CPU 10_000us + leeway 5_000us = 15_000us < 50_000us -> 3081001.
        {
            let mut ctrl = build_ctrl(50_000, 100, 100_000);
            ctrl.set_max_transaction_time_us(50_000);
            ctrl.set_subjective_billing_config(SubjectiveBillingConfig {
                subjective_cpu_leeway_us: 5_000,
                ..SubjectiveBillingConfig::default()
            })
            .unwrap();
            let err = ctrl
                .push_transaction_speculative(&make_spin(0, false, 7), false)
                .expect_err("must hit leeway deadline");
            assert!(
                matches!(err, ChainError::LeewayDeadlineExceeded { ref reason, .. }
                    if reason.contains("the transaction was unable to complete by deadline")
                        && reason.contains("15000us")),
                "unexpected error: {err}"
            );
        }

        // 6. Subjective account CPU cap -> 3080004 (`with a subjective cpu of (... us) reached account cpu limit`).
        //    alice has 10% of 350_000 = 35_000us; first failure (5ms user cap) bills >= 5_000us on
        //    API lane with leeway 0, leaving plenty of CI headroom above min_cpu while < 35_000us < 50_000us.
        {
            let mut ctrl = build_ctrl(50_000, 100, 350_000);
            ctrl.set_max_transaction_time_us(50_000);
            ctrl.set_subjective_billing_config(SubjectiveBillingConfig {
                disable_subjective_billing: false,
                disable_subjective_api_billing: false,
                subjective_cpu_leeway_us: 0,
                subjective_account_max_failures: 10,
                ..SubjectiveBillingConfig::default()
            })
            .unwrap();
            // First spin limited to 5ms by user max_cpu_usage_ms records >=5ms subjective failure bill.
            let _ = ctrl.push_transaction_speculative(&make_spin(5, false, 8), false);
            let err = ctrl
                .push_transaction_speculative(&make_spin(0, false, 9), false)
                .expect_err("second tx must hit subjective account cpu cap");
            assert!(
                matches!(err, ChainError::TxCpuUsageExceeded { ref reason, .. }
                    if reason.contains("with a subjective cpu of (")
                        && reason.contains("reached account cpu limit ")),
                "unexpected subjective error: {err}"
            );
        }

        // 7. Greylist-capped account CPU (`3081001`, both speculative and block production,
        //    `permanent == true`), matching Spring `transaction_context.cpp:189-191, 205-208`.
        //    alice has 10% of 100_000 = 10_000us; greylist caps `eff_virtual` at 50_000 -> 5_000us.
        {
            let mut ctrl = build_ctrl(50_000, 100, 100_000);
            ctrl.set_max_transaction_time_us(50_000);
            ctrl.set_subjective_billing_config(SubjectiveBillingConfig {
                subjective_cpu_leeway_us: 0,
                ..SubjectiveBillingConfig::default()
            })
            .unwrap();
            let mut gl = ResourceGreylist::default();
            gl.accounts.insert(alice);
            ctrl.set_resource_greylist(gl).unwrap();

            let err = ctrl
                .push_transaction_speculative(&make_spin(0, false, 10), false)
                .expect_err("greylisted account CPU stop must hit LeewayDeadlineExceeded");
            assert!(
                matches!(err, ChainError::LeewayDeadlineExceeded { ref reason, .. }
                    if reason.contains("the transaction was unable to complete by deadline")
                        && reason.contains("5000us")),
                "unexpected greylist error: {err}"
            );

            let mut signer = LocalKeyStore::new();
            signer.insert_block_key(sk_a.clone());
            let produced = ctrl
                .produce_block(
                    ProduceBlockRequest {
                        slot: BlockSlot(101),
                        expected_producer: Some(prod_a),
                        qc: None,
                        qc_proof: None,
                        candidate_transactions: vec![make_spin(0, false, 11)],
                        additional_protocol_feature_activations: Vec::new(),
                        max_block_cpu_budget_us: Some(100_000),
                        max_transaction_time_us: Some(50_000),
                        production_deadline: None,
                    },
                    &signer,
                    None,
                )
                .expect("produce_block");
            assert_eq!(produced.rejected_transactions.len(), 1);
            assert!(produced.rejected_transactions[0].permanent);
            assert!(
                produced.rejected_transactions[0]
                    .reason
                    .contains("leeway_deadline_exception")
                    && produced.rejected_transactions[0]
                        .reason
                        .contains("the transaction was unable to complete by deadline")
                    && produced.rejected_transactions[0].reason.contains("5000us"),
                "unexpected producing greylist reason: {}",
                produced.rejected_transactions[0].reason
            );

            // 7b. Spring `transaction_context.cpp:191, 525-528`: greylist reduced the account CPU
            //     limit (`5_000us < 10_000us`, `cpu_limit_due_to_greylist == true`) AND a tighter
            //     per-tx limit (`max_cpu_usage_ms = 3`, 3_000us < 5_000us) arms `3080004` ->
            //     MUST emit `GreylistCpuUsageExceeded` (`3080008`, `"greylisted transaction ..."`).
            let mut ctrl_7b = build_ctrl(50_000, 100, 100_000);
            ctrl_7b.set_max_transaction_time_us(50_000);
            ctrl_7b
                .set_subjective_billing_config(SubjectiveBillingConfig {
                    subjective_cpu_leeway_us: 0,
                    ..SubjectiveBillingConfig::default()
                })
                .unwrap();
            let mut gl_7b = ResourceGreylist::default();
            gl_7b.accounts.insert(alice);
            ctrl_7b.set_resource_greylist(gl_7b).unwrap();

            let err_gl_3080008 = ctrl_7b
                .push_transaction_speculative(&make_spin(3, false, 16), false)
                .expect_err("greylisted account with tighter tx cap must hit 3080008");
            assert!(
                matches!(err_gl_3080008, ChainError::GreylistCpuUsageExceeded { ref reason, .. }
                    if reason.starts_with("greylisted transaction ")
                        && reason.contains("reached trx specified max_cpu_usage_ms 3000us")),
                "expected GreylistCpuUsageExceeded (3080008), got: {err_gl_3080008}"
            );

            let produced_3080008 = ctrl_7b
                .produce_block(
                    ProduceBlockRequest {
                        slot: BlockSlot(101),
                        expected_producer: Some(prod_a),
                        qc: None,
                        qc_proof: None,
                        candidate_transactions: vec![make_spin(3, false, 17)],
                        additional_protocol_feature_activations: Vec::new(),
                        max_block_cpu_budget_us: Some(100_000),
                        max_transaction_time_us: Some(50_000),
                        production_deadline: None,
                    },
                    &signer,
                    None,
                )
                .expect("produce_block");
            assert_eq!(produced_3080008.rejected_transactions.len(), 1);
            assert!(produced_3080008.rejected_transactions[0].permanent);
            assert!(
                produced_3080008.rejected_transactions[0]
                    .reason
                    .contains("greylist cpu usage exceeded")
                    && produced_3080008.rejected_transactions[0]
                        .reason
                        .contains("greylisted transaction ")
                    && produced_3080008.rejected_transactions[0]
                        .reason
                        .contains("reached trx specified max_cpu_usage_ms 3000us"),
                "expected producing GreylistCpuUsageExceeded (3080008), got: {}",
                produced_3080008.rejected_transactions[0].reason
            );
        }

        // 8. Block CPU limit (`3080005`) in `produce_block`: transient deferral (`permanent == false`).
        {
            let mut ctrl = build_ctrl(50_000, -1, 200_000);
            let mut signer = LocalKeyStore::new();
            signer.insert_block_key(sk_a.clone());
            let produced = ctrl
                .produce_block(
                    ProduceBlockRequest {
                        slot: BlockSlot(101),
                        expected_producer: Some(prod_a),
                        qc: None,
                        qc_proof: None,
                        candidate_transactions: vec![make_spin(0, false, 12)],
                        additional_protocol_feature_activations: Vec::new(),
                        max_block_cpu_budget_us: Some(12_000),
                        max_transaction_time_us: Some(50_000),
                        production_deadline: None,
                    },
                    &signer,
                    None,
                )
                .expect("produce_block");
            assert_eq!(produced.rejected_transactions.len(), 1);
            assert!(
                !produced.rejected_transactions[0].permanent,
                "block CPU exhaustion must stay transient (deferrable)"
            );
            assert!(
                produced.rejected_transactions[0]
                    .reason
                    .contains("block_cpu_usage_exceeded")
                    && produced.rejected_transactions[0].reason.contains(
                        "not enough time left in block to complete executing transaction"
                    ),
                "unexpected block CPU reject reason: {}",
                produced.rejected_transactions[0].reason
            );
        }

        // 9. Node `hard_deadline`, cooperative `cancel`, and `production_deadline` -> 3080006
        //    (`DeadlineExceeded`), ZERO subjective billing, and transient deferral in production!
        {
            let mut ctrl = build_ctrl(50_000, -1, 200_000);
            ctrl.set_max_transaction_time_us(50_000);
            ctrl.set_subjective_billing_config(SubjectiveBillingConfig {
                disable_subjective_billing: false,
                disable_subjective_api_billing: false,
                ..SubjectiveBillingConfig::default()
            })
            .unwrap();

            // 9a. Speculative `hard_deadline` (10ms < 50ms tx limit).
            let err_hard = ctrl
                .push_transaction_speculative_with_options(
                    &make_spin(0, false, 13),
                    None,
                    &SpeculativeTrxOptions {
                        hard_deadline: Some(Instant::now() + Duration::from_millis(10)),
                        ..SpeculativeTrxOptions::default()
                    },
                )
                .expect_err("must hit node hard_deadline");
            assert!(
                matches!(err_hard, ChainError::DeadlineExceeded { ref reason, .. }
                    if reason.contains("deadline exceeded ")),
                "unexpected hard_deadline error: {err_hard}"
            );
            assert_eq!(
                ctrl.subjective_billing_snapshot(Some(alice))
                    .account
                    .map_or(0, |a| a.failures_in_window),
                0,
                "node hard_deadline must NEVER charge subjective billing"
            );

            // 9b. Cooperative `cancel`.
            let cancel = Arc::new(AtomicBool::new(true));
            let err_cancel = ctrl
                .push_transaction_speculative_with_options(
                    &make_spin(0, false, 14),
                    None,
                    &SpeculativeTrxOptions {
                        cancel: Some(cancel),
                        ..SpeculativeTrxOptions::default()
                    },
                )
                .expect_err("must hit cooperative cancel");
            assert!(
                matches!(err_cancel, ChainError::DeadlineExceeded { ref reason, .. }
                    if reason.contains("deadline exceeded ")),
                "unexpected cancel error: {err_cancel}"
            );
            assert_eq!(
                ctrl.subjective_billing_snapshot(Some(alice))
                    .account
                    .map_or(0, |a| a.failures_in_window),
                0,
                "cooperative cancel must NEVER charge subjective billing"
            );

            // 9c. `production_deadline` -> transient deferral (`permanent == false`) + `deadline_exception`.
            let mut signer = LocalKeyStore::new();
            signer.insert_block_key(sk_a);
            let produced = ctrl
                .produce_block(
                    ProduceBlockRequest {
                        slot: BlockSlot(101),
                        expected_producer: Some(prod_a),
                        qc: None,
                        qc_proof: None,
                        candidate_transactions: vec![make_spin(0, false, 15)],
                        additional_protocol_feature_activations: Vec::new(),
                        max_block_cpu_budget_us: Some(100_000),
                        max_transaction_time_us: Some(50_000),
                        production_deadline: Some(Instant::now() + Duration::from_millis(10)),
                    },
                    &signer,
                    None,
                )
                .expect("produce_block");
            assert_eq!(produced.rejected_transactions.len(), 1);
            assert!(
                !produced.rejected_transactions[0].permanent,
                "production_deadline cutoff must stay transient"
            );
            assert!(
                produced.rejected_transactions[0]
                    .reason
                    .contains("deadline_exception")
                    && produced.rejected_transactions[0]
                        .reason
                        .contains("deadline exceeded "),
                "unexpected production_deadline reason: {}",
                produced.rejected_transactions[0].reason
            );
        }
    }

    /// Issue #235: Savanna controller dependent pending transactions (opt-in `speculative` /
    /// producing mode), default `head` mode rollback, `dry_run` / `read_only` non-squash,
    /// single-abort-function before `apply_block` / `produce_block` / `pop_head_block` /
    /// `commit_irreversible_up_to`, exact undo-depth invariant (`0` vs `1`), and zero
    /// subjective billing double-charge on rebuild.
    #[test]
    fn issue_235_savanna_dependent_pending_pair_abort_undo_depth_and_subjective_billing() {
        use crate::authority::Authority;
        use crate::state_adapter::wire_pubkey_to_state;
        use antelope_crypto::{LocalKeyStore, PrivateKey};
        use antelope_finality::{BlsSecretKey, FinalizerAuthority};
        use antelope_primitives::{
            BlockSigningAuthority, BlockSigningAuthorityV0, CompressionType, FinalityExtension,
            FinalityLeafNode, KeyWeight, SignedTransaction,
        };
        use antelope_state::types::{
            AccountMetadataRow, AccountRow, Authority as StateAuth, DynamicGlobalPropertyRow,
            GlobalPropertyRow, KeyWeight as StateKeyWeight, PermissionRow, ProtocolStateRow,
            ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
            UsageAccumulator,
        };
        use antelope_state::{ChainState, MemBackend, ReversibleLimits, StorageSlot};

        let sk_a = PrivateKey::from_k1_bytes([0x41u8; 32]).unwrap();
        let sk_eosio = PrivateKey::from_k1_bytes([0x42u8; 32]).unwrap();
        let sk_dave = PrivateKey::from_k1_bytes([0x43u8; 32]).unwrap();
        let fin_sk = BlsSecretKey::from_seed(&[0x44u8; 32]).unwrap();
        let prod_a = well_known_name("proda");
        let dave = well_known_name("dave");
        let erin = well_known_name("erin");
        let frank = well_known_name("frank");
        let schedule = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![ProducerAuthority {
                producer_name: prod_a,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: sk_a.public_key(),
                        weight: 1,
                    }],
                }),
            }],
        };
        let fin_policy = FinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![FinalizerAuthority {
                description: "fin1".into(),
                weight: 1,
                public_key: fin_sk.public_key(),
            }],
        };
        let mut prev_id = [0u8; 32];
        prev_id[0..4].copy_from_slice(&99u32.to_be_bytes());
        let gen_fin_ext = FinalityExtension {
            qc_claim: antelope_primitives::QcClaim {
                block_num: 100,
                is_strong_qc: false,
            },
            new_finalizer_policy_diff: Some(
                FinalizerPolicy::default().create_diff(&fin_policy).unwrap(),
            ),
            new_proposer_policy_diff: None,
        };
        let gen_header = BlockHeader {
            timestamp: BlockSlot(100),
            producer: prod_a,
            confirmed: 0,
            previous: Checksum256(prev_id),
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
        let gen_hs =
            SavannaBlockHeaderState::from_savanna_genesis(gen_header, BTreeSet::new(), schedule)
                .unwrap();
        let gen_leaf = FinalityLeafNode {
            major_version: LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
            minor_version: LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
            block_num: 100,
            timestamp: BlockSlot(100),
            parent_timestamp: BlockSlot(0),
            finality_digest: gen_hs.strong_digest(),
            action_mroot: Checksum256::ZERO,
        };
        let mut val_tree = antelope_primitives::IncrementalMerkleTree::default();
        val_tree.append(gen_leaf.digest().unwrap());
        let gen_valid = SavannaValidState {
            validation_mroots: vec![val_tree.root()],
            validation_tree: val_tree,
        };
        let chain_id = Checksum256::from_bytes([0x88u8; 32]);
        let spec = antelope_primitives::ChainSpec {
            network: antelope_primitives::NetworkSpec {
                name: "issue-235-savanna-test".to_owned(),
                chain_id,
            },
            timing: antelope_primitives::TimingSpec::ANTELOPE_500MS,
            identity: antelope_primitives::IdentitySpec {
                system_account: EOSIO_ACCOUNT,
                system_account_prefix: "eosio.".to_owned(),
                default_key_prefix: "EOS".to_owned(),
            },
            extensions: antelope_primitives::ForkExtensions::default(),
        };
        let bs_bytes = encode_v8_block_state_for(&gen_hs, &gen_valid).unwrap();

        let build_ctrl = || {
            let mut state =
                ChainState::with_backend(MemBackend::new(), ReversibleLimits::default());
            let mut blk = state.open_block_session().unwrap();
            let wdef = WasmConfig::SPRING_DEFAULT;
            let gp = GlobalPropertyRow {
                chain_id: *chain_id.as_bytes(),
                configuration: default_chain_config(),
                wasm_configuration: antelope_state::types::WasmConfig {
                    max_mutable_global_bytes: wdef.max_mutable_global_bytes,
                    max_table_elements: wdef.max_table_elements,
                    max_section_elements: wdef.max_section_elements,
                    max_linear_memory_init: wdef.max_linear_memory_init,
                    max_func_local_bytes: wdef.max_func_local_bytes,
                    max_nested_structures: wdef.max_nested_structures,
                    max_symbol_bytes: wdef.max_symbol_bytes,
                    max_module_bytes: wdef.max_module_bytes,
                    max_code_bytes: wdef.max_code_bytes,
                    max_pages: wdef.max_pages,
                    max_call_depth: wdef.max_call_depth,
                },
                ..GlobalPropertyRow::default()
            };
            blk.put_global_property(&gp).unwrap();
            blk.put_dynamic_global_property(&DynamicGlobalPropertyRow::default())
                .unwrap();
            blk.put_protocol_state(&ProtocolStateRow::default())
                .unwrap();
            blk.put_resource_limits_config(&ResourceLimitsConfigRow {
                cpu_limit_parameters: antelope_state::types::ElasticLimitParameters {
                    target: 20_000,
                    max: 200_000,
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: antelope_state::types::Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: antelope_state::types::Ratio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                net_limit_parameters: antelope_state::types::ElasticLimitParameters {
                    target: 104_857,
                    max: 1_048_576,
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: antelope_state::types::Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: antelope_state::types::Ratio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                account_cpu_usage_average_window: 172_800,
                account_net_usage_average_window: 172_800,
            })
            .unwrap();
            blk.put_resource_limits_state(&ResourceLimitsStateRow {
                virtual_cpu_limit: 200_000,
                virtual_net_limit: 1_048_576,
                ..ResourceLimitsStateRow::default()
            })
            .unwrap();
            blk.record_block_summary(100, *gen_hs.block_id().as_bytes())
                .unwrap();
            for (acct, key_opt) in [
                (EOSIO_ACCOUNT, Some(sk_eosio.public_key())),
                (well_known_name("eosio.prods"), None),
                (prod_a, Some(sk_a.public_key())),
            ] {
                blk.put_account(&AccountRow {
                    name: acct.as_u64(),
                    creation_date: 0,
                    abi: Vec::new(),
                })
                .unwrap();
                blk.put_account_metadata(&AccountMetadataRow {
                    name: acct.as_u64(),
                    recv_sequence: 0,
                    auth_sequence: 0,
                    code_sequence: 0,
                    abi_sequence: 0,
                    code_hash: [0u8; 32],
                    last_code_update: 0,
                    flags: if acct == EOSIO_ACCOUNT {
                        ACCOUNT_FLAG_PRIVILEGED
                    } else {
                        0
                    },
                    vm_type: 0,
                    vm_version: 0,
                })
                .unwrap();
                blk.put_resource_limits(&ResourceLimitsRow {
                    owner: acct.as_u64(),
                    net_weight: -1,
                    cpu_weight: -1,
                    ram_bytes: -1,
                })
                .unwrap();
                blk.put_resource_usage(&ResourceUsageRow {
                    owner: acct.as_u64(),
                    net_usage: UsageAccumulator::default(),
                    cpu_usage: UsageAccumulator::default(),
                    ram_usage: 0,
                })
                .unwrap();
                if let Some(pk) = key_opt {
                    let auth = StateAuth {
                        threshold: 1,
                        keys: vec![StateKeyWeight {
                            key: wire_pubkey_to_state(&pk),
                            weight: 1,
                        }],
                        accounts: Vec::new(),
                        waits: Vec::new(),
                    };
                    for perm in [well_known_name("owner"), well_known_name("active")] {
                        blk.put_permission(&PermissionRow {
                            parent: if perm == well_known_name("owner") {
                                0
                            } else {
                                well_known_name("owner").as_u64()
                            },
                            owner: acct.as_u64(),
                            name: perm.as_u64(),
                            last_updated: 0,
                            last_used: 0,
                            auth: auth.clone(),
                        })
                        .unwrap();
                    }
                }
            }
            blk.put_slot(
                StorageSlot::BlockState,
                antelope_state::SINGLETON_KEY.to_vec(),
                bs_bytes.clone(),
            )
            .unwrap();
            blk.commit_block(100, gen_hs.block_id()).unwrap();
            state.commit_irreversible(100).unwrap();

            let mut ctrl = SavannaChainController::from_chain_state_with_tier_and_cache_dir(
                spec.clone(),
                state,
                ExecutionTier::Wasmi,
                None,
            )
            .unwrap();
            ctrl.set_subjective_billing_config(SubjectiveBillingConfig {
                disable_subjective_billing: false,
                disable_subjective_api_billing: false,
                disable_subjective_p2p_billing: false,
                ..SubjectiveBillingConfig::default()
            })
            .unwrap();
            ctrl
        };

        let ref_prefix =
            u32::from_le_bytes(gen_hs.block_id().as_bytes()[8..12].try_into().unwrap());
        let exp_sec =
            (spec.timing.slot_to_timestamp_us(BlockSlot(101)).unwrap() / 1_000_000 + 60) as u32;
        let newaccount_trx =
            |creator: Name, new_acct: Name, new_key: &PrivateKey, signer: &PrivateKey| {
                let auth = Authority {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: new_key.public_key(),
                        weight: 1,
                    }],
                    accounts: Vec::new(),
                    waits: Vec::new(),
                };
                let mut data = creator.to_fc_bytes().unwrap();
                data.extend(new_acct.to_fc_bytes().unwrap());
                data.extend(auth.to_fc_bytes().unwrap());
                data.extend(auth.to_fc_bytes().unwrap());
                let trx = Transaction {
                    header: TransactionHeader {
                        expiration: exp_sec,
                        ref_block_num: 100,
                        ref_block_prefix: ref_prefix,
                        max_net_usage_words: VarUint32(0),
                        max_cpu_usage_ms: 0,
                        delay_sec: VarUint32(0),
                    },
                    context_free_actions: Vec::new(),
                    actions: vec![Action {
                        account: EOSIO_ACCOUNT,
                        name: well_known_name("newaccount"),
                        authorization: vec![PermissionLevel {
                            actor: creator,
                            permission: well_known_name("active"),
                        }],
                        data,
                    }],
                    transaction_extensions: Vec::new(),
                };
                let digest = trx.sig_digest(&chain_id, &[]).unwrap();
                let sig = signer.sign_digest(&digest).unwrap();
                PackedTransaction::from_signed_transaction(
                    &SignedTransaction {
                        transaction: trx,
                        signatures: vec![sig],
                        context_free_data: Vec::new(),
                    },
                    CompressionType::None,
                )
                .unwrap()
            };

        let tx1 = newaccount_trx(EOSIO_ACCOUNT, dave, &sk_dave, &sk_eosio);
        let tx2 = newaccount_trx(dave, erin, &sk_dave, &sk_dave);
        let tx_dry = newaccount_trx(EOSIO_ACCOUNT, frank, &sk_dave, &sk_eosio);
        let tx_ro = PackedTransaction::from_signed_transaction(
            &SignedTransaction {
                transaction: Transaction {
                    header: TransactionHeader {
                        expiration: exp_sec,
                        ref_block_num: 100,
                        ref_block_prefix: ref_prefix,
                        max_net_usage_words: VarUint32(0),
                        max_cpu_usage_ms: 0,
                        delay_sec: VarUint32(0),
                    },
                    context_free_actions: Vec::new(),
                    actions: vec![Action {
                        account: EOSIO_ACCOUNT,
                        name: well_known_name("hello"),
                        authorization: Vec::new(),
                        data: Vec::new(),
                    }],
                    transaction_extensions: Vec::new(),
                },
                signatures: Vec::new(),
                context_free_data: Vec::new(),
            },
            CompressionType::None,
        )
        .unwrap();

        // 1. Default (`head` mode, `keep_speculative_writes == false`): rolls back every run;
        //    dependent tx2 MUST fail because tx1 was rolled back.
        let mut head_ctrl = build_ctrl();
        assert!(!head_ctrl.keeps_speculative_writes());
        head_ctrl.push_transaction_speculative(&tx1, false).unwrap();
        assert!(!head_ctrl.has_speculative_block());
        assert_eq!(head_ctrl.state().undo_depth(), 0);
        assert!(
            head_ctrl
                .state()
                .get_account(dave.as_u64())
                .unwrap()
                .is_none()
        );
        assert!(
            head_ctrl.push_transaction_speculative(&tx2, false).is_err(),
            "dependent tx2 must fail in default head mode"
        );
        assert_eq!(head_ctrl.state().undo_depth(), 0);

        // 2. Opt-in speculative / producing mode (`keep_speculative_writes == true`):
        //    tx1 squashes (`undo_depth == 1`), dry_run & read_only NEVER squash, and dependent
        //    tx2 succeeds on top of tx1!
        let mut spec_ctrl = build_ctrl();
        spec_ctrl.set_keep_speculative_writes(true).unwrap();
        spec_ctrl.push_transaction_speculative(&tx1, false).unwrap();
        assert!(spec_ctrl.has_speculative_block());
        assert_eq!(spec_ctrl.state().undo_depth(), 1);
        assert!(
            spec_ctrl
                .state()
                .get_account(dave.as_u64())
                .unwrap()
                .is_some()
        );

        // dry_run and read_only MUST NOT squash into pending block.
        spec_ctrl
            .push_transaction_speculative_with_options(
                &tx_dry,
                None,
                &SpeculativeTrxOptions {
                    dry_run: true,
                    ..SpeculativeTrxOptions::default()
                },
            )
            .unwrap();
        assert!(
            spec_ctrl
                .state()
                .get_account(frank.as_u64())
                .unwrap()
                .is_none(),
            "dry_run transaction must never squash into pending block"
        );
        spec_ctrl
            .push_transaction_speculative(&tx_ro, true)
            .unwrap();
        assert!(spec_ctrl.has_speculative_block());
        assert_eq!(spec_ctrl.state().undo_depth(), 1);

        // Dependent tx2 succeeds on top of tx1!
        spec_ctrl.push_transaction_speculative(&tx2, false).unwrap();
        assert!(spec_ctrl.has_speculative_block());
        assert_eq!(spec_ctrl.state().undo_depth(), 1);
        assert!(
            spec_ctrl
                .state()
                .get_account(erin.as_u64())
                .unwrap()
                .is_some()
        );

        // 3. Subjective billing MUST NOT double-charge on pending-block rebuild.
        let sb_before = spec_ctrl.subjective_billing_snapshot(Some(EOSIO_ACCOUNT));
        let eosio_before = sb_before.account.as_ref().expect("eosio billed");
        assert!(eosio_before.pending_cpu_us > 0);
        assert_eq!(sb_before.pending_transactions, 2);

        spec_ctrl.abort_pending_speculative_block().unwrap();
        assert!(!spec_ctrl.has_speculative_block());
        assert_eq!(spec_ctrl.state().undo_depth(), 0);
        assert!(
            spec_ctrl
                .state()
                .get_account(dave.as_u64())
                .unwrap()
                .is_none()
        );

        let rebuild_opts = SpeculativeTrxOptions {
            skip_subjective_billing: true,
            ..SpeculativeTrxOptions::default()
        };
        spec_ctrl
            .push_transaction_speculative_with_options(&tx1, None, &rebuild_opts)
            .unwrap();
        spec_ctrl
            .push_transaction_speculative_with_options(&tx2, None, &rebuild_opts)
            .unwrap();
        assert_eq!(spec_ctrl.state().undo_depth(), 1);
        assert!(
            spec_ctrl
                .state()
                .get_account(erin.as_u64())
                .unwrap()
                .is_some()
        );

        let sb_after = spec_ctrl.subjective_billing_snapshot(Some(EOSIO_ACCOUNT));
        let eosio_after = sb_after
            .account
            .as_ref()
            .expect("eosio billed after rebuild");
        assert_eq!(
            eosio_after.pending_cpu_us, eosio_before.pending_cpu_us,
            "rebuilding pending speculative block must not double-charge subjective CPU"
        );
        assert_eq!(
            sb_after.pending_transactions,
            sb_before.pending_transactions
        );

        // 4. `produce_block` aborts the open pending block first and produces cleanly.
        let mut signer = LocalKeyStore::new();
        signer.insert_block_key(sk_a.clone());
        let produced = spec_ctrl
            .produce_block(
                ProduceBlockRequest {
                    slot: BlockSlot(101),
                    expected_producer: Some(prod_a),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![tx1.clone(), tx2.clone()],
                    additional_protocol_feature_activations: Vec::new(),
                    max_block_cpu_budget_us: Some(200_000),
                    max_transaction_time_us: Some(30_000),
                    production_deadline: None,
                },
                &signer,
                None,
            )
            .unwrap();
        assert_eq!(produced.included_trx_ids.len(), 2);
        assert!(!spec_ctrl.has_speculative_block());
        assert_eq!(spec_ctrl.state().undo_depth(), 0);
        assert!(
            spec_ctrl
                .state()
                .get_account(erin.as_u64())
                .unwrap()
                .is_some()
        );

        // 5. `apply_block_detailed` on a follower with an open speculative pending block aborts
        //    first and applies cleanly with exact `undo_depth == 0`.
        let mut follower = build_ctrl();
        follower.set_keep_speculative_writes(true).unwrap();
        follower.push_transaction_speculative(&tx1, false).unwrap();
        follower.push_transaction_speculative(&tx2, false).unwrap();
        assert_eq!(follower.state().undo_depth(), 1);

        follower
            .apply_block_detailed(&produced.raw_signed_block)
            .unwrap();
        assert!(!follower.has_speculative_block());
        assert_eq!(follower.state().undo_depth(), 0);
        assert_eq!(follower.head().block_id, spec_ctrl.head().block_id);
        assert!(
            follower
                .state()
                .get_account(erin.as_u64())
                .unwrap()
                .is_some()
        );

        // 6. `pop_head_block` and `commit_irreversible_up_to` abort an open pending block cleanly.
        let tx3 = newaccount_trx(EOSIO_ACCOUNT, frank, &sk_dave, &sk_eosio);
        follower.push_transaction_speculative(&tx3, false).unwrap();
        assert_eq!(follower.state().undo_depth(), 1);
        follower.commit_irreversible_up_to(100, true).unwrap();
        assert!(!follower.has_speculative_block());
        assert_eq!(follower.state().undo_depth(), 0);

        follower.push_transaction_speculative(&tx3, false).unwrap();
        assert_eq!(follower.state().undo_depth(), 1);
        assert!(follower.pop_head_block().unwrap().is_some());
        assert!(!follower.has_speculative_block());
        assert_eq!(follower.state().undo_depth(), 0);
        assert!(
            follower
                .state()
                .get_account(dave.as_u64())
                .unwrap()
                .is_none()
        );

        // 7. Exact undo-depth invariant fail-stops with `ChainError::LocalFault` on corruption.
        follower
            .state_mut()
            .start_session(antelope_state::UndoLevel::Transaction);
        let err = follower
            .verify_undo_depth_invariant()
            .expect_err("corrupted undo depth must fail-stop");
        assert!(err.is_local_fault(), "expected LocalFault, got {err:?}");
        follower.state_mut().undo_session().unwrap();
        follower.verify_undo_depth_invariant().unwrap();
    }

    /// Issue #235 (full pending block behavior):
    /// 1. Filling a speculative pending block's CPU budget (>3 kept txs) causes the next honest
    ///    transaction to return `SpeculativeExecError::Transient` with ZERO subjective failure
    ///    billing (neither failure CPU nor failure counter incremented).
    /// 2. Filling a speculative pending block's NET budget (>3 kept txs) likewise returns
    ///    `SpeculativeExecError::Transient` with ZERO subjective failure billing.
    /// 3. Both `dry_run` (`compute_transaction`) and `read_only` (`send_read_only_transaction`)
    ///    STILL succeed when the pending block is full (ignoring accumulated pending block usage).
    /// 4. An invalid incoming block header (e.g. bad `transaction_mroot`) fails stateless header
    ///    validation WITHOUT aborting the open speculative pending block.
    #[test]
    fn issue_235_full_pending_block_cpu_and_net_limits_are_transient_and_dry_run_works() {
        use crate::Authority;
        use crate::state_adapter::wire_pubkey_to_state;
        use antelope_crypto::PrivateKey;
        use antelope_finality::{BlsSecretKey, FinalizerAuthority};
        use antelope_primitives::{
            BlockSigningAuthority, BlockSigningAuthorityV0, CompressionType, FinalityExtension,
            KeyWeight, SignedBlockHeader, SignedTransaction,
        };
        use antelope_state::types::{
            AccountMetadataRow, AccountRow, Authority as StateAuth, DynamicGlobalPropertyRow,
            GlobalPropertyRow, KeyWeight as StateKeyWeight, PermissionRow, ProtocolStateRow,
            ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
            UsageAccumulator,
        };
        use antelope_state::{ChainState, ReversibleLimits, StorageSlot};

        let prod_a = well_known_name("proda");
        let bob = well_known_name("bob");
        let sk_a = PrivateKey::from_k1_bytes([0x61u8; 32]).unwrap();
        let sk_eosio = PrivateKey::from_k1_bytes([0x62u8; 32]).unwrap();
        let sk_bob = PrivateKey::from_k1_bytes([0x63u8; 32]).unwrap();
        let fin_sk = BlsSecretKey::from_seed(&[0x64u8; 32]).unwrap();
        let fin_pol = FinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![FinalizerAuthority {
                description: "fin-0".to_owned(),
                weight: 1,
                public_key: fin_sk.public_key(),
            }],
        };
        let schedule = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![ProducerAuthority {
                producer_name: prod_a,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: sk_a.public_key(),
                        weight: 1,
                    }],
                }),
            }],
        };
        let mut prev_id = [0u8; 32];
        prev_id[0..4].copy_from_slice(&99u32.to_be_bytes());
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
        let gen_header = BlockHeader {
            timestamp: BlockSlot(100),
            producer: prod_a,
            confirmed: 0,
            previous: Checksum256(prev_id),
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
        let gen_hs =
            SavannaBlockHeaderState::from_savanna_genesis(gen_header, BTreeSet::new(), schedule)
                .unwrap();
        let gen_leaf = FinalityLeafNode {
            major_version: LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
            minor_version: LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
            block_num: 100,
            timestamp: BlockSlot(100),
            parent_timestamp: BlockSlot(0),
            finality_digest: gen_hs.strong_digest(),
            action_mroot: Checksum256::ZERO,
        };
        let mut val_tree = antelope_primitives::IncrementalMerkleTree::default();
        val_tree.append(gen_leaf.digest().unwrap());
        let gen_valid = SavannaValidState {
            validation_mroots: vec![val_tree.root()],
            validation_tree: val_tree,
        };
        let chain_id = Checksum256([0xa7u8; 32]);
        let spec = ChainSpec {
            network: antelope_primitives::NetworkSpec {
                name: "issue-235-full-block".to_owned(),
                chain_id,
            },
            timing: antelope_primitives::TimingSpec::ANTELOPE_500MS,
            identity: antelope_primitives::IdentitySpec {
                system_account: EOSIO_ACCOUNT,
                system_account_prefix: "eosio.".to_owned(),
                default_key_prefix: "EOS".to_owned(),
            },
            extensions: antelope_primitives::ForkExtensions::default(),
        };
        let bs_bytes = encode_v8_block_state_for(&gen_hs, &gen_valid).unwrap();

        let build_ctrl = |max_block_cpu: u32, min_tx_cpu: u32, max_block_net: u64| {
            let mut state = ChainState::new_in_memory(ReversibleLimits::default());
            let mut blk = state.open_block_session().unwrap();
            let wdef = WasmConfig::SPRING_DEFAULT;
            let mut cfg = default_chain_config();
            cfg.max_block_cpu_usage = max_block_cpu;
            cfg.min_transaction_cpu_usage = min_tx_cpu;
            cfg.max_block_net_usage = max_block_net;
            let gp = GlobalPropertyRow {
                chain_id: *chain_id.as_bytes(),
                configuration: cfg,
                wasm_configuration: antelope_state::types::WasmConfig {
                    max_mutable_global_bytes: wdef.max_mutable_global_bytes,
                    max_table_elements: wdef.max_table_elements,
                    max_section_elements: wdef.max_section_elements,
                    max_linear_memory_init: wdef.max_linear_memory_init,
                    max_func_local_bytes: wdef.max_func_local_bytes,
                    max_nested_structures: wdef.max_nested_structures,
                    max_symbol_bytes: wdef.max_symbol_bytes,
                    max_module_bytes: wdef.max_module_bytes,
                    max_code_bytes: wdef.max_code_bytes,
                    max_pages: wdef.max_pages,
                    max_call_depth: wdef.max_call_depth,
                },
                ..GlobalPropertyRow::default()
            };
            blk.put_global_property(&gp).unwrap();
            blk.put_dynamic_global_property(&DynamicGlobalPropertyRow::default())
                .unwrap();
            blk.put_protocol_state(&ProtocolStateRow::default())
                .unwrap();
            blk.put_resource_limits_config(&ResourceLimitsConfigRow {
                cpu_limit_parameters: antelope_state::types::ElasticLimitParameters {
                    target: u64::from(max_block_cpu) / 2,
                    max: u64::from(max_block_cpu),
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: antelope_state::types::Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: antelope_state::types::Ratio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                net_limit_parameters: antelope_state::types::ElasticLimitParameters {
                    target: max_block_net / 2,
                    max: max_block_net,
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: antelope_state::types::Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: antelope_state::types::Ratio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                account_cpu_usage_average_window: 172_800,
                account_net_usage_average_window: 172_800,
            })
            .unwrap();
            blk.put_resource_limits_state(&ResourceLimitsStateRow {
                virtual_cpu_limit: u64::from(max_block_cpu),
                virtual_net_limit: max_block_net,
                ..ResourceLimitsStateRow::default()
            })
            .unwrap();
            blk.record_block_summary(100, *gen_hs.block_id().as_bytes())
                .unwrap();
            for (acct, key_opt) in [
                (EOSIO_ACCOUNT, Some(sk_eosio.public_key())),
                (well_known_name("eosio.prods"), None),
                (prod_a, Some(sk_a.public_key())),
                (bob, Some(sk_bob.public_key())),
            ] {
                blk.put_account(&AccountRow {
                    name: acct.as_u64(),
                    creation_date: 0,
                    abi: Vec::new(),
                })
                .unwrap();
                blk.put_account_metadata(&AccountMetadataRow {
                    name: acct.as_u64(),
                    recv_sequence: 0,
                    auth_sequence: 0,
                    code_sequence: 0,
                    abi_sequence: 0,
                    code_hash: [0u8; 32],
                    last_code_update: 0,
                    flags: if acct == EOSIO_ACCOUNT {
                        ACCOUNT_FLAG_PRIVILEGED
                    } else {
                        0
                    },
                    vm_type: 0,
                    vm_version: 0,
                })
                .unwrap();
                blk.put_resource_limits(&ResourceLimitsRow {
                    owner: acct.as_u64(),
                    net_weight: -1,
                    cpu_weight: -1,
                    ram_bytes: -1,
                })
                .unwrap();
                blk.put_resource_usage(&ResourceUsageRow {
                    owner: acct.as_u64(),
                    net_usage: UsageAccumulator::default(),
                    cpu_usage: UsageAccumulator::default(),
                    ram_usage: 0,
                })
                .unwrap();
                if let Some(pk) = key_opt {
                    let auth = StateAuth {
                        threshold: 1,
                        keys: vec![StateKeyWeight {
                            key: wire_pubkey_to_state(&pk),
                            weight: 1,
                        }],
                        accounts: Vec::new(),
                        waits: Vec::new(),
                    };
                    for perm in [well_known_name("owner"), well_known_name("active")] {
                        blk.put_permission(&PermissionRow {
                            parent: if perm == well_known_name("owner") {
                                0
                            } else {
                                well_known_name("owner").as_u64()
                            },
                            owner: acct.as_u64(),
                            name: perm.as_u64(),
                            last_updated: 0,
                            last_used: 0,
                            auth: auth.clone(),
                        })
                        .unwrap();
                    }
                }
            }
            blk.put_slot(
                StorageSlot::BlockState,
                antelope_state::SINGLETON_KEY.to_vec(),
                bs_bytes.clone(),
            )
            .unwrap();
            blk.commit_block(100, gen_hs.block_id()).unwrap();
            state.commit_irreversible(100).unwrap();

            let mut ctrl = SavannaChainController::from_chain_state_with_tier_and_cache_dir(
                spec.clone(),
                state,
                ExecutionTier::Wasmi,
                None,
            )
            .unwrap();
            ctrl.set_subjective_billing_config(SubjectiveBillingConfig {
                disable_subjective_billing: false,
                disable_subjective_api_billing: false,
                disable_subjective_p2p_billing: false,
                ..SubjectiveBillingConfig::default()
            })
            .unwrap();
            ctrl.set_keep_speculative_writes(true).unwrap();
            ctrl
        };

        let ref_prefix =
            u32::from_le_bytes(gen_hs.block_id().as_bytes()[8..12].try_into().unwrap());
        let exp_sec =
            (spec.timing.slot_to_timestamp_us(BlockSlot(101)).unwrap() / 1_000_000 + 60) as u32;
        let newaccount_trx = |creator: Name, new_acct: Name, signer: &PrivateKey| {
            let auth = Authority {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: sk_bob.public_key(),
                    weight: 1,
                }],
                accounts: Vec::new(),
                waits: Vec::new(),
            };
            let mut data = creator.to_fc_bytes().unwrap();
            data.extend(new_acct.to_fc_bytes().unwrap());
            data.extend(auth.to_fc_bytes().unwrap());
            data.extend(auth.to_fc_bytes().unwrap());
            let trx = Transaction {
                header: TransactionHeader {
                    expiration: exp_sec,
                    ref_block_num: 100,
                    ref_block_prefix: ref_prefix,
                    max_net_usage_words: VarUint32(0),
                    max_cpu_usage_ms: 0,
                    delay_sec: VarUint32(0),
                },
                context_free_actions: Vec::new(),
                actions: vec![Action {
                    account: EOSIO_ACCOUNT,
                    name: well_known_name("newaccount"),
                    authorization: vec![PermissionLevel {
                        actor: creator,
                        permission: well_known_name("active"),
                    }],
                    data,
                }],
                transaction_extensions: Vec::new(),
            };
            let digest = trx.sig_digest(&chain_id, &[]).unwrap();
            let sig = signer.sign_digest(&digest).unwrap();
            PackedTransaction::from_signed_transaction(
                &SignedTransaction {
                    transaction: trx,
                    signatures: vec![sig],
                    context_free_data: Vec::new(),
                },
                CompressionType::None,
            )
            .unwrap()
        };

        let tx_ro = PackedTransaction::from_signed_transaction(
            &SignedTransaction {
                transaction: Transaction {
                    header: TransactionHeader {
                        expiration: exp_sec,
                        ref_block_num: 100,
                        ref_block_prefix: ref_prefix,
                        max_net_usage_words: VarUint32(0),
                        max_cpu_usage_ms: 0,
                        delay_sec: VarUint32(0),
                    },
                    context_free_actions: Vec::new(),
                    actions: vec![Action {
                        account: EOSIO_ACCOUNT,
                        name: well_known_name("hello"),
                        authorization: Vec::new(),
                        data: Vec::new(),
                    }],
                    transaction_extensions: Vec::new(),
                },
                signatures: Vec::new(),
                context_free_data: Vec::new(),
            },
            CompressionType::None,
        )
        .unwrap();

        // 1. CPU-full pending block: 4 transactions * 10_000 us = 40_000 us fit in 45_000 us;
        //    the 5th honest transaction (from `bob`) MUST return Transient with 0 failure bill.
        let mut cpu_ctrl = build_ctrl(45_000, 10_000, 1_048_576);
        let fill_names = ["acct1", "acct2", "acct3", "acct4"];
        let mut sample_net_bytes = 0u64;
        for name_str in fill_names {
            let tx = newaccount_trx(EOSIO_ACCOUNT, well_known_name(name_str), &sk_eosio);
            let trace = cpu_ctrl
                .push_transaction_speculative_classified(
                    &tx,
                    None,
                    &SpeculativeTrxOptions::default(),
                )
                .expect("fill tx must fit in pending block CPU budget");
            sample_net_bytes = trace.net_usage;
        }
        assert!(cpu_ctrl.has_speculative_block());
        assert_eq!(cpu_ctrl.state().undo_depth(), 1);

        let bob_overflow = newaccount_trx(bob, well_known_name("bobovf"), &sk_bob);
        let err = cpu_ctrl
            .push_transaction_speculative_classified(
                &bob_overflow,
                None,
                &SpeculativeTrxOptions::default(),
            )
            .expect_err("5th tx must exceed remaining pending block CPU budget");
        assert!(
            err.is_block_budget_exhausted(),
            "full pending block CPU overflow MUST be BlockBudgetExhausted, got {err:?}"
        );
        let bob_sb = cpu_ctrl.subjective_billing_snapshot(Some(bob));
        assert!(
            bob_sb
                .account
                .as_ref()
                .is_none_or(|a| a.decayed_failure_cpu_us == 0 && a.failures_in_window == 0),
            "full pending block CPU overflow must charge 0 subjective failure billing: {:?}",
            bob_sb.account
        );

        // Multi-authorizer transaction (>= 2 distinct authorizers).
        let multi_auth_dry = {
            let make_act = |creator: Name, new_acct: Name| {
                let auth = Authority {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: sk_bob.public_key(),
                        weight: 1,
                    }],
                    accounts: Vec::new(),
                    waits: Vec::new(),
                };
                let mut data = creator.to_fc_bytes().unwrap();
                data.extend(new_acct.to_fc_bytes().unwrap());
                data.extend(auth.to_fc_bytes().unwrap());
                data.extend(auth.to_fc_bytes().unwrap());
                Action {
                    account: EOSIO_ACCOUNT,
                    name: well_known_name("newaccount"),
                    authorization: vec![PermissionLevel {
                        actor: creator,
                        permission: well_known_name("active"),
                    }],
                    data,
                }
            };
            PackedTransaction::from_signed_transaction(
                &SignedTransaction {
                    transaction: Transaction {
                        header: TransactionHeader {
                            expiration: exp_sec,
                            ref_block_num: 100,
                            ref_block_prefix: ref_prefix,
                            max_net_usage_words: VarUint32(0),
                            max_cpu_usage_ms: 0,
                            delay_sec: VarUint32(0),
                        },
                        context_free_actions: Vec::new(),
                        actions: vec![
                            make_act(EOSIO_ACCOUNT, well_known_name("mdrya")),
                            make_act(bob, well_known_name("mdryb")),
                        ],
                        transaction_extensions: Vec::new(),
                    },
                    signatures: Vec::new(),
                    context_free_data: Vec::new(),
                },
                CompressionType::None,
            )
            .unwrap()
        };

        // dry_run (single- AND multi-authorizer) & read_only MUST still succeed on the CPU-full pending block!
        let tx_dry = newaccount_trx(EOSIO_ACCOUNT, well_known_name("dryok"), &sk_eosio);
        cpu_ctrl
            .push_transaction_speculative_classified(
                &tx_dry,
                None,
                &SpeculativeTrxOptions {
                    dry_run: true,
                    ..SpeculativeTrxOptions::default()
                },
            )
            .expect("dry_run must succeed on CPU-full pending block");
        cpu_ctrl
            .push_transaction_speculative_classified(
                &multi_auth_dry,
                None,
                &SpeculativeTrxOptions {
                    dry_run: true,
                    ..SpeculativeTrxOptions::default()
                },
            )
            .expect("multi-authorizer dry_run must succeed on CPU-full pending block");
        cpu_ctrl
            .push_transaction_speculative_classified(
                &tx_ro,
                None,
                &SpeculativeTrxOptions {
                    read_only: true,
                    ..SpeculativeTrxOptions::default()
                },
            )
            .expect("read_only must succeed on CPU-full pending block");
        assert!(
            cpu_ctrl
                .state()
                .get_account(well_known_name("dryok").as_u64())
                .unwrap()
                .is_none(),
            "dry_run must never squash into pending block"
        );
        assert!(
            cpu_ctrl
                .state()
                .get_account(well_known_name("mdrya").as_u64())
                .unwrap()
                .is_none(),
            "multi-authorizer dry_run must never squash into pending block"
        );
        // Rolled-back signed fallback validation succeeds on CPU-full pending block without squashing!
        cpu_ctrl
            .push_transaction_speculative_classified(
                &bob_overflow,
                None,
                &SpeculativeTrxOptions {
                    rollback_only_ignore_pending_block: true,
                    ..SpeculativeTrxOptions::default()
                },
            )
            .expect("rolled-back fallback validation must succeed on CPU-full pending block");
        assert!(
            cpu_ctrl
                .state()
                .get_account(well_known_name("bobovf").as_u64())
                .unwrap()
                .is_none(),
            "rolled-back fallback validation must leave pending block intact"
        );
        assert_eq!(cpu_ctrl.state().undo_depth(), 1);

        // Invalid block header MUST NOT abort the open speculative pending block!
        let bad_block = SignedBlock {
            signed_header: SignedBlockHeader {
                header: BlockHeader {
                    timestamp: BlockSlot(101),
                    producer: prod_a,
                    confirmed: 0,
                    previous: gen_hs.block_id(),
                    transaction_mroot: Checksum256([0xff; 32]),
                    action_mroot: Checksum256::ZERO,
                    schedule_version: 1,
                    new_producers: None,
                    header_extensions: Vec::new(),
                },
                producer_signature: sk_a.sign_digest(&Checksum256([0x11; 32])).unwrap(),
            },
            transactions: Vec::new(),
            block_extensions: Vec::new(),
        };
        let bad_raw = bad_block.to_fc_bytes().unwrap();
        assert!(
            cpu_ctrl.apply_block_detailed(&bad_raw).is_err(),
            "invalid block must be rejected"
        );
        assert!(
            cpu_ctrl.has_speculative_block(),
            "invalid block header must NOT abort open speculative pending block"
        );
        assert_eq!(cpu_ctrl.state().undo_depth(), 1);
        assert!(
            cpu_ctrl
                .state()
                .get_account(well_known_name("acct4").as_u64())
                .unwrap()
                .is_some()
        );

        // 2. NET-full pending block: 4 transactions fit in `4 * sample_net_bytes + sample_net_bytes / 2`;
        //    the 5th honest transaction (from `bob`) MUST return BlockBudgetExhausted with 0 failure bill,
        //    and single- + multi-authorizer dry_run + read_only MUST still succeed!
        assert!(sample_net_bytes > 0);
        let max_net = sample_net_bytes * 4 + sample_net_bytes / 2;
        let mut net_ctrl = build_ctrl(200_000, 100, max_net);
        for name_str in fill_names {
            let tx = newaccount_trx(EOSIO_ACCOUNT, well_known_name(name_str), &sk_eosio);
            net_ctrl
                .push_transaction_speculative_classified(
                    &tx,
                    None,
                    &SpeculativeTrxOptions::default(),
                )
                .expect("fill tx must fit in pending block NET budget");
        }
        assert!(net_ctrl.has_speculative_block());
        assert_eq!(net_ctrl.state().undo_depth(), 1);

        let err = net_ctrl
            .push_transaction_speculative_classified(
                &bob_overflow,
                None,
                &SpeculativeTrxOptions::default(),
            )
            .expect_err("5th tx must exceed remaining pending block NET budget");
        assert!(
            err.is_block_budget_exhausted(),
            "full pending block NET overflow MUST be BlockBudgetExhausted, got {err:?}"
        );
        let bob_sb = net_ctrl.subjective_billing_snapshot(Some(bob));
        assert!(
            bob_sb
                .account
                .as_ref()
                .is_none_or(|a| a.decayed_failure_cpu_us == 0 && a.failures_in_window == 0),
            "full pending block NET overflow must charge 0 subjective failure billing: {:?}",
            bob_sb.account
        );
        net_ctrl
            .push_transaction_speculative_classified(
                &tx_dry,
                None,
                &SpeculativeTrxOptions {
                    dry_run: true,
                    ..SpeculativeTrxOptions::default()
                },
            )
            .expect("dry_run must succeed on NET-full pending block");
        net_ctrl
            .push_transaction_speculative_classified(
                &multi_auth_dry,
                None,
                &SpeculativeTrxOptions {
                    dry_run: true,
                    ..SpeculativeTrxOptions::default()
                },
            )
            .expect("multi-authorizer dry_run must succeed on NET-full pending block");
        net_ctrl
            .push_transaction_speculative_classified(
                &tx_ro,
                None,
                &SpeculativeTrxOptions {
                    read_only: true,
                    ..SpeculativeTrxOptions::default()
                },
            )
            .expect("read_only must succeed on NET-full pending block");
        net_ctrl
            .push_transaction_speculative_classified(
                &bob_overflow,
                None,
                &SpeculativeTrxOptions {
                    rollback_only_ignore_pending_block: true,
                    ..SpeculativeTrxOptions::default()
                },
            )
            .expect("rolled-back fallback validation must succeed on NET-full pending block");
        assert!(
            net_ctrl
                .state()
                .get_account(well_known_name("bobovf").as_u64())
                .unwrap()
                .is_none(),
            "rolled-back fallback validation must leave NET-full pending block intact"
        );
        assert_eq!(net_ctrl.state().undo_depth(), 1);

        // 3. Pre-`ONLY_BILL_FIRST_AUTHORIZER` multi-authorizer (`eosio` + `bob`) `dry_run` on
        //    BOTH CPU-full and NET-full pending blocks (exercises the multi-account
        //    `add_transaction_resource_usage_with_limits_opts` path directly).
        let run_legacy_multi_auth = |max_block_cpu: u32, min_tx_cpu: u32, max_block_net: u64| {
            let replay = crate::legacy_dpos::LegacyReplayState::from_genesis(
                spec.clone(),
                BlockSlot(100),
                sk_eosio.public_key(),
            )
            .unwrap();
            assert!(
                !replay.rule_flags().only_bill_first_authorizer_enabled(),
                "legacy genesis must have ONLY_BILL_FIRST_AUTHORIZER inactive"
            );
            let mut state = ChainState::new_in_memory(ReversibleLimits::default());
            let mut blk = state.open_block_session().unwrap();
            let wdef = WasmConfig::SPRING_DEFAULT;
            let mut cfg = default_chain_config();
            cfg.max_block_cpu_usage = max_block_cpu;
            cfg.min_transaction_cpu_usage = min_tx_cpu;
            cfg.max_block_net_usage = max_block_net;
            blk.put_global_property(&GlobalPropertyRow {
                chain_id: *chain_id.as_bytes(),
                configuration: cfg,
                wasm_configuration: antelope_state::types::WasmConfig {
                    max_mutable_global_bytes: wdef.max_mutable_global_bytes,
                    max_table_elements: wdef.max_table_elements,
                    max_section_elements: wdef.max_section_elements,
                    max_linear_memory_init: wdef.max_linear_memory_init,
                    max_func_local_bytes: wdef.max_func_local_bytes,
                    max_nested_structures: wdef.max_nested_structures,
                    max_symbol_bytes: wdef.max_symbol_bytes,
                    max_module_bytes: wdef.max_module_bytes,
                    max_code_bytes: wdef.max_code_bytes,
                    max_pages: wdef.max_pages,
                    max_call_depth: wdef.max_call_depth,
                },
                ..GlobalPropertyRow::default()
            })
            .unwrap();
            blk.put_dynamic_global_property(&DynamicGlobalPropertyRow::default())
                .unwrap();
            blk.put_protocol_state(&ProtocolStateRow::default())
                .unwrap();
            blk.put_resource_limits_config(&ResourceLimitsConfigRow {
                cpu_limit_parameters: antelope_state::types::ElasticLimitParameters {
                    target: u64::from(max_block_cpu) / 2,
                    max: u64::from(max_block_cpu),
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: antelope_state::types::Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: antelope_state::types::Ratio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                net_limit_parameters: antelope_state::types::ElasticLimitParameters {
                    target: max_block_net / 2,
                    max: max_block_net,
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: antelope_state::types::Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: antelope_state::types::Ratio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                account_cpu_usage_average_window: 172_800,
                account_net_usage_average_window: 172_800,
            })
            .unwrap();
            blk.put_resource_limits_state(&ResourceLimitsStateRow {
                virtual_cpu_limit: u64::from(max_block_cpu),
                virtual_net_limit: max_block_net,
                ..ResourceLimitsStateRow::default()
            })
            .unwrap();
            let gen_id = replay.block_id();
            blk.record_block_summary(1, *gen_id.as_bytes()).unwrap();
            for (acct, pk) in [
                (EOSIO_ACCOUNT, sk_eosio.public_key()),
                (bob, sk_bob.public_key()),
            ] {
                blk.put_account(&AccountRow {
                    name: acct.as_u64(),
                    creation_date: 0,
                    abi: Vec::new(),
                })
                .unwrap();
                blk.put_account_metadata(&AccountMetadataRow {
                    name: acct.as_u64(),
                    recv_sequence: 0,
                    auth_sequence: 0,
                    code_sequence: 0,
                    abi_sequence: 0,
                    code_hash: [0u8; 32],
                    last_code_update: 0,
                    flags: if acct == EOSIO_ACCOUNT {
                        ACCOUNT_FLAG_PRIVILEGED
                    } else {
                        0
                    },
                    vm_type: 0,
                    vm_version: 0,
                })
                .unwrap();
                blk.put_resource_limits(&ResourceLimitsRow {
                    owner: acct.as_u64(),
                    net_weight: -1,
                    cpu_weight: -1,
                    ram_bytes: -1,
                })
                .unwrap();
                blk.put_resource_usage(&ResourceUsageRow {
                    owner: acct.as_u64(),
                    net_usage: UsageAccumulator::default(),
                    cpu_usage: UsageAccumulator::default(),
                    ram_usage: 0,
                })
                .unwrap();
                let auth = StateAuth {
                    threshold: 1,
                    keys: vec![StateKeyWeight {
                        key: wire_pubkey_to_state(&pk),
                        weight: 1,
                    }],
                    accounts: Vec::new(),
                    waits: Vec::new(),
                };
                for perm in [well_known_name("owner"), well_known_name("active")] {
                    blk.put_permission(&PermissionRow {
                        parent: if perm == well_known_name("owner") {
                            0
                        } else {
                            well_known_name("owner").as_u64()
                        },
                        owner: acct.as_u64(),
                        name: perm.as_u64(),
                        last_updated: 0,
                        last_used: 0,
                        auth: auth.clone(),
                    })
                    .unwrap();
                }
            }
            blk.commit_block(1, gen_id).unwrap();
            state.commit_irreversible(1).unwrap();

            let mut executor =
                LegacyBlockExecutor::new(ExecutionTier::Wasmi, &WasmConfig::SPRING_DEFAULT, None)
                    .unwrap();
            let mut policy = SpeculativeTrxPolicy::default();
            let mut pending = SpeculativePendingBlockState::default();
            let legacy_prefix = u32::from_le_bytes(gen_id.as_bytes()[8..12].try_into().unwrap());
            let make_legacy_act = |creator: Name, new_acct: Name| {
                let auth = Authority {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: sk_bob.public_key(),
                        weight: 1,
                    }],
                    accounts: Vec::new(),
                    waits: Vec::new(),
                };
                let mut data = creator.to_fc_bytes().unwrap();
                data.extend(new_acct.to_fc_bytes().unwrap());
                data.extend(auth.to_fc_bytes().unwrap());
                data.extend(auth.to_fc_bytes().unwrap());
                Action {
                    account: EOSIO_ACCOUNT,
                    name: well_known_name("newaccount"),
                    authorization: vec![PermissionLevel {
                        actor: creator,
                        permission: well_known_name("active"),
                    }],
                    data,
                }
            };
            for name_str in fill_names {
                let trx = Transaction {
                    header: TransactionHeader {
                        expiration: exp_sec,
                        ref_block_num: 1,
                        ref_block_prefix: legacy_prefix,
                        max_net_usage_words: VarUint32(0),
                        max_cpu_usage_ms: 0,
                        delay_sec: VarUint32(0),
                    },
                    context_free_actions: Vec::new(),
                    actions: vec![make_legacy_act(EOSIO_ACCOUNT, well_known_name(name_str))],
                    transaction_extensions: Vec::new(),
                };
                let sig = sk_eosio
                    .sign_digest(&trx.sig_digest(&chain_id, &[]).unwrap())
                    .unwrap();
                let packed = PackedTransaction::from_signed_transaction(
                    &SignedTransaction {
                        transaction: trx,
                        signatures: vec![sig],
                        context_free_data: Vec::new(),
                    },
                    CompressionType::None,
                )
                .unwrap();
                replay
                    .push_transaction_speculative_classified(
                        &mut state,
                        &mut executor,
                        &mut policy,
                        &packed,
                        None,
                        &SpeculativeTrxOptions::default(),
                        true,
                        Some(&mut pending),
                    )
                    .expect("legacy fill tx must fit");
            }
            let legacy_multi_dry = PackedTransaction::from_signed_transaction(
                &SignedTransaction {
                    transaction: Transaction {
                        header: TransactionHeader {
                            expiration: exp_sec,
                            ref_block_num: 1,
                            ref_block_prefix: legacy_prefix,
                            max_net_usage_words: VarUint32(0),
                            max_cpu_usage_ms: 0,
                            delay_sec: VarUint32(0),
                        },
                        context_free_actions: Vec::new(),
                        actions: vec![
                            make_legacy_act(EOSIO_ACCOUNT, well_known_name("lmdra")),
                            make_legacy_act(bob, well_known_name("lmdrb")),
                        ],
                        transaction_extensions: Vec::new(),
                    },
                    signatures: Vec::new(),
                    context_free_data: Vec::new(),
                },
                CompressionType::None,
            )
            .unwrap();
            replay
                .push_transaction_speculative_classified(
                    &mut state,
                    &mut executor,
                    &mut policy,
                    &legacy_multi_dry,
                    None,
                    &SpeculativeTrxOptions {
                        dry_run: true,
                        ..SpeculativeTrxOptions::default()
                    },
                    true,
                    Some(&mut pending),
                )
                .expect("pre-ONLY_BILL_FIRST_AUTHORIZER multi-authorizer dry_run must succeed on full pending block");
            assert!(
                state
                    .get_account(well_known_name("lmdra").as_u64())
                    .unwrap()
                    .is_none()
            );
            assert_eq!(state.undo_depth(), 1);
        };
        run_legacy_multi_auth(45_000, 10_000, 1_048_576);
        run_legacy_multi_auth(200_000, 100, max_net);
    }

    /// Issue #235 (canonical error-class & SHiP `except` parity):
    /// When `BlockExecEnv::defer_block_budget_exhaustion == false` (block validation, scheduled
    /// transactions, `eosio::onerror`, production, default `head` mode), a post-billing block CPU
    /// or NET overrun in `ValidateScheduledBody` or `ValidateOnerror` MUST return
    /// `TxExecError::Permanent(ChainError::ValidationFailed)` (taking the deterministic
    /// soft/hard-fail path rather than rejecting the block!) with `main`'s exact `except` text:
    /// - CPU: `"billed CPU time (<X> us) exceeds objective limit (<Y> us)"`
    /// - NET: `"transaction net usage (<X> bytes) exceeds objective limit (<Y> bytes)"`
    ///
    /// Tested for both `ONLY_BILL_FIRST_AUTHORIZER` active and inactive.
    #[test]
    fn issue_235_scheduled_body_and_onerror_preserve_main_block_budget_error_class_and_text() {
        use antelope_state::types::{
            AccountMetadataRow, AccountRow, DynamicGlobalPropertyRow, GlobalPropertyRow,
            ProtocolStateRow, ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow,
            ResourceUsageRow, UsageAccumulator,
        };
        use antelope_state::{ChainState, ReversibleLimits};

        let chain_id = Checksum256([0xb5u8; 32]);
        let spec = ChainSpec {
            network: antelope_primitives::NetworkSpec {
                name: "issue-235-sched-onerror".to_owned(),
                chain_id,
            },
            timing: antelope_primitives::TimingSpec::ANTELOPE_500MS,
            identity: antelope_primitives::IdentitySpec {
                system_account: EOSIO_ACCOUNT,
                system_account_prefix: "eosio.".to_owned(),
                default_key_prefix: "EOS".to_owned(),
            },
            extensions: antelope_primitives::ForkExtensions::default(),
        };
        let sys_accounts = SystemAccounts::from_identity(&spec.identity).unwrap();
        let alice = well_known_name("alice");

        for only_first in [false, true] {
            let mut features = FeatureSet::empty();
            if only_first {
                features
                    .activate(ProtocolFeature::OnlyBillFirstAuthorizer, 1)
                    .unwrap();
            }
            let rule_flags = features.rule_flags();
            assert_eq!(rule_flags.only_bill_first_authorizer_enabled(), only_first);

            let run_case = |max_block_net: u64,
                            pending_cpu: u64,
                            initial_net: u64,
                            with_rl_cfg: bool,
                            billing_mode: TxCpuBillingMode<'_>|
             -> TxExecError {
                let mut state = ChainState::new_in_memory(ReversibleLimits::default());
                let mut blk = state.open_block_session().unwrap();
                let wdef = WasmConfig::SPRING_DEFAULT;
                let mut cfg = default_chain_config();
                cfg.max_block_cpu_usage = 200_000;
                cfg.max_transaction_cpu_usage = 150_000;
                cfg.min_transaction_cpu_usage = 100;
                cfg.max_block_net_usage = max_block_net;
                cfg.max_transaction_net_usage = 524_288;
                blk.put_global_property(&GlobalPropertyRow {
                    chain_id: *chain_id.as_bytes(),
                    configuration: cfg,
                    wasm_configuration: antelope_state::types::WasmConfig {
                        max_mutable_global_bytes: wdef.max_mutable_global_bytes,
                        max_table_elements: wdef.max_table_elements,
                        max_section_elements: wdef.max_section_elements,
                        max_linear_memory_init: wdef.max_linear_memory_init,
                        max_func_local_bytes: wdef.max_func_local_bytes,
                        max_nested_structures: wdef.max_nested_structures,
                        max_symbol_bytes: wdef.max_symbol_bytes,
                        max_module_bytes: wdef.max_module_bytes,
                        max_code_bytes: wdef.max_code_bytes,
                        max_pages: wdef.max_pages,
                        max_call_depth: wdef.max_call_depth,
                    },
                    ..GlobalPropertyRow::default()
                })
                .unwrap();
                blk.put_dynamic_global_property(&DynamicGlobalPropertyRow::default())
                    .unwrap();
                blk.put_protocol_state(&ProtocolStateRow::default())
                    .unwrap();
                if with_rl_cfg {
                    blk.put_resource_limits_config(&ResourceLimitsConfigRow {
                        cpu_limit_parameters: antelope_state::types::ElasticLimitParameters {
                            target: 20_000,
                            max: 200_000,
                            periods: 120,
                            max_multiplier: 1_000,
                            contract_rate: antelope_state::types::Ratio {
                                numerator: 99,
                                denominator: 100,
                            },
                            expand_rate: antelope_state::types::Ratio {
                                numerator: 1_000,
                                denominator: 999,
                            },
                        },
                        net_limit_parameters: antelope_state::types::ElasticLimitParameters {
                            target: 104_857,
                            max: 1_048_576,
                            periods: 120,
                            max_multiplier: 1_000,
                            contract_rate: antelope_state::types::Ratio {
                                numerator: 99,
                                denominator: 100,
                            },
                            expand_rate: antelope_state::types::Ratio {
                                numerator: 1_000,
                                denominator: 999,
                            },
                        },
                        account_cpu_usage_average_window: 172_800,
                        account_net_usage_average_window: 172_800,
                    })
                    .unwrap();
                }
                blk.put_resource_limits_state(&ResourceLimitsStateRow {
                    pending_cpu_usage: pending_cpu,
                    pending_net_usage: 0,
                    virtual_cpu_limit: 200_000,
                    virtual_net_limit: 1_048_576,
                    ..ResourceLimitsStateRow::default()
                })
                .unwrap();
                for acct in [EOSIO_ACCOUNT, alice] {
                    blk.put_account(&AccountRow {
                        name: acct.as_u64(),
                        creation_date: 0,
                        abi: Vec::new(),
                    })
                    .unwrap();
                    blk.put_account_metadata(&AccountMetadataRow {
                        name: acct.as_u64(),
                        recv_sequence: 0,
                        auth_sequence: 0,
                        code_sequence: 0,
                        abi_sequence: 0,
                        code_hash: [0u8; 32],
                        last_code_update: 0,
                        flags: if acct == EOSIO_ACCOUNT {
                            ACCOUNT_FLAG_PRIVILEGED
                        } else {
                            0
                        },
                        vm_type: 0,
                        vm_version: 0,
                    })
                    .unwrap();
                    blk.put_resource_limits(&ResourceLimitsRow {
                        owner: acct.as_u64(),
                        net_weight: -1,
                        cpu_weight: -1,
                        ram_bytes: -1,
                    })
                    .unwrap();
                    blk.put_resource_usage(&ResourceUsageRow {
                        owner: acct.as_u64(),
                        net_usage: UsageAccumulator::default(),
                        cpu_usage: UsageAccumulator::default(),
                        ram_usage: 0,
                    })
                    .unwrap();
                }

                let native_reg = NativeActionRegistry::spring_shared();
                let admission_reg = ActionAdmissionRegistry::spring_shared();
                let exec_env = BlockExecEnv::new(
                    &spec,
                    sys_accounts,
                    &features,
                    rule_flags,
                    native_reg.as_ref(),
                    admission_reg.as_ref(),
                    &[],
                    &[],
                    0,
                    101,
                    BlockSlot(101),
                    spec.timing.slot_to_timestamp_us(BlockSlot(101)).unwrap(),
                    false,
                    150_000,
                    false,
                );
                if !with_rl_cfg {
                    exec_env.fallback_block_net.set(Some(524_288));
                }
                assert!(!exec_env.defer_block_budget_exhaustion);
                let mut executor = LegacyBlockExecutor::new(
                    ExecutionTier::Wasmi,
                    &WasmConfig::SPRING_DEFAULT,
                    None,
                )
                .unwrap();
                let mut tx_session = blk
                    .begin_undo_session(antelope_state::UndoLevel::Transaction)
                    .unwrap();
                let actions = if only_first {
                    vec![Action {
                        account: alice,
                        name: well_known_name("noop"),
                        authorization: vec![PermissionLevel {
                            actor: alice,
                            permission: well_known_name("active"),
                        }],
                        data: Vec::new(),
                    }]
                } else {
                    // Two distinct authorizers so the `!only_first` pass exercises the multi-account
                    // branch in `validate_and_bill_transaction_resources_cached`.
                    vec![Action {
                        account: alice,
                        name: well_known_name("noop"),
                        authorization: vec![
                            PermissionLevel {
                                actor: alice,
                                permission: well_known_name("active"),
                            },
                            PermissionLevel {
                                actor: EOSIO_ACCOUNT,
                                permission: well_known_name("active"),
                            },
                        ],
                        data: Vec::new(),
                    }]
                };
                let trx = Transaction {
                    header: TransactionHeader {
                        expiration: 1_000_000,
                        ref_block_num: 100,
                        ref_block_prefix: 0,
                        max_net_usage_words: VarUint32(0),
                        max_cpu_usage_ms: 0,
                        delay_sec: VarUint32(0),
                    },
                    context_free_actions: Vec::new(),
                    actions,
                    transaction_extensions: Vec::new(),
                };
                let is_onerror = matches!(billing_mode, TxCpuBillingMode::ValidateOnerror { .. });
                match execute_transaction_body_with_overrides(
                    &mut tx_session,
                    &mut executor.wasm_cache,
                    &exec_env,
                    &trx,
                    &[],
                    Some(Checksum256([0x12; 32])),
                    is_onerror,
                    !is_onerror,
                    false,
                    initial_net,
                    &mut TxDeadline::unbounded(),
                    billing_mode,
                    None,
                    is_onerror.then_some(alice),
                    None,
                ) {
                    Ok(_) => panic!("post-billing block-budget overrun must fail"),
                    Err(err) => err,
                }
            };

            // 1. ValidateScheduledBody — CPU block overrun (10000 us > remaining 5000 us).
            match run_case(
                1_048_576,
                195_000,
                0,
                true,
                TxCpuBillingMode::ValidateScheduledBody {
                    cpu_usage_us: 10_000,
                },
            ) {
                TxExecError::Permanent(ChainError::ValidationFailed { reason, .. }) => {
                    assert_eq!(
                        reason, "billed CPU time (10000 us) exceeds objective limit (5000 us)",
                        "only_first={only_first}"
                    );
                }
                other => panic!(
                    "ValidateScheduledBody CPU overrun must be Permanent ValidationFailed, got {:?}",
                    other.into_chain_error()
                ),
            }

            // 2. ValidateOnerror — CPU block overrun (10000 us > remaining 5000 us).
            match run_case(
                1_048_576,
                195_000,
                0,
                true,
                TxCpuBillingMode::ValidateOnerror {
                    cpu_usage_us: 10_000,
                },
            ) {
                TxExecError::Permanent(ChainError::ValidationFailed { reason, .. }) => {
                    assert_eq!(
                        reason, "billed CPU time (10000 us) exceeds objective limit (5000 us)",
                        "only_first={only_first}"
                    );
                }
                other => panic!(
                    "ValidateOnerror CPU overrun must be Permanent ValidationFailed, got {:?}",
                    other.into_chain_error()
                ),
            }

            // 3. ValidateScheduledBody — NET block overrun (128 bytes > max_block_net_usage 64 bytes).
            match run_case(
                64,
                0,
                128,
                false,
                TxCpuBillingMode::ValidateScheduledBody { cpu_usage_us: 200 },
            ) {
                TxExecError::Permanent(ChainError::ValidationFailed { reason, .. }) => {
                    assert_eq!(
                        reason,
                        "transaction net usage (128 bytes) exceeds objective limit (64 bytes)",
                        "only_first={only_first}"
                    );
                }
                other => panic!(
                    "ValidateScheduledBody NET overrun must be Permanent ValidationFailed, got {:?}",
                    other.into_chain_error()
                ),
            }

            // 4. ValidateOnerror — NET block overrun (128 bytes > max_block_net_usage 64 bytes).
            match run_case(
                64,
                0,
                128,
                false,
                TxCpuBillingMode::ValidateOnerror { cpu_usage_us: 200 },
            ) {
                TxExecError::Permanent(ChainError::ValidationFailed { reason, .. }) => {
                    assert_eq!(
                        reason,
                        "transaction net usage (128 bytes) exceeds objective limit (64 bytes)",
                        "only_first={only_first}"
                    );
                }
                other => panic!(
                    "ValidateOnerror NET overrun must be Permanent ValidationFailed, got {:?}",
                    other.into_chain_error()
                ),
            }
        }
    }
}

#[cfg(test)]
#[path = "sync_call_stage1_tests.rs"]
mod sync_call_stage1_tests;

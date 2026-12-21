//! In-process deterministic Savanna smart contract sandbox with time-travel snapshots,
//! ABI-decoded state diffs, RAM/CPU/NET traces, human-approval proposals, and optional
//! `wasmi == winch` lockstep determinism verification.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::time::Instant;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainController, DetailedBlockOutcome, EOSIO_ACCOUNT,
    ExecutionTier, PermissionLevelWeight, ProduceBlockRequest, ProducedBlockOutcome,
    SavannaChainController, TableBoundKey, TableIndexKind, TableRowsRequest, TransactionTrace,
    put_chain_permission, state_wasm_config_to_frontend, well_known_name, wire_pubkey_to_state,
};
use antelope_crypto::{LocalKeyStore, PrivateKey, sha256};
use antelope_finality::{
    BlsSecretKey, FinalizerAuthority, FinalizerPolicy, SavannaBlockHeaderState,
};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FcDecode, FcEncode, FcReader, FcWriter, FinalityExtension,
    FinalityLeafNode, ForkExtensions, HeaderExtension, IdentitySpec, IncrementalMerkleTree,
    KeyWeight, Name, NetworkSpec, PackedTransaction, PermissionLevel, ProducerAuthority,
    ProducerAuthoritySchedule, QcClaim, SavannaValidState, SignedTransaction, TimingSpec,
    Transaction, TransactionHeader, VarUint32, WirePublicKey,
};
use antelope_state::backend::{DurabilityMode, FinalizedBackend, MemBackend, StorageWriteOp};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, Authority as StateAuthority, ChainConfig, CodeRow,
    DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow,
    KeyWeight as StateKeyWeight, PermissionRow, ProtocolStateRow, Ratio, ResourceLimitsConfigRow,
    ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow, UsageAccumulator,
    WasmConfig as StateWasmConfig,
};
use antelope_state::{
    ChainState, ChainbaseTable, ReversibleLimits, SINGLETON_KEY, StateStore, StorageSlot,
    TableMutation, decode_primary_row_key,
};
use antelope_wasm_frontend::{
    FEAT_ALL, ValidationMode, WasmConfig, WasmFrontend, whitelisted_intrinsics_for_mask,
};
use anyhow::{Context, Result, anyhow, bail};
use rs_abieos::{AbiHandle, Abieos};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::types::{CompileDiagnostic, DiagnosticLevel};

/// Genesis block height used by the deterministic local Savanna chain.
const GENESIS_BLOCK_NUM: u32 = 100;

/// Default initial RAM quota in bytes allocated to pre-funded test accounts (10 MiB).
pub const DEFAULT_ACCOUNT_RAM_BYTES: i64 = 10 * 1024 * 1024;

/// Default per-transaction execution time limit in milliseconds (`150 ms`), above the mainnet
/// `30 ms` speculative producer cap so debug-mode CI runners never spuriously trap
/// cryptographic smart-contract actions (e.g. `mpc.signer::respond`).
pub const DEFAULT_MAX_TRANSACTION_TIME_MS: u64 = 150;

/// Accepted values of [`SandboxConfig::max_transaction_time_ms`]: from 1 ms up to the
/// controller's 30 s validation deadline, which bounds every transaction anyway.
pub const MAX_TRANSACTION_TIME_MS_RANGE: std::ops::RangeInclusive<u64> = 1..=30_000;

/// Block CPU limit (`max_block_cpu_usage`) while the transaction limit stays at or below 150 ms.
const BASE_MAX_BLOCK_CPU_US: u64 = 200_000;

/// Room kept between a raised transaction limit and the block CPU limit, so one transaction is
/// never cut short by the block budget instead of its own limit.
const BLOCK_CPU_HEADROOM_US: u64 = 50_000;

const fn default_max_transaction_time_ms() -> u64 {
    DEFAULT_MAX_TRANSACTION_TIME_MS
}

/// Block CPU limit that goes with a per-transaction limit of `max_transaction_time_us`.
fn max_block_cpu_us(max_transaction_time_us: u64) -> u64 {
    BASE_MAX_BLOCK_CPU_US.max(max_transaction_time_us.saturating_add(BLOCK_CPU_HEADROOM_US))
}

fn configure_playground_controller(
    controller: &mut SavannaChainController<MemBackend>,
    config: &SandboxConfig,
) {
    let max_time_us = config.max_transaction_time_us();
    controller.set_contracts_console(true);
    controller.set_max_transaction_time_us(max_time_us);
    controller.set_read_only_max_transaction_time_us(max_time_us);
}

/// Default pre-funded sandbox account names created at genesis.
pub const DEFAULT_SANDBOX_ACCOUNTS: [&str; 5] = ["eosio", "alice", "bob", "charlie", "dev"];

/// Configuration for booting a [`PlaygroundSandbox`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConfig {
    /// Logical chain name embedded in the synthetic [`ChainSpec`].
    pub chain_name: String,
    /// Block interval in milliseconds (`200` for Alcor-style or `500` for Vaulta/Telos-style).
    pub block_interval_ms: u64,
    /// WebAssembly execution engine tier (defaults to [`ExecutionTier::Winch`]).
    pub execution_tier: ExecutionTier,
    /// Default RAM quota in bytes for pre-funded non-system test accounts (`-1` = unlimited).
    pub default_ram_bytes: i64,
    /// Per-transaction execution time limit in milliseconds (default
    /// [`DEFAULT_MAX_TRANSACTION_TIME_MS`], within [`MAX_TRANSACTION_TIME_MS_RANGE`]). It is the
    /// controller's wall-clock deadline and the genesis `max_transaction_cpu_usage`; the block CPU
    /// limit grows with it. Because it is wall-clock time, two sandboxes running the same calls
    /// can disagree on a slow call under host load: raise it for side-by-side comparisons.
    #[serde(default = "default_max_transaction_time_ms")]
    pub max_transaction_time_ms: u64,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            chain_name: "playground-local".to_owned(),
            block_interval_ms: 500,
            execution_tier: ExecutionTier::Winch,
            default_ram_bytes: DEFAULT_ACCOUNT_RAM_BYTES,
            max_transaction_time_ms: DEFAULT_MAX_TRANSACTION_TIME_MS,
        }
    }
}

impl SandboxConfig {
    /// The per-transaction execution time limit in microseconds.
    #[must_use]
    pub const fn max_transaction_time_us(&self) -> u64 {
        self.max_transaction_time_ms.saturating_mul(1_000)
    }

    /// Checks the settings that have a fixed range.
    pub fn validate(&self) -> Result<()> {
        if !MAX_TRANSACTION_TIME_MS_RANGE.contains(&self.max_transaction_time_ms) {
            bail!(
                "max_transaction_time_ms must be between {} and {} (got {})",
                MAX_TRANSACTION_TIME_MS_RANGE.start(),
                MAX_TRANSACTION_TIME_MS_RANGE.end(),
                self.max_transaction_time_ms
            );
        }
        Ok(())
    }
}

/// Summary of an account resident in the sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSummary {
    pub name: String,
    pub privileged: bool,
    pub ram_quota_bytes: i64,
    pub ram_usage_bytes: i64,
    pub has_code: bool,
    pub code_hash: String,
    pub has_abi: bool,
    pub has_dev_key: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
}

/// Summary of a deployed contract tracked by the sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeployedContractSummary {
    pub account: String,
    pub code_hash: String,
    pub wasm_bytes: usize,
    pub abi_bytes: usize,
    pub has_abi_json: bool,
    pub deployed_at_block: u32,
}

/// Provenance recorded when state is lazily forked from a live Antelope RPC endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkProvenance {
    pub rpc_url: String,
    pub chain_id: String,
    pub head_block_num: u32,
    pub forked_accounts: Vec<String>,
    pub rows_imported: usize,
}

/// High-level runtime status snapshot returned by [`PlaygroundSandbox::status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxStatus {
    pub chain_name: String,
    pub chain_id: String,
    pub head_block_num: u32,
    pub head_block_id: String,
    pub head_block_time_us: i64,
    pub head_block_time_iso: String,
    pub block_interval_ms: u64,
    pub engine: String,
    /// Per-transaction execution time limit in milliseconds ([`SandboxConfig::max_transaction_time_ms`]).
    #[serde(default = "default_max_transaction_time_ms")]
    pub max_transaction_time_ms: u64,
    pub accounts: Vec<AccountSummary>,
    pub deployed_contracts: Vec<DeployedContractSummary>,
    pub snapshot_count: usize,
    pub pending_proposal_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fork_source: Option<ForkProvenance>,
}

/// Result of deploying WASM bytecode + optional ABI via signed `eosio::setcode` + `eosio::setabi`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeployResult {
    pub success: bool,
    pub account: String,
    pub code_hash: String,
    pub wasm_bytes: usize,
    pub abi_bytes: usize,
    pub ram_delta_bytes: i64,
    pub tx_id: String,
    pub block_num: u32,
    pub diagnostics: Vec<CompileDiagnostic>,
}

/// Action authorization pair (`actor@permission`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionAuthorization {
    pub actor: String,
    #[serde(default = "default_active_permission")]
    pub permission: String,
}

fn default_active_permission() -> String {
    "active".to_owned()
}

impl ActionAuthorization {
    /// Creates an `actor@active` authorization entry.
    #[must_use]
    pub fn active(actor: impl Into<String>) -> Self {
        Self {
            actor: actor.into(),
            permission: "active".to_owned(),
        }
    }

    /// Creates an explicit `actor@permission` authorization entry.
    #[must_use]
    pub fn new(actor: impl Into<String>, permission: impl Into<String>) -> Self {
        Self {
            actor: actor.into(),
            permission: permission.into(),
        }
    }
}

/// Request to simulate or execute an action inside [`PlaygroundSandbox`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRequest {
    /// Target contract account name.
    pub account: String,
    /// Action name on `account`.
    pub action: String,
    /// Optional shorthand signing actor (expands to `[actor@active]` when `authorization` is empty).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// Explicit authorization list (defaults to `[actor@active]` or `[account@active]`).
    #[serde(default)]
    pub authorization: Vec<ActionAuthorization>,
    /// JSON arguments automatically ABI-encoded via `rs_abieos` using `account`'s ABI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args_json: Option<Value>,
    /// Raw hexadecimal action payload (used directly when `args_json` is omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hex_data: Option<String>,
    /// When `true`, additionally verifies bit-exact execution against a shadow `wasmi == winch`
    /// [`ExecutionTier::Lockstep`] check.
    #[serde(default)]
    pub verify_lockstep: bool,
}

impl ActionRequest {
    /// Convenience constructor for an ABI-encoded JSON action signed by `actor@active`.
    #[must_use]
    pub fn json(
        account: impl Into<String>,
        action: impl Into<String>,
        actor: impl Into<String>,
        args_json: Value,
    ) -> Self {
        let actor_str = actor.into();
        Self {
            account: account.into(),
            action: action.into(),
            actor: Some(actor_str.clone()),
            authorization: vec![ActionAuthorization::active(actor_str)],
            args_json: Some(args_json),
            hex_data: None,
            verify_lockstep: false,
        }
    }

    /// Convenience constructor for a raw-hex action signed by `actor@active`.
    #[must_use]
    pub fn raw_hex(
        account: impl Into<String>,
        action: impl Into<String>,
        actor: impl Into<String>,
        hex_data: impl Into<String>,
    ) -> Self {
        let actor_str = actor.into();
        Self {
            account: account.into(),
            action: action.into(),
            actor: Some(actor_str.clone()),
            authorization: vec![ActionAuthorization::active(actor_str)],
            args_json: None,
            hex_data: Some(hex_data.into()),
            verify_lockstep: false,
        }
    }

    /// Enables shadow `wasmi == winch` lockstep verification on this request.
    #[must_use]
    pub fn with_lockstep(mut self) -> Self {
        self.verify_lockstep = true;
        self
    }
}

/// Terminal execution classification for an action invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStatus {
    /// Action executed cleanly and satisfied all consensus/auth/RAM checks.
    Executed,
    /// Action terminated with a hard WASM runtime trap (e.g. OOB memory, div-by-zero, unreachable).
    Trapped,
    /// Action was rejected cleanly (`eosio_assert`, missing authority, RAM exceeded, etc.).
    Rejected,
}

/// Nested action/notification trace entry inside [`ExecutionReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionTraceView {
    pub action_ordinal: u32,
    pub creator_action_ordinal: u32,
    pub receiver: String,
    pub account: String,
    pub action: String,
    pub authorization: Vec<ActionAuthorization>,
    pub hex_data: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoded_json: Option<Value>,
    pub return_value_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_value_json: Option<Value>,
    pub console: String,
    pub elapsed_us: u64,
    pub executed_wasm: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inline_traces: Vec<ActionTraceView>,
}

/// Kind of multi-index primary table row mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffKind {
    Inserted,
    Modified,
    Erased,
}

/// Exact BEFORE vs AFTER multi-index table row diff with optional ABI-decoded JSON payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableRowDiff {
    pub kind: DiffKind,
    pub code: String,
    pub scope: String,
    pub scope_raw: u64,
    pub table: String,
    pub primary_key: u64,
    pub primary_key_name: String,
    pub payer: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before_payer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before_json: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after_json: Option<Value>,
}

/// Per-account RAM usage delta across an action/transaction execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRamDelta {
    pub account: String,
    pub before_bytes: i64,
    pub after_bytes: i64,
    pub delta_bytes: i64,
}

/// Structured human + AI-agent diagnostic hint explaining execution failures or anomalies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionDiagnostic {
    pub level: DiagnosticLevel,
    pub code: String,
    pub message: String,
    pub hint: String,
}

/// Complete JSON-serializable execution report returned by `simulate_action` and `execute_action`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionReport {
    pub tx_id: String,
    pub block_num: u32,
    pub simulated: bool,
    pub status: ExecutionStatus,
    pub elapsed_us: u64,
    pub engine: String,
    pub lockstep_verified: bool,
    pub console: String,
    pub action_traces: Vec<ActionTraceView>,
    pub state_diffs: Vec<TableRowDiff>,
    pub ram_deltas: Vec<AccountRamDelta>,
    pub diagnostics: Vec<ActionDiagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trap_kind: Option<String>,
}

/// Single primary-index table row returned by [`PlaygroundSandbox::query_table`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableRowView {
    pub primary_key: u64,
    pub primary_key_name: String,
    pub payer: String,
    pub raw_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub json: Option<Value>,
}

/// Result returned by [`PlaygroundSandbox::query_table`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableQueryResult {
    pub code: String,
    pub scope: String,
    pub scope_raw: u64,
    pub table: String,
    pub rows: Vec<TableRowView>,
    pub more: bool,
    pub next_key: String,
}

/// Largest number of empty blocks one [`PlaygroundSandbox::advance_blocks`] call may produce.
pub const MAX_ADVANCE_BLOCKS: u32 = 100_000;

/// Longest wait one [`PlaygroundSandbox::advance_time`] call may skip: ten years.
pub const MAX_ADVANCE_SECONDS: u32 = 10 * 365 * 24 * 60 * 60;

/// Reversible blocks the sandbox keeps before folding them into its base state.
const MAX_REVERSIBLE_HISTORY_BLOCKS: usize = 256;

/// Bytes of reversible history the sandbox keeps before folding it into its base state. A block's
/// share of the history grows with the height of the chain, so on a tall chain the byte budget
/// of the state store runs out long before [`MAX_REVERSIBLE_HISTORY_BLOCKS`] blocks.
const MAX_REVERSIBLE_HISTORY_BYTES: usize = 192 * 1024 * 1024;

/// Table query with an index, key bounds and direction, for [`PlaygroundSandbox::query_table_rows`].
///
/// `index_position` is 1 for the primary index and 2 or more for secondary indexes, in the order
/// the contract declares them. `key_type` names the kind of that index: `i64` (or `name`),
/// `i128`, or `i256` (also `sha256`). Bounds are inclusive. A 64-bit bound is a decimal number,
/// an account name or a token symbol code; a 128-bit bound is a decimal number or `0x` hex; a
/// 256-bit bound is 64 hex digits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableQuery {
    pub code: String,
    #[serde(default)]
    pub scope: String,
    pub table: String,
    #[serde(default = "default_index_position")]
    pub index_position: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lower_bound: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upper_bound: Option<String>,
    #[serde(default)]
    pub limit: u32,
    #[serde(default)]
    pub reverse: bool,
}

const fn default_index_position() -> u8 {
    1
}

impl TableQuery {
    /// Query over the primary index of `(code, scope, table)` with no bounds.
    #[must_use]
    pub fn primary(
        code: impl Into<String>,
        scope: impl Into<String>,
        table: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            scope: scope.into(),
            table: table.into(),
            index_position: 1,
            key_type: None,
            lower_bound: None,
            upper_bound: None,
            limit: 100,
            reverse: false,
        }
    }

    /// Switches the query to a secondary index (`index_position` 2 is the first one declared).
    #[must_use]
    pub fn index(mut self, index_position: u8, key_type: impl Into<String>) -> Self {
        self.index_position = index_position;
        self.key_type = Some(key_type.into());
        self
    }

    /// Sets inclusive key bounds.
    #[must_use]
    pub fn bounds(mut self, lower: Option<&str>, upper: Option<&str>) -> Self {
        self.lower_bound = lower.map(str::to_owned);
        self.upper_bound = upper.map(str::to_owned);
        self
    }

    #[must_use]
    pub fn limit(mut self, limit: u32) -> Self {
        self.limit = limit;
        self
    }

    #[must_use]
    pub fn reversed(mut self) -> Self {
        self.reverse = true;
        self
    }
}

/// Summary metadata for a saved time-travel snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotSummary {
    pub label: String,
    pub block_num: u32,
    pub block_id: String,
    pub timestamp_us: i64,
    pub account_count: usize,
    pub contract_count: usize,
    pub state_entries: usize,
    pub created_order: u64,
}

/// Lifecycle state of a human-approval gate [`Proposal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalStatus {
    Pending,
    Approved,
    Rejected,
}

/// Input submitted by an AI agent or developer to queue a human-approval gate proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalInput {
    pub title: String,
    pub summary: String,
    pub proposed_by: String,
    pub target_account: String,
    #[serde(default)]
    pub actions: Vec<ActionRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dry_run_report: Option<ExecutionReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fuzz_summary: Option<Value>,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub metadata: Value,
}

/// Audited proposal tracked by the sandbox's human-approval gate queue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    pub id: String,
    pub status: ProposalStatus,
    pub created_at_block: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_at_block: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_note: Option<String>,
    pub input: ProposalInput,
}

/// Imported permission record used by [`PlaygroundSandbox::import_forked_account`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedPermission {
    pub perm_name: Name,
    pub parent: Name,
    pub required_auth: Authority,
}

/// Imported primary-index multi-index row used by [`PlaygroundSandbox::import_forked_account`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedTableRow {
    pub scope: u64,
    pub table: Name,
    pub primary_key: u64,
    pub payer: Name,
    pub data: Vec<u8>,
}

/// Complete forked account bundle ready to install atomically into [`PlaygroundSandbox`].
#[derive(Debug, Clone)]
pub struct ForkedAccountImport {
    pub account: Name,
    pub ram_quota: i64,
    pub privileged: bool,
    pub permissions: Vec<ImportedPermission>,
    pub wasm: Vec<u8>,
    pub abi: Vec<u8>,
    pub abi_json: Option<String>,
    pub table_rows: Vec<ImportedTableRow>,
    pub provenance: ForkProvenance,
}

/// Internal full snapshot record supporting both fast-path linear rewind and arbitrary branching.
#[derive(Clone)]
struct SavedSnapshot {
    summary: SnapshotSummary,
    head_block_id: Checksum256,
    mutation_epoch: u64,
    ops: Vec<StorageWriteOp>,
    keys: BTreeMap<Name, PrivateKey>,
    abi_json_registry: BTreeMap<Name, String>,
    deployed_contracts: BTreeMap<Name, DeployedContractSummary>,
    fork_source: Option<ForkProvenance>,
}

/// Pure in-process deterministic Savanna Antelope smart contract sandbox.
pub struct PlaygroundSandbox {
    config: SandboxConfig,
    spec: ChainSpec,
    chain_id: Checksum256,
    controller: SavannaChainController<MemBackend>,
    block_signer: LocalKeyStore,
    keys: BTreeMap<Name, PrivateKey>,
    abi_json_registry: BTreeMap<Name, String>,
    deployed_contracts: BTreeMap<Name, DeployedContractSummary>,
    snapshots: BTreeMap<String, SavedSnapshot>,
    next_snapshot_order: u64,
    proposals: Vec<Proposal>,
    next_proposal_seq: u64,
    fork_source: Option<ForkProvenance>,
    /// Tracks `(block_num -> block_id)` on the current linear chain since the last direct rebuild,
    /// enabling microsecond fast-path snapshot reverts via `pop_head_block()` while keeping
    /// the compiled WASM module cache hot.
    linear_blocks: BTreeMap<u32, Checksum256>,
    /// Incremented whenever non-block direct state mutations or full snapshot rebuilds occur.
    mutation_epoch: u64,
}

impl PlaygroundSandbox {
    /// Boots a fresh deterministic local Savanna chain with pre-funded system and test accounts
    /// (`eosio`, `alice`, `bob`, `charlie`, `dev`) and deterministic `K1` dev keypairs.
    pub fn new(config: SandboxConfig) -> Result<Self> {
        let GenesisBoot {
            spec,
            chain_id,
            controller,
            block_signer,
            keys,
        } = boot_genesis(&config)?;
        let head = controller.head();
        let mut linear_blocks = BTreeMap::new();
        linear_blocks.insert(head.block_num, head.block_id);
        Ok(Self {
            config,
            spec,
            chain_id,
            controller,
            block_signer,
            keys,
            abi_json_registry: BTreeMap::new(),
            deployed_contracts: BTreeMap::new(),
            snapshots: BTreeMap::new(),
            next_snapshot_order: 1,
            proposals: Vec::new(),
            next_proposal_seq: 1,
            fork_source: None,
            linear_blocks,
            mutation_epoch: 0,
        })
    }

    /// Reboots the sandbox back to a clean deterministic genesis state, clearing snapshots,
    /// deployed contracts, and fork provenance.
    pub fn reset(&mut self) -> Result<SandboxStatus> {
        let GenesisBoot {
            spec,
            chain_id,
            controller,
            block_signer,
            keys,
        } = boot_genesis(&self.config)?;
        let head = controller.head();
        self.spec = spec;
        self.chain_id = chain_id;
        self.controller = controller;
        self.block_signer = block_signer;
        self.keys = keys;
        self.abi_json_registry.clear();
        self.deployed_contracts.clear();
        self.snapshots.clear();
        self.next_snapshot_order = 1;
        self.fork_source = None;
        self.linear_blocks.clear();
        self.linear_blocks.insert(head.block_num, head.block_id);
        self.mutation_epoch = self.mutation_epoch.saturating_add(1);
        self.status()
    }

    /// Returns the active [`SandboxConfig`].
    #[must_use]
    pub fn config(&self) -> &SandboxConfig {
        &self.config
    }

    /// Returns the active [`ExecutionTier`].
    #[must_use]
    pub fn execution_tier(&self) -> ExecutionTier {
        self.controller.execution_tier()
    }

    /// Returns a deterministic development `K1` [`PrivateKey`] derived from `account`.
    pub fn derive_dev_key(account: &str) -> Result<PrivateKey> {
        let digest = sha256(format!("antelope-playground:dev-k1:{account}").as_bytes());
        PrivateKey::from_k1_bytes(*digest.as_bytes())
            .map_err(|e| anyhow!("failed deriving deterministic K1 dev key for '{account}': {e}"))
    }

    /// Registers an additional or overridden signing key for `account` in the sandbox keyring.
    pub fn add_dev_key(&mut self, account: &str, key: PrivateKey) -> Result<String> {
        let name = parse_name(account)?;
        let pub_str = format_wire_public_key(&key.public_key())?;
        self.keys.insert(name, key);
        Ok(pub_str)
    }

    /// Returns the formatted `PUB_K1_...` public key for `account` if stored in the sandbox keyring.
    #[must_use]
    pub fn account_public_key(&self, account: &str) -> Option<String> {
        let name = Name::from_str(account).ok()?;
        let sk = self.keys.get(&name)?;
        format_wire_public_key(&sk.public_key()).ok()
    }

    /// Returns `true` if `account` exists in the sandbox's live state.
    #[must_use]
    pub fn has_account(&self, account: &str) -> bool {
        let Ok(name) = Name::from_str(account) else {
            return false;
        };
        self.controller
            .state()
            .get_account(name.as_u64())
            .ok()
            .flatten()
            .is_some()
    }

    /// Returns the cached ABI JSON string for `account`, if available.
    #[must_use]
    pub fn abi_json(&self, account: &str) -> Option<&str> {
        let name = Name::from_str(account).ok()?;
        self.abi_json_registry.get(&name).map(String::as_str)
    }

    /// Returns a JSON-ready status summary of the live sandbox chain.
    pub fn status(&self) -> Result<SandboxStatus> {
        let head = self.controller.head();
        let head_time_us = self
            .spec
            .timing
            .slot_to_timestamp_us(head.slot)
            .unwrap_or(0);
        let accounts = self.collect_account_summaries()?;
        let deployed_contracts = self.deployed_contracts.values().cloned().collect();
        let pending_proposal_count = self
            .proposals
            .iter()
            .filter(|p| p.status == ProposalStatus::Pending)
            .count();

        Ok(SandboxStatus {
            chain_name: self.config.chain_name.clone(),
            chain_id: self.chain_id.to_string(),
            head_block_num: head.block_num,
            head_block_id: head.block_id.to_string(),
            head_block_time_us: head_time_us,
            head_block_time_iso: format_time_point_us(head_time_us),
            block_interval_ms: self.spec.timing.block_interval_ms,
            engine: self.controller.execution_tier().as_str().to_owned(),
            max_transaction_time_ms: self.config.max_transaction_time_ms,
            accounts,
            deployed_contracts,
            snapshot_count: self.snapshots.len(),
            pending_proposal_count,
            fork_source: self.fork_source.clone(),
        })
    }

    /// Creates a new sandbox account with a deterministic `K1` dev keypair and explicit RAM quota
    /// (`ram_bytes = -1` for unlimited, or a positive byte ceiling) via a real signed
    /// `eosio::newaccount` Savanna transaction.
    pub fn create_account(&mut self, name: &str, ram_bytes: i64) -> Result<AccountSummary> {
        let acct_name = parse_name(name)?;
        if acct_name.is_empty() {
            bail!("account name cannot be empty");
        }
        if self
            .controller
            .state()
            .get_account(acct_name.as_u64())?
            .is_some()
        {
            bail!("account '{acct_name}' already exists");
        }

        let sk = Self::derive_dev_key(&acct_name.to_string())?;
        let pk = sk.public_key();
        let auth = Authority {
            threshold: 1,
            keys: vec![KeyWeight { key: pk, weight: 1 }],
            accounts: Vec::new(),
            waits: Vec::new(),
        };

        let mut payload = FcWriter::new();
        EOSIO_ACCOUNT
            .fc_encode(&mut payload)
            .map_err(|e| anyhow!("encode newaccount creator: {e}"))?;
        acct_name
            .fc_encode(&mut payload)
            .map_err(|e| anyhow!("encode newaccount name: {e}"))?;
        auth.fc_encode(&mut payload)
            .map_err(|e| anyhow!("encode newaccount owner auth: {e}"))?;
        auth.fc_encode(&mut payload)
            .map_err(|e| anyhow!("encode newaccount active auth: {e}"))?;

        let action = Action {
            account: EOSIO_ACCOUNT,
            name: well_known_name("newaccount"),
            authorization: vec![PermissionLevel {
                actor: EOSIO_ACCOUNT,
                permission: well_known_name("active"),
            }],
            data: payload.into_bytes(),
        };

        let packed = self.build_signed_transaction(vec![action])?;
        let produced = self.produce_single_tx_block(packed)?;
        if let Some(rej) = produced.rejected_transactions.first() {
            let _ = self.controller.pop_head_block();
            bail!("eosio::newaccount({acct_name}) rejected: {}", rej.reason);
        }
        self.record_head_linear_block();
        self.keys.insert(acct_name, sk);

        // Apply explicit finite RAM quota when requested (native `newaccount` defaults to -1).
        if ram_bytes >= 0 {
            self.apply_direct_state_mutation(|state| {
                state.put_resource_limits(&ResourceLimitsRow {
                    owner: acct_name.as_u64(),
                    net_weight: -1,
                    cpu_weight: -1,
                    ram_bytes,
                })?;
                Ok(())
            })?;
        }

        self.account_summary(acct_name)?
            .ok_or_else(|| anyhow!("account '{acct_name}' missing immediately after creation"))
    }

    /// Deploys a WebAssembly contract and optional ABI onto `account` by executing real signed
    /// `eosio::setcode` + `eosio::setabi` actions inside [`SavannaChainController`].
    ///
    /// Performs strict Spring `(0, 0)` MVP validation via `antelope-wasm-frontend` so invalid
    /// modules return structured [`CompileDiagnostic`] errors cleanly.
    pub fn deploy_contract(
        &mut self,
        account: &str,
        wasm_bytes: &[u8],
        abi_json: Option<&str>,
        abi_binary: &[u8],
    ) -> Result<DeployResult> {
        let acct_name = parse_name(account)?;
        if self
            .controller
            .state()
            .get_account(acct_name.as_u64())?
            .is_none()
        {
            bail!("cannot deploy contract: account '{acct_name}' does not exist");
        }

        // Resolve ABI bytes & ABI JSON pair (accepting either or both).
        let (resolved_abi_bin, resolved_abi_json) = resolve_abi_pair(abi_json, abi_binary)
            .with_context(|| {
                format!("failed resolving ABI for contract deployment on '{acct_name}'")
            })?;

        let code_hash = if wasm_bytes.is_empty() {
            Checksum256::ZERO
        } else {
            sha256(wasm_bytes)
        };

        // Pre-validate non-empty WASM against Spring `(0, 0)` rules to surface rich diagnostics.
        if !wasm_bytes.is_empty() {
            let wasm_cfg = self.current_wasm_config()?;
            let wl = whitelisted_intrinsics_for_mask(FEAT_ALL);
            if let Err(err) = WasmFrontend::for_wasmi().validate(
                code_hash,
                wasm_bytes,
                ValidationMode::Setcode,
                &wasm_cfg,
                &wl,
            ) {
                let diag = compile_diag_for_wasm_error(&err.to_string());
                return Ok(DeployResult {
                    success: false,
                    account: acct_name.to_string(),
                    code_hash: code_hash.to_string(),
                    wasm_bytes: wasm_bytes.len(),
                    abi_bytes: resolved_abi_bin.len(),
                    ram_delta_bytes: 0,
                    tx_id: String::new(),
                    block_num: self.controller.head().block_num,
                    diagnostics: vec![diag],
                });
            }
        }

        let existing_hash = self
            .controller
            .get_code_hash(acct_name)?
            .unwrap_or(Checksum256::ZERO);
        let existing_abi = self
            .controller
            .get_abi_bytes(acct_name)?
            .unwrap_or_default();

        let mut actions = Vec::new();
        let active = well_known_name("active");
        let auth = vec![PermissionLevel {
            actor: acct_name,
            permission: active,
        }];

        // Avoid Spring's `contract is already running this version of code` error when only
        // updating ABI or re-deploying identical bytes.
        let need_setcode = code_hash != existing_hash;
        if need_setcode {
            let mut w = FcWriter::new();
            acct_name
                .fc_encode(&mut w)
                .map_err(|e| anyhow!("encode setcode account: {e}"))?;
            0u8.fc_encode(&mut w)
                .map_err(|e| anyhow!("encode setcode vmtype: {e}"))?;
            0u8.fc_encode(&mut w)
                .map_err(|e| anyhow!("encode setcode vmversion: {e}"))?;
            w.write_bytes(wasm_bytes)
                .map_err(|e| anyhow!("encode setcode bytes: {e}"))?;
            actions.push(Action {
                account: EOSIO_ACCOUNT,
                name: well_known_name("setcode"),
                authorization: auth.clone(),
                data: w.into_bytes(),
            });
        }

        let need_setabi = !resolved_abi_bin.is_empty() && resolved_abi_bin != existing_abi;
        if need_setabi {
            let mut w = FcWriter::new();
            acct_name
                .fc_encode(&mut w)
                .map_err(|e| anyhow!("encode setabi account: {e}"))?;
            w.write_bytes(&resolved_abi_bin)
                .map_err(|e| anyhow!("encode setabi bytes: {e}"))?;
            actions.push(Action {
                account: EOSIO_ACCOUNT,
                name: well_known_name("setabi"),
                authorization: auth,
                data: w.into_bytes(),
            });
        }

        if actions.is_empty() {
            if let Some(json_str) = resolved_abi_json {
                self.abi_json_registry.insert(acct_name, json_str);
            }
            return Ok(DeployResult {
                success: true,
                account: acct_name.to_string(),
                code_hash: code_hash.to_string(),
                wasm_bytes: wasm_bytes.len(),
                abi_bytes: resolved_abi_bin.len(),
                ram_delta_bytes: 0,
                tx_id: String::new(),
                block_num: self.controller.head().block_num,
                diagnostics: vec![CompileDiagnostic {
                    level: DiagnosticLevel::Info,
                    code: "contract_unchanged".to_owned(),
                    message: format!(
                        "contract '{acct_name}' already matches code_hash {code_hash} and ABI"
                    ),
                    line: None,
                    column: None,
                    hint: None,
                }],
            });
        }

        let packed = self.build_signed_transaction(actions)?;
        let produced = self.produce_single_tx_block(packed)?;

        if let Some(rej) = produced.rejected_transactions.first() {
            let _ = self.controller.pop_head_block();
            let diag = compile_diag_for_wasm_error(&rej.reason);
            return Ok(DeployResult {
                success: false,
                account: acct_name.to_string(),
                code_hash: code_hash.to_string(),
                wasm_bytes: wasm_bytes.len(),
                abi_bytes: resolved_abi_bin.len(),
                ram_delta_bytes: 0,
                tx_id: rej.trx_id.to_string(),
                block_num: self.controller.head().block_num,
                diagnostics: vec![diag],
            });
        }

        self.record_head_linear_block();
        let block_num = produced.detailed.outcome.block_num;
        let tx_id = produced
            .included_trx_ids
            .first()
            .map(ToString::to_string)
            .unwrap_or_default();
        let ram_delta_bytes: i64 = produced
            .detailed
            .transaction_traces
            .first()
            .map(|t| {
                t.action_traces
                    .iter()
                    .flat_map(|at| at.account_ram_deltas.values().copied())
                    .sum()
            })
            .unwrap_or(0);

        if let Some(json_str) = resolved_abi_json {
            self.abi_json_registry.insert(acct_name, json_str);
        }
        if code_hash == Checksum256::ZERO {
            self.deployed_contracts.remove(&acct_name);
        } else {
            self.deployed_contracts.insert(
                acct_name,
                DeployedContractSummary {
                    account: acct_name.to_string(),
                    code_hash: code_hash.to_string(),
                    wasm_bytes: wasm_bytes.len(),
                    abi_bytes: resolved_abi_bin.len(),
                    has_abi_json: self.abi_json_registry.contains_key(&acct_name),
                    deployed_at_block: block_num,
                },
            );
        }

        Ok(DeployResult {
            success: true,
            account: acct_name.to_string(),
            code_hash: code_hash.to_string(),
            wasm_bytes: wasm_bytes.len(),
            abi_bytes: resolved_abi_bin.len(),
            ram_delta_bytes,
            tx_id,
            block_num,
            diagnostics: Vec::new(),
        })
    }

    /// Executes an action speculatively without mutating persistent sandbox state, returning full
    /// console output, nested traces, exact BEFORE -> AFTER ABI-decoded `state_diffs`, RAM deltas,
    /// diagnostics, and optional shadow `wasmi == winch` lockstep verification.
    pub fn simulate_action(&mut self, req: ActionRequest) -> Result<ExecutionReport> {
        self.run_action_inner(req, true)
    }

    /// Executes an action and commits a real Savanna block to the sandbox chain (reverting cleanly
    /// if the transaction rejects or traps), returning full console output, nested traces, exact
    /// BEFORE -> AFTER ABI-decoded `state_diffs`, RAM deltas, and diagnostics.
    pub fn execute_action(&mut self, req: ActionRequest) -> Result<ExecutionReport> {
        self.run_action_inner(req, false)
    }

    /// Executes several actions as one transaction without mutating persistent sandbox state.
    /// Either every action applies or none does, exactly as on chain.
    pub fn simulate_transaction(&mut self, actions: &[ActionRequest]) -> Result<ExecutionReport> {
        self.run_actions_inner(actions, true)
    }

    /// Executes several actions as one transaction and commits a real Savanna block. Either every
    /// action applies or none does, exactly as on chain.
    pub fn execute_transaction(&mut self, actions: &[ActionRequest]) -> Result<ExecutionReport> {
        self.run_actions_inner(actions, false)
    }

    /// Lets the contract deployed on `account` send inline actions as `account@active`, by adding
    /// `account@eosio.code` to its `active` permission through a real signed `eosio::updateauth`.
    ///
    /// A contract needs this before it can, for example, transfer tokens it holds. The account's
    /// dev key stays on the permission, so the account can still sign its own transactions.
    pub fn grant_code_permission(&mut self, account: &str) -> Result<()> {
        self.grant_code_permission_to(account, &[account])
    }

    /// Lets the contracts deployed on `contracts` send inline actions as `account@active`, by
    /// putting `contract@eosio.code` of each of them on the `active` permission of `account`
    /// through a real signed `eosio::updateauth`. The list replaces any earlier grant, so name
    /// `account` itself in it to keep its own contract able to act.
    ///
    /// This is how a contract pays out of a balance held by another account, for example a
    /// separate treasury or rewards account. The account's dev key stays on the permission.
    pub fn grant_code_permission_to(&mut self, account: &str, contracts: &[&str]) -> Result<()> {
        let acct_name = parse_name(account)?;
        let Some(sk) = self.keys.get(&acct_name) else {
            bail!(
                "no dev signing key registered for '{acct_name}' in sandbox keyring; create the account in the sandbox or call `add_dev_key` first"
            );
        };
        if contracts.is_empty() {
            bail!("name at least one contract account to grant `{acct_name}@active` to");
        }
        // An authority lists its accounts in ascending order, each once.
        let mut code_accounts = Vec::with_capacity(contracts.len());
        for contract in contracts {
            let contract_name = parse_name(contract)?;
            if !self.has_account(&contract_name.to_string()) {
                bail!("contract account '{contract_name}' does not exist in the sandbox");
            }
            code_accounts.push(contract_name);
        }
        code_accounts.sort_by_key(|name| name.as_u64());
        code_accounts.dedup();
        let active = well_known_name("active");
        let auth = Authority {
            threshold: 1,
            keys: vec![KeyWeight {
                key: sk.public_key(),
                weight: 1,
            }],
            accounts: code_accounts
                .into_iter()
                .map(|actor| PermissionLevelWeight {
                    permission: PermissionLevel {
                        actor,
                        permission: well_known_name("eosio.code"),
                    },
                    weight: 1,
                })
                .collect(),
            waits: Vec::new(),
        };

        let mut payload = FcWriter::new();
        acct_name
            .fc_encode(&mut payload)
            .map_err(|e| anyhow!("encode updateauth account: {e}"))?;
        active
            .fc_encode(&mut payload)
            .map_err(|e| anyhow!("encode updateauth permission: {e}"))?;
        well_known_name("owner")
            .fc_encode(&mut payload)
            .map_err(|e| anyhow!("encode updateauth parent: {e}"))?;
        auth.fc_encode(&mut payload)
            .map_err(|e| anyhow!("encode updateauth authority: {e}"))?;

        let action = Action {
            account: EOSIO_ACCOUNT,
            name: well_known_name("updateauth"),
            authorization: vec![PermissionLevel {
                actor: acct_name,
                permission: active,
            }],
            data: payload.into_bytes(),
        };
        let packed = self.build_signed_transaction(vec![action])?;
        let produced = self.produce_single_tx_block(packed)?;
        if let Some(rej) = produced.rejected_transactions.first() {
            let _ = self.controller.pop_head_block();
            bail!(
                "eosio::updateauth({acct_name}@active) rejected: {}",
                rej.reason
            );
        }
        self.record_head_linear_block();
        Ok(())
    }

    /// Produces `count` empty blocks, moving chain time forward by `count` block intervals.
    ///
    /// Use it to test anything that depends on time or block height: expiry, vesting, cooldowns.
    pub fn advance_blocks(&mut self, count: u32) -> Result<SandboxStatus> {
        if count > MAX_ADVANCE_BLOCKS {
            bail!(
                "cannot advance more than {MAX_ADVANCE_BLOCKS} blocks in one call (asked for {count})"
            );
        }
        for _ in 0..count {
            self.produce_block_with(Vec::new())?;
            self.record_head_linear_block();
        }
        self.status()
    }

    /// Moves chain time forward by `seconds` with a single empty block: the block is produced at
    /// a later slot and the slots in between stay empty, as on a chain whose producers missed
    /// them. Block height goes up by one.
    ///
    /// Use it for long waits (hours, days, months): [`Self::advance_blocks`] produces every
    /// block, which costs time and memory that grow with the height of the chain. A wait shorter
    /// than one block interval still produces the next block.
    pub fn advance_time(&mut self, seconds: u32) -> Result<SandboxStatus> {
        if seconds == 0 {
            bail!("seconds must be greater than zero");
        }
        if seconds > MAX_ADVANCE_SECONDS {
            bail!(
                "cannot skip more than {MAX_ADVANCE_SECONDS} seconds in one call (asked for {seconds})"
            );
        }
        let slots = (u64::from(seconds) * 1000 / self.spec.timing.block_interval_ms).max(1);
        let slots = u32::try_from(slots)
            .map_err(|_| anyhow!("{seconds} seconds is more slots than a block can skip"))?;
        self.produce_block_after(slots, Vec::new())?;
        self.record_head_linear_block();
        self.status()
    }

    /// Queries primary-index rows of `(code, scope, table)` returning both raw hex bytes and
    /// `rs_abieos` ABI-decoded JSON objects when an ABI is deployed on `code`.
    pub fn query_table(
        &self,
        code: &str,
        scope: &str,
        table: &str,
        limit: u32,
    ) -> Result<TableQueryResult> {
        self.query_table_rows(&TableQuery::primary(code, scope, table).limit(limit))
    }

    /// Queries rows of a contract table through any of its indexes, with optional inclusive key
    /// bounds and reverse order. Rows come back in the order of the chosen index.
    pub fn query_table_rows(&self, query: &TableQuery) -> Result<TableQueryResult> {
        let code_name = parse_name(&query.code)?;
        let table_name = parse_name(&query.table)?;
        let scope_raw = parse_scope_u64(&query.scope)?;
        let index_kind = resolve_index_kind(query.index_position, query.key_type.as_deref())?;
        let lower_bound = query
            .lower_bound
            .as_deref()
            .map(|b| parse_bound_key(index_kind, b))
            .transpose()?;
        let upper_bound = query
            .upper_bound
            .as_deref()
            .map(|b| parse_bound_key(index_kind, b))
            .transpose()?;
        let req = TableRowsRequest {
            code: code_name,
            scope: scope_raw,
            table: table_name,
            index_position: query.index_position,
            index_kind,
            lower_bound,
            upper_bound,
            limit: query.limit,
            reverse: query.reverse,
            show_payer: true,
        };
        let raw = self.controller.get_table_rows_raw(&req)?;

        let mut abi_handle = self
            .controller
            .get_abi_bytes(code_name)?
            .filter(|b| !b.is_empty())
            .and_then(|b| AbiHandle::from_bin(&b).ok());

        let mut rows = Vec::with_capacity(raw.rows.len());
        for row in raw.rows {
            let json = abi_handle
                .as_mut()
                .and_then(|h| h.decode_table_row(table_name.as_u64(), &row.data).ok())
                .and_then(|s| serde_json::from_str::<Value>(&s).ok());
            rows.push(TableRowView {
                primary_key: row.primary_key,
                primary_key_name: Name::from_raw(row.primary_key).to_string(),
                payer: row.payer.to_string(),
                raw_hex: hex::encode(&row.data),
                json,
            });
        }

        Ok(TableQueryResult {
            code: code_name.to_string(),
            scope: format_scope(scope_raw),
            scope_raw,
            table: table_name.to_string(),
            rows,
            more: raw.more,
            next_key: raw.next_key,
        })
    }

    /// Captures a complete deterministic time-travel snapshot of the sandbox (`ChainState`,
    /// Savanna `HeaderState` + `ValidState`, keyring, ABI registry, and contract metadata).
    pub fn take_snapshot(&mut self, label: &str) -> Result<SnapshotSummary> {
        let trimmed = label.trim();
        if trimmed.is_empty() {
            bail!("snapshot label cannot be empty");
        }
        let ops = self.capture_merged_state_ops()?;
        let head = self.controller.head();
        let timestamp_us = self
            .spec
            .timing
            .slot_to_timestamp_us(head.slot)
            .unwrap_or(0);
        let account_count = self.count_accounts()?;
        let created_order = self.next_snapshot_order;
        self.next_snapshot_order = self.next_snapshot_order.saturating_add(1);

        let summary = SnapshotSummary {
            label: trimmed.to_owned(),
            block_num: head.block_num,
            block_id: head.block_id.to_string(),
            timestamp_us,
            account_count,
            contract_count: self.deployed_contracts.len(),
            state_entries: ops.len(),
            created_order,
        };
        self.snapshots.insert(
            trimmed.to_owned(),
            SavedSnapshot {
                summary: summary.clone(),
                head_block_id: head.block_id,
                mutation_epoch: self.mutation_epoch,
                ops,
                keys: self.keys.clone(),
                abi_json_registry: self.abi_json_registry.clone(),
                deployed_contracts: self.deployed_contracts.clone(),
                fork_source: self.fork_source.clone(),
            },
        );
        Ok(summary)
    }

    /// Reverts the sandbox cleanly to the named snapshot.
    ///
    /// Uses a microsecond fast-path (`pop_head_block`) preserving the hot compiled WASM module
    /// cache whenever the current chain is a linear descendant of the snapshot, and seamlessly
    /// falls back to full deep-cloned `ChainState<MemBackend>` restoration for arbitrary
    /// non-linear time-travel jumps across branches.
    pub fn revert_snapshot(&mut self, label: &str) -> Result<SandboxStatus> {
        let trimmed = label.trim();
        let snap = self
            .snapshots
            .get(trimmed)
            .cloned()
            .ok_or_else(|| anyhow!("snapshot '{trimmed}' not found"))?;

        let cur_head = self.controller.head();
        let target_bn = snap.summary.block_num;
        let can_fast_rewind = snap.mutation_epoch == self.mutation_epoch
            && cur_head.block_num >= target_bn
            && self.linear_blocks.get(&target_bn) == Some(&snap.head_block_id)
            && self.controller.reversible_history_len()
                >= (cur_head.block_num.saturating_sub(target_bn) as usize);

        if can_fast_rewind {
            let steps = cur_head.block_num.saturating_sub(target_bn);
            for _ in 0..steps {
                let popped = self.controller.pop_head_block()?;
                if let Some((bn, _)) = popped {
                    self.linear_blocks.remove(&bn);
                } else {
                    break;
                }
            }
            if self.controller.head().block_num == target_bn
                && self.controller.head().block_id == snap.head_block_id
            {
                self.keys = snap.keys;
                self.abi_json_registry = snap.abi_json_registry;
                self.deployed_contracts = snap.deployed_contracts;
                self.fork_source = snap.fork_source;
                return self.status();
            }
        }

        // Full arbitrary time-travel rebuild from deep-cloned state snapshot.
        let mut new_state = ChainState::new_in_memory(playground_reversible_limits());
        new_state
            .backend()
            .apply_batch(&snap.ops, Some(DurabilityMode::Deferred))?;
        new_state.set_committed_lib_block_num(target_bn);

        let mut new_ctrl = SavannaChainController::from_chain_state_with_tier(
            self.spec.clone(),
            new_state,
            self.config.execution_tier,
        )?;
        configure_playground_controller(&mut new_ctrl, &self.config);

        self.controller = new_ctrl;
        self.keys = snap.keys;
        self.abi_json_registry = snap.abi_json_registry;
        self.deployed_contracts = snap.deployed_contracts;
        self.fork_source = snap.fork_source;
        self.mutation_epoch = self.mutation_epoch.saturating_add(1);
        self.linear_blocks.clear();
        let head = self.controller.head();
        self.linear_blocks.insert(head.block_num, head.block_id);
        // Refresh the target snapshot's epoch so subsequent linear rewinds back to it are instant!
        if let Some(entry) = self.snapshots.get_mut(trimmed) {
            entry.mutation_epoch = self.mutation_epoch;
        }
        self.status()
    }

    /// Removes a previously saved snapshot by label (returns `true` if it existed).
    pub fn delete_snapshot(&mut self, label: &str) -> bool {
        self.snapshots.remove(label.trim()).is_some()
    }

    /// Lists all saved snapshots ordered chronologically by creation order.
    #[must_use]
    pub fn list_snapshots(&self) -> Vec<SnapshotSummary> {
        let mut list: Vec<SnapshotSummary> =
            self.snapshots.values().map(|s| s.summary.clone()).collect();
        list.sort_by_key(|s| s.created_order);
        list
    }

    /// Queues an audited deployment/action proposal for explicit human approval.
    pub fn queue_proposal(&mut self, input: ProposalInput) -> Proposal {
        let id = format!("prop-{:04}", self.next_proposal_seq);
        self.next_proposal_seq = self.next_proposal_seq.saturating_add(1);
        let proposal = Proposal {
            id,
            status: ProposalStatus::Pending,
            created_at_block: self.controller.head().block_num,
            decided_at_block: None,
            decision_note: None,
            input,
        };
        self.proposals.push(proposal.clone());
        proposal
    }

    /// Lists all proposals in queue order.
    #[must_use]
    pub fn list_proposals(&self) -> Vec<Proposal> {
        self.proposals.clone()
    }

    /// Looks up a single proposal by ID.
    #[must_use]
    pub fn get_proposal(&self, id: &str) -> Option<&Proposal> {
        self.proposals.iter().find(|p| p.id == id)
    }

    /// Records a human decision (`approved = true` or `false`) on a pending proposal.
    pub fn decide_proposal(
        &mut self,
        id: &str,
        approved: bool,
        note: Option<String>,
    ) -> Result<Proposal> {
        let head_bn = self.controller.head().block_num;
        let prop = self
            .proposals
            .iter_mut()
            .find(|p| p.id == id)
            .ok_or_else(|| anyhow!("proposal '{id}' not found"))?;
        if prop.status != ProposalStatus::Pending {
            bail!(
                "proposal '{id}' has already been decided ({:?})",
                prop.status
            );
        }
        prop.status = if approved {
            ProposalStatus::Approved
        } else {
            ProposalStatus::Rejected
        };
        prop.decided_at_block = Some(head_bn);
        prop.decision_note = note;
        Ok(prop.clone())
    }

    /// Atomically imports a forked live account (permissions, WASM bytecode, ABI, and primary
    /// multi-index table rows) directly into the sandbox's `ChainState`, recording provenance.
    pub fn import_forked_account(&mut self, import: ForkedAccountImport) -> Result<usize> {
        let acct_name = import.account;
        let code_hash = if import.wasm.is_empty() {
            Checksum256::ZERO
        } else {
            sha256(&import.wasm)
        };
        let abi_json_resolved = if import.abi_json.is_some() {
            import.abi_json.clone()
        } else if !import.abi.is_empty() {
            Abieos::new().abi_bin_to_json(&import.abi).ok()
        } else {
            None
        };

        let head_bn = self.controller.head().block_num;
        let head_slot = self.controller.head().slot.as_u32();
        let head_time_us = self
            .spec
            .timing
            .slot_to_timestamp_us(self.controller.head().slot)
            .unwrap_or(0);
        let wasm_len = import.wasm.len();
        let abi_len = import.abi.len();
        let mut rows_written = 0usize;

        self.apply_direct_state_mutation(|state| {
            // Upsert account row & metadata.
            state.put_account(&AccountRow {
                name: acct_name.as_u64(),
                creation_date: head_slot,
                abi: import.abi.clone(),
            })?;
            let existing_meta = state.get_account_metadata(acct_name.as_u64())?;
            let code_seq = existing_meta.as_ref().map_or(0, |m| m.code_sequence)
                + u64::from(!import.wasm.is_empty());
            let abi_seq = existing_meta.as_ref().map_or(0, |m| m.abi_sequence)
                + u64::from(!import.abi.is_empty());
            state.put_account_metadata(&AccountMetadataRow {
                name: acct_name.as_u64(),
                recv_sequence: existing_meta.as_ref().map_or(0, |m| m.recv_sequence),
                auth_sequence: existing_meta.as_ref().map_or(0, |m| m.auth_sequence),
                code_sequence: code_seq,
                abi_sequence: abi_seq,
                code_hash: *code_hash.as_bytes(),
                last_code_update: if import.wasm.is_empty() {
                    0
                } else {
                    head_time_us
                },
                flags: if import.privileged {
                    ACCOUNT_FLAG_PRIVILEGED
                } else {
                    0
                },
                vm_type: 0,
                vm_version: 0,
            })?;

            // Install code object if non-empty.
            if !import.wasm.is_empty() {
                let raw_hash = *code_hash.as_bytes();
                if let Some(mut existing_code) = state.get_code(&raw_hash, 0, 0)? {
                    existing_code.code_ref_count = existing_code.code_ref_count.saturating_add(1);
                    state.put_code(&existing_code)?;
                } else {
                    state.put_code(&CodeRow {
                        code_hash: raw_hash,
                        code: import.wasm.clone(),
                        code_ref_count: 1,
                        first_block_used: head_bn,
                        vm_type: 0,
                        vm_version: 0,
                    })?;
                }
            }

            // Resource limits & usage.
            state.put_resource_limits(&ResourceLimitsRow {
                owner: acct_name.as_u64(),
                net_weight: -1,
                cpu_weight: -1,
                ram_bytes: import.ram_quota,
            })?;
            if state.get_resource_usage(acct_name.as_u64())?.is_none() {
                state.put_resource_usage(&ResourceUsageRow {
                    owner: acct_name.as_u64(),
                    net_usage: UsageAccumulator::default(),
                    cpu_usage: UsageAccumulator::default(),
                    ram_usage: 0,
                })?;
            }

            // Install imported permissions (or fallback to a deterministic dev key if empty).
            if import.permissions.is_empty() {
                let dev_sk = Self::derive_dev_key(&acct_name.to_string())?;
                let dev_auth = Authority {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: dev_sk.public_key(),
                        weight: 1,
                    }],
                    accounts: Vec::new(),
                    waits: Vec::new(),
                };
                for (perm_name, parent) in [
                    (well_known_name("owner"), Name::EMPTY),
                    (well_known_name("active"), well_known_name("owner")),
                ] {
                    put_chain_permission(
                        state,
                        &antelope_chain::ChainPermissionRow {
                            parent: parent.as_u64(),
                            owner: acct_name.as_u64(),
                            name: perm_name.as_u64(),
                            last_updated: head_time_us,
                            last_used: head_time_us,
                            auth: dev_auth.clone(),
                        },
                    )?;
                }
            } else {
                for perm in &import.permissions {
                    put_chain_permission(
                        state,
                        &antelope_chain::ChainPermissionRow {
                            parent: perm.parent.as_u64(),
                            owner: acct_name.as_u64(),
                            name: perm.perm_name.as_u64(),
                            last_updated: head_time_us,
                            last_used: head_time_us,
                            auth: perm.required_auth.clone(),
                        },
                    )?;
                }
            }

            // Ensure any distinct row payers exist so future updates/removals never fail lookup.
            let mut ensured_payers: BTreeSet<u64> = BTreeSet::new();
            ensured_payers.insert(acct_name.as_u64());
            for row in &import.table_rows {
                let payer_raw = if row.payer.is_empty() {
                    acct_name.as_u64()
                } else {
                    row.payer.as_u64()
                };
                if ensured_payers.insert(payer_raw) && state.get_account(payer_raw)?.is_none() {
                    state.put_account(&AccountRow {
                        name: payer_raw,
                        creation_date: head_slot,
                        abi: Vec::new(),
                    })?;
                    state.put_account_metadata(&AccountMetadataRow {
                        name: payer_raw,
                        recv_sequence: 0,
                        auth_sequence: 0,
                        code_sequence: 0,
                        abi_sequence: 0,
                        code_hash: [0u8; 32],
                        last_code_update: 0,
                        flags: 0,
                        vm_type: 0,
                        vm_version: 0,
                    })?;
                    state.put_resource_limits(&ResourceLimitsRow {
                        owner: payer_raw,
                        net_weight: -1,
                        cpu_weight: -1,
                        ram_bytes: -1,
                    })?;
                    state.put_resource_usage(&ResourceUsageRow {
                        owner: payer_raw,
                        net_usage: UsageAccumulator::default(),
                        cpu_usage: UsageAccumulator::default(),
                        ram_usage: 0,
                    })?;
                }

                let existing = state.kv_get(
                    acct_name.as_u64(),
                    row.scope,
                    row.table.as_u64(),
                    row.primary_key,
                )?;
                if existing.is_some() {
                    state.kv_update(
                        acct_name.as_u64(),
                        row.scope,
                        row.table.as_u64(),
                        row.primary_key,
                        payer_raw,
                        &row.data,
                    )?;
                } else {
                    state.kv_store(
                        acct_name.as_u64(),
                        row.scope,
                        row.table.as_u64(),
                        payer_raw,
                        row.primary_key,
                        &row.data,
                    )?;
                }
                rows_written += 1;
            }
            Ok(())
        })?;

        if let Some(json_str) = abi_json_resolved {
            self.abi_json_registry.insert(acct_name, json_str);
        }
        if code_hash != Checksum256::ZERO {
            self.deployed_contracts.insert(
                acct_name,
                DeployedContractSummary {
                    account: acct_name.to_string(),
                    code_hash: code_hash.to_string(),
                    wasm_bytes: wasm_len,
                    abi_bytes: abi_len,
                    has_abi_json: self.abi_json_registry.contains_key(&acct_name),
                    deployed_at_block: head_bn,
                },
            );
        }

        // Merge provenance cleanly if multiple accounts were forked from the same RPC.
        match &mut self.fork_source {
            Some(existing) if existing.rpc_url == import.provenance.rpc_url => {
                existing.head_block_num = import.provenance.head_block_num;
                existing.rows_imported = existing.rows_imported.saturating_add(rows_written);
                for acct in import.provenance.forked_accounts {
                    if !existing.forked_accounts.contains(&acct) {
                        existing.forked_accounts.push(acct);
                    }
                }
            }
            _ => {
                let mut prov = import.provenance;
                prov.rows_imported = rows_written;
                self.fork_source = Some(prov);
            }
        }

        Ok(rows_written)
    }

    // ========================================================================
    // Internal execution, diff extraction, lockstep, & state helpers
    // ========================================================================

    fn run_action_inner(&mut self, req: ActionRequest, simulate: bool) -> Result<ExecutionReport> {
        self.run_actions_inner(std::slice::from_ref(&req), simulate)
    }

    fn run_actions_inner(
        &mut self,
        reqs: &[ActionRequest],
        simulate: bool,
    ) -> Result<ExecutionReport> {
        let t0 = Instant::now();
        if reqs.is_empty() {
            bail!("a transaction needs at least one action");
        }
        let mut actions = Vec::with_capacity(reqs.len());
        for req in reqs {
            let code_name = parse_name(&req.account)?;
            let action_name = parse_name(&req.action)?;
            let authorizations = resolve_authorizations(req, code_name)?;
            let data = self.encode_action_data(code_name, action_name, req)?;
            actions.push(Action {
                account: code_name,
                name: action_name,
                authorization: authorizations,
                data,
            });
        }
        let verify_lockstep = reqs.iter().any(|r| r.verify_lockstep);
        let packed = self.build_signed_transaction(actions)?;

        // Snapshot pre-block state only when shadow Lockstep verification is requested on a
        // non-Lockstep primary tier.
        let need_shadow_lockstep =
            verify_lockstep && self.config.execution_tier != ExecutionTier::Lockstep;
        let pre_ops_for_lockstep = if need_shadow_lockstep {
            Some(self.capture_merged_state_ops()?)
        } else {
            None
        };
        let pre_head_bn = self.controller.head().block_num;

        let produced = self.produce_single_tx_block(packed.clone())?;
        let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);

        // Failure path: transaction was rejected or trapped during block production.
        if let Some(rej) = produced.rejected_transactions.first() {
            // Always unwind the empty block so failed transactions never advance chain height.
            let _ = self.controller.pop_head_block();

            let lockstep_verified = if verify_lockstep {
                if let Some(ops) = pre_ops_for_lockstep {
                    self.verify_shadow_lockstep_failure(&ops, pre_head_bn, &packed)?;
                }
                true
            } else {
                self.config.execution_tier == ExecutionTier::Lockstep
            };

            let (status, trap_kind, diagnostics) = classify_failure(&rej.reason);
            return Ok(ExecutionReport {
                tx_id: rej.trx_id.to_string(),
                block_num: pre_head_bn,
                simulated: simulate,
                status,
                elapsed_us,
                engine: self.controller.execution_tier().as_str().to_owned(),
                lockstep_verified,
                console: String::new(),
                action_traces: Vec::new(),
                state_diffs: Vec::new(),
                ram_deltas: Vec::new(),
                diagnostics,
                error: Some(rej.reason.clone()),
                trap_kind,
            });
        }

        // Success path: collect trace, RAM deltas, and exact BEFORE -> AFTER KV row diffs!
        let block_num = produced.detailed.outcome.block_num;
        let tx_trace = produced
            .detailed
            .transaction_traces
            .first()
            .cloned()
            .ok_or_else(|| anyhow!("produced block contained no transaction trace"))?;
        let tx_id = tx_trace.id.to_string();

        // Gather AFTER RAM usage for all accounts touched by action RAM deltas.
        let mut net_ram_deltas: BTreeMap<Name, i64> = BTreeMap::new();
        for at in &tx_trace.action_traces {
            for (&acct, &delta) in &at.account_ram_deltas {
                *net_ram_deltas.entry(acct).or_insert(0) += delta;
            }
        }
        let mut after_ram_by_acct: BTreeMap<Name, i64> = BTreeMap::new();
        for &acct in net_ram_deltas.keys() {
            let after_bytes = self
                .controller
                .state()
                .get_resource_usage(acct.as_u64())?
                .map_or(0, |u| u.ram_usage.min(i64::MAX as u64) as i64);
            after_ram_by_acct.insert(acct, after_bytes);
        }

        // Extract raw AFTER values of all mutated `KeyValue` rows from the block write-set.
        let kv_mutations: Vec<(Vec<u8>, Option<Vec<u8>>)> = produced
            .detailed
            .write_set
            .mutations
            .iter()
            .filter_map(|m| match m {
                TableMutation::Upsert {
                    table: ChainbaseTable::KeyValue,
                    key,
                    value,
                } => Some((key.clone(), Some(value.clone()))),
                TableMutation::Delete {
                    table: ChainbaseTable::KeyValue,
                    key,
                } => Some((key.clone(), None)),
                _ => None,
            })
            .collect();

        // Build nested ABI-decoded action traces and console string while ABI state is post-tx.
        let (console, action_traces) = self.format_action_traces(&tx_trace)?;

        // Pop the block to read exact BEFORE values for every mutated KV key (and leave state
        // untouched when `simulate == true`).
        let state_diffs = if simulate || !kv_mutations.is_empty() {
            let popped = self.controller.pop_head_block()?;
            if popped.is_none() {
                bail!("failed popping reversible block {block_num} to inspect pre-state diff");
            }
            let mut before_by_key = Vec::with_capacity(kv_mutations.len());
            for (key, after_raw) in kv_mutations {
                let before_raw = self
                    .controller
                    .state()
                    .get_slot(StorageSlot::KeyValue, &key)?;
                before_by_key.push((key, before_raw, after_raw));
            }
            if !simulate {
                let reapplied = self
                    .controller
                    .apply_block_detailed(&produced.raw_signed_block)?;
                if reapplied.outcome.block_id != produced.detailed.outcome.block_id {
                    bail!(
                        "non-deterministic replay block_id mismatch on block {block_num}: {} != {}",
                        reapplied.outcome.block_id,
                        produced.detailed.outcome.block_id
                    );
                }
                self.record_head_linear_block();
            }
            self.decode_table_row_diffs(before_by_key)?
        } else {
            self.record_head_linear_block();
            Vec::new()
        };

        // Optional shadow `ExecutionTier::Lockstep` (`wasmi == winch`) verification!
        let lockstep_verified = if verify_lockstep {
            if let Some(ops) = pre_ops_for_lockstep {
                self.verify_shadow_lockstep_success(&ops, pre_head_bn, &produced)?;
            }
            true
        } else {
            self.config.execution_tier == ExecutionTier::Lockstep
        };

        let ram_deltas: Vec<AccountRamDelta> = net_ram_deltas
            .into_iter()
            .filter(|(_, delta)| *delta != 0)
            .map(|(acct, delta)| {
                let after_bytes = after_ram_by_acct.get(&acct).copied().unwrap_or(0);
                AccountRamDelta {
                    account: acct.to_string(),
                    before_bytes: after_bytes.saturating_sub(delta),
                    after_bytes,
                    delta_bytes: delta,
                }
            })
            .collect();

        Ok(ExecutionReport {
            tx_id,
            block_num: if simulate { pre_head_bn } else { block_num },
            simulated: simulate,
            status: ExecutionStatus::Executed,
            elapsed_us,
            engine: self.controller.execution_tier().as_str().to_owned(),
            lockstep_verified,
            console,
            action_traces,
            state_diffs,
            ram_deltas,
            diagnostics: Vec::new(),
            error: None,
            trap_kind: None,
        })
    }

    fn verify_shadow_lockstep_success(
        &self,
        pre_ops: &[StorageWriteOp],
        pre_head_bn: u32,
        primary: &ProducedBlockOutcome,
    ) -> Result<()> {
        let mut shadow_state = ChainState::new_in_memory(playground_reversible_limits());
        shadow_state
            .backend()
            .apply_batch(pre_ops, Some(DurabilityMode::Deferred))?;
        shadow_state.set_committed_lib_block_num(pre_head_bn);
        let mut shadow = SavannaChainController::from_chain_state_with_tier(
            self.spec.clone(),
            shadow_state,
            ExecutionTier::Lockstep,
        )?;
        configure_playground_controller(&mut shadow, &self.config);

        let shadow_out: DetailedBlockOutcome = shadow
            .apply_block_detailed(&primary.raw_signed_block)
            .map_err(|e| anyhow!("lockstep (wasmi == winch) verification failed: {e}"))?;
        if shadow_out.outcome.block_id != primary.detailed.outcome.block_id
            || shadow_out.outcome.action_mroot != primary.detailed.outcome.action_mroot
            || shadow_out.strong_digest != primary.detailed.strong_digest
            || shadow_out.write_set != primary.detailed.write_set
        {
            bail!(
                "lockstep (wasmi == winch) consensus divergence detected on block {}",
                primary.detailed.outcome.block_num
            );
        }
        Ok(())
    }

    fn verify_shadow_lockstep_failure(
        &self,
        pre_ops: &[StorageWriteOp],
        pre_head_bn: u32,
        packed: &PackedTransaction,
    ) -> Result<()> {
        let mut shadow_state = ChainState::new_in_memory(playground_reversible_limits());
        shadow_state
            .backend()
            .apply_batch(pre_ops, Some(DurabilityMode::Deferred))?;
        shadow_state.set_committed_lib_block_num(pre_head_bn);
        let mut shadow = SavannaChainController::from_chain_state_with_tier(
            self.spec.clone(),
            shadow_state,
            ExecutionTier::Lockstep,
        )?;
        configure_playground_controller(&mut shadow, &self.config);

        match shadow.push_transaction_speculative(packed, false) {
            Ok(_) => bail!(
                "lockstep divergence: primary tier rejected/trapped tx, but Lockstep succeeded!"
            ),
            Err(_) => Ok(()),
        }
    }

    fn encode_action_data(&self, code: Name, action: Name, req: &ActionRequest) -> Result<Vec<u8>> {
        if let Some(args) = &req.args_json {
            let abi_bytes = self.controller.get_abi_bytes(code)?.unwrap_or_default();
            if abi_bytes.is_empty() {
                bail!(
                    "contract '{code}' has no ABI set; deploy an ABI or pass `hex_data` instead of `args_json`"
                );
            }
            let mut handle = AbiHandle::from_bin(&abi_bytes)
                .map_err(|e| anyhow!("failed loading ABI for '{code}': {e}"))?;
            let action_type = handle
                .type_for_action(action.as_u64())
                .ok_or_else(|| anyhow!("action '{action}' not found in ABI for contract '{code}'"))?
                .to_owned();
            let args_str = serde_json::to_string(args)
                .map_err(|e| anyhow!("failed serializing args_json: {e}"))?;
            let bin = handle.json_to_bin(&action_type, &args_str).map_err(|e| {
                anyhow!("ABI encoding failed for {code}::{action} (type '{action_type}'): {e}")
            })?;
            return Ok(bin);
        }

        if let Some(hex_str) = &req.hex_data {
            let trimmed = hex_str.trim().trim_start_matches("0x");
            return hex::decode(trimmed)
                .map_err(|e| anyhow!("invalid hex_data for {code}::{action}: {e}"));
        }

        Ok(Vec::new())
    }

    fn build_signed_transaction(&self, actions: Vec<Action>) -> Result<PackedTransaction> {
        let head = self.controller.head();
        let next_slot = BlockSlot::new(head.slot.as_u32().saturating_add(1));
        let next_time_us = self
            .spec
            .timing
            .slot_to_timestamp_us(next_slot)
            .map_err(|e| anyhow!("slot_to_timestamp_us failed: {e}"))?;
        let exp_sec = u32::try_from((next_time_us / 1_000_000).saturating_add(120).max(0))
            .unwrap_or(u32::MAX);

        let mut header = TransactionHeader {
            expiration: exp_sec,
            ref_block_num: 0,
            ref_block_prefix: 0,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        };
        header.set_reference_block(&head.block_id);

        // Deduplicate signing actors in deterministic order so we never emit duplicate or unused
        // signatures (Spring enforces `allow_unused_keys = false`).
        let mut signing_actors: BTreeSet<Name> = BTreeSet::new();
        for act in &actions {
            for auth in &act.authorization {
                signing_actors.insert(auth.actor);
            }
        }

        let trx = Transaction {
            header,
            context_free_actions: Vec::new(),
            actions,
            transaction_extensions: Vec::new(),
        };
        let digest = trx
            .sig_digest(&self.chain_id, &[])
            .map_err(|e| anyhow!("compute transaction sig_digest failed: {e}"))?;

        let mut signatures = Vec::with_capacity(signing_actors.len());
        let mut seen_pubkeys: BTreeSet<WirePublicKey> = BTreeSet::new();
        for actor in signing_actors {
            let sk = self.keys.get(&actor).ok_or_else(|| {
                anyhow!(
                    "no dev signing key registered for actor '{actor}' in sandbox keyring; call `add_dev_key` or sign with a dev account"
                )
            })?;
            if seen_pubkeys.insert(sk.public_key()) {
                let sig = sk
                    .sign_digest(&digest)
                    .map_err(|e| anyhow!("signing transaction for '{actor}' failed: {e}"))?;
                signatures.push(sig);
            }
        }

        PackedTransaction::from_signed_transaction(
            &SignedTransaction {
                transaction: trx,
                signatures,
                context_free_data: Vec::new(),
            },
            CompressionType::None,
        )
        .map_err(|e| anyhow!("packing signed transaction failed: {e}"))
    }

    fn produce_single_tx_block(
        &mut self,
        packed: PackedTransaction,
    ) -> Result<ProducedBlockOutcome> {
        self.produce_block_with(vec![packed])
    }

    fn produce_block_with(
        &mut self,
        candidate_transactions: Vec<PackedTransaction>,
    ) -> Result<ProducedBlockOutcome> {
        self.produce_block_after(1, candidate_transactions)
    }

    /// Produces the next block `slots` slots after the head (1 = the very next slot).
    fn produce_block_after(
        &mut self,
        slots: u32,
        candidate_transactions: Vec<PackedTransaction>,
    ) -> Result<ProducedBlockOutcome> {
        self.fold_reversible_history_if_long()?;
        let head_slot = self.controller.head().slot.as_u32();
        let next_slot = BlockSlot::new(
            head_slot
                .checked_add(slots)
                .ok_or_else(|| anyhow!("chain time cannot move {slots} slots further"))?,
        );
        self.controller
            .produce_block(
                ProduceBlockRequest {
                    slot: next_slot,
                    expected_producer: Some(EOSIO_ACCOUNT),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions,
                    additional_protocol_feature_activations: Vec::new(),
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &self.block_signer,
                None,
            )
            .map_err(|e| anyhow!("produce_block failed: {e}"))
    }

    /// Folds the reversible block history into the base state once it is
    /// [`MAX_REVERSIBLE_HISTORY_BLOCKS`] long or holds [`MAX_REVERSIBLE_HISTORY_BYTES`].
    ///
    /// The sandbox produces blocks without quorum certificates, so nothing ever becomes
    /// irreversible on its own and every block would stay in the undo history. Each block's
    /// share of that history grows with its length, so a session would stop producing blocks
    /// after a couple of thousand. Folding keeps the head block, its id and all state; snapshots
    /// taken earlier still revert, through the full-restore path.
    fn fold_reversible_history_if_long(&mut self) -> Result<()> {
        let history_blocks = self.controller.reversible_history_len();
        if history_blocks >= MAX_REVERSIBLE_HISTORY_BLOCKS
            || (history_blocks > 0
                && self.controller.state().total_unfinalized_ram_bytes()
                    >= MAX_REVERSIBLE_HISTORY_BYTES)
        {
            self.apply_direct_state_mutation(|_| Ok(()))?;
        }
        Ok(())
    }

    fn format_action_traces(
        &self,
        tx_trace: &TransactionTrace,
    ) -> Result<(String, Vec<ActionTraceView>)> {
        let mut abi_handles: BTreeMap<Name, Option<AbiHandle>> = BTreeMap::new();
        let mut full_console = String::new();
        let mut flat: Vec<ActionTraceView> = Vec::with_capacity(tx_trace.action_traces.len());

        for trace in &tx_trace.action_traces {
            full_console.push_str(&trace.console);
            let handle_opt = abi_handles.entry(trace.act.account).or_insert_with(|| {
                self.controller
                    .get_abi_bytes(trace.act.account)
                    .ok()
                    .flatten()
                    .filter(|b| !b.is_empty())
                    .and_then(|b| AbiHandle::from_bin(&b).ok())
            });

            let decoded_json = handle_opt
                .as_mut()
                .and_then(|h| {
                    h.decode_action(trace.act.name.as_u64(), &trace.act.data)
                        .ok()
                })
                .and_then(|s| serde_json::from_str::<Value>(&s).ok());

            let return_value_json = if trace.return_value.is_empty() {
                None
            } else {
                self.decode_action_return_value(
                    trace.act.account,
                    trace.act.name,
                    &trace.return_value,
                    handle_opt.as_mut(),
                )
            };

            flat.push(ActionTraceView {
                action_ordinal: trace.action_ordinal,
                creator_action_ordinal: trace.creator_action_ordinal,
                receiver: trace.receiver.to_string(),
                account: trace.act.account.to_string(),
                action: trace.act.name.to_string(),
                authorization: trace
                    .act
                    .authorization
                    .iter()
                    .map(|p| ActionAuthorization {
                        actor: p.actor.to_string(),
                        permission: p.permission.to_string(),
                    })
                    .collect(),
                hex_data: hex::encode(&trace.act.data),
                decoded_json,
                return_value_hex: hex::encode(&trace.return_value),
                return_value_json,
                console: trace.console.clone(),
                elapsed_us: trace.elapsed_us,
                executed_wasm: trace.executed_wasm,
                inline_traces: Vec::new(),
            });
        }

        Ok((full_console, nest_action_traces(flat)))
    }

    fn decode_action_return_value(
        &self,
        contract: Name,
        action: Name,
        raw: &[u8],
        handle_opt: Option<&mut AbiHandle>,
    ) -> Option<Value> {
        let handle = handle_opt?;
        let abi_str = self.abi_json_registry.get(&contract)?;
        let abi_val: Value = serde_json::from_str(abi_str).ok()?;
        let action_str = action.to_string();
        let result_type = abi_val
            .get("action_results")?
            .as_array()?
            .iter()
            .find(|entry| entry.get("name").and_then(Value::as_str) == Some(action_str.as_str()))?
            .get("result_type")?
            .as_str()?;
        let decoded = handle.bin_to_json(result_type, raw).ok()?;
        serde_json::from_str::<Value>(&decoded).ok()
    }

    fn decode_table_row_diffs(&self, entries: Vec<RawKvDiffEntry>) -> Result<Vec<TableRowDiff>> {
        let mut abi_handles: BTreeMap<Name, Option<AbiHandle>> = BTreeMap::new();
        let mut out = Vec::with_capacity(entries.len());

        for (key, before_raw, after_raw) in entries {
            if before_raw == after_raw {
                continue;
            }
            let Some((code_u64, scope_u64, table_u64, pk)) = decode_primary_row_key(&key) else {
                continue;
            };
            let code_name = Name::from_raw(code_u64);
            let table_name = Name::from_raw(table_u64);

            let before_parts = before_raw.as_deref().and_then(split_kv_payer_and_value);
            let after_parts = after_raw.as_deref().and_then(split_kv_payer_and_value);

            let (kind, payer_raw, before_payer) = match (before_parts, after_parts) {
                (None, Some((ap, _))) => (DiffKind::Inserted, ap, None),
                (Some((bp, _)), Some((ap, _))) => {
                    (DiffKind::Modified, ap, Some(Name::from_raw(bp).to_string()))
                }
                (Some((bp, _)), None) => {
                    (DiffKind::Erased, bp, Some(Name::from_raw(bp).to_string()))
                }
                (None, None) => continue,
            };

            let handle_opt = abi_handles.entry(code_name).or_insert_with(|| {
                self.controller
                    .get_abi_bytes(code_name)
                    .ok()
                    .flatten()
                    .filter(|b| !b.is_empty())
                    .and_then(|b| AbiHandle::from_bin(&b).ok())
            });

            let before_hex = before_parts.map(|(_, val)| hex::encode(val));
            let after_hex = after_parts.map(|(_, val)| hex::encode(val));
            let before_json = before_parts.and_then(|(_, val)| {
                handle_opt
                    .as_mut()
                    .and_then(|h| h.decode_table_row(table_u64, val).ok())
                    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            });
            let after_json = after_parts.and_then(|(_, val)| {
                handle_opt
                    .as_mut()
                    .and_then(|h| h.decode_table_row(table_u64, val).ok())
                    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            });

            out.push(TableRowDiff {
                kind,
                code: code_name.to_string(),
                scope: format_scope(scope_u64),
                scope_raw: scope_u64,
                table: table_name.to_string(),
                primary_key: pk,
                primary_key_name: Name::from_raw(pk).to_string(),
                payer: Name::from_raw(payer_raw).to_string(),
                before_payer,
                before_hex,
                after_hex,
                before_json,
                after_json,
            });
        }

        Ok(out)
    }

    fn current_wasm_config(&self) -> Result<WasmConfig> {
        Ok(self
            .controller
            .state()
            .get_global_property()?
            .map(|gp| state_wasm_config_to_frontend(&gp.wasm_configuration))
            .unwrap_or(WasmConfig::SPRING_DEFAULT))
    }

    fn record_head_linear_block(&mut self) {
        let head = self.controller.head();
        self.linear_blocks.insert(head.block_num, head.block_id);
    }

    fn capture_merged_state_ops(&self) -> Result<Vec<StorageWriteOp>> {
        let mut ops = Vec::new();
        for slot in StorageSlot::ALL {
            if slot == StorageSlot::BlockState {
                continue;
            }
            self.controller
                .state()
                .for_each_merged_in_slot(slot, |k, v| {
                    ops.push(StorageWriteOp::Put {
                        slot,
                        key: k.to_vec(),
                        value: v.to_vec(),
                    });
                    Ok(())
                })?;
        }
        let bs_bytes = self.controller.encode_v8_block_state_bytes()?;
        ops.push(StorageWriteOp::Put {
            slot: StorageSlot::BlockState,
            key: SINGLETON_KEY.to_vec(),
            value: bs_bytes,
        });
        Ok(ops)
    }

    fn apply_direct_state_mutation<F>(&mut self, mutate: F) -> Result<()>
    where
        F: FnOnce(&mut ChainState<MemBackend>) -> Result<()>,
    {
        let head = self.controller.head();
        let ops = self.capture_merged_state_ops()?;
        let mut new_state = ChainState::new_in_memory(playground_reversible_limits());
        new_state
            .backend()
            .apply_batch(&ops, Some(DurabilityMode::Deferred))?;
        new_state.set_committed_lib_block_num(head.block_num);

        {
            let mut blk = new_state.open_block_session()?;
            mutate(&mut blk)?;
            blk.commit_block(head.block_num, head.block_id)?;
        }
        new_state.commit_irreversible(head.block_num)?;

        let mut new_ctrl = SavannaChainController::from_chain_state_with_tier(
            self.spec.clone(),
            new_state,
            self.config.execution_tier,
        )?;
        configure_playground_controller(&mut new_ctrl, &self.config);

        self.controller = new_ctrl;
        self.mutation_epoch = self.mutation_epoch.saturating_add(1);
        self.linear_blocks.clear();
        self.linear_blocks.insert(head.block_num, head.block_id);
        Ok(())
    }

    fn count_accounts(&self) -> Result<usize> {
        let mut count = 0usize;
        self.controller
            .state()
            .for_each_merged_in_slot(StorageSlot::Account, |_, _| {
                count += 1;
                Ok(())
            })?;
        Ok(count)
    }

    fn collect_account_summaries(&self) -> Result<Vec<AccountSummary>> {
        let mut names = Vec::new();
        self.controller
            .state()
            .for_each_merged_in_slot(StorageSlot::Account, |k, _| {
                if k.len() == 8 {
                    let raw = u64::from_be_bytes(k.try_into().expect("8 bytes"));
                    names.push(Name::from_raw(raw));
                }
                Ok(())
            })?;
        let mut summaries = Vec::with_capacity(names.len());
        for name in names {
            if let Some(summary) = self.account_summary(name)? {
                summaries.push(summary);
            }
        }
        summaries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(summaries)
    }

    fn account_summary(&self, name: Name) -> Result<Option<AccountSummary>> {
        let Some(info) = self.controller.get_account_info(name)? else {
            return Ok(None);
        };
        let pub_key = self
            .keys
            .get(&name)
            .and_then(|sk| format_wire_public_key(&sk.public_key()).ok());
        Ok(Some(AccountSummary {
            name: name.to_string(),
            privileged: info.privileged,
            ram_quota_bytes: info.ram_quota,
            ram_usage_bytes: info.ram_usage,
            has_code: info.code_hash != Checksum256::ZERO,
            code_hash: info.code_hash.to_string(),
            has_abi: !info.abi_bytes.is_empty(),
            has_dev_key: self.keys.contains_key(&name),
            public_key: pub_key,
        }))
    }
}

// ============================================================================
// Synthetic deterministic Savanna genesis bootstrap (< 5 ms)
// ============================================================================

fn playground_reversible_limits() -> ReversibleLimits {
    ReversibleLimits {
        max_resident_bytes: 512 * 1024 * 1024,
        max_in_memory_blocks: 1_000_000,
        wal_spill_dir: None,
        shared_finality_refs: true,
    }
}

fn timing_for_interval(block_interval_ms: u64) -> Result<TimingSpec> {
    if block_interval_ms == 0 {
        bail!("block_interval_ms must be > 0");
    }
    Ok(match block_interval_ms {
        200 => TimingSpec::ALCOR_200MS,
        500 => TimingSpec::ANTELOPE_500MS,
        other => TimingSpec {
            block_interval_ms: other,
            epoch_ms: TimingSpec::ANTELOPE_500MS.epoch_ms,
            blocks_per_round: 12,
        },
    })
}

/// Raw pre/post `KeyValue` storage entry paired by canonical primary row key.
type RawKvDiffEntry = (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);

/// Bootstrapped synthetic Savanna genesis bundle.
struct GenesisBoot {
    spec: ChainSpec,
    chain_id: Checksum256,
    controller: SavannaChainController<MemBackend>,
    block_signer: LocalKeyStore,
    keys: BTreeMap<Name, PrivateKey>,
}

fn boot_genesis(config: &SandboxConfig) -> Result<GenesisBoot> {
    config.validate()?;
    let timing = timing_for_interval(config.block_interval_ms)?;
    let max_transaction_cpu_us = config.max_transaction_time_us();
    let max_block_cpu = max_block_cpu_us(max_transaction_cpu_us);
    let max_transaction_cpu_usage = u32::try_from(max_transaction_cpu_us)
        .context("max_transaction_time_ms does not fit the chain's CPU limit")?;
    let max_block_cpu_usage = u32::try_from(max_block_cpu)
        .context("max_transaction_time_ms does not fit the chain's block CPU limit")?;
    let chain_id = sha256(
        format!(
            "antelope-playground:genesis:{}:{}",
            config.chain_name, config.block_interval_ms
        )
        .as_bytes(),
    );

    let spec = ChainSpec {
        network: NetworkSpec {
            name: config.chain_name.clone(),
            chain_id,
        },
        timing,
        identity: IdentitySpec {
            system_account: EOSIO_ACCOUNT,
            system_account_prefix: "eosio.".to_owned(),
            default_key_prefix: "EOS".to_owned(),
        },
        extensions: ForkExtensions::default(),
    };

    let mut keys = BTreeMap::new();
    for acct_str in DEFAULT_SANDBOX_ACCOUNTS {
        let name = parse_name(acct_str)?;
        let sk = PlaygroundSandbox::derive_dev_key(acct_str)?;
        keys.insert(name, sk);
    }

    let eosio_sk = keys
        .get(&EOSIO_ACCOUNT)
        .expect("eosio dev key created")
        .clone();
    let mut block_signer = LocalKeyStore::new();
    block_signer.insert_block_key(eosio_sk.clone());

    let schedule = ProducerAuthoritySchedule {
        version: 1,
        producers: vec![ProducerAuthority {
            producer_name: EOSIO_ACCOUNT,
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: eosio_sk.public_key(),
                    weight: 1,
                }],
            }),
        }],
    };

    let fin_sk = BlsSecretKey::from_seed(&[0x5Au8; 32])
        .map_err(|e| anyhow!("failed deriving genesis BLS finalizer key: {e}"))?;
    let fin_pol = FinalizerPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinalizerAuthority {
            description: "playground-fin-0".to_owned(),
            weight: 1,
            public_key: fin_sk.public_key(),
        }],
    };

    let mut prev_id = [0u8; 32];
    prev_id[0..4].copy_from_slice(&(GENESIS_BLOCK_NUM - 1).to_be_bytes());
    let gen_fin_ext = FinalityExtension {
        qc_claim: QcClaim {
            block_num: GENESIS_BLOCK_NUM,
            is_strong_qc: false,
        },
        new_finalizer_policy_diff: Some(
            FinalizerPolicy::default()
                .create_diff(&fin_pol)
                .map_err(|e| anyhow!("create genesis finalizer policy diff: {e}"))?,
        ),
        new_proposer_policy_diff: None,
    };
    let gen_header = BlockHeader {
        timestamp: BlockSlot::new(GENESIS_BLOCK_NUM),
        producer: EOSIO_ACCOUNT,
        confirmed: 0,
        previous: Checksum256(prev_id),
        transaction_mroot: Checksum256::ZERO,
        action_mroot: Checksum256::ZERO,
        schedule_version: 1,
        new_producers: None,
        header_extensions: vec![
            HeaderExtension::Finality(gen_fin_ext)
                .to_extension()
                .map_err(|e| anyhow!("encode genesis finality header extension: {e}"))?,
        ],
    };
    let gen_hs =
        SavannaBlockHeaderState::from_savanna_genesis(gen_header, BTreeSet::new(), schedule)
            .map_err(|e| anyhow!("from_savanna_genesis failed: {e}"))?;
    let gen_leaf = FinalityLeafNode {
        major_version: 1,
        minor_version: 0,
        block_num: GENESIS_BLOCK_NUM,
        timestamp: BlockSlot::new(GENESIS_BLOCK_NUM),
        parent_timestamp: BlockSlot::ZERO,
        finality_digest: gen_hs.strong_digest(),
        action_mroot: Checksum256::ZERO,
    };
    let mut val_tree = IncrementalMerkleTree::default();
    val_tree.append(
        gen_leaf
            .digest()
            .map_err(|e| anyhow!("genesis leaf digest failed: {e}"))?,
    );
    let gen_valid = SavannaValidState {
        validation_mroots: vec![val_tree.root()],
        validation_tree: val_tree,
    };

    let mut state = ChainState::new_in_memory(playground_reversible_limits());
    {
        let mut blk = state.open_block_session()?;
        let spring_wasm = WasmConfig::SPRING_DEFAULT;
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
                max_block_cpu_usage,
                target_block_cpu_usage_pct: 1_000,
                max_transaction_cpu_usage,
                min_transaction_cpu_usage: 100,
                max_transaction_lifetime: 3_600,
                deferred_trx_expiration_window: 600,
                max_transaction_delay: 3_888_000,
                max_inline_action_size: 524_288,
                max_inline_action_depth: 6,
                max_authority_depth: 6,
                max_action_return_value_size: 1_024,
            },
            wasm_configuration: StateWasmConfig {
                max_mutable_global_bytes: spring_wasm.max_mutable_global_bytes,
                max_table_elements: spring_wasm.max_table_elements,
                max_section_elements: spring_wasm.max_section_elements,
                max_linear_memory_init: spring_wasm.max_linear_memory_init,
                max_func_local_bytes: spring_wasm.max_func_local_bytes,
                max_nested_structures: spring_wasm.max_nested_structures,
                max_symbol_bytes: spring_wasm.max_symbol_bytes,
                max_module_bytes: spring_wasm.max_module_bytes,
                max_code_bytes: spring_wasm.max_code_bytes,
                max_pages: spring_wasm.max_pages,
                max_call_depth: spring_wasm.max_call_depth,
            },
            ..GlobalPropertyRow::default()
        };
        blk.put_global_property(&gp)?;
        blk.put_dynamic_global_property(&DynamicGlobalPropertyRow::default())?;
        blk.put_protocol_state(&ProtocolStateRow::default())?;
        blk.put_resource_limits_config(&ResourceLimitsConfigRow {
            cpu_limit_parameters: ElasticLimitParameters {
                // `target_block_cpu_usage_pct` of 10% of the block limit.
                target: max_block_cpu / 10,
                max: max_block_cpu,
                periods: 120,
                max_multiplier: 1_000,
                contract_rate: Ratio {
                    numerator: 99,
                    denominator: 100,
                },
                expand_rate: Ratio {
                    numerator: 1_000,
                    denominator: 999,
                },
            },
            net_limit_parameters: ElasticLimitParameters {
                target: 104_857,
                max: 1_048_576,
                periods: 120,
                max_multiplier: 1_000,
                contract_rate: Ratio {
                    numerator: 99,
                    denominator: 100,
                },
                expand_rate: Ratio {
                    numerator: 1_000,
                    denominator: 999,
                },
            },
            account_cpu_usage_average_window: 172_800,
            account_net_usage_average_window: 172_800,
        })?;
        blk.put_resource_limits_state(&ResourceLimitsStateRow {
            virtual_cpu_limit: max_block_cpu,
            virtual_net_limit: 1_048_576,
            ..ResourceLimitsStateRow::default()
        })?;
        blk.record_block_summary(GENESIS_BLOCK_NUM, *gen_hs.block_id().as_bytes())?;

        // Seed `eosio.prods` system placeholder account.
        let eosio_prods = well_known_name("eosio.prods");
        seed_genesis_account(&mut blk, eosio_prods, false, -1, None)?;

        // Seed `eosio`, `alice`, `bob`, `charlie`, `dev`.
        for (&acct, sk) in &keys {
            let is_sys = acct == EOSIO_ACCOUNT;
            let ram_quota = if is_sys { -1 } else { config.default_ram_bytes };
            seed_genesis_account(&mut blk, acct, is_sys, ram_quota, Some(sk.public_key()))?;
        }

        let bs_bytes = encode_genesis_v8_block_state(&gen_hs, &gen_valid)?;
        blk.put_slot(StorageSlot::BlockState, SINGLETON_KEY.to_vec(), bs_bytes)?;
        blk.commit_block(GENESIS_BLOCK_NUM, gen_hs.block_id())?;
    }
    state.commit_irreversible(GENESIS_BLOCK_NUM)?;

    let mut controller = SavannaChainController::from_chain_state_with_tier(
        spec.clone(),
        state,
        config.execution_tier,
    )?;
    configure_playground_controller(&mut controller, config);

    Ok(GenesisBoot {
        spec,
        chain_id,
        controller,
        block_signer,
        keys,
    })
}

fn seed_genesis_account(
    state: &mut ChainState<MemBackend>,
    acct: Name,
    privileged: bool,
    ram_bytes: i64,
    key_opt: Option<WirePublicKey>,
) -> Result<()> {
    state.put_account(&AccountRow {
        name: acct.as_u64(),
        creation_date: GENESIS_BLOCK_NUM,
        abi: Vec::new(),
    })?;
    state.put_account_metadata(&AccountMetadataRow {
        name: acct.as_u64(),
        recv_sequence: 0,
        auth_sequence: 0,
        code_sequence: 0,
        abi_sequence: 0,
        code_hash: [0u8; 32],
        last_code_update: 0,
        flags: if privileged {
            ACCOUNT_FLAG_PRIVILEGED
        } else {
            0
        },
        vm_type: 0,
        vm_version: 0,
    })?;
    state.put_resource_limits(&ResourceLimitsRow {
        owner: acct.as_u64(),
        net_weight: -1,
        cpu_weight: -1,
        ram_bytes,
    })?;
    state.put_resource_usage(&ResourceUsageRow {
        owner: acct.as_u64(),
        net_usage: UsageAccumulator::default(),
        cpu_usage: UsageAccumulator::default(),
        ram_usage: 0,
    })?;
    if let Some(pk) = key_opt {
        let state_pk = wire_pubkey_to_state(&pk);
        let auth = StateAuthority {
            threshold: 1,
            keys: vec![StateKeyWeight {
                key: state_pk,
                weight: 1,
            }],
            accounts: Vec::new(),
            waits: Vec::new(),
        };
        let owner_perm = well_known_name("owner").as_u64();
        let active_perm = well_known_name("active").as_u64();
        state.put_permission(&PermissionRow {
            parent: 0,
            owner: acct.as_u64(),
            name: owner_perm,
            last_updated: 0,
            last_used: 0,
            auth: auth.clone(),
        })?;
        state.put_permission(&PermissionRow {
            parent: owner_perm,
            owner: acct.as_u64(),
            name: active_perm,
            last_updated: 0,
            last_used: 0,
            auth,
        })?;
    }
    Ok(())
}

fn encode_genesis_v8_block_state(
    hs: &SavannaBlockHeaderState,
    valid: &SavannaValidState,
) -> Result<Vec<u8>> {
    let bs = hs.to_bootstrap();
    let mut w = FcWriter::new();
    let map_e = |e: antelope_primitives::CodecError| anyhow!("encode genesis block_state: {e}");
    false.fc_encode(&mut w).map_err(map_e)?;
    true.fc_encode(&mut w).map_err(map_e)?;
    bs.block_id.fc_encode(&mut w).map_err(map_e)?;
    bs.header.fc_encode(&mut w).map_err(map_e)?;
    let feats: Vec<Checksum256> = bs.activated_protocol_features.into_iter().collect();
    Some(feats).fc_encode(&mut w).map_err(map_e)?;
    bs.core.fc_encode(&mut w).map_err(map_e)?;
    Some(bs.active_finalizer_policy)
        .fc_encode(&mut w)
        .map_err(map_e)?;
    Some(bs.active_proposer_policy)
        .fc_encode(&mut w)
        .map_err(map_e)?;
    bs.latest_proposed_proposer_policy
        .fc_encode(&mut w)
        .map_err(map_e)?;
    bs.latest_pending_proposer_policy
        .fc_encode(&mut w)
        .map_err(map_e)?;
    Vec::<(u32, Option<FinalizerPolicy>)>::new()
        .fc_encode(&mut w)
        .map_err(map_e)?;
    Option::<(u32, Option<FinalizerPolicy>)>::None
        .fc_encode(&mut w)
        .map_err(map_e)?;
    Option::<FinalizerPolicy>::None
        .fc_encode(&mut w)
        .map_err(map_e)?;
    bs.finalizer_policy_generation
        .fc_encode(&mut w)
        .map_err(map_e)?;
    bs.last_pending_finalizer_policy_digest
        .fc_encode(&mut w)
        .map_err(map_e)?;
    bs.last_pending_finalizer_policy_start_timestamp
        .fc_encode(&mut w)
        .map_err(map_e)?;
    true.fc_encode(&mut w).map_err(map_e)?;
    valid
        .validation_tree
        .mask
        .fc_encode(&mut w)
        .map_err(map_e)?;
    valid
        .validation_tree
        .trees
        .fc_encode(&mut w)
        .map_err(map_e)?;
    valid.validation_mroots.fc_encode(&mut w).map_err(map_e)?;
    Ok(w.into_bytes())
}

// ============================================================================
// Pure helper utilities (parsing, ABI encoding, trace nesting, diagnostics)
// ============================================================================

/// Parses an Antelope account/table/action name string cleanly.
pub(crate) fn parse_name(s: &str) -> Result<Name> {
    Name::from_str(s.trim()).map_err(|e| anyhow!("invalid Antelope name '{s}': {e}"))
}

/// Parses a table scope string as either a decimal `u64` or an Antelope Base32 [`Name`].
pub(crate) fn parse_scope_u64(scope: &str) -> Result<u64> {
    let trimmed = scope.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit())
        && let Ok(v) = trimmed.parse::<u64>()
    {
        return Ok(v);
    }
    if let Some(code) = symbol_code_raw(trimmed) {
        return Ok(code);
    }
    Ok(parse_name(trimmed)?.as_u64())
}

/// Returns the raw value of a token symbol code (one to seven upper-case letters), which token
/// contracts use as a table scope and primary key.
fn symbol_code_raw(s: &str) -> Option<u64> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 7 || !bytes.iter().all(u8::is_ascii_uppercase) {
        return None;
    }
    Some(
        bytes
            .iter()
            .enumerate()
            .fold(0u64, |acc, (i, b)| acc | (u64::from(*b) << (8 * i))),
    )
}

/// Maps an index position and a key type name onto the chain's index kind.
fn resolve_index_kind(index_position: u8, key_type: Option<&str>) -> Result<TableIndexKind> {
    if index_position == 0 || index_position > 17 {
        bail!("index_position must be between 1 (primary) and 17, got {index_position}");
    }
    if index_position == 1 {
        return Ok(TableIndexKind::Primary);
    }
    match key_type.map(str::trim).unwrap_or("") {
        "i64" | "name" | "uint64" => Ok(TableIndexKind::SecondaryI64),
        "i128" | "uint128" => Ok(TableIndexKind::SecondaryI128),
        "i256" | "sha256" | "checksum256" => Ok(TableIndexKind::SecondaryI256),
        "" => bail!(
            "a secondary index (index_position {index_position}) needs key_type: `i64`, `i128` or `i256`"
        ),
        other => bail!("unsupported key_type `{other}`; use `i64`, `i128` or `i256`"),
    }
}

/// Parses one inclusive bound for an index of kind `kind`.
fn parse_bound_key(kind: TableIndexKind, bound: &str) -> Result<TableBoundKey> {
    let trimmed = bound.trim();
    match kind {
        TableIndexKind::Primary | TableIndexKind::SecondaryI64 => {
            Ok(TableBoundKey::U64(parse_scope_u64(trimmed)?))
        }
        TableIndexKind::SecondaryI128 => {
            let value = match trimmed.strip_prefix("0x") {
                Some(hex_digits) => u128::from_str_radix(hex_digits, 16),
                None => trimmed.parse::<u128>(),
            }
            .map_err(|e| anyhow!("invalid 128-bit bound `{trimmed}`: {e}"))?;
            Ok(TableBoundKey::U128(value))
        }
        TableIndexKind::SecondaryI256 => {
            let hex_digits = trimmed.strip_prefix("0x").unwrap_or(trimmed);
            let bytes = hex::decode(hex_digits)
                .map_err(|e| anyhow!("invalid 256-bit bound `{trimmed}`: {e}"))?;
            let bytes: [u8; 32] = bytes
                .try_into()
                .map_err(|_| anyhow!("a 256-bit bound needs exactly 64 hex digits"))?;
            let mut hi = [0u8; 16];
            let mut lo = [0u8; 16];
            hi.copy_from_slice(&bytes[..16]);
            lo.copy_from_slice(&bytes[16..]);
            Ok(TableBoundKey::Key256([
                u128::from_be_bytes(hi),
                u128::from_be_bytes(lo),
            ]))
        }
        TableIndexKind::SecondaryFloat64 | TableIndexKind::SecondaryFloat128 => {
            bail!("floating-point index bounds are not supported by this query")
        }
    }
}

/// Formats a raw `u64` scope cleanly as its Antelope name string when non-zero.
fn format_scope(scope_raw: u64) -> String {
    if scope_raw == 0 {
        return "0".to_owned();
    }
    let name_str = Name::from_raw(scope_raw).to_string();
    if Name::from_str(&name_str).ok().map(Name::as_u64) == Some(scope_raw) {
        name_str
    } else {
        scope_raw.to_string()
    }
}

/// Parses a Spring public key string (`PUB_K1_...`, `PUB_R1_...`, `PUB_WA_...`, or legacy `EOS...`)
/// into [`WirePublicKey`] via `rs_abieos::AbiHandle::builtin_only()`.
pub(crate) fn parse_wire_public_key(s: &str) -> Result<WirePublicKey> {
    let trimmed = s.trim();
    // `EM` / `ED` / `TR` wallet keys in their Spring string form (see `antelope_crypto::alcor_strings`).
    if let Some(body) = trimmed.strip_prefix("PUB_EM_") {
        let key = antelope_crypto::alcor_strings::parse_em_public_key_body(body)
            .map_err(|e| anyhow!("invalid PUB_EM key: {e}"))?;
        return Ok(WirePublicKey::Em(key));
    }
    if let Some(body) = trimmed.strip_prefix("PUB_ED_") {
        let key = antelope_crypto::alcor_strings::parse_ed_body(body, "ED public key")
            .map_err(|e| anyhow!("invalid PUB_ED key: {e}"))?;
        return Ok(WirePublicKey::Ed(key));
    }
    if let Some(body) = trimmed.strip_prefix("PUB_TR_") {
        let key = antelope_crypto::alcor_strings::parse_em_public_key_body(body)
            .map_err(|e| anyhow!("invalid PUB_TR key: {e}"))?;
        return Ok(WirePublicKey::Tr(key));
    }
    let quoted = serde_json::to_string(trimmed)?;
    let mut handle = AbiHandle::builtin_only();
    let fc_bytes = handle
        .json_to_bin("public_key", &quoted)
        .map_err(|e| anyhow!("invalid Antelope public key '{trimmed}': {e}"))?;
    let mut reader = FcReader::new(&fc_bytes);
    WirePublicKey::fc_decode(&mut reader)
        .map_err(|e| anyhow!("decoding WirePublicKey '{trimmed}' failed: {e}"))
}

/// Formats a [`WirePublicKey`] into canonical Spring `PUB_K1_`/`PUB_R1_`/`PUB_WA_` notation.
pub(crate) fn format_wire_public_key(key: &WirePublicKey) -> Result<String> {
    match key {
        WirePublicKey::K1(_) | WirePublicKey::R1(_) | WirePublicKey::WebAuthn(_) => {
            let fc_bytes = key
                .to_fc_bytes()
                .map_err(|e| anyhow!("encode WirePublicKey failed: {e}"))?;
            let mut handle = AbiHandle::builtin_only();
            let json_str = handle
                .bin_to_json("public_key", &fc_bytes)
                .map_err(|e| anyhow!("format WirePublicKey failed: {e}"))?;
            serde_json::from_str::<String>(&json_str)
                .map_err(|e| anyhow!("unquote formatted public key failed: {e}"))
        }
        WirePublicKey::Em(bytes) => Ok(format!(
            "PUB_EM_{}",
            antelope_crypto::alcor_strings::em_public_key_body(bytes)
        )),
        WirePublicKey::Ed(bytes) => Ok(format!(
            "PUB_ED_{}",
            antelope_crypto::alcor_strings::ed_body(bytes)
        )),
        WirePublicKey::Tr(bytes) => Ok(format!(
            "PUB_TR_{}",
            antelope_crypto::alcor_strings::em_public_key_body(bytes)
        )),
        WirePublicKey::MlDsa(bytes) => {
            Ok(antelope_crypto::MlDsaPublicKey::from_bytes(**bytes).to_pub_string())
        }
        WirePublicKey::MlDsa65(bytes) => {
            Ok(antelope_crypto::MlDsa65PublicKey::from_bytes(**bytes).to_pub_string())
        }
        WirePublicKey::FnDsa512(bytes) => {
            Ok(antelope_crypto::FnDsa512PublicKey::from_bytes(**bytes).to_pub_string())
        }
        WirePublicKey::FnDsa1024(bytes) => {
            Ok(antelope_crypto::FnDsa1024PublicKey::from_bytes(**bytes).to_pub_string())
        }
        WirePublicKey::Lms(bytes) => antelope_crypto::LmsPublicKey::from_bytes(bytes)
            .map(|pk| pk.to_pub_string())
            .map_err(|e| anyhow!("format WirePublicKey::Lms failed: {e}")),
    }
}

fn resolve_abi_pair(
    abi_json: Option<&str>,
    abi_binary: &[u8],
) -> Result<(Vec<u8>, Option<String>)> {
    if !abi_binary.is_empty() {
        let json_str = match abi_json {
            Some(j) if !j.trim().is_empty() => Some(j.to_owned()),
            _ => Abieos::new().abi_bin_to_json(abi_binary).ok(),
        };
        return Ok((abi_binary.to_vec(), json_str));
    }
    if let Some(j) = abi_json {
        let trimmed = j.trim();
        if !trimmed.is_empty() {
            let bin = Abieos::new()
                .abi_json_to_bin(trimmed)
                .map_err(|e| anyhow!("failed compiling ABI JSON to binary: {e}"))?;
            return Ok((bin, Some(trimmed.to_owned())));
        }
    }
    Ok((Vec::new(), None))
}

fn resolve_authorizations(
    req: &ActionRequest,
    default_account: Name,
) -> Result<Vec<PermissionLevel>> {
    if !req.authorization.is_empty() {
        let mut out = Vec::with_capacity(req.authorization.len());
        for a in &req.authorization {
            let perm = if a.permission.trim().is_empty() {
                "active"
            } else {
                a.permission.trim()
            };
            out.push(PermissionLevel {
                actor: parse_name(&a.actor)?,
                permission: parse_name(perm)?,
            });
        }
        return Ok(out);
    }
    let actor = match &req.actor {
        Some(a) if !a.trim().is_empty() => parse_name(a)?,
        _ => default_account,
    };
    Ok(vec![PermissionLevel {
        actor,
        permission: well_known_name("active"),
    }])
}

fn split_kv_payer_and_value(raw: &[u8]) -> Option<(u64, &[u8])> {
    if raw.len() < 8 {
        return None;
    }
    let payer = u64::from_le_bytes(raw[0..8].try_into().ok()?);
    Some((payer, &raw[8..]))
}

/// Reconstructs a nested parent -> `inline_traces` tree from flat `ActionTraceView`s using
/// `creator_action_ordinal`.
fn nest_action_traces(mut flat: Vec<ActionTraceView>) -> Vec<ActionTraceView> {
    let mut children_by_parent: BTreeMap<u32, Vec<ActionTraceView>> = BTreeMap::new();
    let mut roots: Vec<ActionTraceView> = Vec::new();

    // Process in reverse ordinal order so nested subtrees are attached bottom-up cleanly.
    while let Some(mut node) = flat.pop() {
        if let Some(mut kids) = children_by_parent.remove(&node.action_ordinal) {
            kids.reverse();
            node.inline_traces = kids;
        }
        if node.creator_action_ordinal == 0 {
            roots.push(node);
        } else {
            children_by_parent
                .entry(node.creator_action_ordinal)
                .or_default()
                .push(node);
        }
    }

    // Any orphaned traces whose creator wasn't present are surfaced at root rather than dropped.
    for (_, mut orphans) in children_by_parent {
        orphans.reverse();
        roots.extend(orphans);
    }
    roots.reverse();
    roots
}

fn compile_diag_for_wasm_error(reason: &str) -> CompileDiagnostic {
    let lower = reason.to_ascii_lowercase();
    let hint = if lower.contains("bulk memory")
        || lower.contains("memory.copy")
        || lower.contains("memory.fill")
        || lower.contains("0xfc")
    {
        "Disable post-MVP bulk-memory instructions (`-C target-feature=-bulk-memory`) so bytecode passes Spring (0, 0) MVP validation."
    } else if lower.contains("sign-ext") || lower.contains("sign extension") {
        "Disable WebAssembly sign-extension opcodes (`-C target-feature=-sign-ext`) for Spring (0, 0) MVP compatibility."
    } else if lower.contains("mutable global") || lower.contains("mutable-globals") {
        "Disable mutable-globals import/export (`-C target-feature=-mutable-globals`)."
    } else if lower.contains("apply") {
        "Antelope contracts must export `apply(i64, i64, i64)` with zero return values."
    } else if lower.contains("import") || lower.contains("whitelist") || lower.contains("signature")
    {
        "Ensure all imported functions live in module `env` and match Spring's exact host intrinsic signatures."
    } else if lower.contains("ram") {
        "Increase the account's RAM quota via `create_account(name, ram_bytes)` or shrink the contract bytecode."
    } else {
        "Verify the contract compiles to strict WebAssembly 1.0 MVP without post-MVP proposals."
    };

    CompileDiagnostic {
        level: DiagnosticLevel::Error,
        code: "deploy_validation_failed".to_owned(),
        message: reason.to_owned(),
        line: None,
        column: None,
        hint: Some(hint.to_owned()),
    }
}

/// Classifies an Antelope transaction/WASM failure string into `(ExecutionStatus, trap_kind, diagnostics)`.
pub(crate) fn classify_failure(
    reason: &str,
) -> (ExecutionStatus, Option<String>, Vec<ActionDiagnostic>) {
    let lower = reason.to_ascii_lowercase();

    // 1. Clean `eosio_assert` / `eosio_assert_code` rejections.
    if lower.contains("assertion")
        || lower.contains("eosio_assert")
        || lower.contains("assertionfailed")
        || lower.contains("assertioncode")
    {
        let assert_msg = extract_assert_message(reason);
        return (
            ExecutionStatus::Rejected,
            None,
            vec![ActionDiagnostic {
                level: DiagnosticLevel::Error,
                code: "eosio_assert".to_owned(),
                message: assert_msg.clone(),
                hint: format!(
                    "Contract assertion failed ({assert_msg}). Check action preconditions, arguments, and current table state."
                ),
            }],
        );
    }

    // 2. Authorization / signature rejections.
    if lower.contains("missing authority")
        || lower.contains("unsatisfied authorization")
        || lower.contains("authorization")
        || lower.contains("cannot increase ram of unauthorized")
    {
        return (
            ExecutionStatus::Rejected,
            None,
            vec![ActionDiagnostic {
                level: DiagnosticLevel::Error,
                code: "missing_authority".to_owned(),
                message: reason.to_owned(),
                hint: "Include the required `actor@active` in `ActionRequest.authorization` (or verify `require_auth` matches the intended caller).".to_owned(),
            }],
        );
    }

    // 3. RAM quota exceeded rejections.
    if lower.contains("ram") && (lower.contains("exceed") || lower.contains("insufficient")) {
        return (
            ExecutionStatus::Rejected,
            None,
            vec![ActionDiagnostic {
                level: DiagnosticLevel::Error,
                code: "ram_usage_exceeded".to_owned(),
                message: reason.to_owned(),
                hint: "Account RAM quota was exceeded. Provision a larger RAM quota in `create_account` or bill RAM to a funded payer.".to_owned(),
            }],
        );
    }

    // 4. Hard WASM runtime traps.
    let trap_table: &[(&str, &str, &str)] = &[
        (
            "ShrunkPageAccess",
            "shrunk_page_access",
            "Contract accessed a linear memory page previously released via negative `memory.grow` (Spring guard-page invariant).",
        ),
        (
            "CallDepthExceeded",
            "call_depth_exceeded",
            "Contract exceeded `wasm_config.max_call_depth` (251 default). Check for unbounded recursion or deep call chains.",
        ),
        (
            "MemoryOutOfBounds",
            "memory_out_of_bounds",
            "Contract read/wrote outside allocated WASM linear memory. Check buffer offsets, lengths, and stack pointers.",
        ),
        (
            "IntegerDivisionByZero",
            "integer_division_by_zero",
            "Contract divided or took remainder by zero. Guard denominators with `check(denom != 0, ...)` before dividing.",
        ),
        (
            "IntegerOverflow",
            "integer_overflow",
            "Signed division overflow (`i64::MIN / -1` or `i32::MIN / -1`). Validate arithmetic bounds before dividing.",
        ),
        (
            "Unreachable",
            "wasm_unreachable",
            "Contract executed a WASM `unreachable` trap (e.g. panic without `eosio_assert` or invalid match branch).",
        ),
        (
            "DeadlineExceeded",
            "deadline_exceeded",
            "Contract exceeded the per-transaction execution deadline. Check for infinite loops or unbounded table scans.",
        ),
        (
            "InvalidFloatToIntConversion",
            "invalid_float_to_int",
            "Float-to-integer truncation received NaN or an out-of-range value.",
        ),
        (
            "IndirectCallTypeMismatch",
            "indirect_call_type_mismatch",
            "`call_indirect` target function signature did not match the expected type.",
        ),
        (
            "UndefinedTableElement",
            "undefined_table_element",
            "`call_indirect` indexed an uninitialized or out-of-bounds function table slot.",
        ),
    ];

    for &(needle, code, hint) in trap_table {
        if reason.contains(needle) {
            return (
                ExecutionStatus::Trapped,
                Some(needle.to_owned()),
                vec![ActionDiagnostic {
                    level: DiagnosticLevel::Error,
                    code: code.to_owned(),
                    message: reason.to_owned(),
                    hint: hint.to_owned(),
                }],
            );
        }
    }

    if reason.contains("WASM trap") || reason.contains("HostAbort") {
        return (
            ExecutionStatus::Trapped,
            Some("HostAbort".to_owned()),
            vec![ActionDiagnostic {
                level: DiagnosticLevel::Error,
                code: "wasm_trap".to_owned(),
                message: reason.to_owned(),
                hint: "Contract trapped during WASM execution; inspect the error message and contract memory/host calls.".to_owned(),
            }],
        );
    }

    (
        ExecutionStatus::Rejected,
        None,
        vec![ActionDiagnostic {
            level: DiagnosticLevel::Error,
            code: "transaction_rejected".to_owned(),
            message: reason.to_owned(),
            hint: "Transaction failed validation before or during execution; inspect accounts, authorizations, and payload.".to_owned(),
        }],
    )
}

fn extract_assert_message(reason: &str) -> String {
    if let Some(pos) = reason.find("message: \"") {
        let rest = &reason[pos + 10..];
        if let Some(end) = rest.find('"') {
            return rest[..end].to_owned();
        }
    }
    if let Some(pos) = reason.find("assertion failure with message:") {
        return reason[pos..].trim().to_owned();
    }
    reason.to_owned()
}

/// Formats microseconds since Unix epoch as canonical ISO-8601 (`YYYY-MM-DDTHH:MM:SS.mmm`).
fn format_time_point_us(us: i64) -> String {
    let total_ms = us.div_euclid(1_000);
    let secs = total_ms.div_euclid(1_000);
    let ms = total_ms.rem_euclid(1_000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{ms:03}")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

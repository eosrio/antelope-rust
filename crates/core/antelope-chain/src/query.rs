//! Read-only chain state queries for off-thread Chain API / RPC servers (`chain_api_plugin`).
//!
//! Strictly returns typed Rust structs and raw row bytes — zero JSON formatting or ABI
//! decoding occurs in Layer 4 (`antelope-chain`), keeping all `rs_abieos` and `serde_json`
//! work off the single-threaded consensus/state-writer thread.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::ControlFlow;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use antelope_primitives::{
    BlockSlot, Checksum256, FcDecode, FcEncode, FcReader, Name, PermissionLevel, TimingSpec,
    Transaction, WirePublicKey,
};
use antelope_state::backend::FinalizedBackend;
use antelope_state::keys::{
    Float64Key, Float128Key, Key256, encode_permission_key, encode_permission_link_key,
};
use antelope_state::state::ChainState;
use antelope_state::tables::StorageSlot;
use antelope_state::types::UsageAccumulator;
use serde::{Deserialize, Serialize};

use crate::authority::{
    Authority, AuthorityChecker, EOSIO_ACCOUNT, PermissionLookup, SystemAccounts, well_known_name,
};
use crate::controller::ChainError;
use crate::features::FeatureSet;
use crate::state_adapter::{
    ACCOUNT_FLAG_PRIVILEGED, RATE_LIMITING_PRECISION, StatePermissionLookup,
    decode_chain_permission_bytes, get_chain_permission, usage_accumulator_add,
};

/// Hard server-side upper bound on rows returned by [`get_table_rows_raw`] (DoS guard).
pub const MAX_TABLE_ROWS_LIMIT: u32 = 1_000;

/// Default row limit when [`TableRowsRequest::limit`] is `0`.
pub const DEFAULT_TABLE_ROWS_LIMIT: u32 = 10;

/// Hard server-side upper bound on rows returned by [`get_producers_raw`].
pub const MAX_PRODUCERS_LIMIT: u32 = 1_000;

/// Default page size when [`AccountsByAuthorizersRequest::limit`] is `0`.
pub const DEFAULT_ACCOUNTS_BY_AUTHORIZERS_LIMIT: u32 = 1_000;

/// Hard server-side upper bound on entries returned by [`get_accounts_by_authorizers`] (DoS guard).
pub const MAX_ACCOUNTS_BY_AUTHORIZERS_LIMIT: u32 = 10_000;

/// Maximum hex characters permitted for an FC-encoded key inside an
/// [`AccountsByAuthorizersCursor`] (accommodates 2,592-byte ML-DSA keys while bounding DoS input).
const MAX_CURSOR_KEY_HEX_LEN: usize = 8_192;

/// Cooperative wall-clock, row-scan, and cancellation budget for read-only state queries
/// (`PRR-044` / `PRR-045`).
///
/// Passed to `*_budgeted` query helpers so HTTP/Deep API handlers can bound scan work on
/// off-writer snapshots and return partial results (`more = true` + cursor) when a budget hits.
#[derive(Debug, Clone, Default)]
pub struct QueryBudget {
    /// Optional absolute wall-clock deadline after which scanning stops with partial results.
    pub deadline: Option<Instant>,
    /// Optional maximum number of storage rows scanned before stopping with partial results.
    pub max_scanned_rows: Option<usize>,
    /// Optional cooperative cancellation flag polled during row scans.
    pub cancel: Option<Arc<AtomicBool>>,
}

impl QueryBudget {
    /// Returns `true` iff the row-scan cap, wall-clock deadline, or cooperative cancel flag
    /// has been reached.
    #[inline]
    #[must_use]
    pub fn is_exhausted(&self, scanned_rows: usize) -> bool {
        if let Some(max) = self.max_scanned_rows
            && scanned_rows >= max
        {
            return true;
        }
        if let Some(cancel) = &self.cancel
            && cancel.load(Ordering::Relaxed)
        {
            return true;
        }
        if let Some(deadline) = self.deadline
            && Instant::now() >= deadline
        {
            return true;
        }
        false
    }
}

/// Result returned by [`get_currency_balance_budgeted`] (`PRR-045`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CurrencyBalanceBudgetedResult {
    /// Matching balances decoded before completion or budget exhaustion.
    pub balances: Vec<Asset>,
    /// `true` iff additional rows existed in `(code, account, "accounts")` when the budget hit.
    pub more: bool,
    /// Primary key of the next unread row when `more == true`.
    pub next_key: Option<u64>,
}

/// Result returned by [`get_currency_stats_budgeted`] (`PRR-045`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CurrencyStatsBudgetedResult {
    /// Matching token stats decoded before completion or budget exhaustion.
    pub stats: BTreeMap<String, CurrencyStats>,
    /// `true` iff additional rows existed in `(code, symbol_code, "stat")` when the budget hit.
    pub more: bool,
    /// Primary key of the next unread row when `more == true`.
    pub next_key: Option<u64>,
}

/// Antelope fixed-point `asset` (`amount: i64`, `symbol: u64` = `precision | (ascii << 8)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asset {
    /// Signed integer amount in smallest units (`10^-precision`).
    pub amount: i64,
    /// Decimal precision (`0..=18`).
    pub precision: u8,
    /// Uppercase ASCII symbol code (`1..=7` chars, e.g. `"TLOS"`, `"EOS"`, `"A"`).
    pub symbol: String,
}

impl Asset {
    /// Maximum supported Antelope asset precision (`eosio::chain::symbol::max_precision`).
    pub const MAX_PRECISION: u8 = 18;

    /// Constructs an [`Asset`] from raw little-endian `(amount, raw_symbol)` validating
    /// Antelope symbol rules (`precision <= 18`, 1..=7 uppercase ASCII letters, zero-padded).
    #[must_use]
    pub fn from_raw(amount: i64, raw_symbol: u64) -> Option<Self> {
        let precision = (raw_symbol & 0xFF) as u8;
        if precision > Self::MAX_PRECISION {
            return None;
        }
        let code = raw_symbol >> 8;
        let symbol = decode_symbol_code(code)?;
        Some(Self {
            amount,
            precision,
            symbol,
        })
    }

    /// Decodes a 16-byte `fc::raw` `asset` prefix (`amount: i64 LE` + `symbol: u64 LE`).
    #[must_use]
    pub fn decode_fc_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 16 {
            return None;
        }
        let amount = i64::from_le_bytes(bytes[0..8].try_into().ok()?);
        let raw_symbol = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
        Self::from_raw(amount, raw_symbol)
    }

    /// Encodes `(self.precision, self.symbol)` back into the raw 64-bit Antelope `symbol`.
    #[must_use]
    pub fn raw_symbol(&self) -> u64 {
        let mut sym = u64::from(self.precision);
        for (i, b) in self.symbol.bytes().take(7).enumerate() {
            sym |= u64::from(b) << ((i + 1) * 8);
        }
        sym
    }

    /// Formats this asset using exact Antelope string notation (e.g. `"33001975.6532 TLOS"`).
    #[must_use]
    pub fn format_string(&self) -> String {
        let sign = if self.amount < 0 { "-" } else { "" };
        let abs = self.amount.unsigned_abs();
        if self.precision == 0 {
            return format!("{sign}{abs} {}", self.symbol);
        }
        let scale = 10u64.pow(u32::from(self.precision));
        let int_part = abs / scale;
        let frac_part = abs % scale;
        let width = usize::from(self.precision);
        format!("{sign}{int_part}.{frac_part:0width$} {}", self.symbol)
    }
}

impl fmt::Display for Asset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_string())
    }
}

fn decode_symbol_code(code: u64) -> Option<String> {
    if code == 0 {
        return None;
    }
    let bytes = code.to_le_bytes();
    let mut out = String::with_capacity(7);
    let mut ended = false;
    for &b in &bytes[..7] {
        if b == 0 {
            ended = true;
        } else if ended || !b.is_ascii_uppercase() {
            return None;
        } else {
            out.push(char::from(b));
        }
    }
    if bytes[7] != 0 || out.is_empty() {
        return None;
    }
    Some(out)
}

/// Converts an ASCII Antelope symbol code (e.g. `"TLOS"`, `"eos"`, `"A"`) to its raw `u64`
/// table scope value (`string_to_symbol(0, UPPER(symbol)) >> 8`, `chain_plugin.cpp:1707`).
pub fn symbol_code_to_u64(symbol: &str) -> Result<u64, ChainError> {
    let trimmed = symbol.trim();
    if trimmed.is_empty() || trimmed.len() > 7 {
        return Err(ChainError::Spec(format!(
            "invalid Antelope symbol code '{symbol}': length must be 1..=7"
        )));
    }
    let mut out = 0u64;
    for (i, ch) in trimmed.bytes().enumerate() {
        let up = ch.to_ascii_uppercase();
        if !up.is_ascii_uppercase() {
            return Err(ChainError::Spec(format!(
                "invalid Antelope symbol code '{symbol}': non-ASCII-letter byte {ch:#x}"
            )));
        }
        out |= u64::from(up) << (i * 8);
    }
    Ok(out)
}

/// Decoded row from `eosio.token::stat` (`get_currency_stats`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrencyStats {
    /// Current circulating supply.
    pub supply: Asset,
    /// Maximum mintable supply.
    pub max_supply: Asset,
    /// Issuing account name.
    pub issuer: Name,
}

/// Typed chain head & resource-limit snapshot powering `/v1/chain/get_info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainInfoSnapshot {
    /// 32-byte chain identifier.
    pub chain_id: Checksum256,
    /// Current head block number.
    pub head_block_num: u32,
    /// Current head block ID.
    pub head_block_id: Checksum256,
    /// Current head block slot (`block_timestamp_type`).
    pub head_block_slot: BlockSlot,
    /// Current head block timestamp in microseconds since Unix epoch.
    pub head_block_time_us: i64,
    /// Producer account name of the head block.
    pub head_block_producer: Name,
    /// Current last irreversible (final) block number.
    pub last_irreversible_block_num: u32,
    /// Current last irreversible (final) block ID.
    pub last_irreversible_block_id: Checksum256,
    /// Last irreversible block timestamp in microseconds since Unix epoch, when available.
    pub last_irreversible_block_time_us: Option<i64>,
    /// Fork-database head block number (matches `head_block_num` on single-head controller).
    pub fork_db_head_block_num: u32,
    /// Fork-database head block ID.
    pub fork_db_head_block_id: Checksum256,
    /// Earliest block number available in local block log / state history.
    pub earliest_available_block_num: u32,
    /// Elastic virtual block CPU limit (microseconds).
    pub virtual_block_cpu_limit: u64,
    /// Elastic virtual block NET limit (bytes).
    pub virtual_block_net_limit: u64,
    /// Configured block CPU limit (microseconds).
    pub block_cpu_limit: u64,
    /// Configured block NET limit (bytes).
    pub block_net_limit: u64,
    /// Total staked CPU weight across all accounts.
    pub total_cpu_weight: u64,
    /// Total staked NET weight across all accounts.
    pub total_net_weight: u64,
}

/// Account CPU or NET elastic resource limit snapshot matching Spring `account_resource_limit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AccountResourceLimit {
    /// Resource used in the current window (`-1` if unlimited).
    pub used: i64,
    /// Resource currently available (`-1` if unlimited).
    pub available: i64,
    /// Maximum window resource allowance (`-1` if unlimited).
    pub max: i64,
    /// Slot ordinal when usage was last updated.
    pub last_usage_update_slot: u32,
    /// Instantaneous decayed usage at head slot (`-1` if unlimited).
    pub current_used: i64,
}

/// Single permission entry returned inside [`AccountQueryInfo`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountPermissionInfo {
    /// Permission name (e.g. `owner`, `active`).
    pub perm_name: Name,
    /// Parent permission name (`Name::EMPTY` for root `owner`).
    pub parent: Name,
    /// Required authority threshold, keys, accounts, and waits.
    pub required_auth: Authority,
    /// Timestamp (microseconds since Unix epoch) when this permission was last used.
    pub last_used_us: i64,
    /// Linked `(contract, action)` pairs targeting this permission.
    pub linked_actions: Vec<(Name, Name)>,
}

/// Typed account metadata, resources, and permissions powering `/v1/chain/get_account`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountQueryInfo {
    /// Queried account name.
    pub account_name: Name,
    /// Head block number at which this snapshot was read.
    pub head_block_num: u32,
    /// Head block time in microseconds since Unix epoch.
    pub head_block_time_us: i64,
    /// `true` iff the account has the privileged flag set.
    pub privileged: bool,
    /// Timestamp (microseconds since Unix epoch) of the last `setcode`.
    pub last_code_update_us: i64,
    /// Account creation timestamp in microseconds since Unix epoch.
    pub created_us: i64,
    /// Account RAM quota in bytes (`-1` if unlimited).
    pub ram_quota: i64,
    /// Account NET weight (`-1` if unlimited).
    pub net_weight: i64,
    /// Account CPU weight (`-1` if unlimited).
    pub cpu_weight: i64,
    /// Account NET elastic resource limit summary.
    pub net_limit: AccountResourceLimit,
    /// Account CPU elastic resource limit summary.
    pub cpu_limit: AccountResourceLimit,
    /// Current RAM usage in bytes.
    pub ram_usage: i64,
    /// All permissions owned by this account.
    pub permissions: Vec<AccountPermissionInfo>,
    /// Raw binary `abi_def` bytes stored on the account (empty if no ABI).
    pub abi_bytes: Vec<u8>,
    /// SHA-256 hash of deployed WASM bytecode (`Checksum256::ZERO` if no code).
    pub code_hash: Checksum256,
    /// Contract VM type (`0` for Antelope WASM).
    pub vm_type: u8,
    /// Contract VM version (`0`).
    pub vm_version: u8,
}

/// Raw contract bytecode and ABI bytes powering `/v1/chain/get_raw_code_and_abi`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawCodeAndAbi {
    /// Target account name.
    pub account_name: Name,
    /// SHA-256 hash of deployed WASM bytecode (`Checksum256::ZERO` if none).
    pub code_hash: Checksum256,
    /// VM type.
    pub vm_type: u8,
    /// VM version.
    pub vm_version: u8,
    /// Raw WASM bytes (empty if no contract deployed).
    pub wasm: Vec<u8>,
    /// Raw binary ABI bytes (empty if no ABI set).
    pub abi: Vec<u8>,
}

/// Index type selector for [`get_table_rows_raw`] covering primary `i64` plus all 5 Antelope
/// secondary indexes (`index64`, `index128`, `index256`, `index_double`, `index_long_double`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum TableIndexKind {
    /// Primary `u64` key (`key_value_object`, `index_position = 1`).
    #[default]
    Primary,
    /// Secondary `u64` index (`index64_object`, `key_type = "i64" | "name"`).
    SecondaryI64,
    /// Secondary `u128` index (`index128_object`, `key_type = "i128"`).
    SecondaryI128,
    /// Secondary 256-bit index (`index256_object`, `key_type = "i256" | "sha256" | "ripemd160"`).
    SecondaryI256,
    /// Secondary IEEE-754 binary64 index (`index_double_object`, `key_type = "float64"`).
    SecondaryFloat64,
    /// Secondary IEEE-754 binary128 index (`index_long_double_object`, `key_type = "float128"`).
    SecondaryFloat128,
}

impl TableIndexKind {
    /// Resolves a [`TableIndexKind`] from Spring's `(index_position, key_type)` pair.
    pub fn from_key_type(index_position: u8, key_type: &str) -> Result<Self, ChainError> {
        if index_position <= 1 {
            return Ok(Self::Primary);
        }
        match key_type.trim().to_ascii_lowercase().as_str() {
            "" | "i64" | "uint64" | "name" => Ok(Self::SecondaryI64),
            "i128" | "uint128" => Ok(Self::SecondaryI128),
            "i256" | "sha256" | "ripemd160" => Ok(Self::SecondaryI256),
            "float64" => Ok(Self::SecondaryFloat64),
            "float128" => Ok(Self::SecondaryFloat128),
            other => Err(ChainError::Spec(format!(
                "unsupported table key_type '{other}' for secondary index_position {index_position}"
            ))),
        }
    }
}

/// Parses Spring's `index_position` string (`""`, `"1"`, `"primary"`, `"first"`, `"2"`,
/// `"secondary"`, ..., `"17"`, matching `chain_plugin.cpp:1415-1446`) into `1..=17`.
pub fn parse_index_position(s: &str) -> Result<u8, ChainError> {
    let norm = s.trim().to_ascii_lowercase();
    if norm.is_empty() || norm == "first" || norm == "primary" || norm == "one" {
        return Ok(1);
    }
    if norm.starts_with("sec") || norm == "two" {
        return Ok(2);
    }
    if norm.starts_with("ter") || norm.starts_with("th") {
        return Ok(3);
    }
    if norm.starts_with("fou") {
        return Ok(4);
    }
    if norm.starts_with("fi") {
        return Ok(5);
    }
    if norm.starts_with("six") {
        return Ok(6);
    }
    if norm.starts_with("sev") {
        return Ok(7);
    }
    if norm.starts_with("eig") {
        return Ok(8);
    }
    if norm.starts_with("nin") {
        return Ok(9);
    }
    if norm.starts_with("ten") {
        return Ok(10);
    }
    let parsed: u64 = norm.parse().map_err(|_| {
        ChainError::Spec(format!(
            "invalid index_position '{s}' (expected 1..=17 or primary/secondary/...)"
        ))
    })?;
    if parsed <= 1 {
        Ok(1)
    } else if parsed <= 17 {
        Ok(parsed as u8)
    } else {
        Err(ChainError::Spec(format!(
            "index_position {parsed} exceeds Antelope multi_index limit (max 17)"
        )))
    }
}

/// Typed inclusive lower/upper bound key for [`TableRowsRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TableBoundKey {
    /// Primary or secondary `u64` / `name` key.
    U64(u64),
    /// Secondary `u128` key.
    U128(u128),
    /// Secondary 256-bit key (`[u128; 2]`).
    Key256([u128; 2]),
    /// Secondary IEEE-754 binary64 raw bit pattern.
    Float64Bits(u64),
    /// Secondary IEEE-754 binary128 little-endian raw bit pattern.
    Float128Bits([u8; 16]),
}

/// Typed request for [`get_table_rows_raw`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableRowsRequest {
    /// Contract code account.
    pub code: Name,
    /// Table scope (either `Name::as_u64()`, numeric ID, or `symbol_code_to_u64`).
    pub scope: u64,
    /// Table name.
    pub table: Name,
    /// 1-based index position (`1` = primary, `2..=17` = secondary index `0..=15`).
    pub index_position: u8,
    /// Index key type corresponding to `index_position`.
    pub index_kind: TableIndexKind,
    /// Optional inclusive lower bound.
    pub lower_bound: Option<TableBoundKey>,
    /// Optional inclusive upper bound.
    pub upper_bound: Option<TableBoundKey>,
    /// Maximum rows to return (`0` defaults to `10`; capped at [`MAX_TABLE_ROWS_LIMIT`]).
    pub limit: u32,
    /// Scan in reverse key order when `true`.
    pub reverse: bool,
    /// Include payer account metadata (always populated on [`RawTableRow::payer`]).
    pub show_payer: bool,
}

/// Single raw contract table row returned by [`get_table_rows_raw`] / [`get_producers_raw`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawTableRow {
    /// Primary `u64` key in `key_value_object`.
    pub primary_key: u64,
    /// RAM payer account name.
    pub payer: Name,
    /// Raw contract binary row payload (for off-thread `rs_abieos` JSON decoding or hex output).
    pub data: Vec<u8>,
}

/// What [`read_fixed_size_rows`] found in a table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FixedSizeRows {
    /// Every row, in primary-key order, each exactly the requested size.
    Rows(Vec<(u64, Vec<u8>)>),
    /// The table holds more than the requested number of rows.
    TooMany,
    /// The row with `primary_key` holds `len` bytes, not the requested size. Rows past it were
    /// not read.
    WrongSize {
        /// Primary key of the first wrong-sized row.
        primary_key: u64,
        /// Its data length in bytes.
        len: usize,
    },
}

/// Reads every row of `(code, scope, table)` when the table holds at most `max_rows` rows of
/// exactly `row_len` bytes each. Copies at most `max_rows * row_len` bytes: the scan stops at
/// the first wrong-sized row or the first row past `max_rows`, without copying it. A missing
/// table is empty.
pub fn read_fixed_size_rows<B: FinalizedBackend>(
    state: &ChainState<B>,
    code: Name,
    scope: u64,
    table: Name,
    row_len: usize,
    max_rows: usize,
) -> Result<FixedSizeRows, antelope_state::StateError> {
    let mut rows = Vec::new();
    let mut found = None;
    state.kv_scan_primary(code.as_u64(), scope, table.as_u64(), |primary_key, data| {
        if rows.len() == max_rows {
            found = Some(FixedSizeRows::TooMany);
            return ControlFlow::Break(());
        }
        if data.len() != row_len {
            found = Some(FixedSizeRows::WrongSize {
                primary_key,
                len: data.len(),
            });
            return ControlFlow::Break(());
        }
        rows.push((primary_key, data.to_vec()));
        ControlFlow::Continue(())
    })?;
    Ok(found.unwrap_or(FixedSizeRows::Rows(rows)))
}

/// Raw result returned by [`get_table_rows_raw`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TableRowsRawResult {
    /// Ordered matching rows (at most [`MAX_TABLE_ROWS_LIMIT`]).
    pub rows: Vec<RawTableRow>,
    /// `true` iff at least one additional row matches beyond `limit`.
    pub more: bool,
    /// Cursor string for the next page's `lower_bound` (empty when `more == false`).
    pub next_key: String,
}

/// Request parameters for [`get_producers_raw`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProducersQueryRequest {
    /// Optional starting producer account name (`Name::EMPTY` starts at highest votes).
    pub lower_bound: Name,
    /// Maximum rows to return (`0` defaults to `50`; capped at [`MAX_PRODUCERS_LIMIT`]).
    pub limit: u32,
}

/// Raw result returned by [`get_producers_raw`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProducersQueryResult {
    /// Producer table rows ordered by descending total votes (matching `eosio::producers` secondary `float64` index 0).
    pub rows: Vec<RawTableRow>,
    /// Next producer account name when additional rows exist (`None` if complete).
    pub more: Option<Name>,
    /// Raw binary `eosio::global` singleton row bytes (allowing off-thread extraction of `total_producer_vote_weight`).
    pub global_row_bytes: Option<Vec<u8>>,
}

/// Reads raw ABI bytes for `account` (`None` if account does not exist; `Some(vec![])` if no ABI set).
pub fn get_abi_bytes<B: FinalizedBackend>(
    state: &ChainState<B>,
    account: Name,
) -> Result<Option<Vec<u8>>, ChainError> {
    Ok(state.get_account(account.as_u64())?.map(|a| a.abi))
}

/// Reads deployed contract `code_hash` for `account` (`None` if account metadata does not exist).
pub fn get_code_hash<B: FinalizedBackend>(
    state: &ChainState<B>,
    account: Name,
) -> Result<Option<Checksum256>, ChainError> {
    Ok(state
        .get_account_metadata(account.as_u64())?
        .map(|m| Checksum256::from_bytes(m.code_hash)))
}

/// Reads raw deployed WASM bytecode and raw binary ABI bytes for `account`.
pub fn get_raw_code_and_abi<B: FinalizedBackend>(
    state: &ChainState<B>,
    account: Name,
) -> Result<Option<RawCodeAndAbi>, ChainError> {
    let Some(acct) = state.get_account(account.as_u64())? else {
        return Ok(None);
    };
    let meta = state.get_account_metadata(account.as_u64())?;
    let (code_hash, vm_type, vm_version, wasm) = match meta {
        Some(m) => {
            let hash = Checksum256::from_bytes(m.code_hash);
            let wasm = if m.code_hash == [0u8; 32] {
                Vec::new()
            } else {
                state
                    .get_code(&m.code_hash, m.vm_type, m.vm_version)?
                    .map(|c| c.code)
                    .unwrap_or_default()
            };
            (hash, m.vm_type, m.vm_version, wasm)
        }
        None => (Checksum256::ZERO, 0, 0, Vec::new()),
    };
    Ok(Some(RawCodeAndAbi {
        account_name: account,
        code_hash,
        vm_type,
        vm_version,
        wasm,
        abi: acct.abi,
    }))
}

fn compute_resource_limit_detail(
    weight: i64,
    total_weight: u64,
    virtual_limit: u64,
    window_u32: u32,
    usage: UsageAccumulator,
    head_slot: u32,
    head_block_num: u32,
) -> Result<AccountResourceLimit, ChainError> {
    if weight < 0 || total_weight == 0 || window_u32 == 0 {
        return Ok(AccountResourceLimit {
            used: -1,
            available: -1,
            max: -1,
            last_usage_update_slot: usage.last_ordinal,
            current_used: -1,
        });
    }
    let window_size = u128::from(window_u32);
    let raw_used =
        (u128::from(usage.value_ex) * window_size).div_ceil(u128::from(RATE_LIMITING_PRECISION));
    let mut decayed = usage;
    if head_slot > decayed.last_ordinal {
        usage_accumulator_add(&mut decayed, 0, head_slot, window_u32, head_block_num)?;
    }
    let current_used =
        (u128::from(decayed.value_ex) * window_size).div_ceil(u128::from(RATE_LIMITING_PRECISION));
    let virtual_capacity = window_size * u128::from(virtual_limit);
    let max_use = (virtual_capacity * u128::from(weight as u64)) / u128::from(total_weight);
    // Match Spring `get_account_cpu_limit_ex` / `get_account_net_limit_ex`:
    // `available` is computed against undecayed `raw_used` (clamped at 0 when over-limit),
    // while `current_used` reflects usage decayed to `head_slot`.
    let avail = max_use.saturating_sub(raw_used);
    Ok(AccountResourceLimit {
        used: raw_used.min(i64::MAX as u128) as i64,
        available: avail.min(i64::MAX as u128) as i64,
        max: max_use.min(i64::MAX as u128) as i64,
        last_usage_update_slot: usage.last_ordinal,
        current_used: current_used.min(i64::MAX as u128) as i64,
    })
}

/// Reads complete typed account state (metadata, RAM/CPU/NET limits, permissions, linked actions,
/// ABI bytes, and code hash) for `account`.
pub fn get_account_info<B: FinalizedBackend>(
    state: &ChainState<B>,
    account: Name,
    head_block_num: u32,
    head_slot: BlockSlot,
    head_block_time_us: i64,
    timing: TimingSpec,
) -> Result<Option<AccountQueryInfo>, ChainError> {
    let raw_acct = account.as_u64();
    let Some(acct) = state.get_account(raw_acct)? else {
        return Ok(None);
    };
    let meta = state.get_account_metadata(raw_acct)?;
    let limits = state.get_resource_limits(raw_acct)?;
    let usage = state.get_resource_usage(raw_acct)?;
    let rls = state.get_resource_limits_state()?;
    let rl_cfg = state.get_resource_limits_config()?;

    let created_us = timing
        .slot_to_timestamp_us(BlockSlot::new(acct.creation_date))
        .unwrap_or(0);
    let (privileged, last_code_update_us, code_hash, vm_type, vm_version) = match meta {
        Some(m) => (
            (m.flags & ACCOUNT_FLAG_PRIVILEGED) != 0,
            m.last_code_update,
            Checksum256::from_bytes(m.code_hash),
            m.vm_type,
            m.vm_version,
        ),
        None => (false, 0, Checksum256::ZERO, 0, 0),
    };

    let (ram_quota, net_weight, cpu_weight) = match limits {
        Some(l) => (l.ram_bytes, l.net_weight, l.cpu_weight),
        None => (-1, -1, -1),
    };
    let (ram_usage, net_acc, cpu_acc) = match usage {
        Some(u) => (
            u.ram_usage.min(i64::MAX as u64) as i64,
            u.net_usage,
            u.cpu_usage,
        ),
        None => (0, UsageAccumulator::default(), UsageAccumulator::default()),
    };

    let (mut net_limit, mut cpu_limit) = match (rls, rl_cfg) {
        (Some(s), Some(c)) => (
            compute_resource_limit_detail(
                net_weight,
                s.total_net_weight,
                s.virtual_net_limit,
                c.account_net_usage_average_window,
                net_acc,
                head_slot.as_u32(),
                head_block_num,
            )?,
            compute_resource_limit_detail(
                cpu_weight,
                s.total_cpu_weight,
                s.virtual_cpu_limit,
                c.account_cpu_usage_average_window,
                cpu_acc,
                head_slot.as_u32(),
                head_block_num,
            )?,
        ),
        _ => (
            AccountResourceLimit {
                used: -1,
                available: -1,
                max: -1,
                last_usage_update_slot: net_acc.last_ordinal,
                current_used: -1,
            },
            AccountResourceLimit {
                used: -1,
                available: -1,
                max: -1,
                last_usage_update_slot: cpu_acc.last_ordinal,
                current_used: -1,
            },
        ),
    };
    // Match Spring `chain_plugin.cpp` (`read_only::get_account`): an account that has never
    // incurred resource usage keeps `last_ordinal == 0` in consensus state (`initialize_account`),
    // and `get_account` falls back to `acct.creation_date` at query time.
    if net_limit.last_usage_update_slot == 0 {
        net_limit.last_usage_update_slot = acct.creation_date;
    }
    if cpu_limit.last_usage_update_slot == 0 {
        cpu_limit.last_usage_update_slot = acct.creation_date;
    }

    // Collect all linked actions for `account` grouped by `required_permission`.
    let mut links_by_perm: BTreeMap<u64, Vec<(Name, Name)>> = BTreeMap::new();
    let owner_be = raw_acct.to_be_bytes();
    let mut link_cursor = encode_permission_link_key(raw_acct, 0, 0).to_vec();
    let mut first_link = true;
    while let Some((k, _)) = if first_link {
        first_link = false;
        state.lower_bound_slot(StorageSlot::PermissionLink, &link_cursor)?
    } else {
        state.upper_bound_slot(StorageSlot::PermissionLink, &link_cursor)?
    } {
        if k.len() != 24 || k[0..8] != owner_be {
            break;
        }
        let code_raw = u64::from_be_bytes(k[8..16].try_into().expect("8 bytes"));
        let msg_raw = u64::from_be_bytes(k[16..24].try_into().expect("8 bytes"));
        if let Some(link) = state.get_permission_link(raw_acct, code_raw, msg_raw)? {
            links_by_perm
                .entry(link.required_permission)
                .or_default()
                .push((Name::from_raw(link.code), Name::from_raw(link.message_type)));
        }
        link_cursor = k;
    }

    // Collect all permissions owned by `account`.
    let mut permissions = Vec::new();
    let mut perm_cursor = encode_permission_key(raw_acct, 0).to_vec();
    let mut first_perm = true;
    while let Some((k, _)) = if first_perm {
        first_perm = false;
        state.lower_bound_slot(StorageSlot::Permission, &perm_cursor)?
    } else {
        state.upper_bound_slot(StorageSlot::Permission, &perm_cursor)?
    } {
        if k.len() != 16 || k[0..8] != owner_be {
            break;
        }
        let perm_raw = u64::from_be_bytes(k[8..16].try_into().expect("8 bytes"));
        if let Some(p) = get_chain_permission(state, raw_acct, perm_raw)? {
            permissions.push(AccountPermissionInfo {
                perm_name: Name::from_raw(p.name),
                parent: Name::from_raw(p.parent),
                required_auth: p.auth,
                last_used_us: p.last_used,
                linked_actions: links_by_perm.remove(&p.name).unwrap_or_default(),
            });
        }
        perm_cursor = k;
    }

    Ok(Some(AccountQueryInfo {
        account_name: account,
        head_block_num,
        head_block_time_us,
        privileged,
        last_code_update_us,
        created_us,
        ram_quota,
        net_weight,
        cpu_weight,
        net_limit,
        cpu_limit,
        ram_usage,
        permissions,
        abi_bytes: acct.abi,
        code_hash,
        vm_type,
        vm_version,
    }))
}

/// Returns all `(contract, action)` pairs linked to the virtual `eosio.any` permission on
/// `account` (`PRR-064`).
///
/// Kept as a standalone helper so existing [`AccountQueryInfo`] struct literals remain 100%
/// source-compatible across crates.
pub fn get_account_eosio_any_linked_actions<B: FinalizedBackend>(
    state: &ChainState<B>,
    account: Name,
) -> Result<Vec<(Name, Name)>, ChainError> {
    get_account_any_linked_actions(state, account, well_known_name("eosio.any"))
}

/// Runtime-configurable variant of [`get_account_eosio_any_linked_actions`] for chains whose
/// wildcard permission is derived from `ChainSpec::identity` (e.g. `sysio.any` vs `eosio.any`).
pub fn get_account_any_linked_actions<B: FinalizedBackend>(
    state: &ChainState<B>,
    account: Name,
    any_permission: Name,
) -> Result<Vec<(Name, Name)>, ChainError> {
    let raw_acct = account.as_u64();
    let eosio_any = any_permission.as_u64();
    let owner_be = raw_acct.to_be_bytes();
    let mut link_cursor = encode_permission_link_key(raw_acct, 0, 0).to_vec();
    let mut first_link = true;
    let mut linked = Vec::new();
    while let Some((k, _)) = if first_link {
        first_link = false;
        state.lower_bound_slot(StorageSlot::PermissionLink, &link_cursor)?
    } else {
        state.upper_bound_slot(StorageSlot::PermissionLink, &link_cursor)?
    } {
        if k.len() != 24 || k[0..8] != owner_be {
            break;
        }
        let code_raw = u64::from_be_bytes(k[8..16].try_into().expect("8 bytes"));
        let msg_raw = u64::from_be_bytes(k[16..24].try_into().expect("8 bytes"));
        if let Some(link) = state.get_permission_link(raw_acct, code_raw, msg_raw)?
            && link.required_permission == eosio_any
        {
            linked.push((Name::from_raw(link.code), Name::from_raw(link.message_type)));
        }
        link_cursor = k;
    }
    Ok(linked)
}

fn secondary_table_name(table: Name, index_position: u8) -> Result<u64, ChainError> {
    if !(2..=17).contains(&index_position) {
        return Err(ChainError::Spec(format!(
            "secondary index_position {index_position} out of range (expected 2..=17)"
        )));
    }
    let raw = table.as_u64();
    let base = raw & 0xFFFF_FFFF_FFFF_FFF0;
    if base != raw {
        return Err(ChainError::Spec(format!(
            "unsupported table name '{table}' for secondary index query (low 4 bits non-zero)"
        )));
    }
    let idx = u64::from((index_position - 2) & 0x0F);
    Ok(base | idx)
}

fn extract_u64_bound(bound: &TableBoundKey) -> Result<u64, ChainError> {
    match *bound {
        TableBoundKey::U64(v) => Ok(v),
        _ => Err(ChainError::Spec(
            "expected U64 bound key for primary/i64 index".into(),
        )),
    }
}

fn extract_u128_bound(bound: &TableBoundKey) -> Result<u128, ChainError> {
    match *bound {
        TableBoundKey::U128(v) => Ok(v),
        TableBoundKey::U64(v) => Ok(u128::from(v)),
        _ => Err(ChainError::Spec(
            "expected U128 bound key for i128 index".into(),
        )),
    }
}

fn extract_key256_bound(bound: &TableBoundKey) -> Result<Key256, ChainError> {
    match *bound {
        TableBoundKey::Key256(words) => Ok(Key256(words)),
        _ => Err(ChainError::Spec(
            "expected Key256 bound key for i256 index".into(),
        )),
    }
}

fn extract_f64_bound(bound: &TableBoundKey) -> Result<Float64Key, ChainError> {
    match *bound {
        TableBoundKey::Float64Bits(bits) => Float64Key::from_bits(bits)
            .map_err(|e| ChainError::Spec(format!("invalid float64 bound key: {e}"))),
        _ => Err(ChainError::Spec(
            "expected Float64Bits bound key for float64 index".into(),
        )),
    }
}

fn extract_f128_bound(bound: &TableBoundKey) -> Result<Float128Key, ChainError> {
    match *bound {
        TableBoundKey::Float128Bits(bits) => Float128Key::from_bytes(bits)
            .map_err(|e| ChainError::Spec(format!("invalid float128 bound key: {e}"))),
        _ => Err(ChainError::Spec(
            "expected Float128Bits bound key for float128 index".into(),
        )),
    }
}

fn format_key256_hex(k: Key256) -> String {
    let bytes = k.to_ship_bytes();
    let mut s = String::with_capacity(64);
    for b in bytes {
        use core::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn format_f128_hex(k: Float128Key) -> String {
    let bytes = k.to_bytes();
    let mut s = String::with_capacity(34);
    s.push_str("0x");
    for b in bytes {
        use core::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Queries raw contract table rows across the primary `u64` index (`index_position = 1`)
/// or any of Antelope's 5 secondary indexes (`i64`, `i128`, `i256`, `float64`, `float128`),
/// enforcing [`MAX_TABLE_ROWS_LIMIT`] (`1,000` rows max) and returning raw bytes + `more`/`next_key`.
pub fn get_table_rows_raw<B: FinalizedBackend>(
    state: &ChainState<B>,
    req: &TableRowsRequest,
) -> Result<TableRowsRawResult, ChainError> {
    get_table_rows_raw_budgeted(state, req, &QueryBudget::default())
}

/// Budget-bounded variant of [`get_table_rows_raw`] (`PRR-045`).
///
/// Stops scanning as soon as `budget` exhausts (deadline, `max_scanned_rows`, or `cancel`) and
/// returns partial rows with `more = true` and `next_key` pointing at the next unscanned row.
pub fn get_table_rows_raw_budgeted<B: FinalizedBackend>(
    state: &ChainState<B>,
    req: &TableRowsRequest,
    budget: &QueryBudget,
) -> Result<TableRowsRawResult, ChainError> {
    let code = req.code.as_u64();
    let scope = req.scope;
    let table = req.table.as_u64();
    let limit = if req.limit == 0 {
        DEFAULT_TABLE_ROWS_LIMIT
    } else {
        req.limit.min(MAX_TABLE_ROWS_LIMIT)
    } as usize;

    let kind = if req.index_position <= 1 {
        TableIndexKind::Primary
    } else {
        req.index_kind
    };

    match kind {
        TableIndexKind::Primary => {
            query_primary_rows(state, code, scope, table, req, limit, budget)
        }
        TableIndexKind::SecondaryI64 => {
            let sec_table = secondary_table_name(req.table, req.index_position)?;
            query_idx64_rows(state, code, scope, table, sec_table, req, limit, budget)
        }
        TableIndexKind::SecondaryI128 => {
            let sec_table = secondary_table_name(req.table, req.index_position)?;
            query_idx128_rows(state, code, scope, table, sec_table, req, limit, budget)
        }
        TableIndexKind::SecondaryI256 => {
            let sec_table = secondary_table_name(req.table, req.index_position)?;
            query_idx256_rows(state, code, scope, table, sec_table, req, limit, budget)
        }
        TableIndexKind::SecondaryFloat64 => {
            let sec_table = secondary_table_name(req.table, req.index_position)?;
            query_idx_double_rows(state, code, scope, table, sec_table, req, limit, budget)
        }
        TableIndexKind::SecondaryFloat128 => {
            let sec_table = secondary_table_name(req.table, req.index_position)?;
            query_idx_long_double_rows(state, code, scope, table, sec_table, req, limit, budget)
        }
    }
}

fn query_primary_rows<B: FinalizedBackend>(
    state: &ChainState<B>,
    code: u64,
    scope: u64,
    table: u64,
    req: &TableRowsRequest,
    limit: usize,
    budget: &QueryBudget,
) -> Result<TableRowsRawResult, ChainError> {
    let lb = match &req.lower_bound {
        Some(b) => extract_u64_bound(b)?,
        None => 0,
    };
    let ub = match &req.upper_bound {
        Some(b) => extract_u64_bound(b)?,
        None => u64::MAX,
    };
    if ub < lb {
        return Ok(TableRowsRawResult::default());
    }

    let mut rows = Vec::new();
    let mut more = false;
    let mut next_key = String::new();
    let mut scanned = 0usize;

    if !req.reverse {
        let mut cur = state.kv_lowerbound(code, scope, table, lb)?;
        while let Some(rec) = cur {
            if rec.primary_key > ub {
                break;
            }
            if rows.len() == limit || budget.is_exhausted(scanned) {
                more = true;
                next_key = rec.primary_key.to_string();
                break;
            }
            scanned += 1;
            let pk = rec.primary_key;
            rows.push(RawTableRow {
                primary_key: pk,
                payer: Name::from_raw(rec.payer),
                data: rec.value,
            });
            cur = state.kv_upperbound(code, scope, table, pk)?;
        }
    } else {
        let mut cur = if ub == u64::MAX {
            state.kv_last(code, scope, table)?
        } else {
            match state.kv_get(code, scope, table, ub)? {
                Some(exact) => Some(exact),
                None => state.kv_previous(code, scope, table, ub)?,
            }
        };
        while let Some(rec) = cur {
            if rec.primary_key < lb {
                break;
            }
            if rows.len() == limit || budget.is_exhausted(scanned) {
                more = true;
                next_key = rec.primary_key.to_string();
                break;
            }
            scanned += 1;
            let pk = rec.primary_key;
            rows.push(RawTableRow {
                primary_key: pk,
                payer: Name::from_raw(rec.payer),
                data: rec.value,
            });
            cur = state.kv_previous(code, scope, table, pk)?;
        }
    }

    Ok(TableRowsRawResult {
        rows,
        more,
        next_key,
    })
}

#[allow(clippy::too_many_arguments)]
fn query_idx64_rows<B: FinalizedBackend>(
    state: &ChainState<B>,
    code: u64,
    scope: u64,
    table: u64,
    sec_table: u64,
    req: &TableRowsRequest,
    limit: usize,
    budget: &QueryBudget,
) -> Result<TableRowsRawResult, ChainError> {
    let lb = match &req.lower_bound {
        Some(b) => extract_u64_bound(b)?,
        None => 0,
    };
    let ub = match &req.upper_bound {
        Some(b) => extract_u64_bound(b)?,
        None => u64::MAX,
    };
    if ub < lb {
        return Ok(TableRowsRawResult::default());
    }

    let mut rows = Vec::new();
    let mut more = false;
    let mut next_key = String::new();
    let mut scanned = 0usize;

    if !req.reverse {
        let mut cur = state.idx64_lowerbound(code, scope, sec_table, lb)?;
        while let Some((pk, sec)) = cur {
            if sec > ub {
                break;
            }
            if rows.len() == limit || budget.is_exhausted(scanned) {
                more = true;
                next_key = sec.to_string();
                break;
            }
            scanned += 1;
            if let Some(kv) = state.kv_get(code, scope, table, pk)? {
                rows.push(RawTableRow {
                    primary_key: pk,
                    payer: Name::from_raw(kv.payer),
                    data: kv.value,
                });
            }
            cur = state.idx64_next(code, scope, sec_table, sec, pk)?;
        }
    } else {
        let mut cur = if ub == u64::MAX {
            state.idx64_last(code, scope, sec_table)?
        } else {
            match state.idx64_upperbound(code, scope, sec_table, ub)? {
                Some((pk, sec)) => state.idx64_previous(code, scope, sec_table, sec, pk)?,
                None => state.idx64_last(code, scope, sec_table)?,
            }
        };
        while let Some((pk, sec)) = cur {
            if sec < lb {
                break;
            }
            if rows.len() == limit || budget.is_exhausted(scanned) {
                more = true;
                next_key = sec.to_string();
                break;
            }
            scanned += 1;
            if let Some(kv) = state.kv_get(code, scope, table, pk)? {
                rows.push(RawTableRow {
                    primary_key: pk,
                    payer: Name::from_raw(kv.payer),
                    data: kv.value,
                });
            }
            cur = state.idx64_previous(code, scope, sec_table, sec, pk)?;
        }
    }

    Ok(TableRowsRawResult {
        rows,
        more,
        next_key,
    })
}

#[allow(clippy::too_many_arguments)]
fn query_idx128_rows<B: FinalizedBackend>(
    state: &ChainState<B>,
    code: u64,
    scope: u64,
    table: u64,
    sec_table: u64,
    req: &TableRowsRequest,
    limit: usize,
    budget: &QueryBudget,
) -> Result<TableRowsRawResult, ChainError> {
    let lb = match &req.lower_bound {
        Some(b) => extract_u128_bound(b)?,
        None => 0,
    };
    let ub = match &req.upper_bound {
        Some(b) => extract_u128_bound(b)?,
        None => u128::MAX,
    };
    if ub < lb {
        return Ok(TableRowsRawResult::default());
    }

    let mut rows = Vec::new();
    let mut more = false;
    let mut next_key = String::new();
    let mut scanned = 0usize;

    if !req.reverse {
        let mut cur = state.idx128_lowerbound(code, scope, sec_table, lb)?;
        while let Some((pk, sec)) = cur {
            if sec > ub {
                break;
            }
            if rows.len() == limit || budget.is_exhausted(scanned) {
                more = true;
                next_key = sec.to_string();
                break;
            }
            scanned += 1;
            if let Some(kv) = state.kv_get(code, scope, table, pk)? {
                rows.push(RawTableRow {
                    primary_key: pk,
                    payer: Name::from_raw(kv.payer),
                    data: kv.value,
                });
            }
            cur = state.idx128_next(code, scope, sec_table, sec, pk)?;
        }
    } else {
        let mut cur = if ub == u128::MAX {
            state.idx128_last(code, scope, sec_table)?
        } else {
            match state.idx128_upperbound(code, scope, sec_table, ub)? {
                Some((pk, sec)) => state.idx128_previous(code, scope, sec_table, sec, pk)?,
                None => state.idx128_last(code, scope, sec_table)?,
            }
        };
        while let Some((pk, sec)) = cur {
            if sec < lb {
                break;
            }
            if rows.len() == limit || budget.is_exhausted(scanned) {
                more = true;
                next_key = sec.to_string();
                break;
            }
            scanned += 1;
            if let Some(kv) = state.kv_get(code, scope, table, pk)? {
                rows.push(RawTableRow {
                    primary_key: pk,
                    payer: Name::from_raw(kv.payer),
                    data: kv.value,
                });
            }
            cur = state.idx128_previous(code, scope, sec_table, sec, pk)?;
        }
    }

    Ok(TableRowsRawResult {
        rows,
        more,
        next_key,
    })
}

#[allow(clippy::too_many_arguments)]
fn query_idx256_rows<B: FinalizedBackend>(
    state: &ChainState<B>,
    code: u64,
    scope: u64,
    table: u64,
    sec_table: u64,
    req: &TableRowsRequest,
    limit: usize,
    budget: &QueryBudget,
) -> Result<TableRowsRawResult, ChainError> {
    let lb = match &req.lower_bound {
        Some(b) => extract_key256_bound(b)?,
        None => Key256([0, 0]),
    };
    let ub = match &req.upper_bound {
        Some(b) => extract_key256_bound(b)?,
        None => Key256([u128::MAX, u128::MAX]),
    };
    if ub < lb {
        return Ok(TableRowsRawResult::default());
    }

    let mut rows = Vec::new();
    let mut more = false;
    let mut next_key = String::new();
    let mut scanned = 0usize;

    if !req.reverse {
        let mut cur = state.idx256_lowerbound(code, scope, sec_table, lb)?;
        while let Some((pk, sec)) = cur {
            if sec > ub {
                break;
            }
            if rows.len() == limit || budget.is_exhausted(scanned) {
                more = true;
                next_key = format_key256_hex(sec);
                break;
            }
            scanned += 1;
            if let Some(kv) = state.kv_get(code, scope, table, pk)? {
                rows.push(RawTableRow {
                    primary_key: pk,
                    payer: Name::from_raw(kv.payer),
                    data: kv.value,
                });
            }
            cur = state.idx256_next(code, scope, sec_table, sec, pk)?;
        }
    } else {
        let mut cur = if ub == Key256([u128::MAX, u128::MAX]) {
            state.idx256_last(code, scope, sec_table)?
        } else {
            match state.idx256_upperbound(code, scope, sec_table, ub)? {
                Some((pk, sec)) => state.idx256_previous(code, scope, sec_table, sec, pk)?,
                None => state.idx256_last(code, scope, sec_table)?,
            }
        };
        while let Some((pk, sec)) = cur {
            if sec < lb {
                break;
            }
            if rows.len() == limit || budget.is_exhausted(scanned) {
                more = true;
                next_key = format_key256_hex(sec);
                break;
            }
            scanned += 1;
            if let Some(kv) = state.kv_get(code, scope, table, pk)? {
                rows.push(RawTableRow {
                    primary_key: pk,
                    payer: Name::from_raw(kv.payer),
                    data: kv.value,
                });
            }
            cur = state.idx256_previous(code, scope, sec_table, sec, pk)?;
        }
    }

    Ok(TableRowsRawResult {
        rows,
        more,
        next_key,
    })
}

/// Formats an `f64` using Spring's `fc::variant::as_string()` (`s_fc_to_string`:
/// `std::setprecision(digits10 + 2) << std::fixed`, i.e., 17 fixed fractional digits,
/// with `"NaN"`, `"Infinity"`, `"-Infinity"` for non-finite values).
#[must_use]
pub fn format_spring_f64(v: f64) -> String {
    if v.is_nan() {
        "NaN".to_owned()
    } else if v == f64::INFINITY {
        "Infinity".to_owned()
    } else if v == f64::NEG_INFINITY {
        "-Infinity".to_owned()
    } else {
        format!("{v:.17}")
    }
}

#[allow(clippy::too_many_arguments)]
fn query_idx_double_rows<B: FinalizedBackend>(
    state: &ChainState<B>,
    code: u64,
    scope: u64,
    table: u64,
    sec_table: u64,
    req: &TableRowsRequest,
    limit: usize,
    budget: &QueryBudget,
) -> Result<TableRowsRawResult, ChainError> {
    let lb = match &req.lower_bound {
        Some(b) => extract_f64_bound(b)?,
        None => Float64Key::new(f64::NEG_INFINITY).expect("-inf valid float64 key"),
    };
    let ub = match &req.upper_bound {
        Some(b) => extract_f64_bound(b)?,
        None => Float64Key::new(f64::INFINITY).expect("+inf valid float64 key"),
    };
    if ub < lb {
        return Ok(TableRowsRawResult::default());
    }

    let mut rows = Vec::new();
    let mut more = false;
    let mut next_key = String::new();
    let mut scanned = 0usize;

    if !req.reverse {
        let mut cur = state.idx_double_lowerbound(code, scope, sec_table, lb)?;
        while let Some((pk, sec)) = cur {
            if sec > ub {
                break;
            }
            if rows.len() == limit || budget.is_exhausted(scanned) {
                more = true;
                next_key = format_spring_f64(sec.to_f64());
                break;
            }
            scanned += 1;
            if let Some(kv) = state.kv_get(code, scope, table, pk)? {
                rows.push(RawTableRow {
                    primary_key: pk,
                    payer: Name::from_raw(kv.payer),
                    data: kv.value,
                });
            }
            cur = state.idx_double_next(code, scope, sec_table, sec, pk)?;
        }
    } else {
        let mut cur = if req.upper_bound.is_none() {
            state.idx_double_last(code, scope, sec_table)?
        } else {
            match state.idx_double_upperbound(code, scope, sec_table, ub)? {
                Some((pk, sec)) => state.idx_double_previous(code, scope, sec_table, sec, pk)?,
                None => state.idx_double_last(code, scope, sec_table)?,
            }
        };
        while let Some((pk, sec)) = cur {
            if sec < lb {
                break;
            }
            if rows.len() == limit || budget.is_exhausted(scanned) {
                more = true;
                next_key = format_spring_f64(sec.to_f64());
                break;
            }
            scanned += 1;
            if let Some(kv) = state.kv_get(code, scope, table, pk)? {
                rows.push(RawTableRow {
                    primary_key: pk,
                    payer: Name::from_raw(kv.payer),
                    data: kv.value,
                });
            }
            cur = state.idx_double_previous(code, scope, sec_table, sec, pk)?;
        }
    }

    Ok(TableRowsRawResult {
        rows,
        more,
        next_key,
    })
}

#[allow(clippy::too_many_arguments)]
fn query_idx_long_double_rows<B: FinalizedBackend>(
    state: &ChainState<B>,
    code: u64,
    scope: u64,
    table: u64,
    sec_table: u64,
    req: &TableRowsRequest,
    limit: usize,
    budget: &QueryBudget,
) -> Result<TableRowsRawResult, ChainError> {
    let neg_inf = Float128Key::from_u128(0xFFFF_0000_0000_0000_0000_0000_0000_0000)
        .expect("-inf valid float128 key");
    let pos_inf = Float128Key::from_u128(0x7FFF_0000_0000_0000_0000_0000_0000_0000)
        .expect("+inf valid float128 key");
    let lb = match &req.lower_bound {
        Some(b) => extract_f128_bound(b)?,
        None => neg_inf,
    };
    let ub = match &req.upper_bound {
        Some(b) => extract_f128_bound(b)?,
        None => pos_inf,
    };
    if ub < lb {
        return Ok(TableRowsRawResult::default());
    }

    let mut rows = Vec::new();
    let mut more = false;
    let mut next_key = String::new();
    let mut scanned = 0usize;

    if !req.reverse {
        let mut cur = state.idx_long_double_lowerbound(code, scope, sec_table, lb)?;
        while let Some((pk, sec)) = cur {
            if sec > ub {
                break;
            }
            if rows.len() == limit || budget.is_exhausted(scanned) {
                more = true;
                next_key = format_f128_hex(sec);
                break;
            }
            scanned += 1;
            if let Some(kv) = state.kv_get(code, scope, table, pk)? {
                rows.push(RawTableRow {
                    primary_key: pk,
                    payer: Name::from_raw(kv.payer),
                    data: kv.value,
                });
            }
            cur = state.idx_long_double_next(code, scope, sec_table, sec, pk)?;
        }
    } else {
        let mut cur = if req.upper_bound.is_none() {
            state.idx_long_double_last(code, scope, sec_table)?
        } else {
            match state.idx_long_double_upperbound(code, scope, sec_table, ub)? {
                Some((pk, sec)) => {
                    state.idx_long_double_previous(code, scope, sec_table, sec, pk)?
                }
                None => state.idx_long_double_last(code, scope, sec_table)?,
            }
        };
        while let Some((pk, sec)) = cur {
            if sec < lb {
                break;
            }
            if rows.len() == limit || budget.is_exhausted(scanned) {
                more = true;
                next_key = format_f128_hex(sec);
                break;
            }
            scanned += 1;
            if let Some(kv) = state.kv_get(code, scope, table, pk)? {
                rows.push(RawTableRow {
                    primary_key: pk,
                    payer: Name::from_raw(kv.payer),
                    data: kv.value,
                });
            }
            cur = state.idx_long_double_previous(code, scope, sec_table, sec, pk)?;
        }
    }

    Ok(TableRowsRawResult {
        rows,
        more,
        next_key,
    })
}

/// Reads token balances for `account` from `(code, scope = account, table = "accounts")`
/// matching Spring `chain_plugin.cpp:1675-1699`.
pub fn get_currency_balance<B: FinalizedBackend>(
    state: &ChainState<B>,
    code: Name,
    account: Name,
    symbol_filter: Option<&str>,
) -> Result<Vec<Asset>, ChainError> {
    Ok(
        get_currency_balance_budgeted(
            state,
            code,
            account,
            symbol_filter,
            &QueryBudget::default(),
        )?
        .balances,
    )
}

/// Budget-bounded variant of [`get_currency_balance`] (`PRR-045`).
pub fn get_currency_balance_budgeted<B: FinalizedBackend>(
    state: &ChainState<B>,
    code: Name,
    account: Name,
    symbol_filter: Option<&str>,
    budget: &QueryBudget,
) -> Result<CurrencyBalanceBudgetedResult, ChainError> {
    let accounts_table = Name::from_str("accounts")
        .expect("valid name accounts")
        .as_u64();
    let code_u64 = code.as_u64();
    let scope_u64 = account.as_u64();

    let mut balances = Vec::new();
    let mut more = false;
    let mut next_key = None;
    let mut scanned = 0usize;
    let mut cur = state.kv_lowerbound(code_u64, scope_u64, accounts_table, 0)?;
    while let Some(rec) = cur {
        let pk = rec.primary_key;
        if budget.is_exhausted(scanned) {
            more = true;
            next_key = Some(pk);
            break;
        }
        scanned += 1;
        if let Some(asset) = Asset::decode_fc_bytes(&rec.value) {
            let matches = match symbol_filter {
                Some(sym) => asset.symbol.eq_ignore_ascii_case(sym.trim()),
                None => true,
            };
            if matches {
                balances.push(asset);
                if symbol_filter.is_some() {
                    break;
                }
            }
        }
        cur = state.kv_upperbound(code_u64, scope_u64, accounts_table, pk)?;
    }
    Ok(CurrencyBalanceBudgetedResult {
        balances,
        more,
        next_key,
    })
}

/// Reads token supply/max_supply/issuer statistics from `(code, scope = symbol_code, table = "stat")`
/// matching Spring `chain_plugin.cpp:1701-1724`.
pub fn get_currency_stats<B: FinalizedBackend>(
    state: &ChainState<B>,
    code: Name,
    symbol: &str,
) -> Result<BTreeMap<String, CurrencyStats>, ChainError> {
    Ok(get_currency_stats_budgeted(state, code, symbol, &QueryBudget::default())?.stats)
}

/// Budget-bounded variant of [`get_currency_stats`] (`PRR-045`).
pub fn get_currency_stats_budgeted<B: FinalizedBackend>(
    state: &ChainState<B>,
    code: Name,
    symbol: &str,
    budget: &QueryBudget,
) -> Result<CurrencyStatsBudgetedResult, ChainError> {
    let scope_u64 = symbol_code_to_u64(symbol)?;
    let stat_table = Name::from_str("stat").expect("valid name stat").as_u64();
    let code_u64 = code.as_u64();

    let mut stats = BTreeMap::new();
    let mut more = false;
    let mut next_key = None;
    let mut scanned = 0usize;
    let mut cur = state.kv_lowerbound(code_u64, scope_u64, stat_table, 0)?;
    while let Some(rec) = cur {
        let pk = rec.primary_key;
        if budget.is_exhausted(scanned) {
            more = true;
            next_key = Some(pk);
            break;
        }
        scanned += 1;
        if rec.value.len() >= 40 {
            let mut r = FcReader::new(&rec.value);
            if let (Some(supply), Some(max_supply)) = (
                Asset::decode_fc_bytes(&rec.value[0..16]),
                Asset::decode_fc_bytes(&rec.value[16..32]),
            ) {
                let _ = r.read_exact(32);
                if let Ok(issuer) = Name::fc_decode(&mut r) {
                    stats.insert(
                        supply.symbol.clone(),
                        CurrencyStats {
                            supply,
                            max_supply,
                            issuer,
                        },
                    );
                }
            }
        }
        cur = state.kv_upperbound(code_u64, scope_u64, stat_table, pk)?;
    }
    Ok(CurrencyStatsBudgetedResult {
        stats,
        more,
        next_key,
    })
}

/// Reads raw `eosio::producers` rows ordered by secondary `float64` vote index (`index 0`,
/// matching Spring `chain_plugin.cpp:1783-1840`), plus optional raw `eosio::global` singleton bytes.
pub fn get_producers_raw<B: FinalizedBackend>(
    state: &ChainState<B>,
    req: &ProducersQueryRequest,
) -> Result<ProducersQueryResult, ChainError> {
    get_producers_raw_budgeted(state, req, &QueryBudget::default())
}

/// Budget-bounded variant of [`get_producers_raw`] (`PRR-045`).
pub fn get_producers_raw_budgeted<B: FinalizedBackend>(
    state: &ChainState<B>,
    req: &ProducersQueryRequest,
    budget: &QueryBudget,
) -> Result<ProducersQueryResult, ChainError> {
    get_producers_raw_budgeted_for_system(state, req, budget, EOSIO_ACCOUNT)
}

/// Runtime-configurable variant of [`get_producers_raw_budgeted`] using `system_account`
/// (`sysio` vs `eosio`).
pub fn get_producers_raw_budgeted_for_system<B: FinalizedBackend>(
    state: &ChainState<B>,
    req: &ProducersQueryRequest,
    budget: &QueryBudget,
    system_account: Name,
) -> Result<ProducersQueryResult, ChainError> {
    let eosio = system_account.as_u64();
    let producers_tbl = Name::from_str("producers")
        .expect("valid name producers")
        .as_u64();
    let global_tbl = Name::from_str("global")
        .expect("valid name global")
        .as_u64();
    let limit = if req.limit == 0 {
        50
    } else {
        req.limit.min(MAX_PRODUCERS_LIMIT)
    } as usize;

    let global_row_bytes = state
        .kv_get(eosio, eosio, global_tbl, global_tbl)?
        .map(|r| r.value);

    // Resolve starting secondary cursor (either lowest double or projected from `lower_bound` primary key).
    let mut cur = if req.lower_bound.is_empty() {
        let neg_inf = Float64Key::new(f64::NEG_INFINITY).expect("-inf valid float64");
        state.idx_double_lowerbound(eosio, eosio, producers_tbl, neg_inf)?
    } else if let Some(sec_rec) =
        state.idx_double_find_primary(eosio, eosio, producers_tbl, req.lower_bound.as_u64())?
    {
        Some((sec_rec.primary_key, sec_rec.secondary_key))
    } else {
        return Ok(ProducersQueryResult {
            rows: Vec::new(),
            more: None,
            global_row_bytes,
        });
    };

    let mut rows = Vec::new();
    let mut more = None;
    let mut scanned = 0usize;

    while let Some((pk, sec)) = cur {
        if rows.len() == limit || budget.is_exhausted(scanned) {
            more = Some(Name::from_raw(pk));
            break;
        }
        scanned += 1;
        if let Some(kv) = state.kv_get(eosio, eosio, producers_tbl, pk)? {
            rows.push(RawTableRow {
                primary_key: pk,
                payer: Name::from_raw(kv.payer),
                data: kv.value,
            });
        }
        cur = state.idx_double_next(eosio, eosio, producers_tbl, sec, pk)?;
    }

    Ok(ProducersQueryResult {
        rows,
        more,
        global_row_bytes,
    })
}

/// Computes the exact subset of `available_keys` required to authorize `trx`
/// matching Spring `authorization_manager::get_required_keys` (`chain_plugin.cpp:2589-2598`).
pub fn get_required_keys<B: FinalizedBackend>(
    state: &ChainState<B>,
    features: &FeatureSet,
    trx: &Transaction,
    available_keys: &[WirePublicKey],
    head_block_num: u32,
) -> Result<Vec<WirePublicKey>, ChainError> {
    get_required_keys_for_system(
        state,
        features,
        trx,
        available_keys,
        head_block_num,
        SystemAccounts::eosio_default(),
    )
}

/// Runtime-configurable variant of [`get_required_keys`].
///
/// Like Spring, this only checks that `available_keys` satisfy every declared authorization.
/// It does not look up linked minimum permissions or reject actions without authorizations:
/// those are transaction-validation rules that Spring applies when the transaction is pushed,
/// not here. `features` and `sys` are kept for API stability and are not consulted.
pub fn get_required_keys_for_system<B: FinalizedBackend>(
    state: &ChainState<B>,
    _features: &FeatureSet,
    trx: &Transaction,
    available_keys: &[WirePublicKey],
    head_block_num: u32,
    _sys: SystemAccounts,
) -> Result<Vec<WirePublicKey>, ChainError> {
    let max_authority_depth = state
        .get_global_property()?
        .map_or(6, |g| g.configuration.max_authority_depth);
    let provided_delay_us = i64::from(trx.header.delay_sec.0).saturating_mul(1_000_000);

    let lookup = StatePermissionLookup(state);
    let key_set: BTreeSet<WirePublicKey> = available_keys.iter().cloned().collect();
    let empty_perms = BTreeSet::new();
    let mut checker = AuthorityChecker::new(
        &lookup,
        max_authority_depth,
        &key_set,
        &empty_perms,
        provided_delay_us,
    );

    let permissions_to_satisfy = trx
        .actions
        .iter()
        .flat_map(|act| act.authorization.iter().copied());

    for perm in permissions_to_satisfy {
        // Spring's `find_permission` asserts both names are non-empty and throws
        // `invalid_permission`. The authority checker catches only `permission_query_exception`,
        // so that error reaches the client instead of `unsatisfied_authorization`.
        if perm.actor.is_empty() || perm.permission.is_empty() {
            return Err(ChainError::ValidationFailed {
                block_num: head_block_num,
                reason: format!("Invalid permission {}@{}", perm.actor, perm.permission),
            });
        }
        if lookup.find_permission(perm).is_none() {
            return Err(ChainError::ValidationFailed {
                block_num: head_block_num,
                reason: format!("non-existent permission {}@{}", perm.actor, perm.permission),
            });
        }
        if !checker.satisfied_permission(perm) {
            return Err(ChainError::ValidationFailed {
                block_num: head_block_num,
                reason: format!(
                    "available_keys cannot satisfy required authorization {}@{}",
                    perm.actor, perm.permission
                ),
            });
        }
    }

    Ok(checker.used_keys().into_iter().collect())
}

/// Account authorizer filter for [`AccountsByAuthorizersRequest`].
///
/// When `permission` is `None` (or `Some(Name::EMPTY)`), matches any delegated
/// `permission_level_weight` whose `actor == self.actor` (Spring wildcard-permission lookup).
/// When `permission` is `Some(perm)` with `!perm.is_empty()`, matches only exact `(actor, perm)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AuthorizerAccountFilter {
    /// Authorizing account name.
    pub actor: Name,
    /// Optional authorizing permission name (`None` = match any permission of `actor`).
    pub permission: Option<Name>,
}

/// Matched authorizer source for an [`AuthorizedAccountEntry`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AuthorizerKind {
    /// Matched via a delegated account permission (`required_auth.accounts`).
    Account(PermissionLevel),
    /// Matched via a cryptographic public key (`required_auth.keys`).
    Key(WirePublicKey),
}

/// Deterministic inclusive pagination cursor for [`get_accounts_by_authorizers`].
///
/// Ordered lexicographically by `(account_name, permission_name, authorizer)` where
/// `authorizer == None` sorts before any `Some(AuthorizerKind)`.
///
/// Canonical string representations accepted by [`FromStr`]:
/// - `"<account>"` — starts at the first permission of `<account>`
/// - `"<account>@<permission>"` — starts at `(<account>, <permission>)`
/// - `"<account>@<permission>:a:<actor>@<perm>"` — exact account-authorizer cursor
/// - `"<account>@<permission>:k:<fc_hex>"` — exact public-key-authorizer cursor
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AccountsByAuthorizersCursor {
    /// Owning account name lower bound.
    pub account_name: Name,
    /// Owning permission name lower bound (`Name::EMPTY` matches from the first permission).
    pub permission_name: Name,
    /// Optional authorizer tie-breaker within `(account_name, permission_name)`.
    pub authorizer: Option<AuthorizerKind>,
}

fn parse_non_empty_cursor_name(raw: &str, context: &str) -> Result<Name, ChainError> {
    if raw.is_empty() {
        return Err(ChainError::Spec(format!(
            "invalid Antelope name '' in {context}: name cannot be empty"
        )));
    }
    Name::from_str(raw)
        .map_err(|e| ChainError::Spec(format!("invalid Antelope name '{raw}' in {context}: {e}")))
}

fn parse_cursor_pair(raw: &str, context: &str) -> Result<(Name, Name), ChainError> {
    let Some((lhs, rhs)) = raw.split_once('@') else {
        return Err(ChainError::Spec(format!(
            "invalid {context} '{raw}': expected '<account>@<permission>'"
        )));
    };
    if rhs.contains('@') {
        return Err(ChainError::Spec(format!(
            "invalid Antelope name '{raw}' in {context}: unexpected multiple '@'"
        )));
    }
    let first = parse_non_empty_cursor_name(lhs, context)?;
    let second = parse_non_empty_cursor_name(rhs, context)?;
    Ok((first, second))
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use core::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_cursor_hex(hex_str: &str) -> Option<Vec<u8>> {
    if hex_str.is_empty()
        || hex_str.len() > MAX_CURSOR_KEY_HEX_LEN
        || !hex_str.len().is_multiple_of(2)
    {
        return None;
    }
    let bytes = hex_str.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let nibble = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let (pairs, rem) = bytes.as_chunks::<2>();
    if !rem.is_empty() {
        return None;
    }
    for pair in pairs {
        let hi = nibble(pair[0])?;
        let lo = nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

impl fmt::Display for AccountsByAuthorizersCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.authorizer {
            None if self.permission_name.is_empty() => write!(f, "{}", self.account_name),
            None => write!(f, "{}@{}", self.account_name, self.permission_name),
            Some(AuthorizerKind::Account(pl)) => write!(
                f,
                "{}@{}:a:{}@{}",
                self.account_name, self.permission_name, pl.actor, pl.permission
            ),
            Some(AuthorizerKind::Key(pk)) => {
                let encoded = pk.to_fc_bytes().unwrap_or_default();
                write!(
                    f,
                    "{}@{}:k:{}",
                    self.account_name,
                    self.permission_name,
                    encode_lower_hex(&encoded)
                )
            }
        }
    }
}

impl FromStr for AccountsByAuthorizersCursor {
    type Err = ChainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Err(ChainError::Spec(
                "lower_bound cursor cannot be empty".into(),
            ));
        }
        if let Some((head, tail)) = s.split_once(':') {
            let (account_name, permission_name) =
                parse_cursor_pair(head, "lower_bound cursor target")?;
            if let Some(acct_str) = tail.strip_prefix("a:") {
                let (actor, permission) =
                    parse_cursor_pair(acct_str, "lower_bound cursor authorizer")?;
                return Ok(Self {
                    account_name,
                    permission_name,
                    authorizer: Some(AuthorizerKind::Account(PermissionLevel {
                        actor,
                        permission,
                    })),
                });
            }
            if let Some(key_hex) = tail.strip_prefix("k:") {
                let raw = decode_cursor_hex(key_hex).ok_or_else(|| {
                    ChainError::Spec(format!(
                        "invalid public key hex in lower_bound cursor '{s}'"
                    ))
                })?;
                let pk = WirePublicKey::from_fc_bytes_exact(&raw, "public_key").map_err(|e| {
                    ChainError::Spec(format!(
                        "invalid public key bytes in lower_bound cursor '{s}': {e}"
                    ))
                })?;
                return Ok(Self {
                    account_name,
                    permission_name,
                    authorizer: Some(AuthorizerKind::Key(pk)),
                });
            }
            return Err(ChainError::Spec(format!(
                "invalid lower_bound cursor '{s}': expected ':a:<actor>@<perm>' or ':k:<hex>'"
            )));
        }

        if s.contains('@') {
            let (account_name, permission_name) = parse_cursor_pair(s, "lower_bound cursor")?;
            Ok(Self {
                account_name,
                permission_name,
                authorizer: None,
            })
        } else {
            let account_name = parse_non_empty_cursor_name(s, "lower_bound cursor")?;
            Ok(Self {
                account_name,
                permission_name: Name::EMPTY,
                authorizer: None,
            })
        }
    }
}

/// Typed request for [`get_accounts_by_authorizers`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AccountsByAuthorizersRequest {
    /// Delegated account-permission authorizer filters.
    pub accounts: Vec<AuthorizerAccountFilter>,
    /// Public-key authorizer filters.
    pub keys: Vec<WirePublicKey>,
    /// Maximum entries to return (`0` defaults to [`DEFAULT_ACCOUNTS_BY_AUTHORIZERS_LIMIT`];
    /// clamped to [`MAX_ACCOUNTS_BY_AUTHORIZERS_LIMIT`]).
    pub limit: u32,
    /// Optional inclusive pagination cursor.
    pub lower_bound: Option<AccountsByAuthorizersCursor>,
}

/// Single matching account-permission entry returned by [`get_accounts_by_authorizers`],
/// matching Spring `account_query_db::get_accounts_by_authorizers_result::account_result`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedAccountEntry {
    /// Account owning the matching permission.
    pub account_name: Name,
    /// Name of the matching permission on `account_name`.
    pub permission_name: Name,
    /// Specific account permission or public key that matched.
    pub authorizer: AuthorizerKind,
    /// Weight assigned to `authorizer` inside this permission's `required_auth`.
    pub weight: u16,
    /// Required authority threshold of `(account_name, permission_name)`.
    pub threshold: u32,
}

/// Paginated result returned by [`get_accounts_by_authorizers`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AccountsByAuthorizersResult {
    /// Matching entries strictly ordered by `(account_name, permission_name, authorizer)`.
    pub accounts: Vec<AuthorizedAccountEntry>,
    /// Exact next-page cursor when additional matching entries exist beyond `limit`.
    pub more: Option<AccountsByAuthorizersCursor>,
}

/// Queries all account permissions authorized by any filter in `req.accounts` or `req.keys`
/// directly from `StorageSlot::Permission` with deterministic `(account_name, permission_name,
/// authorizer)` ordering and bounded cursor pagination (`limit` capped at
/// [`MAX_ACCOUNTS_BY_AUTHORIZERS_LIMIT`]).
///
/// Seeks directly to `req.lower_bound` via `with_lower_bound_slot` and terminates immediately
/// once `limit + 1` matches are discovered, preventing memory spikes on high-fanout authorizers.
///
/// # Ordering vs. Spring `account_query_db`
///
/// Spring's `account_query_db` stores entries in `boost::bimap<multiset_of<weighted<T>>,
/// multiset_of<permission_info::cref>>`, iterating `account_set` then `key_set` by
/// `(authorizer, weight)` with ties in non-deterministic insertion order (`permission_object::id`
/// at startup, then runtime `updateauth` commit order). `antelope-rust` intentionally returns the
/// same matching set in deterministic `(account_name, permission_name, authorizer)` order in both
/// this core scan and `antelope_node::account_query_index::AccountQueryIndex` so PRR-044
/// `lower_bound` cursors and streaming `QueryBudget` scans remain stable and resumable.
pub fn get_accounts_by_authorizers<B: FinalizedBackend>(
    state: &ChainState<B>,
    req: &AccountsByAuthorizersRequest,
) -> Result<AccountsByAuthorizersResult, ChainError> {
    get_accounts_by_authorizers_budgeted(state, req, &QueryBudget::default())
}

/// Budget-bounded variant of [`get_accounts_by_authorizers`] (`PRR-044` / `PRR-045`).
///
/// Stops scanning as soon as `budget` exhausts (deadline, `max_scanned_rows`, or `cancel`) and
/// returns partial matches with `more = Some(cursor)` positioned at the next unscanned permission
/// so callers can resume cleanly without skipping any permissions.
pub fn get_accounts_by_authorizers_budgeted<B: FinalizedBackend>(
    state: &ChainState<B>,
    req: &AccountsByAuthorizersRequest,
    budget: &QueryBudget,
) -> Result<AccountsByAuthorizersResult, ChainError> {
    if req.accounts.is_empty() && req.keys.is_empty() {
        return Ok(AccountsByAuthorizersResult::default());
    }

    let limit = if req.limit == 0 {
        DEFAULT_ACCOUNTS_BY_AUTHORIZERS_LIMIT
    } else {
        req.limit.min(MAX_ACCOUNTS_BY_AUTHORIZERS_LIMIT)
    } as usize;

    let mut wildcard_actors: BTreeSet<Name> = BTreeSet::new();
    let mut exact_accounts: BTreeSet<PermissionLevel> = BTreeSet::new();
    for filter in &req.accounts {
        match filter.permission {
            None => {
                wildcard_actors.insert(filter.actor);
            }
            Some(perm) if perm.is_empty() => {
                wildcard_actors.insert(filter.actor);
            }
            Some(perm) => {
                exact_accounts.insert(PermissionLevel {
                    actor: filter.actor,
                    permission: perm,
                });
            }
        }
    }
    let key_set: BTreeSet<&WirePublicKey> = req.keys.iter().collect();

    let mut current_key: Vec<u8> = match &req.lower_bound {
        Some(cursor) => encode_permission_key(
            cursor.account_name.as_u64(),
            cursor.permission_name.as_u64(),
        )
        .to_vec(),
        None => [0u8; 16].to_vec(),
    };
    let mut first = true;
    let mut accounts = Vec::new();
    let mut more = None;
    let mut scanned = 0usize;

    'scan: loop {
        let mut decode_err: Option<ChainError> = None;
        let next_step = if first {
            first = false;
            state.with_lower_bound_slot(StorageSlot::Permission, &current_key, |k, v| {
                if k.len() != 16 {
                    return Ok((k.to_vec(), None));
                }
                match decode_chain_permission_bytes(v) {
                    Ok(row) => Ok((k.to_vec(), Some(row))),
                    Err(e) => {
                        decode_err = Some(e);
                        Ok((k.to_vec(), None))
                    }
                }
            })?
        } else {
            state.with_upper_bound_slot(StorageSlot::Permission, &current_key, |k, v| {
                if k.len() != 16 {
                    return Ok((k.to_vec(), None));
                }
                match decode_chain_permission_bytes(v) {
                    Ok(row) => Ok((k.to_vec(), Some(row))),
                    Err(e) => {
                        decode_err = Some(e);
                        Ok((k.to_vec(), None))
                    }
                }
            })?
        };
        if let Some(err) = decode_err {
            return Err(err);
        }
        let Some((key_bytes, maybe_row)) = next_step else {
            break;
        };
        current_key = key_bytes;
        let Some(row) = maybe_row else {
            continue;
        };

        let owner = Name::from_raw(row.owner);
        let perm = Name::from_raw(row.name);

        if budget.is_exhausted(scanned) {
            more = Some(match &req.lower_bound {
                Some(lb) if lb.account_name == owner && lb.permission_name == perm => lb.clone(),
                _ => AccountsByAuthorizersCursor {
                    account_name: owner,
                    permission_name: perm,
                    authorizer: None,
                },
            });
            break;
        }
        scanned += 1;

        // Deduplicate overlapping filters and establish canonical tie-breaker order
        // within a single `(account_name, permission_name)` entry.
        let mut matched: BTreeMap<AuthorizerKind, u16> = BTreeMap::new();
        if !wildcard_actors.is_empty() || !exact_accounts.is_empty() {
            for aw in &row.auth.accounts {
                if wildcard_actors.contains(&aw.permission.actor)
                    || exact_accounts.contains(&aw.permission)
                {
                    matched
                        .entry(AuthorizerKind::Account(aw.permission))
                        .or_insert(aw.weight);
                }
            }
        }
        if !key_set.is_empty() {
            for kw in &row.auth.keys {
                if key_set.contains(&kw.key) {
                    matched
                        .entry(AuthorizerKind::Key(kw.key.clone()))
                        .or_insert(kw.weight);
                }
            }
        }

        for (authorizer, weight) in matched {
            if let Some(cursor) = &req.lower_bound {
                let cmp_target = (owner, perm).cmp(&(cursor.account_name, cursor.permission_name));
                if cmp_target.is_lt() {
                    continue;
                }
                if cmp_target.is_eq()
                    && let Some(cur_auth) = &cursor.authorizer
                    && &authorizer < cur_auth
                {
                    continue;
                }
            }

            if accounts.len() == limit {
                more = Some(AccountsByAuthorizersCursor {
                    account_name: owner,
                    permission_name: perm,
                    authorizer: Some(authorizer),
                });
                break 'scan;
            }

            accounts.push(AuthorizedAccountEntry {
                account_name: owner,
                permission_name: perm,
                authorizer,
                weight,
                threshold: row.auth.threshold,
            });
        }
    }

    Ok(AccountsByAuthorizersResult { accounts, more })
}

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_primitives::{KeyWeight, TimingSpec};
    use antelope_state::ReversibleLimits;
    use antelope_state::types::{AccountMetadataRow, AccountRow};

    use crate::state_adapter::{ChainPermissionRow, put_chain_permission};

    #[test]
    fn asset_decode_format_and_symbol_code_conversion() {
        let mut raw = [0u8; 16];
        raw[0..8].copy_from_slice(&330_019_756_532i64.to_le_bytes());
        let sym = 4u64
            | (u64::from(b'T') << 8)
            | (u64::from(b'L') << 16)
            | (u64::from(b'O') << 24)
            | (u64::from(b'S') << 32);
        raw[8..16].copy_from_slice(&sym.to_le_bytes());

        let asset = Asset::decode_fc_bytes(&raw).expect("valid TLOS asset");
        assert_eq!(asset.to_string(), "33001975.6532 TLOS");
        assert_eq!(asset.raw_symbol(), sym);

        let neg = Asset::from_raw(-5, sym).expect("valid negative asset");
        assert_eq!(neg.to_string(), "-0.0005 TLOS");

        assert_eq!(symbol_code_to_u64("tlos").unwrap(), sym >> 8);
        assert!(symbol_code_to_u64("TOOLONGSYM").is_err());
        assert!(symbol_code_to_u64("123").is_err());
    }

    #[test]
    fn table_rows_primary_and_all_five_secondary_indexes_respect_bounds_reverse_and_cap() {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let code = Name::from_str("mycontract").unwrap();
        let scope = Name::from_str("myscope").unwrap().as_u64();
        let table = Name::from_str("mytable").unwrap();
        let payer = Name::from_str("alice").unwrap();

        // Store 5 primary rows plus all 5 secondary index types (index_position 2..=6).
        let sec_t2 = secondary_table_name(table, 2).unwrap();
        let sec_t3 = secondary_table_name(table, 3).unwrap();
        let sec_t4 = secondary_table_name(table, 4).unwrap();
        let sec_t5 = secondary_table_name(table, 5).unwrap();
        let sec_t6 = secondary_table_name(table, 6).unwrap();

        for i in 1u64..=5 {
            state
                .kv_store(
                    code.as_u64(),
                    scope,
                    table.as_u64(),
                    payer.as_u64(),
                    i * 10,
                    &[i as u8; 4],
                )
                .unwrap();
            state
                .idx64_store(
                    code.as_u64(),
                    scope,
                    sec_t2,
                    payer.as_u64(),
                    i * 10,
                    1000 - i * 100,
                )
                .unwrap();
            state
                .idx128_store(
                    code.as_u64(),
                    scope,
                    sec_t3,
                    payer.as_u64(),
                    i * 10,
                    u128::from(i) * 10_000,
                )
                .unwrap();
            state
                .idx256_store(
                    code.as_u64(),
                    scope,
                    sec_t4,
                    payer.as_u64(),
                    i * 10,
                    Key256([u128::from(i), 0]),
                )
                .unwrap();
            state
                .idx_double_store(
                    code.as_u64(),
                    scope,
                    sec_t5,
                    payer.as_u64(),
                    i * 10,
                    Float64Key::new(-(i as f64)).unwrap(),
                )
                .unwrap();
            state
                .idx_long_double_store(
                    code.as_u64(),
                    scope,
                    sec_t6,
                    payer.as_u64(),
                    i * 10,
                    Float128Key::from_u128(u128::from(i)).unwrap(),
                )
                .unwrap();
        }

        // Primary forward with pagination (`limit = 2` -> `more = true`, `next_key = "30"`).
        let res = get_table_rows_raw(
            &state,
            &TableRowsRequest {
                code,
                scope,
                table,
                index_position: 1,
                index_kind: TableIndexKind::Primary,
                lower_bound: Some(TableBoundKey::U64(10)),
                upper_bound: Some(TableBoundKey::U64(50)),
                limit: 2,
                reverse: false,
                show_payer: true,
            },
        )
        .unwrap();
        assert_eq!(res.rows.len(), 2);
        assert_eq!(res.rows[0].primary_key, 10);
        assert_eq!(res.rows[1].primary_key, 20);
        assert!(res.more);
        assert_eq!(res.next_key, "30");

        // Primary reverse.
        let rev = get_table_rows_raw(
            &state,
            &TableRowsRequest {
                code,
                scope,
                table,
                index_position: 1,
                index_kind: TableIndexKind::Primary,
                lower_bound: None,
                upper_bound: None,
                limit: 2,
                reverse: true,
                show_payer: false,
            },
        )
        .unwrap();
        assert_eq!(rev.rows[0].primary_key, 50);
        assert_eq!(rev.rows[1].primary_key, 40);
        assert!(rev.more);

        // Secondary i64 (sorted ascending by `1000 - i*100`, so pk 50 comes first!).
        let s2 = get_table_rows_raw(
            &state,
            &TableRowsRequest {
                code,
                scope,
                table,
                index_position: 2,
                index_kind: TableIndexKind::SecondaryI64,
                lower_bound: None,
                upper_bound: None,
                limit: 3,
                reverse: false,
                show_payer: false,
            },
        )
        .unwrap();
        assert_eq!(
            s2.rows.iter().map(|r| r.primary_key).collect::<Vec<_>>(),
            vec![50, 40, 30]
        );
        assert!(s2.more);

        // Secondary i128, i256, float64, float128 all resolve rows cleanly.
        for (pos, kind) in [
            (3, TableIndexKind::SecondaryI128),
            (4, TableIndexKind::SecondaryI256),
            (5, TableIndexKind::SecondaryFloat64),
            (6, TableIndexKind::SecondaryFloat128),
        ] {
            let out = get_table_rows_raw(
                &state,
                &TableRowsRequest {
                    code,
                    scope,
                    table,
                    index_position: pos,
                    index_kind: kind,
                    lower_bound: None,
                    upper_bound: None,
                    limit: 10,
                    reverse: false,
                    show_payer: false,
                },
            )
            .unwrap();
            assert_eq!(
                out.rows.len(),
                5,
                "index {pos} ({kind:?}) should return 5 rows"
            );
            assert!(!out.more);
        }
    }

    #[test]
    fn currency_balance_stats_and_account_info_roundtrip() {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let token = Name::from_str("eosio.token").unwrap();
        let alice = Name::from_str("alice").unwrap();
        let active = Name::from_str("active").unwrap();

        state
            .put_account(&AccountRow {
                name: alice.as_u64(),
                creation_date: 100,
                abi: vec![0xDE, 0xAD],
            })
            .unwrap();
        state
            .put_account_metadata(&AccountMetadataRow {
                name: alice.as_u64(),
                recv_sequence: 1,
                auth_sequence: 2,
                code_sequence: 0,
                abi_sequence: 1,
                code_hash: [0x11; 32],
                last_code_update: 500,
                flags: ACCOUNT_FLAG_PRIVILEGED,
                vm_type: 0,
                vm_version: 0,
            })
            .unwrap();
        let pk = WirePublicKey::K1([2u8; 33]);
        put_chain_permission(
            &mut state,
            &ChainPermissionRow {
                parent: 0,
                owner: alice.as_u64(),
                name: active.as_u64(),
                last_updated: 100,
                last_used: 200,
                auth: Authority {
                    threshold: 1,
                    keys: vec![KeyWeight { key: pk, weight: 1 }],
                    accounts: Vec::new(),
                    waits: Vec::new(),
                },
            },
        )
        .unwrap();

        let info = get_account_info(
            &state,
            alice,
            42,
            BlockSlot::new(150),
            1_000_000,
            TimingSpec::ANTELOPE_500MS,
        )
        .unwrap()
        .expect("alice info");
        assert!(info.privileged);
        assert_eq!(info.abi_bytes, vec![0xDE, 0xAD]);
        assert_eq!(info.permissions.len(), 1);
        assert_eq!(info.permissions[0].perm_name, active);

        // Insert TLOS balance + stat row.
        let sym = 4u64
            | (u64::from(b'T') << 8)
            | (u64::from(b'L') << 16)
            | (u64::from(b'O') << 24)
            | (u64::from(b'S') << 32);
        let sym_code = sym >> 8;
        let mut bal_row = Vec::new();
        bal_row.extend_from_slice(&123_4567i64.to_le_bytes());
        bal_row.extend_from_slice(&sym.to_le_bytes());
        state
            .kv_store(
                token.as_u64(),
                alice.as_u64(),
                Name::from_str("accounts").unwrap().as_u64(),
                alice.as_u64(),
                sym_code,
                &bal_row,
            )
            .unwrap();

        let balances = get_currency_balance(&state, token, alice, Some("tlos")).unwrap();
        assert_eq!(balances.len(), 1);
        assert_eq!(balances[0].to_string(), "123.4567 TLOS");

        let mut stat_row = Vec::new();
        stat_row.extend_from_slice(&100_0000i64.to_le_bytes());
        stat_row.extend_from_slice(&sym.to_le_bytes());
        stat_row.extend_from_slice(&1000_0000i64.to_le_bytes());
        stat_row.extend_from_slice(&sym.to_le_bytes());
        stat_row.extend_from_slice(&EOSIO_ACCOUNT.as_u64().to_le_bytes());
        state
            .kv_store(
                token.as_u64(),
                sym_code,
                Name::from_str("stat").unwrap().as_u64(),
                EOSIO_ACCOUNT.as_u64(),
                sym_code,
                &stat_row,
            )
            .unwrap();

        let stats = get_currency_stats(&state, token, "TLOS").unwrap();
        assert_eq!(stats["TLOS"].supply.to_string(), "100.0000 TLOS");
        assert_eq!(stats["TLOS"].max_supply.to_string(), "1000.0000 TLOS");
        assert_eq!(stats["TLOS"].issuer, EOSIO_ACCOUNT);
    }

    #[test]
    fn get_required_keys_selects_minimal_subset_and_rejects_insufficient_keys() {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let alice = Name::from_str("alice").unwrap();
        let active = Name::from_str("active").unwrap();
        let transfer = Name::from_str("transfer").unwrap();
        let token = Name::from_str("eosio.token").unwrap();

        let key_required = WirePublicKey::K1([3u8; 33]);
        let key_unused = WirePublicKey::K1([4u8; 33]);
        put_chain_permission(
            &mut state,
            &ChainPermissionRow {
                parent: 0,
                owner: alice.as_u64(),
                name: active.as_u64(),
                last_updated: 100,
                last_used: 100,
                auth: Authority {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: key_required.clone(),
                        weight: 1,
                    }],
                    accounts: Vec::new(),
                    waits: Vec::new(),
                },
            },
        )
        .unwrap();

        let trx = Transaction {
            header: antelope_primitives::TransactionHeader {
                expiration: 1000,
                ref_block_num: 0,
                ref_block_prefix: 0,
                max_net_usage_words: antelope_primitives::VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: antelope_primitives::VarUint32(0),
            },
            context_free_actions: Vec::new(),
            actions: vec![antelope_primitives::Action {
                account: token,
                name: transfer,
                authorization: vec![PermissionLevel {
                    actor: alice,
                    permission: active,
                }],
                data: Vec::new(),
            }],
            transaction_extensions: Vec::new(),
        };

        let features = FeatureSet::all_savanna_active(1);
        let req = get_required_keys(
            &state,
            &features,
            &trx,
            &[key_unused.clone(), key_required.clone()],
            10,
        )
        .expect("available keys satisfy alice@active");
        assert_eq!(req, vec![key_required]);

        // Missing required key must fail cleanly.
        assert!(get_required_keys(&state, &features, &trx, &[key_unused], 10).is_err());

        // Index position & key_type parsing edge cases.
        assert_eq!(parse_index_position("").unwrap(), 1);
        assert_eq!(parse_index_position("primary").unwrap(), 1);
        assert_eq!(parse_index_position("secondary").unwrap(), 2);
        assert_eq!(parse_index_position("tertiary").unwrap(), 3);
        assert_eq!(parse_index_position("17").unwrap(), 17);
        assert!(parse_index_position("18").is_err());
        assert_eq!(
            TableIndexKind::from_key_type(2, "sha256").unwrap(),
            TableIndexKind::SecondaryI256
        );
        assert!(TableIndexKind::from_key_type(2, "bogus").is_err());
    }

    /// Spring's `authorization_manager::get_required_keys` checks only that the keys satisfy
    /// each declared authorization. It does not look up linked minimum permissions, so it
    /// answers for the unlinkable native actions (`updateauth`, `linkauth`, ...) and for a
    /// declared permission below the linked minimum, and it skips actions without
    /// authorizations. Pushing such a transaction may still fail; this query does not.
    #[test]
    fn get_required_keys_checks_only_declared_authorizations_like_spring() {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let n = |s: &str| Name::from_str(s).unwrap();
        let alice = n("alice");
        let active_key = WirePublicKey::K1([5u8; 33]);
        let claim_key = WirePublicKey::K1([6u8; 33]);
        for (name, parent, key) in [
            ("active", 0, &active_key),
            ("claim", n("active").as_u64(), &claim_key),
        ] {
            put_chain_permission(
                &mut state,
                &ChainPermissionRow {
                    parent,
                    owner: alice.as_u64(),
                    name: n(name).as_u64(),
                    last_updated: 100,
                    last_used: 100,
                    auth: Authority {
                        threshold: 1,
                        keys: vec![KeyWeight {
                            key: key.clone(),
                            weight: 1,
                        }],
                        accounts: Vec::new(),
                        waits: Vec::new(),
                    },
                },
            )
            .unwrap();
        }
        let action = |account: &str, name: &str, auth: &[&str]| antelope_primitives::Action {
            account: n(account),
            name: n(name),
            authorization: auth
                .iter()
                .map(|perm| PermissionLevel {
                    actor: alice,
                    permission: n(perm),
                })
                .collect(),
            data: Vec::new(),
        };
        let trx = |actions: Vec<antelope_primitives::Action>| Transaction {
            header: antelope_primitives::TransactionHeader {
                expiration: 1000,
                ref_block_num: 0,
                ref_block_prefix: 0,
                max_net_usage_words: antelope_primitives::VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: antelope_primitives::VarUint32(0),
            },
            context_free_actions: Vec::new(),
            actions,
            transaction_extensions: Vec::new(),
        };
        let features = FeatureSet::all_savanna_active(1);
        let keys = [active_key.clone(), claim_key.clone()];
        let required = |t: &Transaction| get_required_keys(&state, &features, t, &keys, 10);

        for native in [
            "updateauth",
            "deleteauth",
            "linkauth",
            "unlinkauth",
            "canceldelay",
        ] {
            let t = trx(vec![action("eosio", native, &["active"])]);
            assert_eq!(
                required(&t).unwrap_or_else(|e| panic!("eosio::{native}: {e}")),
                vec![active_key.clone()],
                "eosio::{native}"
            );
        }

        // alice@claim is below the default minimum (`active`) for eosio.token::transfer.
        let below_minimum = trx(vec![action("eosio.token", "transfer", &["claim"])]);
        assert_eq!(required(&below_minimum).unwrap(), vec![claim_key.clone()]);

        // An action without authorizations adds no keys and is not an error here.
        let no_auth = trx(vec![
            action("eosio.token", "open", &[]),
            action("eosio.token", "transfer", &["active"]),
        ]);
        assert_eq!(required(&no_auth).unwrap(), vec![active_key.clone()]);

        // A permission that does not exist is still unsatisfied.
        let missing = trx(vec![action("eosio.token", "transfer", &["nosuchperm"])]);
        let err = required(&missing).unwrap_err().to_string();
        assert!(
            err.contains("non-existent permission alice@nosuchperm"),
            "{err}"
        );

        // An empty actor or permission name is `invalid_permission` in Spring, even when an
        // earlier authorization of the same transaction is satisfied.
        let level = |actor: Name, permission: Name| PermissionLevel { actor, permission };
        for bad in [
            level(alice, Name::EMPTY),
            level(Name::EMPTY, n("active")),
            level(Name::EMPTY, Name::EMPTY),
        ] {
            let mut act = action("eosio.token", "transfer", &["active"]);
            act.authorization.push(bad);
            let err = required(&trx(vec![act])).unwrap_err().to_string();
            assert!(err.contains("Invalid permission"), "{bad:?}: {err}");
        }
    }

    #[test]
    fn accounts_by_authorizers_filters_sorting_dedup_and_cursor_pagination() {
        use crate::authority::PermissionLevelWeight;

        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let alice = Name::from_str("alice").unwrap();
        let bob = Name::from_str("bob").unwrap();
        let charlie = Name::from_str("charlie").unwrap();
        let dave = Name::from_str("dave").unwrap();
        let active = Name::from_str("active").unwrap();
        let owner = Name::from_str("owner").unwrap();
        let custom = Name::from_str("custom").unwrap();

        let key1 = WirePublicKey::K1([0x02u8; 33]);
        let key2 = WirePublicKey::K1([0x03u8; 33]);
        let key3 = WirePublicKey::R1([0x02u8; 33]);

        // Seed permissions in intentionally unsorted order to prove deterministic ordering.
        let rows = [
            // charlie@owner: key1 (weight 2, threshold 2) + bob@custom (weight 1)
            ChainPermissionRow {
                parent: 0,
                owner: charlie.as_u64(),
                name: owner.as_u64(),
                last_updated: 1,
                last_used: 1,
                auth: Authority {
                    threshold: 2,
                    keys: vec![KeyWeight {
                        key: key1.clone(),
                        weight: 2,
                    }],
                    accounts: vec![PermissionLevelWeight {
                        permission: PermissionLevel {
                            actor: bob,
                            permission: custom,
                        },
                        weight: 1,
                    }],
                    waits: Vec::new(),
                },
            },
            // alice@active: key1 (weight 1), key2 (weight 1), bob@active (weight 2), threshold 3
            ChainPermissionRow {
                parent: owner.as_u64(),
                owner: alice.as_u64(),
                name: active.as_u64(),
                last_updated: 1,
                last_used: 1,
                auth: Authority {
                    threshold: 3,
                    keys: vec![
                        KeyWeight {
                            key: key2.clone(),
                            weight: 1,
                        },
                        KeyWeight {
                            key: key1.clone(),
                            weight: 1,
                        },
                    ],
                    accounts: vec![PermissionLevelWeight {
                        permission: PermissionLevel {
                            actor: bob,
                            permission: active,
                        },
                        weight: 2,
                    }],
                    waits: Vec::new(),
                },
            },
            // alice@owner: key3 only (should not match key1/bob)
            ChainPermissionRow {
                parent: 0,
                owner: alice.as_u64(),
                name: owner.as_u64(),
                last_updated: 1,
                last_used: 1,
                auth: Authority {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: key3.clone(),
                        weight: 1,
                    }],
                    accounts: Vec::new(),
                    waits: Vec::new(),
                },
            },
            // dave@active: bob@active (weight 1, threshold 1)
            ChainPermissionRow {
                parent: owner.as_u64(),
                owner: dave.as_u64(),
                name: active.as_u64(),
                last_updated: 1,
                last_used: 1,
                auth: Authority {
                    threshold: 1,
                    keys: Vec::new(),
                    accounts: vec![PermissionLevelWeight {
                        permission: PermissionLevel {
                            actor: bob,
                            permission: active,
                        },
                        weight: 1,
                    }],
                    waits: Vec::new(),
                },
            },
        ];
        for row in &rows {
            put_chain_permission(&mut state, row).unwrap();
        }

        // 1. Empty query returns empty without scanning.
        let empty =
            get_accounts_by_authorizers(&state, &AccountsByAuthorizersRequest::default()).unwrap();
        assert!(empty.accounts.is_empty());
        assert!(empty.more.is_none());

        // 2. Lookup by exact actor@permission (`bob@active`) excludes `bob@custom`.
        let exact = get_accounts_by_authorizers(
            &state,
            &AccountsByAuthorizersRequest {
                accounts: vec![AuthorizerAccountFilter {
                    actor: bob,
                    permission: Some(active),
                }],
                keys: Vec::new(),
                limit: 100,
                lower_bound: None,
            },
        )
        .unwrap();
        assert_eq!(exact.accounts.len(), 2);
        assert_eq!(exact.accounts[0].account_name, alice);
        assert_eq!(exact.accounts[0].permission_name, active);
        assert_eq!(exact.accounts[0].weight, 2);
        assert_eq!(exact.accounts[0].threshold, 3);
        assert_eq!(exact.accounts[1].account_name, dave);
        assert_eq!(exact.accounts[1].permission_name, active);
        assert!(exact.more.is_none());

        // 3. Lookup by wildcard actor (`bob`) matches both `bob@active` and `bob@custom`,
        //    and overlapping filters (`bob` + `bob@active`) produce zero duplicates.
        let wild = get_accounts_by_authorizers(
            &state,
            &AccountsByAuthorizersRequest {
                accounts: vec![
                    AuthorizerAccountFilter {
                        actor: bob,
                        permission: None,
                    },
                    AuthorizerAccountFilter {
                        actor: bob,
                        permission: Some(active),
                    },
                ],
                keys: Vec::new(),
                limit: 100,
                lower_bound: None,
            },
        )
        .unwrap();
        assert_eq!(wild.accounts.len(), 3);
        assert_eq!(
            wild.accounts
                .iter()
                .map(|e| (e.account_name, e.permission_name))
                .collect::<Vec<_>>(),
            vec![(alice, active), (charlie, owner), (dave, active)]
        );
        assert!(wild.more.is_none());

        // 4. Combined lookup with multi-authorizer matches on `alice@active` and `charlie@owner`:
        //    paginate with `limit = 1` across cursor string round-trip and prove exact parity!
        let combined_req = AccountsByAuthorizersRequest {
            accounts: vec![AuthorizerAccountFilter {
                actor: bob,
                permission: None,
            }],
            keys: vec![key1.clone(), key2.clone(), key1.clone()], // duplicate key1 deduped
            limit: 100,
            lower_bound: None,
        };
        let full = get_accounts_by_authorizers(&state, &combined_req).unwrap();
        assert_eq!(full.accounts.len(), 6);
        assert!(full.more.is_none());

        for page_size in [1u32, 2, 3, 6] {
            let mut collected = Vec::new();
            let mut cursor_str: Option<String> = None;
            let mut pages = 0usize;
            loop {
                pages += 1;
                assert!(pages <= 10, "pagination loop guard triggered");
                let lower_bound = cursor_str
                    .as_deref()
                    .map(|s| AccountsByAuthorizersCursor::from_str(s).expect("valid cursor"));
                let page = get_accounts_by_authorizers(
                    &state,
                    &AccountsByAuthorizersRequest {
                        accounts: combined_req.accounts.clone(),
                        keys: combined_req.keys.clone(),
                        limit: page_size,
                        lower_bound,
                    },
                )
                .unwrap();
                assert!(page.accounts.len() <= page_size as usize);
                collected.extend(page.accounts);
                match page.more {
                    Some(next) => {
                        let rendered = next.to_string();
                        assert_eq!(
                            AccountsByAuthorizersCursor::from_str(&rendered).unwrap(),
                            next
                        );
                        cursor_str = Some(rendered);
                    }
                    None => break,
                }
            }
            assert_eq!(
                collected, full.accounts,
                "paginated traversal (limit={page_size}) must match unpaginated full result"
            );
        }

        // 5. Manual lower_bound (`"charlie"` and `"charlie@owner"`).
        let from_charlie = get_accounts_by_authorizers(
            &state,
            &AccountsByAuthorizersRequest {
                accounts: combined_req.accounts.clone(),
                keys: combined_req.keys.clone(),
                limit: 100,
                lower_bound: Some(AccountsByAuthorizersCursor::from_str("charlie").unwrap()),
            },
        )
        .unwrap();
        assert_eq!(from_charlie.accounts.len(), 3);
        assert_eq!(from_charlie.accounts[0].account_name, charlie);
        assert_eq!(from_charlie.accounts[2].account_name, dave);

        // 6. Malformed cursors are rejected cleanly.
        assert!(AccountsByAuthorizersCursor::from_str("").is_err());
        assert!(AccountsByAuthorizersCursor::from_str("INVALID!").is_err());
        assert!(AccountsByAuthorizersCursor::from_str("alice@active:bogus").is_err());
        assert!(AccountsByAuthorizersCursor::from_str("alice@active:k:zzzz").is_err());
        assert!(AccountsByAuthorizersCursor::from_str("alice@active:a:bob@").is_err());
    }

    #[test]
    fn get_account_resource_limits_match_spring_available_and_edge_cases() {
        use antelope_state::types::{
            ElasticLimitParameters, Ratio, ResourceLimitsConfigRow, ResourceLimitsRow,
            ResourceLimitsStateRow, ResourceUsageRow,
        };

        // 1. Direct `compute_resource_limit_detail` with a stale accumulator (`last_ordinal < head_slot`):
        //    `available` must equal `max - used` (undecayed), while `current_used < used`.
        let window: u32 = 1_000;
        let virtual_limit: u64 = 100_000; // virtual_capacity = 100_000_000
        let stale_usage = UsageAccumulator {
            last_ordinal: 100,
            value_ex: 20_000 * RATE_LIMITING_PRECISION, // raw_used = 20_000 * 1_000 = 20_000_000
            consumed: 0,
        };
        let detail = compute_resource_limit_detail(
            1,
            2, // max_use = 50_000_000
            virtual_limit,
            window,
            stale_usage,
            600, // 500 slots elapsed -> decays by 50%
            10,
        )
        .unwrap();
        assert_eq!(detail.max, 50_000_000);
        assert_eq!(detail.used, 20_000_000);
        assert_eq!(detail.available, detail.max - detail.used);
        assert_eq!(detail.available, 30_000_000);
        assert!(
            detail.current_used < detail.used,
            "expected decayed current_used ({}) < raw used ({})",
            detail.current_used,
            detail.used
        );
        assert_eq!(detail.last_usage_update_slot, 100);

        // 2. Over-limit account whose decayed `current_used` has fallen below `max`,
        //    but undecayed `used` still exceeds `max`: `available` must clamp to 0.
        let over_limit_usage = UsageAccumulator {
            last_ordinal: 100,
            value_ex: 60_000 * RATE_LIMITING_PRECISION, // raw_used = 60_000_000 > max (50_000_000)
            consumed: 0,
        };
        let over_limit = compute_resource_limit_detail(
            1,
            2,
            virtual_limit,
            window,
            over_limit_usage,
            600, // current_used decays to ~30_000_000 < max
            10,
        )
        .unwrap();
        assert_eq!(over_limit.max, 50_000_000);
        assert_eq!(over_limit.used, 60_000_000);
        assert!(over_limit.current_used < over_limit.max);
        assert_eq!(over_limit.available, 0);

        // Exact boundary: `used == max` -> `available == 0`.
        let exact_limit_usage = UsageAccumulator {
            last_ordinal: 100,
            value_ex: 50_000 * RATE_LIMITING_PRECISION,
            consumed: 0,
        };
        let exact_limit =
            compute_resource_limit_detail(1, 2, virtual_limit, window, exact_limit_usage, 600, 10)
                .unwrap();
        assert_eq!(exact_limit.available, 0);
        assert!(exact_limit.current_used < exact_limit.used);

        // 3. Unlimited (`weight < 0`), zero `total_weight`, and zero `window`: all report `-1`
        //    while preserving `last_usage_update_slot`.
        for (w, tw, win) in [(-1, 2, window), (1, 0, window), (1, 2, 0)] {
            let unlimited =
                compute_resource_limit_detail(w, tw, virtual_limit, win, stale_usage, 600, 10)
                    .unwrap();
            assert_eq!(
                unlimited,
                AccountResourceLimit {
                    used: -1,
                    available: -1,
                    max: -1,
                    last_usage_update_slot: 100,
                    current_used: -1,
                }
            );
        }

        // 4. End-to-end `get_account_info` verifies both `cpu_limit` and `net_limit`
        //    with stale accumulators against `ChainState`.
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let bob = Name::from_str("bob").unwrap();
        state
            .put_account(&AccountRow {
                name: bob.as_u64(),
                creation_date: 10,
                abi: Vec::new(),
            })
            .unwrap();
        state
            .put_resource_limits(&ResourceLimitsRow {
                owner: bob.as_u64(),
                net_weight: 25,
                cpu_weight: 50,
                ram_bytes: 8_192,
            })
            .unwrap();
        state
            .put_resource_usage(&ResourceUsageRow {
                owner: bob.as_u64(),
                net_usage: UsageAccumulator {
                    last_ordinal: 200,
                    value_ex: 5_000 * RATE_LIMITING_PRECISION,
                    consumed: 0,
                },
                cpu_usage: UsageAccumulator {
                    last_ordinal: 150,
                    value_ex: 10_000 * RATE_LIMITING_PRECISION,
                    consumed: 0,
                },
                ram_usage: 1_024,
            })
            .unwrap();
        state
            .put_resource_limits_state(&ResourceLimitsStateRow {
                average_block_net_usage: UsageAccumulator::default(),
                average_block_cpu_usage: UsageAccumulator::default(),
                pending_net_usage: 0,
                pending_cpu_usage: 0,
                total_net_weight: 100,
                total_cpu_weight: 100,
                total_ram_bytes: 8_192,
                virtual_net_limit: 40_000,
                virtual_cpu_limit: 80_000,
            })
            .unwrap();
        state
            .put_resource_limits_config(&ResourceLimitsConfigRow {
                cpu_limit_parameters: ElasticLimitParameters {
                    target: 20_000,
                    max: 200_000,
                    periods: 60,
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
                    periods: 60,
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
                account_cpu_usage_average_window: 1_000,
                account_net_usage_average_window: 1_000,
            })
            .unwrap();

        let info = get_account_info(
            &state,
            bob,
            50,
            BlockSlot::new(700),
            350_000_000,
            TimingSpec::ANTELOPE_500MS,
        )
        .unwrap()
        .expect("bob info");

        // CPU: max = (1_000 * 80_000 * 50) / 100 = 40_000_000; used = 10_000_000.
        assert_eq!(info.cpu_limit.max, 40_000_000);
        assert_eq!(info.cpu_limit.used, 10_000_000);
        assert_eq!(
            info.cpu_limit.available,
            info.cpu_limit.max - info.cpu_limit.used
        );
        assert!(info.cpu_limit.current_used < info.cpu_limit.used);
        assert_eq!(info.cpu_limit.last_usage_update_slot, 150);

        // NET: max = (1_000 * 40_000 * 25) / 100 = 10_000_000; used = 5_000_000.
        assert_eq!(info.net_limit.max, 10_000_000);
        assert_eq!(info.net_limit.used, 5_000_000);
        assert_eq!(
            info.net_limit.available,
            info.net_limit.max - info.net_limit.used
        );
        assert!(info.net_limit.current_used < info.net_limit.used);
        assert_eq!(info.net_limit.last_usage_update_slot, 200);
    }

    #[test]
    fn get_account_idle_last_usage_update_slot_falls_back_to_creation_date() {
        use antelope_state::types::{
            ElasticLimitParameters, Ratio, ResourceLimitsConfigRow, ResourceLimitsRow,
            ResourceLimitsStateRow, ResourceUsageRow,
        };

        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        state
            .put_resource_limits_state(&ResourceLimitsStateRow {
                average_block_net_usage: UsageAccumulator::default(),
                average_block_cpu_usage: UsageAccumulator::default(),
                pending_net_usage: 0,
                pending_cpu_usage: 0,
                total_net_weight: 100,
                total_cpu_weight: 100,
                total_ram_bytes: 8_192,
                virtual_net_limit: 40_000,
                virtual_cpu_limit: 80_000,
            })
            .unwrap();
        state
            .put_resource_limits_config(&ResourceLimitsConfigRow {
                cpu_limit_parameters: ElasticLimitParameters {
                    target: 20_000,
                    max: 200_000,
                    periods: 60,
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
                    periods: 60,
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
                account_cpu_usage_average_window: 1_000,
                account_net_usage_average_window: 1_000,
            })
            .unwrap();

        let head_slot = BlockSlot::new(1_700_000_000);
        let head_time_us = TimingSpec::ANTELOPE_500MS
            .slot_to_timestamp_us(head_slot)
            .unwrap();

        // 1. Idle account (e.g. `wilybench.gm` / `eosio.null`): `last_ordinal == 0` in state,
        //    must report `creation_date` without mutating consensus state.
        let idle = Name::from_str("wilybench.gm").unwrap();
        let idle_creation_slot = 1_697_644_339u32; // 2026-12-06T15:32:49.500
        state
            .put_account(&AccountRow {
                name: idle.as_u64(),
                creation_date: idle_creation_slot,
                abi: Vec::new(),
            })
            .unwrap();
        state
            .put_resource_limits(&ResourceLimitsRow {
                owner: idle.as_u64(),
                net_weight: 0,
                cpu_weight: 0,
                ram_bytes: 5_000,
            })
            .unwrap();
        state
            .put_resource_usage(&ResourceUsageRow {
                owner: idle.as_u64(),
                net_usage: UsageAccumulator::default(),
                cpu_usage: UsageAccumulator::default(),
                ram_usage: 3_046,
            })
            .unwrap();

        let idle_info = get_account_info(
            &state,
            idle,
            500,
            head_slot,
            head_time_us,
            TimingSpec::ANTELOPE_500MS,
        )
        .unwrap()
        .expect("idle info");
        assert_eq!(idle_info.net_limit.used, 0);
        assert_eq!(idle_info.cpu_limit.used, 0);
        assert_eq!(
            idle_info.net_limit.last_usage_update_slot,
            idle_creation_slot
        );
        assert_eq!(
            idle_info.cpu_limit.last_usage_update_slot,
            idle_creation_slot
        );
        // Consensus state remains untouched (`last_ordinal == 0`).
        let stored_usage = state.get_resource_usage(idle.as_u64()).unwrap().unwrap();
        assert_eq!(stored_usage.net_usage.last_ordinal, 0);
        assert_eq!(stored_usage.cpu_usage.last_ordinal, 0);

        // 2. Unlimited account (`weight == -1`) with non-zero `last_ordinal` (like `eosio` at
        //    `head_slot` from `onblock`, or `eosio.msig` at a historical slot): preserves exact
        //    `usage.last_ordinal` and does NOT overwrite with `creation_date` or `head_slot`.
        let msig = Name::from_str("eosio.msig").unwrap();
        let msig_creation_slot = 1_163_200_970u32;
        let msig_last_slot = 1_314_500_000u32;
        state
            .put_account(&AccountRow {
                name: msig.as_u64(),
                creation_date: msig_creation_slot,
                abi: Vec::new(),
            })
            .unwrap();
        state
            .put_resource_limits(&ResourceLimitsRow {
                owner: msig.as_u64(),
                net_weight: -1,
                cpu_weight: -1,
                ram_bytes: -1,
            })
            .unwrap();
        state
            .put_resource_usage(&ResourceUsageRow {
                owner: msig.as_u64(),
                net_usage: UsageAccumulator {
                    last_ordinal: msig_last_slot,
                    value_ex: 0,
                    consumed: 0,
                },
                cpu_usage: UsageAccumulator {
                    last_ordinal: msig_last_slot,
                    value_ex: 0,
                    consumed: 0,
                },
                ram_usage: 0,
            })
            .unwrap();
        let msig_info = get_account_info(
            &state,
            msig,
            500,
            head_slot,
            head_time_us,
            TimingSpec::ANTELOPE_500MS,
        )
        .unwrap()
        .expect("msig info");
        assert_eq!(msig_info.net_limit.used, -1);
        assert_eq!(msig_info.net_limit.available, -1);
        assert_eq!(msig_info.net_limit.max, -1);
        assert_eq!(msig_info.net_limit.last_usage_update_slot, msig_last_slot);
        assert_eq!(msig_info.cpu_limit.last_usage_update_slot, msig_last_slot);

        // 3. Mixed account: one accumulator active (`net` at 900) and one idle (`cpu` at 0)
        //    -> `net` preserves 900, `cpu` falls back to `creation_date`.
        let mixed = Name::from_str("mixedacct").unwrap();
        state
            .put_account(&AccountRow {
                name: mixed.as_u64(),
                creation_date: 777,
                abi: Vec::new(),
            })
            .unwrap();
        state
            .put_resource_limits(&ResourceLimitsRow {
                owner: mixed.as_u64(),
                net_weight: 10,
                cpu_weight: 10,
                ram_bytes: 4_096,
            })
            .unwrap();
        state
            .put_resource_usage(&ResourceUsageRow {
                owner: mixed.as_u64(),
                net_usage: UsageAccumulator {
                    last_ordinal: 900,
                    value_ex: 0,
                    consumed: 0,
                },
                cpu_usage: UsageAccumulator::default(),
                ram_usage: 0,
            })
            .unwrap();
        let mixed_info = get_account_info(
            &state,
            mixed,
            500,
            head_slot,
            head_time_us,
            TimingSpec::ANTELOPE_500MS,
        )
        .unwrap()
        .expect("mixed info");
        assert_eq!(mixed_info.net_limit.last_usage_update_slot, 900);
        assert_eq!(mixed_info.cpu_limit.last_usage_update_slot, 777);
    }

    #[test]
    fn float64_next_key_matches_spring_fixed17_format() {
        assert_eq!(
            format_spring_f64(-555_927_869_185_103_953_920.0),
            "-555927869185103953920.00000000000000000"
        );
        assert_eq!(
            format_spring_f64(f64::from_bits(0x421e_0f6c_ad92_2e01)),
            "32276949860.54492568969726562"
        );
        assert_eq!(format_spring_f64(0.0), "0.00000000000000000");
        assert_eq!(format_spring_f64(f64::NAN), "NaN");
        assert_eq!(format_spring_f64(f64::INFINITY), "Infinity");
        assert_eq!(format_spring_f64(f64::NEG_INFINITY), "-Infinity");

        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let code = Name::from_str("eosio").unwrap();
        let scope = code.as_u64();
        let table = Name::from_str("producers").unwrap();
        let sec_table = table.as_u64(); // index_position = 2 -> base table name

        let v1 = -555_927_869_185_103_953_920.0_f64;
        let v2 = -123_456_789.5_f64;
        let v3 = 0.0_f64;
        for (pk, val) in [(1u64, v1), (2u64, v2), (3u64, v3)] {
            state
                .kv_store(
                    code.as_u64(),
                    scope,
                    table.as_u64(),
                    code.as_u64(),
                    pk,
                    &pk.to_le_bytes(),
                )
                .unwrap();
            state
                .idx_double_store(
                    code.as_u64(),
                    scope,
                    sec_table,
                    code.as_u64(),
                    pk,
                    Float64Key::new(val).unwrap(),
                )
                .unwrap();
        }

        // Forward pagination: page 1 returns pk=1 (v1), next_key is formatted v2 with 17 decimals.
        let fwd1 = get_table_rows_raw(
            &state,
            &TableRowsRequest {
                code,
                scope,
                table,
                index_position: 2,
                index_kind: TableIndexKind::SecondaryFloat64,
                lower_bound: None,
                upper_bound: None,
                limit: 1,
                reverse: false,
                show_payer: false,
            },
        )
        .unwrap();
        assert!(fwd1.more);
        assert_eq!(fwd1.rows.len(), 1);
        assert_eq!(fwd1.rows[0].primary_key, 1);
        assert_eq!(fwd1.next_key, "-123456789.50000000000000000");

        // Feed next_key back as lower_bound -> page 2 returns pk=2, next_key is "0.00000000000000000".
        let fwd2 = get_table_rows_raw(
            &state,
            &TableRowsRequest {
                code,
                scope,
                table,
                index_position: 2,
                index_kind: TableIndexKind::SecondaryFloat64,
                lower_bound: Some(TableBoundKey::Float64Bits(
                    fwd1.next_key.parse::<f64>().unwrap().to_bits(),
                )),
                upper_bound: None,
                limit: 1,
                reverse: false,
                show_payer: false,
            },
        )
        .unwrap();
        assert!(fwd2.more);
        assert_eq!(fwd2.rows[0].primary_key, 2);
        assert_eq!(fwd2.next_key, "0.00000000000000000");

        // Reverse pagination: page 1 returns pk=3, page 2 returns pk=2 with next_key = exact v1.
        let rev = get_table_rows_raw(
            &state,
            &TableRowsRequest {
                code,
                scope,
                table,
                index_position: 2,
                index_kind: TableIndexKind::SecondaryFloat64,
                lower_bound: None,
                upper_bound: None,
                limit: 2,
                reverse: true,
                show_payer: false,
            },
        )
        .unwrap();
        assert!(rev.more);
        assert_eq!(
            rev.rows.iter().map(|r| r.primary_key).collect::<Vec<_>>(),
            vec![3, 2]
        );
        assert_eq!(rev.next_key, "-555927869185103953920.00000000000000000");
    }
}

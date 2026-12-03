//! Read-only chain state queries for off-thread Chain API / RPC servers (`chain_api_plugin`).
//!
//! Strictly returns typed Rust structs and raw row bytes — zero JSON formatting or ABI
//! decoding occurs in Layer 4 (`antelope-chain`), keeping all `rs_abieos` and `serde_json`
//! work off the single-threaded consensus/state-writer thread.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use antelope_primitives::{
    BlockSlot, Checksum256, FcDecode, FcReader, Name, PermissionLevel, TimingSpec, Transaction,
    WirePublicKey,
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
    AuthCheckConfig, Authority, AuthorityChecker, EOSIO_ACCOUNT, PermissionLookup,
    lookup_minimum_permission, permission_satisfies,
};
use crate::controller::ChainError;
use crate::features::{FeatureSet, ProtocolFeature};
use crate::state_adapter::{
    ACCOUNT_FLAG_PRIVILEGED, RATE_LIMITING_PRECISION, StatePermissionLookup, get_chain_permission,
    usage_accumulator_add,
};

/// Hard server-side upper bound on rows returned by [`get_table_rows_raw`] (DoS guard).
pub const MAX_TABLE_ROWS_LIMIT: u32 = 1_000;

/// Default row limit when [`TableRowsRequest::limit`] is `0`.
pub const DEFAULT_TABLE_ROWS_LIMIT: u32 = 10;

/// Hard server-side upper bound on rows returned by [`get_producers_raw`].
pub const MAX_PRODUCERS_LIMIT: u32 = 1_000;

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
    let avail = max_use.saturating_sub(current_used);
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

    let (net_limit, cpu_limit) = match (rls, rl_cfg) {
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
        TableIndexKind::Primary => query_primary_rows(state, code, scope, table, req, limit),
        TableIndexKind::SecondaryI64 => {
            let sec_table = secondary_table_name(req.table, req.index_position)?;
            query_idx64_rows(state, code, scope, table, sec_table, req, limit)
        }
        TableIndexKind::SecondaryI128 => {
            let sec_table = secondary_table_name(req.table, req.index_position)?;
            query_idx128_rows(state, code, scope, table, sec_table, req, limit)
        }
        TableIndexKind::SecondaryI256 => {
            let sec_table = secondary_table_name(req.table, req.index_position)?;
            query_idx256_rows(state, code, scope, table, sec_table, req, limit)
        }
        TableIndexKind::SecondaryFloat64 => {
            let sec_table = secondary_table_name(req.table, req.index_position)?;
            query_idx_double_rows(state, code, scope, table, sec_table, req, limit)
        }
        TableIndexKind::SecondaryFloat128 => {
            let sec_table = secondary_table_name(req.table, req.index_position)?;
            query_idx_long_double_rows(state, code, scope, table, sec_table, req, limit)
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

    if !req.reverse {
        let mut cur = state.kv_lowerbound(code, scope, table, lb)?;
        while let Some(rec) = cur {
            if rec.primary_key > ub {
                break;
            }
            if rows.len() == limit {
                more = true;
                next_key = rec.primary_key.to_string();
                break;
            }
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
            if rows.len() == limit {
                more = true;
                next_key = rec.primary_key.to_string();
                break;
            }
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

fn query_idx64_rows<B: FinalizedBackend>(
    state: &ChainState<B>,
    code: u64,
    scope: u64,
    table: u64,
    sec_table: u64,
    req: &TableRowsRequest,
    limit: usize,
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

    if !req.reverse {
        let mut cur = state.idx64_lowerbound(code, scope, sec_table, lb)?;
        while let Some((pk, sec)) = cur {
            if sec > ub {
                break;
            }
            if rows.len() == limit {
                more = true;
                next_key = sec.to_string();
                break;
            }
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
            if rows.len() == limit {
                more = true;
                next_key = sec.to_string();
                break;
            }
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

fn query_idx128_rows<B: FinalizedBackend>(
    state: &ChainState<B>,
    code: u64,
    scope: u64,
    table: u64,
    sec_table: u64,
    req: &TableRowsRequest,
    limit: usize,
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

    if !req.reverse {
        let mut cur = state.idx128_lowerbound(code, scope, sec_table, lb)?;
        while let Some((pk, sec)) = cur {
            if sec > ub {
                break;
            }
            if rows.len() == limit {
                more = true;
                next_key = sec.to_string();
                break;
            }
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
            if rows.len() == limit {
                more = true;
                next_key = sec.to_string();
                break;
            }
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

fn query_idx256_rows<B: FinalizedBackend>(
    state: &ChainState<B>,
    code: u64,
    scope: u64,
    table: u64,
    sec_table: u64,
    req: &TableRowsRequest,
    limit: usize,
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

    if !req.reverse {
        let mut cur = state.idx256_lowerbound(code, scope, sec_table, lb)?;
        while let Some((pk, sec)) = cur {
            if sec > ub {
                break;
            }
            if rows.len() == limit {
                more = true;
                next_key = format_key256_hex(sec);
                break;
            }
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
            if rows.len() == limit {
                more = true;
                next_key = format_key256_hex(sec);
                break;
            }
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

fn query_idx_double_rows<B: FinalizedBackend>(
    state: &ChainState<B>,
    code: u64,
    scope: u64,
    table: u64,
    sec_table: u64,
    req: &TableRowsRequest,
    limit: usize,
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

    if !req.reverse {
        let mut cur = state.idx_double_lowerbound(code, scope, sec_table, lb)?;
        while let Some((pk, sec)) = cur {
            if sec > ub {
                break;
            }
            if rows.len() == limit {
                more = true;
                next_key = sec.to_f64().to_string();
                break;
            }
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
            if rows.len() == limit {
                more = true;
                next_key = sec.to_f64().to_string();
                break;
            }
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

fn query_idx_long_double_rows<B: FinalizedBackend>(
    state: &ChainState<B>,
    code: u64,
    scope: u64,
    table: u64,
    sec_table: u64,
    req: &TableRowsRequest,
    limit: usize,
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

    if !req.reverse {
        let mut cur = state.idx_long_double_lowerbound(code, scope, sec_table, lb)?;
        while let Some((pk, sec)) = cur {
            if sec > ub {
                break;
            }
            if rows.len() == limit {
                more = true;
                next_key = format_f128_hex(sec);
                break;
            }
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
            if rows.len() == limit {
                more = true;
                next_key = format_f128_hex(sec);
                break;
            }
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
    let accounts_table = Name::from_str("accounts")
        .expect("valid name accounts")
        .as_u64();
    let code_u64 = code.as_u64();
    let scope_u64 = account.as_u64();

    let mut out = Vec::new();
    let mut cur = state.kv_lowerbound(code_u64, scope_u64, accounts_table, 0)?;
    while let Some(rec) = cur {
        let pk = rec.primary_key;
        if let Some(asset) = Asset::decode_fc_bytes(&rec.value) {
            let matches = match symbol_filter {
                Some(sym) => asset.symbol.eq_ignore_ascii_case(sym.trim()),
                None => true,
            };
            if matches {
                out.push(asset);
                if symbol_filter.is_some() {
                    break;
                }
            }
        }
        cur = state.kv_upperbound(code_u64, scope_u64, accounts_table, pk)?;
    }
    Ok(out)
}

/// Reads token supply/max_supply/issuer statistics from `(code, scope = symbol_code, table = "stat")`
/// matching Spring `chain_plugin.cpp:1701-1724`.
pub fn get_currency_stats<B: FinalizedBackend>(
    state: &ChainState<B>,
    code: Name,
    symbol: &str,
) -> Result<BTreeMap<String, CurrencyStats>, ChainError> {
    let scope_u64 = symbol_code_to_u64(symbol)?;
    let stat_table = Name::from_str("stat").expect("valid name stat").as_u64();
    let code_u64 = code.as_u64();

    let mut out = BTreeMap::new();
    let mut cur = state.kv_lowerbound(code_u64, scope_u64, stat_table, 0)?;
    while let Some(rec) = cur {
        let pk = rec.primary_key;
        if rec.value.len() >= 40 {
            let mut r = FcReader::new(&rec.value);
            if let (Some(supply), Some(max_supply)) = (
                Asset::decode_fc_bytes(&rec.value[0..16]),
                Asset::decode_fc_bytes(&rec.value[16..32]),
            ) {
                let _ = r.read_exact(32);
                if let Ok(issuer) = Name::fc_decode(&mut r) {
                    out.insert(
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
    Ok(out)
}

/// Reads raw `eosio::producers` rows ordered by secondary `float64` vote index (`index 0`,
/// matching Spring `chain_plugin.cpp:1783-1840`), plus optional raw `eosio::global` singleton bytes.
pub fn get_producers_raw<B: FinalizedBackend>(
    state: &ChainState<B>,
    req: &ProducersQueryRequest,
) -> Result<ProducersQueryResult, ChainError> {
    let eosio = EOSIO_ACCOUNT.as_u64();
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

    while let Some((pk, sec)) = cur {
        if rows.len() == limit {
            more = Some(Name::from_raw(pk));
            break;
        }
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
    let cfg_depth = state
        .get_global_property()?
        .map_or(6, |g| g.configuration.max_authority_depth);
    let max_delay_sec = state
        .get_global_property()?
        .map_or(3_888_000, |g| g.configuration.max_transaction_delay);
    let auth_cfg = AuthCheckConfig {
        max_authority_depth: cfg_depth,
        max_transaction_delay_sec: max_delay_sec,
        provided_delay_us: i64::from(trx.header.delay_sec.0).saturating_mul(1_000_000),
        allow_unused_keys: true,
        fix_linkauth_restriction_activated: features
            .is_activated(ProtocolFeature::FixLinkauthRestriction),
        block_num: head_block_num,
    };

    let lookup = StatePermissionLookup(state);
    let key_set: BTreeSet<WirePublicKey> = available_keys.iter().cloned().collect();
    let empty_perms = BTreeSet::new();
    let mut checker = AuthorityChecker::new(
        &lookup,
        auth_cfg.max_authority_depth,
        &key_set,
        &empty_perms,
        auth_cfg.provided_delay_us,
    );

    let mut permissions_to_satisfy: Vec<PermissionLevel> = Vec::new();
    for act in &trx.actions {
        if act.authorization.is_empty() {
            return Err(ChainError::ValidationFailed {
                block_num: head_block_num,
                reason: format!(
                    "action {}::{} declares empty authorization",
                    act.account, act.name
                ),
            });
        }
        for declared in &act.authorization {
            let min_perm =
                lookup_minimum_permission(&lookup, declared.actor, act.account, act.name)?;
            if let Some(min_name) = min_perm {
                let min_level = PermissionLevel {
                    actor: declared.actor,
                    permission: min_name,
                };
                if !permission_satisfies(&lookup, *declared, min_level) {
                    return Err(ChainError::ValidationFailed {
                        block_num: head_block_num,
                        reason: format!(
                            "declared authorization {}@{} does not satisfy minimum permission {}@{}",
                            declared.actor,
                            declared.permission,
                            min_level.actor,
                            min_level.permission
                        ),
                    });
                }
            }
            permissions_to_satisfy.push(*declared);
        }
    }

    for perm in permissions_to_satisfy {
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
}

//! Spring `get_account` system contract fields (PRR-064).
//!
//! Spring's `read_only::get_account` (`chain_plugin.cpp`) adds to the account metadata:
//!
//! - `core_liquid_balance`: the `eosio.token` `accounts` row of the core symbol, found by a
//!   point lookup on the symbol code. The core symbol comes from the system contract's
//!   `rammarket` row, overridden by the request's `expected_core_symbol`;
//! - `total_resources`, `self_delegated_bandwidth`, `refund_request`, `voter_info` and
//!   `rex_info`: the `userres`, `delband` and `refunds` rows (scope = account) and the
//!   `voters` and `rexbal` rows (scope = `eosio`) at primary key = account, decoded with the
//!   `eosio` ABI;
//! - `eosio_any_linked_actions`: the account's links whose required permission is the virtual
//!   `eosio.any` permission.
//!
//! All of it only when the `eosio` ABI is set (`abi_serializer::to_abi`); otherwise every
//! field is `null`. The chain writer reads the raw rows in the same job as the account
//! ([`read_account_details`]); the HTTP worker decodes them ([`render_system_fields`]).

use std::cell::RefCell;
use std::sync::atomic::AtomicBool;

use antelope_chain::{
    AccountQueryInfo, AccountResourceLimit, Asset, ChainError, SavannaChainController,
};
use antelope_primitives::{BlockSlot, Name, TimingSpec};
use antelope_state::{ChainState, FinalizedBackend};
use rs_abieos::AbiHandle;
use serde_json::Value;

use crate::http_api::{ApiError, SpringRpcError};

/// Spring `abi_serializer::is_empty_abi`: an ABI of at most 4 bytes (the packed size of an
/// empty `abi_def`) counts as unset.
pub const EMPTY_ABI_MAX_BYTES: usize = 4;

/// Spring `symbol::max_precision`.
const MAX_SYMBOL_PRECISION: u64 = 18;

/// Spring `asset::max_amount`: `(1 << 62) - 1`.
const MAX_ASSET_AMOUNT: i64 = (1 << 62) - 1;

/// `rammarket` primary key: `symbol(4, "RAMCORE")` (Spring `extract_core_symbol`).
const RAMCORE_SYMBOL: u64 = u64::from_le_bytes([4, b'R', b'A', b'M', b'C', b'O', b'R', b'E']);

/// Packed size of Spring's `ram_market_exchange_state_t`
/// `{ asset, asset, double, asset core_symbol, double }`.
const RAMMARKET_ROW_BYTES: usize = 64;

/// Offset of the `core_symbol` asset in a `rammarket` row.
const RAMMARKET_CORE_ASSET_OFFSET: usize = 40;

/// Packed size of an `asset` (`int64 amount` + `uint64 symbol`).
const ASSET_BYTES: usize = 16;

/// Parameters of one `/v1/chain/get_account` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountDetailsQuery {
    /// Queried account.
    pub account: Name,
    /// Raw Spring `symbol` (precision in the low byte) from `expected_core_symbol`.
    pub expected_core_symbol: Option<u64>,
}

/// Raw system contract rows for one account, read in the same chain writer job as the
/// account itself. Every field is empty when the `eosio` ABI is unset.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountSystemRows {
    /// Binary `eosio` ABI (empty when unset, see [`EMPTY_ABI_MAX_BYTES`]).
    pub eosio_abi: Vec<u8>,
    /// Raw core symbol the token row was looked up with (`0` when none was found).
    pub core_symbol: u64,
    /// `eosio.token` `accounts` row at primary key = core symbol code, scope = account.
    pub core_token_row: Option<Vec<u8>>,
    /// `eosio` `userres` row (scope = account).
    pub total_resources: Option<Vec<u8>>,
    /// `eosio` `delband` row (scope = account).
    pub self_delegated_bandwidth: Option<Vec<u8>>,
    /// `eosio` `refunds` row (scope = account).
    pub refund_request: Option<Vec<u8>>,
    /// `eosio` `voters` row (scope = `eosio`).
    pub voter_info: Option<Vec<u8>>,
    /// `eosio` `rexbal` row (scope = `eosio`).
    pub rex_info: Option<Vec<u8>>,
}

/// Everything `/v1/chain/get_account` needs from chain state, read in one writer job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountDetails {
    /// Account metadata, resources and permissions.
    pub info: AccountQueryInfo,
    /// `(contract, action)` pairs linked to the virtual `eosio.any` permission.
    pub eosio_any_linked_actions: Vec<(Name, Name)>,
    /// Raw system contract rows.
    pub system: AccountSystemRows,
    /// Live local-policy subjective CPU bill (`used` = decayed subjective CPU bill µs,
    /// matching Spring `chain_plugin.cpp:2459-2461`).
    pub subjective_cpu_bill_limit: AccountResourceLimit,
}

/// Default zeroed `subjective_cpu_bill_limit` matching Spring `account_resource_limit{}`.
#[must_use]
pub const fn zero_subjective_cpu_bill_limit() -> AccountResourceLimit {
    AccountResourceLimit {
        used: 0,
        available: 0,
        max: 0,
        last_usage_update_slot: 0,
        current_used: 0,
    }
}

fn eosio() -> Name {
    antelope_chain::well_known_name("eosio")
}

/// Spring `symbol::valid()`: precision `<= 18` and every name byte in `A..=Z` (an empty
/// name is valid).
#[must_use]
pub fn spring_symbol_valid(raw: u64) -> bool {
    if raw & 0xFF > MAX_SYMBOL_PRECISION {
        return false;
    }
    let mut v = raw >> 8;
    while v > 0 {
        if !(v as u8).is_ascii_uppercase() {
            return false;
        }
        v >>= 8;
    }
    true
}

/// Unpacks an `asset` the way `fc::raw::unpack` does, including `asset::reflector_init`
/// (amount within `±(2^62 - 1)`, valid symbol). `None` if short or invalid.
fn unpack_spring_asset(bytes: &[u8]) -> Option<(i64, u64)> {
    let amount = i64::from_le_bytes(bytes.get(0..8)?.try_into().ok()?);
    let symbol = u64::from_le_bytes(bytes.get(8..16)?.try_into().ok()?);
    ((-MAX_ASSET_AMOUNT..=MAX_ASSET_AMOUNT).contains(&amount) && spring_symbol_valid(symbol))
        .then_some((amount, symbol))
}

/// Spring `extract_core_symbol`: unpacks the whole `rammarket` row and returns its
/// `core_symbol`, or `None` (Spring `symbol(0)`) when the row is short or any asset is invalid.
#[must_use]
pub fn core_symbol_from_rammarket(row: &[u8]) -> Option<u64> {
    if row.len() < RAMMARKET_ROW_BYTES {
        return None;
    }
    unpack_spring_asset(&row[0..ASSET_BYTES])?;
    unpack_spring_asset(&row[ASSET_BYTES..2 * ASSET_BYTES])?;
    let (_, symbol) = unpack_spring_asset(
        &row[RAMMARKET_CORE_ASSET_OFFSET..RAMMARKET_CORE_ASSET_OFFSET + ASSET_BYTES],
    )?;
    Some(symbol)
}

/// Collects the raw system contract rows for `account` with `lookup(code, scope, table, pk)`,
/// a primary-key point lookup. Shared by the chain writer ([`read_account_system_rows`]) and
/// by the default [`crate::http_api::ChainApiService::get_account_details`].
pub fn collect_account_system_rows<E>(
    eosio_abi: Vec<u8>,
    account: Name,
    expected_core_symbol: Option<u64>,
    mut lookup: impl FnMut(Name, u64, Name, u64) -> Result<Option<Vec<u8>>, E>,
) -> Result<AccountSystemRows, E> {
    if eosio_abi.len() <= EMPTY_ABI_MAX_BYTES {
        return Ok(AccountSystemRows::default());
    }
    let eosio = eosio();
    let name = antelope_chain::well_known_name;
    let core_symbol = match expected_core_symbol {
        Some(symbol) => symbol,
        None => lookup(eosio, eosio.as_u64(), name("rammarket"), RAMCORE_SYMBOL)?
            .as_deref()
            .and_then(core_symbol_from_rammarket)
            .unwrap_or(0),
    };
    let acct = account.as_u64();
    let core_token_row = lookup(
        name("eosio.token"),
        acct,
        name("accounts"),
        core_symbol >> 8,
    )?;
    let total_resources = lookup(eosio, acct, name("userres"), acct)?;
    let self_delegated_bandwidth = lookup(eosio, acct, name("delband"), acct)?;
    let refund_request = lookup(eosio, acct, name("refunds"), acct)?;
    let voter_info = lookup(eosio, eosio.as_u64(), name("voters"), acct)?;
    let rex_info = lookup(eosio, eosio.as_u64(), name("rexbal"), acct)?;
    Ok(AccountSystemRows {
        eosio_abi,
        core_symbol,
        core_token_row,
        total_resources,
        self_delegated_bandwidth,
        refund_request,
        voter_info,
        rex_info,
    })
}

/// Reads the raw system contract rows for `account` from chain state.
pub fn read_account_system_rows<B: FinalizedBackend>(
    state: &ChainState<B>,
    account: Name,
    expected_core_symbol: Option<u64>,
) -> Result<AccountSystemRows, ChainError> {
    let eosio_abi = state
        .get_account(eosio().as_u64())?
        .map(|row| row.abi)
        .unwrap_or_default();
    collect_account_system_rows(
        eosio_abi,
        account,
        expected_core_symbol,
        |code, scope, table, pk| -> Result<_, ChainError> {
            Ok(state.kv_get_value(code.as_u64(), scope, table.as_u64(), pk)?)
        },
    )
}

/// Reads everything `/v1/chain/get_account` needs in one chain writer job, so the account,
/// its links and the system rows come from the same head. `None` if the account is unknown.
pub fn read_account_details<B: FinalizedBackend>(
    ctrl: &SavannaChainController<B>,
    query: &AccountDetailsQuery,
) -> Result<Option<AccountDetails>, ChainError> {
    let Some(info) = ctrl.get_account_info(query.account)? else {
        return Ok(None);
    };
    let eosio_any_linked_actions = ctrl.get_account_eosio_any_linked_actions(query.account)?;
    let system = read_account_system_rows(ctrl.state(), query.account, query.expected_core_symbol)?;
    let used =
        i64::try_from(ctrl.subjective_cpu_bill_for_account(query.account)).unwrap_or(i64::MAX);
    let mut subjective_cpu_bill_limit = zero_subjective_cpu_bill_limit();
    subjective_cpu_bill_limit.used = used;
    Ok(Some(AccountDetails {
        info,
        eosio_any_linked_actions,
        system,
        subjective_cpu_bill_limit,
    }))
}

/// The block a [`read_account_details_at`] read treats as head: it decays CPU and NET usage
/// to this block, as Spring does with its head (the LIB in `read-mode = irreversible`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountReadHead {
    /// Block number.
    pub block_num: u32,
    /// Block timestamp slot.
    pub slot: BlockSlot,
    /// Block timestamp in microseconds since the Unix epoch.
    pub time_us: i64,
}

/// [`read_account_details`] against any chain state, at `head` (PRR-045 phase 2: the
/// finalized read view of `read_mode = irreversible`).
pub fn read_account_details_at<B: FinalizedBackend>(
    state: &ChainState<B>,
    query: &AccountDetailsQuery,
    head: AccountReadHead,
    timing: TimingSpec,
) -> Result<Option<AccountDetails>, ChainError> {
    read_account_details_with_billing(
        state,
        query,
        head,
        timing,
        antelope_chain::SystemAccounts::eosio_default().any_permission,
        0,
    )
}

/// Reads everything `/v1/chain/get_account` needs against `state` at `head`, using
/// `any_permission` for `eosio.any` links and `subjective_cpu_used_us` for live subjective
/// billing (`0` in finalized read views). Shared by Savanna and legacy DPoS head-mode reads.
pub fn read_account_details_with_billing<B: FinalizedBackend>(
    state: &ChainState<B>,
    query: &AccountDetailsQuery,
    head: AccountReadHead,
    timing: TimingSpec,
    any_permission: Name,
    subjective_cpu_used_us: u64,
) -> Result<Option<AccountDetails>, ChainError> {
    let Some(info) = antelope_chain::get_account_info(
        state,
        query.account,
        head.block_num,
        head.slot,
        head.time_us,
        timing,
    )?
    else {
        return Ok(None);
    };
    let eosio_any_linked_actions =
        antelope_chain::get_account_any_linked_actions(state, query.account, any_permission)?;
    let system = read_account_system_rows(state, query.account, query.expected_core_symbol)?;
    let mut subjective_cpu_bill_limit = zero_subjective_cpu_bill_limit();
    subjective_cpu_bill_limit.used = i64::try_from(subjective_cpu_used_us).unwrap_or(i64::MAX);
    Ok(Some(AccountDetails {
        info,
        eosio_any_linked_actions,
        system,
        subjective_cpu_bill_limit,
    }))
}

/// Parses `expected_core_symbol` like Spring's `symbol::from_string` (`"4,SYS"`). A bare
/// symbol code is rejected, as in Spring. The precision is read as an `int64` and truncated
/// to `uint8_t` (Spring `uint8_t p = fc::to_int64(...)`), so `"260,SYS"` has precision 4.
/// Errors are `symbol_type_exception`; the HTTP handler re-types them as Spring's
/// `parse_params` does.
pub fn parse_spring_symbol(raw: &str) -> Result<u64, ApiError> {
    let bad = |detail: String| ApiError::Spring(SpringRpcError::SymbolTypeException(detail));
    let s = raw.trim();
    if s.is_empty() {
        return Err(bad("creating symbol from empty string".into()));
    }
    let Some((precision, code)) = s.split_once(',') else {
        return Err(bad(format!("missing comma in symbol '{raw}'")));
    };
    let precision = u64::from(
        precision
            .parse::<i64>()
            .map_err(|_| bad(format!("invalid symbol precision in '{raw}'")))? as u8,
    );
    if precision > MAX_SYMBOL_PRECISION {
        return Err(bad(format!("precision {precision} should be <= 18")));
    }
    if code.len() > 7 {
        return Err(bad(format!(
            "symbol code '{code}' is longer than 7 characters"
        )));
    }
    let mut symbol = precision;
    for (i, b) in code.bytes().enumerate() {
        if !b.is_ascii_uppercase() {
            return Err(bad(format!("invalid character in symbol name '{code}'")));
        }
        symbol |= u64::from(b) << (8 * (i + 1));
    }
    Ok(symbol)
}

/// Decoded system contract fields of a `/v1/chain/get_account` response.
#[derive(Debug, Clone, PartialEq)]
pub struct SystemFieldsJson {
    /// `core_liquid_balance`, omitted when `None`.
    pub core_liquid_balance: Option<String>,
    /// `total_resources` (`user_resources`).
    pub total_resources: Value,
    /// `self_delegated_bandwidth` (`delegated_bandwidth`).
    pub self_delegated_bandwidth: Value,
    /// `refund_request` (`refund_request`).
    pub refund_request: Value,
    /// `voter_info` (`voter_info`).
    pub voter_info: Value,
    /// `rex_info` (`rex_balance`).
    pub rex_info: Value,
}

struct CachedEosioAbi {
    bytes: Vec<u8>,
    max_time_ms: Option<u64>,
    timing: TimingSpec,
    handle: AbiHandle,
    schema: crate::abi_codec::AbiSchema,
}

thread_local! {
    /// Per HTTP worker: the last `eosio` ABI parsed (`AbiHandle` decoding takes `&mut self`,
    /// so handles are not shared across threads). Keyed by the exact ABI bytes, deadline, and
    /// chain timing so a `setabi` or a fork switch never decodes with a stale ABI or epoch.
    static EOSIO_ABI: RefCell<Option<CachedEosioAbi>> = const { RefCell::new(None) };
}

/// Test probe: the `core_symbol` of every [`render_system_fields`] call that stopped because
/// its request was cancelled (PRR-064). Tests look for a symbol only they use.
#[cfg(test)]
pub(crate) static CANCELLED_RENDERS_FOR_TEST: std::sync::Mutex<Vec<u64>> =
    std::sync::Mutex::new(Vec::new());

fn ensure_not_cancelled(cancel: &AtomicBool) -> Result<(), ApiError> {
    crate::abi_codec::ensure_not_cancelled(cancel)
        .map_err(|e| e.into_api_error("get_account system fields"))
}

fn with_eosio_abi<T>(
    bytes: &[u8],
    max_time_ms: Option<u64>,
    timing: TimingSpec,
    f: impl FnOnce(&mut AbiHandle, &crate::abi_codec::AbiSchema) -> Result<T, ApiError>,
) -> Result<T, ApiError> {
    EOSIO_ABI.with(|cell| {
        let mut slot = cell.borrow_mut();
        let hit = slot.as_ref().is_some_and(|c| {
            c.max_time_ms == max_time_ms && c.timing == timing && c.bytes == bytes
        });
        if !hit {
            let options = crate::abi_codec::codec_options_with_timing(max_time_ms, timing);
            let handle = AbiHandle::from_bin_with_options(bytes, options)
                .map_err(|e| ApiError::AbiError(format!("failed parsing the eosio ABI: {e}")))?;
            let schema = crate::abi_codec::AbiSchema::from_abi_bin(bytes);
            *slot = Some(CachedEosioAbi {
                bytes: bytes.to_vec(),
                max_time_ms,
                timing,
                handle,
                schema,
            });
        }
        let cached = slot.as_mut().expect("eosio ABI cached above");
        f(&mut cached.handle, &cached.schema)
    })
}

fn decode_row(
    handle: &mut AbiHandle,
    schema: &crate::abi_codec::AbiSchema,
    type_name: &str,
    row: Option<&Vec<u8>>,
    out: &mut String,
    cancel: &AtomicBool,
) -> Result<Value, ApiError> {
    let Some(row) = row else {
        return Ok(Value::Null);
    };
    // `rs_abieos` polls `cancel` only every so many ops: skip the row outright once cancelled.
    // Failures map to Spring's codes (`3015010` deadline, `3015011` depth, `3015000`, PRR-045).
    ensure_not_cancelled(cancel)?;
    out.clear();
    if let Err(e) = handle.bin_to_json_into_with_cancel(type_name, row, out, cancel) {
        return Err(crate::abi_codec::AbiCodecError::classify(e.to_string())
            .into_api_error(&format!("failed decoding '{type_name}'")));
    }
    let mut val: Value = serde_json::from_str(out)
        .map_err(|e| ApiError::AbiError(format!("decoded '{type_name}' is not JSON: {e}")))?;
    schema
        .normalize_spring_json(type_name, &mut val)
        .map_err(|e| e.into_api_error(&format!("failed decoding '{type_name}'")))?;
    Ok(val)
}

/// Builds the system contract fields of a `/v1/chain/get_account` response from `rows`
/// using the default Antelope timing (`500 ms` / `2000-01-01`).
pub fn render_system_fields(
    rows: &AccountSystemRows,
    max_time_ms: Option<u64>,
    cancel: &AtomicBool,
) -> Result<SystemFieldsJson, ApiError> {
    render_system_fields_with_timing(
        rows,
        max_time_ms,
        crate::abi_codec::DEFAULT_CHAIN_TIMING,
        cancel,
    )
}

/// Builds the system contract fields of a `/v1/chain/get_account` response from `rows`,
/// threading the active chain's [`TimingSpec`] into `block_timestamp_type` decoding.
///
/// As in Spring: nothing when the `eosio` ABI is unset; `core_liquid_balance` only when the
/// token row unpacks and its symbol equals the core symbol (precision included), and a row
/// that does not unpack fails the request with HTTP 500 (see [`unpack_core_token_row`]);
/// rows are decoded with a per-call deadline of `max_time_ms` (Spring
/// `abi-serializer-max-time-ms`), and a decode error fails the request (`abi_exception`)
/// instead of rendering `null`. Decoding stops early once `cancel` is set (the request
/// already timed out): before the ABI parse, before each row and inside `rs_abieos`.
pub fn render_system_fields_with_timing(
    rows: &AccountSystemRows,
    max_time_ms: Option<u64>,
    timing: TimingSpec,
    cancel: &AtomicBool,
) -> Result<SystemFieldsJson, ApiError> {
    let result = render_system_fields_inner(rows, max_time_ms, timing, cancel);
    #[cfg(test)]
    if result.is_err() && cancel.load(std::sync::atomic::Ordering::Relaxed) {
        CANCELLED_RENDERS_FOR_TEST
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(rows.core_symbol);
    }
    result
}

/// Unpacks the core token balance row like Spring's `fc::raw::unpack(ds, asset)`: the symbol
/// is unpacked first (`symbol::reflector_init`, `symbol_type_exception`), then the amount is
/// range checked (`asset::reflector_init`, `asset_type_exception`). Spring's HTTP layer
/// answers either with HTTP 500; this node reports them as `chain_exception` (3000000, their
/// base class) with Spring's message, since corrupt balance rows are not expected in state.
fn unpack_core_token_row(row: &[u8]) -> Result<(i64, u64), ApiError> {
    let corrupt = |what: &str| {
        ApiError::Spring(SpringRpcError::ChainException(format!(
            "unable to retrieve account info: core token balance row: {what}"
        )))
    };
    let amount = i64::from_le_bytes(row[0..8].try_into().expect("8 bytes"));
    let symbol = u64::from_le_bytes(row[8..ASSET_BYTES].try_into().expect("8 bytes"));
    if !spring_symbol_valid(symbol) {
        return Err(corrupt("symbol_type_exception: invalid symbol"));
    }
    if !(-MAX_ASSET_AMOUNT..=MAX_ASSET_AMOUNT).contains(&amount) {
        return Err(corrupt(
            "asset_type_exception: magnitude of asset amount must be less than 2^62",
        ));
    }
    Ok((amount, symbol))
}

fn render_system_fields_inner(
    rows: &AccountSystemRows,
    max_time_ms: Option<u64>,
    timing: TimingSpec,
    cancel: &AtomicBool,
) -> Result<SystemFieldsJson, ApiError> {
    if rows.eosio_abi.len() <= EMPTY_ABI_MAX_BYTES {
        return Ok(SystemFieldsJson {
            core_liquid_balance: None,
            total_resources: Value::Null,
            self_delegated_bandwidth: Value::Null,
            refund_request: Value::Null,
            voter_info: Value::Null,
            rex_info: Value::Null,
        });
    }
    let core_liquid_balance = match rows.core_token_row.as_deref() {
        Some(row) if row.len() >= ASSET_BYTES => {
            let (amount, symbol) = unpack_core_token_row(row)?;
            (symbol == rows.core_symbol)
                .then(|| Asset::from_raw(amount, symbol).map(|a| a.format_string()))
                .flatten()
        }
        _ => None,
    };
    // Parsing the ABI is the most expensive step on a cache miss.
    ensure_not_cancelled(cancel)?;
    with_eosio_abi(&rows.eosio_abi, max_time_ms, timing, |handle, schema| {
        let mut out = String::new();
        Ok(SystemFieldsJson {
            core_liquid_balance,
            total_resources: decode_row(
                handle,
                schema,
                "user_resources",
                rows.total_resources.as_ref(),
                &mut out,
                cancel,
            )?,
            self_delegated_bandwidth: decode_row(
                handle,
                schema,
                "delegated_bandwidth",
                rows.self_delegated_bandwidth.as_ref(),
                &mut out,
                cancel,
            )?,
            refund_request: decode_row(
                handle,
                schema,
                "refund_request",
                rows.refund_request.as_ref(),
                &mut out,
                cancel,
            )?,
            voter_info: decode_row(
                handle,
                schema,
                "voter_info",
                rows.voter_info.as_ref(),
                &mut out,
                cancel,
            )?,
            rex_info: decode_row(
                handle,
                schema,
                "rex_balance",
                rows.rex_info.as_ref(),
                &mut out,
                cancel,
            )?,
        })
    })
}

/// State fixtures shared by the PRR-064 tests here and in `http_api`.
#[cfg(test)]
pub(crate) mod test_fixtures {
    use super::*;
    use antelope_chain::well_known_name as n;
    use antelope_primitives::{BlockSlot, TimingSpec};
    use antelope_state::types::{AccountRow, PermissionLinkRow};
    use antelope_state::{MemBackend, ReversibleLimits};
    use rs_abieos::Abieos;

    /// Smallest system contract ABI declaring the types `get_account` decodes. `voter_info`
    /// carries an array so a decode polls the cancel flag and the deadline.
    pub(crate) const SYSTEM_ABI_JSON: &str = r#"{
        "version": "eosio::abi/1.1",
        "structs": [
            { "name": "user_resources", "base": "", "fields": [
                { "name": "owner", "type": "name" },
                { "name": "net_weight", "type": "asset" },
                { "name": "cpu_weight", "type": "asset" },
                { "name": "ram_bytes", "type": "int64" } ] },
            { "name": "delegated_bandwidth", "base": "", "fields": [
                { "name": "from", "type": "name" },
                { "name": "to", "type": "name" },
                { "name": "net_weight", "type": "asset" },
                { "name": "cpu_weight", "type": "asset" } ] },
            { "name": "refund_request", "base": "", "fields": [
                { "name": "owner", "type": "name" },
                { "name": "request_time", "type": "uint32" } ] },
            { "name": "voter_info", "base": "", "fields": [
                { "name": "owner", "type": "name" },
                { "name": "proxy", "type": "name" },
                { "name": "producers", "type": "name[]" } ] },
            { "name": "rex_balance", "base": "", "fields": [
                { "name": "version", "type": "uint8" },
                { "name": "owner", "type": "name" },
                { "name": "vote_stake", "type": "asset" } ] }
        ]
    }"#;

    pub(crate) const ALICE: &str = "alice";

    /// Raw `symbol(4, "SYS")`.
    pub(crate) const SYS4: u64 = u64::from_le_bytes([4, b'S', b'Y', b'S', 0, 0, 0, 0]);

    pub(crate) fn asset_bytes(amount: i64, symbol: u64) -> Vec<u8> {
        let mut out = amount.to_le_bytes().to_vec();
        out.extend_from_slice(&symbol.to_le_bytes());
        out
    }

    /// A `rammarket` row whose `core_symbol` asset carries `core`.
    pub(crate) fn rammarket_row(core: u64) -> Vec<u8> {
        let ramcore = RAMCORE_SYMBOL;
        let ram = u64::from_le_bytes([0, b'R', b'A', b'M', 0, 0, 0, 0]);
        let mut row = asset_bytes(1_000_000, ramcore);
        row.extend(asset_bytes(64 * 1024 * 1024, ram));
        row.extend(0.5f64.to_le_bytes());
        row.extend(asset_bytes(10_000_000, core));
        row.extend(0.5f64.to_le_bytes());
        row
    }

    pub(crate) fn system_abi() -> Vec<u8> {
        Abieos::new()
            .abi_json_to_bin(SYSTEM_ABI_JSON)
            .expect("encode system ABI")
    }

    fn encode(type_name: &str, json: &str) -> Vec<u8> {
        AbiHandle::from_bin(&system_abi())
            .expect("system ABI")
            .json_to_bin(type_name, json)
            .expect("encode row")
    }

    fn put_account(state: &mut ChainState<MemBackend>, name: &str, abi: Vec<u8>) {
        state
            .put_account(&AccountRow {
                name: n(name).as_u64(),
                creation_date: 1,
                abi,
            })
            .expect("put account");
    }

    fn put_row(
        state: &mut ChainState<MemBackend>,
        code: &str,
        scope: u64,
        table: &str,
        pk: u64,
        value: &[u8],
    ) {
        let code = n(code).as_u64();
        state
            .kv_store(code, scope, n(table).as_u64(), code, pk, value)
            .expect("store row");
    }

    /// `alice` with every system row Spring's `get_account` reads, a `SYS` balance of
    /// `12.3456 SYS`, a `rammarket` naming `4,SYS`, and two `eosio.any` links (one
    /// contract-wide). The `eosio` ABI is set unless `with_abi` is false.
    pub(crate) fn seeded_state(with_abi: bool) -> ChainState<MemBackend> {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        put_account(
            &mut state,
            "eosio",
            if with_abi { system_abi() } else { Vec::new() },
        );
        put_account(&mut state, ALICE, Vec::new());
        let alice = n(ALICE).as_u64();
        let eosio = n("eosio").as_u64();
        put_row(
            &mut state,
            "eosio",
            eosio,
            "rammarket",
            RAMCORE_SYMBOL,
            &rammarket_row(SYS4),
        );
        put_row(
            &mut state,
            "eosio.token",
            alice,
            "accounts",
            SYS4 >> 8,
            &asset_bytes(123_456, SYS4),
        );
        let rows = [
            (
                alice,
                "userres",
                encode(
                    "user_resources",
                    r#"{"owner":"alice","net_weight":"1.0000 SYS","cpu_weight":"2.0000 SYS","ram_bytes":8192}"#,
                ),
            ),
            (
                alice,
                "delband",
                encode(
                    "delegated_bandwidth",
                    r#"{"from":"alice","to":"alice","net_weight":"1.0000 SYS","cpu_weight":"2.0000 SYS"}"#,
                ),
            ),
            (
                alice,
                "refunds",
                encode("refund_request", r#"{"owner":"alice","request_time":7}"#),
            ),
            (
                eosio,
                "voters",
                encode(
                    "voter_info",
                    r#"{"owner":"alice","proxy":"","producers":["bpa","bpb"]}"#,
                ),
            ),
            (
                eosio,
                "rexbal",
                encode(
                    "rex_balance",
                    r#"{"version":0,"owner":"alice","vote_stake":"3.0000 SYS"}"#,
                ),
            ),
        ];
        for (scope, table, value) in rows {
            put_row(&mut state, "eosio", scope, table, alice, &value);
        }
        for (code, message_type) in [("eosio.token", n("transfer")), ("eosio.msig", Name::EMPTY)] {
            state
                .put_permission_link(&PermissionLinkRow {
                    account: alice,
                    code: n(code).as_u64(),
                    message_type: message_type.as_u64(),
                    required_permission: n("eosio.any").as_u64(),
                })
                .expect("put link");
        }
        // A link to a real permission is not an `eosio.any` link.
        state
            .put_permission_link(&PermissionLinkRow {
                account: alice,
                code: eosio,
                message_type: n("voteproducer").as_u64(),
                required_permission: n("active").as_u64(),
            })
            .expect("put link");
        state
    }

    /// Composes [`AccountDetails`] from `state` the way the chain writer does.
    pub(crate) fn details_from_state(
        state: &ChainState<MemBackend>,
        query: &AccountDetailsQuery,
    ) -> AccountDetails {
        let timing = TimingSpec {
            block_interval_ms: 500,
            epoch_ms: 946_684_800_000,
            blocks_per_round: 12,
        };
        let info = antelope_chain::get_account_info(
            state,
            query.account,
            10,
            BlockSlot::new(10),
            timing
                .slot_to_timestamp_us(BlockSlot::new(10))
                .expect("slot time"),
            timing,
        )
        .expect("account info")
        .expect("account exists");
        AccountDetails {
            info,
            eosio_any_linked_actions: antelope_chain::get_account_eosio_any_linked_actions(
                state,
                query.account,
            )
            .expect("eosio.any links"),
            system: read_account_system_rows(state, query.account, query.expected_core_symbol)
                .expect("system rows"),
            subjective_cpu_bill_limit: zero_subjective_cpu_bill_limit(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_fixtures::*;
    use super::*;
    use antelope_chain::well_known_name as n;
    use serde_json::json;

    fn query(expected_core_symbol: Option<u64>) -> AccountDetailsQuery {
        AccountDetailsQuery {
            account: n(ALICE),
            expected_core_symbol,
        }
    }

    #[test]
    fn prr064_core_symbol_follows_spring_rammarket_unpack() {
        let sys8 = (SYS4 & !0xFF) | 8;
        assert_eq!(core_symbol_from_rammarket(&rammarket_row(SYS4)), Some(SYS4));
        assert_eq!(core_symbol_from_rammarket(&rammarket_row(sys8)), Some(sys8));
        // Short row: `fc::raw::unpack` throws, Spring returns `symbol(0)`.
        assert_eq!(core_symbol_from_rammarket(&rammarket_row(SYS4)[..56]), None);
        // Invalid core symbol (precision 19, lower-case name) or out-of-range amount.
        assert_eq!(
            core_symbol_from_rammarket(&rammarket_row((SYS4 & !0xFF) | 19)),
            None
        );
        let lower = u64::from_le_bytes([4, b's', b'y', b's', 0, 0, 0, 0]);
        assert_eq!(core_symbol_from_rammarket(&rammarket_row(lower)), None);
        let mut row = rammarket_row(SYS4);
        row[0..8].copy_from_slice(&(1i64 << 62).to_le_bytes());
        assert_eq!(core_symbol_from_rammarket(&row), None);
        // Trailing bytes are ignored, as by `fc::raw::unpack`.
        let mut row = rammarket_row(SYS4);
        row.extend_from_slice(&[0xAA; 8]);
        assert_eq!(core_symbol_from_rammarket(&row), Some(SYS4));
    }

    #[test]
    fn prr064_expected_core_symbol_parses_like_spring_symbol_from_string() {
        assert_eq!(parse_spring_symbol("4,SYS").unwrap(), SYS4);
        assert_eq!(parse_spring_symbol(" 4,SYS ").unwrap(), SYS4);
        // Spring `uint8_t p = fc::to_int64(...)`: the precision wraps modulo 256 and takes
        // a sign, so these name precision 4.
        assert_eq!(parse_spring_symbol("260,SYS").unwrap(), SYS4);
        assert_eq!(parse_spring_symbol("+4,SYS").unwrap(), SYS4);
        assert_eq!(parse_spring_symbol("-252,SYS").unwrap(), SYS4);
        for bad in [
            "",
            "SYS",
            "19,SYS",
            "275,SYS",
            "4,sys",
            "4,ABCDEFGH",
            "x,SYS",
            "4,S1S",
        ] {
            let err = parse_spring_symbol(bad).expect_err(bad);
            assert!(
                matches!(
                    err,
                    ApiError::Spring(SpringRpcError::SymbolTypeException(_))
                ),
                "{bad}: {err:?}"
            );
        }
    }

    #[test]
    fn prr064_reads_spring_system_rows_and_eosio_any_links() {
        let state = seeded_state(true);
        let details = details_from_state(&state, &query(None));
        let rows = &details.system;
        assert_eq!(rows.eosio_abi, system_abi());
        assert_eq!(rows.core_symbol, SYS4);
        assert_eq!(rows.core_token_row, Some(asset_bytes(123_456, SYS4)));
        for (field, row) in [
            ("total_resources", &rows.total_resources),
            ("self_delegated_bandwidth", &rows.self_delegated_bandwidth),
            ("refund_request", &rows.refund_request),
            ("voter_info", &rows.voter_info),
            ("rex_info", &rows.rex_info),
        ] {
            assert!(row.is_some(), "{field} missing");
        }
        // Before PRR-064 the `eosio.any` links were dropped.
        let mut links = details.eosio_any_linked_actions.clone();
        links.sort_by_key(|(code, action)| (code.as_u64(), action.as_u64()));
        let mut want = vec![
            (n("eosio.token"), n("transfer")),
            (n("eosio.msig"), Name::EMPTY),
        ];
        want.sort_by_key(|(code, action)| (code.as_u64(), action.as_u64()));
        assert_eq!(links, want);

        let fields = render_system_fields(rows, Some(15), &AtomicBool::new(false)).unwrap();
        assert_eq!(fields.core_liquid_balance.as_deref(), Some("12.3456 SYS"));
        assert_eq!(fields.total_resources["owner"], "alice");
        assert_eq!(fields.total_resources["net_weight"], "1.0000 SYS");
        assert_eq!(fields.self_delegated_bandwidth["to"], "alice");
        assert_eq!(fields.refund_request["request_time"], 7);
        assert_eq!(fields.voter_info["producers"], json!(["bpa", "bpb"]));
        assert_eq!(fields.rex_info["vote_stake"], "3.0000 SYS");
    }

    #[test]
    fn prr064_core_balance_needs_the_full_core_symbol() {
        let state = seeded_state(true);
        // Same symbol code, other precision: the row is found but its symbol differs.
        let sys8 = (SYS4 & !0xFF) | 8;
        let details = details_from_state(&state, &query(Some(sys8)));
        assert_eq!(details.system.core_symbol, sys8);
        assert!(details.system.core_token_row.is_some());
        let fields = render_system_fields(&details.system, None, &AtomicBool::new(false)).unwrap();
        assert_eq!(fields.core_liquid_balance, None);

        // An explicit `expected_core_symbol` wins over `rammarket`.
        let details = details_from_state(&state, &query(Some(SYS4)));
        let fields = render_system_fields(&details.system, None, &AtomicBool::new(false)).unwrap();
        assert_eq!(fields.core_liquid_balance.as_deref(), Some("12.3456 SYS"));

        // A token row that does not unpack as an asset fails the request with HTTP 500, as
        // in Spring: an invalid symbol first, then an out-of-range amount.
        let mut rows = details.system.clone();
        rows.core_token_row = Some(asset_bytes(1i64 << 62, (SYS4 & !0xFF) | 19));
        let err = render_system_fields(&rows, None, &AtomicBool::new(false)).unwrap_err();
        assert!(
            matches!(
                &err,
                ApiError::Spring(SpringRpcError::ChainException(m))
                    if m.contains("symbol_type_exception")
            ),
            "{err:?}"
        );
        rows.core_token_row = Some(asset_bytes(1i64 << 62, SYS4));
        let err = render_system_fields(&rows, None, &AtomicBool::new(false)).unwrap_err();
        assert!(
            matches!(
                &err,
                ApiError::Spring(SpringRpcError::ChainException(m))
                    if m.contains("asset_type_exception")
            ),
            "{err:?}"
        );
        // A row shorter than an asset is skipped (Spring checks `size >= sizeof(asset)`).
        rows.core_token_row = Some(vec![1; 15]);
        let fields = render_system_fields(&rows, None, &AtomicBool::new(false)).unwrap();
        assert_eq!(fields.core_liquid_balance, None);
    }

    #[test]
    fn prr064_no_system_abi_means_no_lookups_and_null_fields() {
        let mut lookups = 0;
        let rows = collect_account_system_rows(
            vec![0; EMPTY_ABI_MAX_BYTES],
            n(ALICE),
            None,
            |_, _, _, _| {
                lookups += 1;
                Ok::<_, ChainError>(None)
            },
        )
        .unwrap();
        assert_eq!(lookups, 0);
        assert_eq!(rows, AccountSystemRows::default());

        let state = seeded_state(false);
        let details = details_from_state(&state, &query(Some(SYS4)));
        let fields =
            render_system_fields(&details.system, Some(15), &AtomicBool::new(false)).unwrap();
        assert_eq!(fields.core_liquid_balance, None);
        assert_eq!(fields.total_resources, Value::Null);
        assert_eq!(fields.rex_info, Value::Null);
        // The `eosio.any` links do not depend on the system ABI.
        assert_eq!(details.eosio_any_linked_actions.len(), 2);
    }

    #[test]
    fn prr064_malformed_row_is_an_abi_error_not_null() {
        let state = seeded_state(true);
        let mut rows = details_from_state(&state, &query(None)).system;
        rows.total_resources = Some(vec![1, 2, 3]);
        let err = render_system_fields(&rows, Some(15), &AtomicBool::new(false)).unwrap_err();
        assert!(matches!(err, ApiError::AbiError(_)), "{err:?}");
    }

    #[test]
    fn prr064_decode_honors_cancel_and_deadline() {
        let state = seeded_state(true);
        let rows = details_from_state(&state, &query(None)).system;
        let err = render_system_fields(&rows, None, &AtomicBool::new(true)).unwrap_err();
        assert!(
            matches!(&err, ApiError::Timeout(m) if m.contains("cancelled")),
            "{err:?}"
        );
        // A cancelled request skips the decode outright, even for rows `rs_abieos` would
        // decode without polling the flag (no arrays).
        let mut flat = rows.clone();
        flat.voter_info = None;
        let err = render_system_fields(&flat, None, &AtomicBool::new(true)).unwrap_err();
        assert!(
            matches!(&err, ApiError::Timeout(m) if m.contains("cancelled")),
            "{err:?}"
        );
        // A zero deadline (Spring `abi-serializer-max-time-ms`) expires at the first poll.
        // It is Spring's `abi_serialization_deadline_exception` (`3015010`, PRR-045).
        let err = render_system_fields(&rows, Some(0), &AtomicBool::new(false)).unwrap_err();
        assert!(
            matches!(
                &err,
                ApiError::Spring(SpringRpcError::AbiSerializationDeadline(m)) if m.contains("deadline")
            ),
            "{err:?}"
        );
        // The cached handle is rebuilt with the new limit, so the default decodes again.
        render_system_fields(&rows, Some(15), &AtomicBool::new(false)).unwrap();
    }
}

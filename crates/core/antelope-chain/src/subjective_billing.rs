//! Spring-compatible local-policy subjective CPU billing with the SB-08 verified-authorization
//! anti-griefing guard (`libraries/chain/include/eosio/chain/subjective_billing.hpp`,
//! `plugins/producer_plugin/producer_plugin.cpp`, `docs/SPRING-FORK-BACKPORTS.md`).
//!
//! ## Security & Consensus Safety Invariants
//!
//! 1. **Local Policy Only:** Subjective billing applies **only** to speculative signed transaction
//!    admission (HTTP API and P2P gossip lanes) and local block production. It MUST **never**
//!    apply to peer-received block validation, fork switches, block-log replay, implicit
//!    `eosio::onblock`, `send_read_only_transaction`, `compute_transaction` (`dry_run`), or
//!    `/v1/chain/*` reads (except `/v1/chain/get_account` reporting `subjective_cpu_bill_limit`).
//! 2. **SB-08 Verified-Authorization Guard:** Every non-read-only transaction attempt starts with
//!    `authorization_verified = false` and sets it `true` **only** after `check_authorization`
//!    succeeds. This engine unconditionally refuses to charge subjective failure CPU or increment
//!    failure counters whenever `authorization_verified == false`, preventing unauthenticated
//!    attackers from exhausting a victim account's subjective quota.
//! 3. **Live-Update Preservation:** Updating toggles, decay/window settings, or
//!    `disable_subjective_account_billing` exemptions via `/v1/producer/set_subjective_billing`
//!    NEVER wipes unrelated accounts' accrued subjective CPU bills or failure counters.
//! 4. **Bounded Memory:** Both the tracked account table and pending speculative transaction index
//!    evict fully-decayed entries and enforce hard upper bounds so unbounded spam cannot exhaust
//!    node memory.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use antelope_primitives::{Checksum256, Name};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Spring `config::default_subjective_cpu_leeway_us` (`31 ms` = `31_000 us`).
pub const DEFAULT_SUBJECTIVE_CPU_LEEWAY_US: i32 = 31_000;

/// Spring `config::default_subjective_account_decay_time_minutes` (`1440` min = 24 hours).
pub const DEFAULT_SUBJECTIVE_ACCOUNT_DECAY_TIME_MINUTES: u32 = 1_440;

/// Spring `config::default_subjective_account_max_failures` (`3` failures per window).
pub const DEFAULT_SUBJECTIVE_ACCOUNT_MAX_FAILURES: u32 = 3;

/// Spring `config::default_subjective_account_max_failures_window_size` (`1` block).
pub const DEFAULT_SUBJECTIVE_ACCOUNT_MAX_FAILURES_WINDOW_SIZE: u32 = 1;

/// Spring default for `disable-subjective-billing` (`false` = enabled).
pub const DEFAULT_DISABLE_SUBJECTIVE_BILLING: bool = false;

/// Spring default for `disable-subjective-api-billing` (`true` in `producer_plugin.cpp`).
pub const DEFAULT_DISABLE_SUBJECTIVE_API_BILLING: bool = true;

/// Spring default for `disable-subjective-p2p-billing` (`true` in `producer_plugin.cpp`).
pub const DEFAULT_DISABLE_SUBJECTIVE_P2P_BILLING: bool = true;

/// Upper bound on tracked accounts kept in memory simultaneously (prevents unbounded spam growth).
pub const MAX_SUBJECTIVE_BILLING_ACCOUNTS: usize = 65_536;

/// Upper bound on pending speculative transactions tracked simultaneously.
pub const MAX_SUBJECTIVE_PENDING_TRXS: usize = 65_536;

/// High-water capacity threshold above which an idle `pending_trxs` map becomes eligible to shrink.
const PENDING_TRXS_SHRINK_HIGH_WATER: usize = 512;

/// Steady-state floor capacity retained when shrinking an oversized `pending_trxs` map.
const PENDING_TRXS_SHRINK_STEADY_FLOOR: usize = 64;

/// Consecutive quiet blocks required after a burst before shrinking `pending_trxs`.
const PENDING_TRXS_SHRINK_QUIET_BLOCKS: u32 = 16;

/// Maximum allowed `subjective_account_max_failures_window_size` (24h of 500 ms blocks).
pub const MAX_SUBJECTIVE_FAILURES_WINDOW_SIZE: u32 = 172_800;

/// Maximum allowed `subjective_account_decay_time_minutes` (365 days).
pub const MAX_SUBJECTIVE_DECAY_TIME_MINUTES: u32 = 525_600;

/// Microseconds per minute (`60 * 1_000_000`).
const US_PER_MINUTE: u64 = 60_000_000;

/// Origin lane for speculative admission and subsequent local block production
/// (matching Spring `producer_plugin.cpp:2575`: `api_trx` vs P2P).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectiveBillingLane {
    /// HTTP RPC (`push_transaction`, `send_transaction`, `send_transaction2`, `push_transactions`).
    /// Skipped when `disable_subjective_api_billing == true`.
    #[default]
    Api,
    /// P2P gossiped transactions.
    /// Skipped when `disable_subjective_p2p_billing == true`.
    P2p,
}

/// Validation error for subjective billing configuration or live updates.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SubjectiveBillingError {
    /// Negative `subjective_cpu_leeway_us`.
    #[error("subjective_cpu_leeway_us ({value}) must be >= 0")]
    InvalidCpuLeeway {
        /// Offending value.
        value: i32,
    },
    /// Out-of-range `subjective_account_max_failures_window_size`.
    #[error(
        "subjective_account_max_failures_window_size ({value}) must be in 1..={MAX_SUBJECTIVE_FAILURES_WINDOW_SIZE}"
    )]
    InvalidFailuresWindowSize {
        /// Offending value.
        value: u32,
    },
    /// Out-of-range `subjective_account_decay_time_minutes`.
    #[error(
        "subjective_account_decay_time_minutes ({value}) must be in 1..={MAX_SUBJECTIVE_DECAY_TIME_MINUTES}"
    )]
    InvalidDecayTimeMinutes {
        /// Offending value.
        value: u32,
    },
    /// Empty partial update payload (`{}`).
    #[error("set_subjective_billing requires at least one field to update")]
    EmptyUpdate,
    /// Pending speculative subjective billing ledger is at capacity after pruning expired entries.
    #[error(
        "subjective billing pending transaction ledger is full ({limit} active pending transactions)"
    )]
    PendingLedgerFull {
        /// Configured pending transaction ledger cap.
        limit: usize,
    },
}

/// Validates Spring `subjective_cpu_leeway_us` (`>= 0`).
pub const fn validate_subjective_cpu_leeway_us(value: i32) -> Result<(), SubjectiveBillingError> {
    if value < 0 {
        return Err(SubjectiveBillingError::InvalidCpuLeeway { value });
    }
    Ok(())
}

/// Validates Spring `subjective_account_max_failures_window_size` (`1..=172_800`).
pub const fn validate_subjective_failures_window_size(
    value: u32,
) -> Result<(), SubjectiveBillingError> {
    if value == 0 || value > MAX_SUBJECTIVE_FAILURES_WINDOW_SIZE {
        return Err(SubjectiveBillingError::InvalidFailuresWindowSize { value });
    }
    Ok(())
}

/// Validates Spring `subjective_account_decay_time_minutes` (`1..=525_600`).
pub const fn validate_subjective_decay_time_minutes(
    value: u32,
) -> Result<(), SubjectiveBillingError> {
    if value == 0 || value > MAX_SUBJECTIVE_DECAY_TIME_MINUTES {
        return Err(SubjectiveBillingError::InvalidDecayTimeMinutes { value });
    }
    Ok(())
}

/// Spring-compatible subjective CPU billing configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectiveBillingConfig {
    /// Master kill switch (`--disable-subjective-billing`, default `false`).
    pub disable_subjective_billing: bool,
    /// Skip subjective billing on the HTTP API lane (`--disable-subjective-api-billing`, default `true`).
    pub disable_subjective_api_billing: bool,
    /// Skip subjective billing on the P2P gossip lane (`--disable-subjective-p2p-billing`, default `true`).
    pub disable_subjective_p2p_billing: bool,
    /// Per-account subjective billing whitelist (`--disable-subjective-account-billing`):
    /// exempt from subjective CPU deduction, failure charging, and failure-count throttling.
    pub disable_subjective_account_billing: BTreeSet<Name>,
    /// Subjective CPU leeway in microseconds (`--subjective-cpu-leeway-us`, default `31_000`, `>= 0`).
    pub subjective_cpu_leeway_us: i32,
    /// Maximum verified transaction failures allowed per account within the failure window before
    /// throttling (`--subjective-account-max-failures`, default `3`; `0` disables failure throttling).
    pub subjective_account_max_failures: u32,
    /// Failure-throttle window size in blocks (`--subjective-account-max-failures-window-size`, default `1`).
    pub subjective_account_max_failures_window_size: u32,
    /// Subjective bill decay horizon in minutes (`--subjective-account-decay-time-minutes`, default `1440`).
    pub subjective_account_decay_time_minutes: u32,
}

impl Default for SubjectiveBillingConfig {
    fn default() -> Self {
        Self {
            disable_subjective_billing: DEFAULT_DISABLE_SUBJECTIVE_BILLING,
            disable_subjective_api_billing: DEFAULT_DISABLE_SUBJECTIVE_API_BILLING,
            disable_subjective_p2p_billing: DEFAULT_DISABLE_SUBJECTIVE_P2P_BILLING,
            disable_subjective_account_billing: BTreeSet::new(),
            subjective_cpu_leeway_us: DEFAULT_SUBJECTIVE_CPU_LEEWAY_US,
            subjective_account_max_failures: DEFAULT_SUBJECTIVE_ACCOUNT_MAX_FAILURES,
            subjective_account_max_failures_window_size:
                DEFAULT_SUBJECTIVE_ACCOUNT_MAX_FAILURES_WINDOW_SIZE,
            subjective_account_decay_time_minutes: DEFAULT_SUBJECTIVE_ACCOUNT_DECAY_TIME_MINUTES,
        }
    }
}

impl SubjectiveBillingConfig {
    /// Validates all numeric bounds in this configuration.
    pub fn validate(&self) -> Result<(), SubjectiveBillingError> {
        validate_subjective_cpu_leeway_us(self.subjective_cpu_leeway_us)?;
        validate_subjective_failures_window_size(self.subjective_account_max_failures_window_size)?;
        validate_subjective_decay_time_minutes(self.subjective_account_decay_time_minutes)?;
        Ok(())
    }

    /// Returns `subjective_cpu_leeway_us` clamped to `>= 0` as `u64`.
    #[must_use]
    pub const fn leeway_us_u64(&self) -> u64 {
        if self.subjective_cpu_leeway_us <= 0 {
            0
        } else {
            self.subjective_cpu_leeway_us as u64
        }
    }

    /// Returns the decay horizon in microseconds.
    #[must_use]
    pub const fn decay_time_us(&self) -> u64 {
        (self.subjective_account_decay_time_minutes as u64).saturating_mul(US_PER_MINUTE)
    }
}

/// Atomic partial live update applied by `POST /v1/producer/set_subjective_billing`.
///
/// Unspecified fields remain unchanged, and unrelated accounts' accrued subjective CPU bills and
/// failure counts are strictly preserved.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectiveBillingUpdate {
    /// Replace master kill switch.
    pub disable_subjective_billing: Option<bool>,
    /// Replace HTTP API lane toggle.
    pub disable_subjective_api_billing: Option<bool>,
    /// Replace P2P lane toggle.
    pub disable_subjective_p2p_billing: Option<bool>,
    /// Full replacement of `disable_subjective_account_billing` exemption set.
    pub disable_subjective_account_billing: Option<BTreeSet<Name>>,
    /// Incrementally add exempt accounts to `disable_subjective_account_billing`.
    pub add_exempt_accounts: Vec<Name>,
    /// Incrementally remove exempt accounts from `disable_subjective_account_billing`.
    pub remove_exempt_accounts: Vec<Name>,
    /// Update `subjective_cpu_leeway_us` (`>= 0`).
    pub subjective_cpu_leeway_us: Option<i32>,
    /// Update `subjective_account_max_failures`.
    pub subjective_account_max_failures: Option<u32>,
    /// Update `subjective_account_max_failures_window_size` (`>= 1`).
    pub subjective_account_max_failures_window_size: Option<u32>,
    /// Update `subjective_account_decay_time_minutes` (`>= 1`).
    pub subjective_account_decay_time_minutes: Option<u32>,
    /// Selectively clear accrued subjective CPU bill and failure count for ONLY these accounts,
    /// preserving every other account's live subjective state.
    pub clear_accounts: Vec<Name>,
}

impl SubjectiveBillingUpdate {
    /// Returns `true` iff no field in this update would perform any operation.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.disable_subjective_billing.is_none()
            && self.disable_subjective_api_billing.is_none()
            && self.disable_subjective_p2p_billing.is_none()
            && self.disable_subjective_account_billing.is_none()
            && self.add_exempt_accounts.is_empty()
            && self.remove_exempt_accounts.is_empty()
            && self.subjective_cpu_leeway_us.is_none()
            && self.subjective_account_max_failures.is_none()
            && self.subjective_account_max_failures_window_size.is_none()
            && self.subjective_account_decay_time_minutes.is_none()
            && self.clear_accounts.is_empty()
    }

    /// Validates all numeric bounds before mutating any state.
    pub fn validate(&self) -> Result<(), SubjectiveBillingError> {
        if self.is_empty() {
            return Err(SubjectiveBillingError::EmptyUpdate);
        }
        if let Some(leeway) = self.subjective_cpu_leeway_us {
            validate_subjective_cpu_leeway_us(leeway)?;
        }
        if let Some(window) = self.subjective_account_max_failures_window_size {
            validate_subjective_failures_window_size(window)?;
        }
        if let Some(decay) = self.subjective_account_decay_time_minutes {
            validate_subjective_decay_time_minutes(decay)?;
        }
        Ok(())
    }
}

/// Live per-account subjective billing lookup returned by `/v1/producer/get_subjective_billing`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectiveAccountStatus {
    /// Queried account name.
    pub account: Name,
    /// `true` iff this account is exempt via `disable_subjective_account_billing`.
    pub exempt: bool,
    /// Effective decayed subjective CPU bill in microseconds (`0` if globally disabled or exempt).
    pub subjective_cpu_bill_us: u64,
    /// Raw accrued subjective CPU bill in microseconds (ignoring global/account disable flags).
    pub raw_subjective_cpu_bill_us: u64,
    /// Portion from unconfirmed speculatively admitted transactions.
    pub pending_cpu_us: u64,
    /// Portion from decayed verified failures / expired pending transactions.
    pub decayed_failure_cpu_us: u64,
    /// Number of verified failures recorded in the current block window.
    pub failures_in_window: u32,
    /// `true` iff this account would currently be failure-throttled on active lanes.
    pub throttled: bool,
    /// Decayed leeway debt in microseconds: how much of `subjective_cpu_leeway_us` this account
    /// has used up in failed transactions and does not currently get (`0` if exempt or if the
    /// master switch `disable_subjective_billing` is set).
    #[serde(default)]
    pub leeway_debt_us: u64,
}

/// Complete live subjective billing state snapshot returned by `/v1/producer/get_subjective_billing`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectiveBillingSnapshot {
    /// Active subjective billing configuration.
    pub config: SubjectiveBillingConfig,
    /// Number of accounts currently tracked in the in-memory subjective billing table.
    pub tracked_accounts: usize,
    /// Number of speculatively admitted transactions currently tracked awaiting block inclusion.
    pub pending_transactions: usize,
    /// Optional per-account status when `{ "account": "..." }` was requested.
    pub account: Option<SubjectiveAccountStatus>,
}

#[derive(Debug, Clone, Default)]
struct AccountSubjectiveState {
    /// Pending CPU (µs) from speculatively accepted transactions awaiting block inclusion.
    pending_cpu_us: u64,
    /// Decaying failure / expired CPU accumulator (µs) anchored at `last_update_time_us`.
    expired_cpu_us: u64,
    /// Block timestamp (µs since Unix epoch) at which `expired_cpu_us` was last updated.
    last_update_time_us: i64,
    /// Per-block verified failure counts `(block_num, failures)` ordered ascending by `block_num`.
    failures: VecDeque<(u32, u32)>,
    /// Most recent activity timestamp (µs) used for deterministic LRU eviction under cap pressure.
    last_activity_time_us: i64,
    /// Decaying leeway debt (µs) anchored at `leeway_debt_update_time_us`: CPU that failed
    /// transactions ran beyond the account's objective limit on a lane where subjective billing
    /// is off. See [`SubjectiveBillingEngine::record_leeway_overrun`].
    leeway_debt_us: u64,
    /// Block timestamp (µs since Unix epoch) at which `leeway_debt_us` was last updated.
    leeway_debt_update_time_us: i64,
}

/// Linearly decays `amount_us`, anchored at `anchor_us`, to its value at `now_us` over
/// `decay_time_us`.
fn linear_decay_us(amount_us: u64, anchor_us: i64, now_us: i64, decay_time_us: u64) -> u64 {
    if amount_us == 0 || decay_time_us == 0 {
        return 0;
    }
    if now_us <= anchor_us {
        return amount_us;
    }
    let elapsed_us = now_us.saturating_sub(anchor_us) as u64;
    if elapsed_us >= decay_time_us {
        return 0;
    }
    let remaining_window = u128::from(decay_time_us - elapsed_us);
    let decayed = (u128::from(amount_us) * remaining_window) / u128::from(decay_time_us);
    u64::try_from(decayed).unwrap_or(u64::MAX)
}

impl AccountSubjectiveState {
    /// Computes the linearly decayed `expired_cpu_us` at `now_us` over `decay_time_us`.
    fn decayed_expired_cpu_us(&self, now_us: i64, decay_time_us: u64) -> u64 {
        linear_decay_us(
            self.expired_cpu_us,
            self.last_update_time_us,
            now_us,
            decay_time_us,
        )
    }

    /// Computes the linearly decayed `leeway_debt_us` at `now_us` over `decay_time_us`.
    fn decayed_leeway_debt_us(&self, now_us: i64, decay_time_us: u64) -> u64 {
        linear_decay_us(
            self.leeway_debt_us,
            self.leeway_debt_update_time_us,
            now_us,
            decay_time_us,
        )
    }

    /// Materializes decay up to `now_us` and adds `delta_us` to `leeway_debt_us`, never letting
    /// the debt exceed `cap_us` (one full leeway).
    fn add_leeway_debt_us(&mut self, delta_us: u64, now_us: i64, decay_time_us: u64, cap_us: u64) {
        let base = self.decayed_leeway_debt_us(now_us, decay_time_us);
        self.leeway_debt_us = base.saturating_add(delta_us).min(cap_us);
        self.leeway_debt_update_time_us = now_us.max(self.leeway_debt_update_time_us);
        self.last_activity_time_us = self.last_activity_time_us.max(now_us);
    }

    /// Materializes decay up to `now_us` and adds `delta_us` to `expired_cpu_us`.
    fn add_expired_cpu_us(&mut self, delta_us: u64, now_us: i64, decay_time_us: u64) {
        let base = self.decayed_expired_cpu_us(now_us, decay_time_us);
        self.expired_cpu_us = base.saturating_add(delta_us);
        self.last_update_time_us = now_us.max(self.last_update_time_us);
        self.last_activity_time_us = self.last_activity_time_us.max(now_us);
    }

    /// Counts failures inside the active window ending at `current_block_num`.
    fn failures_in_window(&self, current_block_num: u32, window_size: u32) -> u32 {
        if window_size == 0 {
            return 0;
        }
        let mut total = 0u32;
        for &(blk, count) in &self.failures {
            if blk <= current_block_num && current_block_num.saturating_sub(blk) < window_size {
                total = total.saturating_add(count);
            }
        }
        total
    }

    /// Records one verified failure at `block_num` and prunes expired window buckets.
    fn record_failure(&mut self, block_num: u32, window_size: u32, now_us: i64) {
        self.prune_failures(block_num, window_size);
        if let Some((last_blk, count)) = self.failures.back_mut()
            && *last_blk == block_num
        {
            *count = count.saturating_add(1);
        } else {
            self.failures.push_back((block_num, 1));
        }
        self.last_activity_time_us = self.last_activity_time_us.max(now_us);
    }

    /// Drops failure buckets outside `[current_block_num - window_size + 1, current_block_num]`.
    fn prune_failures(&mut self, current_block_num: u32, window_size: u32) {
        if window_size == 0 {
            self.failures.clear();
            return;
        }
        while let Some(&(blk, _)) = self.failures.front() {
            if blk <= current_block_num && current_block_num.saturating_sub(blk) >= window_size {
                self.failures.pop_front();
            } else {
                break;
            }
        }
    }

    /// Returns `true` iff this entry holds zero pending CPU, zero decayed failure CPU, zero decayed
    /// leeway debt, and zero active failures at `(current_block_num, now_us)`.
    fn is_empty_at(
        &self,
        current_block_num: u32,
        now_us: i64,
        config: &SubjectiveBillingConfig,
    ) -> bool {
        self.pending_cpu_us == 0
            && self.decayed_expired_cpu_us(now_us, config.decay_time_us()) == 0
            && self.decayed_leeway_debt_us(now_us, config.decay_time_us()) == 0
            && self.failures_in_window(
                current_block_num,
                config.subjective_account_max_failures_window_size,
            ) == 0
    }
}

#[derive(Debug, Clone)]
struct PendingSubjectiveTx {
    accounts: Vec<Name>,
    billed_cpu_us: u64,
    expiration_us: i64,
}

/// Bounded in-memory Spring-compatible subjective CPU billing engine.
#[derive(Debug, Clone)]
pub struct SubjectiveBillingEngine {
    config: SubjectiveBillingConfig,
    accounts: BTreeMap<Name, AccountSubjectiveState>,
    pending_trxs: HashMap<Checksum256, PendingSubjectiveTx>,
    max_accounts: usize,
    max_pending_trxs: usize,
    pending_trxs_quiet_blocks: u32,
    #[cfg(test)]
    pending_trxs_shrink_count: usize,
}

impl Default for SubjectiveBillingEngine {
    fn default() -> Self {
        Self::new(SubjectiveBillingConfig::default())
    }
}

impl SubjectiveBillingEngine {
    /// Creates a new engine with the given configuration (defaults to Spring parity settings).
    #[must_use]
    pub fn new(config: SubjectiveBillingConfig) -> Self {
        Self {
            config,
            accounts: BTreeMap::new(),
            pending_trxs: HashMap::new(),
            max_accounts: MAX_SUBJECTIVE_BILLING_ACCOUNTS,
            max_pending_trxs: MAX_SUBJECTIVE_PENDING_TRXS,
            pending_trxs_quiet_blocks: 0,
            #[cfg(test)]
            pending_trxs_shrink_count: 0,
        }
    }

    /// Creates a new engine with explicit account and pending-transaction capacity caps
    /// (primarily for bounded-memory and pending-cap refusal tests).
    #[must_use]
    pub fn with_limits(
        config: SubjectiveBillingConfig,
        max_accounts: usize,
        max_pending_trxs: usize,
    ) -> Self {
        Self {
            config,
            accounts: BTreeMap::new(),
            pending_trxs: HashMap::new(),
            max_accounts: max_accounts.max(1),
            max_pending_trxs: max_pending_trxs.max(1),
            pending_trxs_quiet_blocks: 0,
            #[cfg(test)]
            pending_trxs_shrink_count: 0,
        }
    }

    /// Creates a new engine with an explicit account capacity cap (primarily for bounded-memory tests).
    #[must_use]
    pub fn with_max_accounts(config: SubjectiveBillingConfig, max_accounts: usize) -> Self {
        let cap = max_accounts.max(1);
        Self::with_limits(config, cap, cap)
    }

    /// Updates the pending transaction ledger cap (primarily for tests).
    pub fn set_max_pending_trxs(&mut self, max_pending_trxs: usize) {
        self.max_pending_trxs = max_pending_trxs.max(1);
    }

    /// Returns the active [`SubjectiveBillingConfig`].
    #[must_use]
    pub const fn config(&self) -> &SubjectiveBillingConfig {
        &self.config
    }

    /// Replaces the configuration after validating numeric bounds while **preserving** all live
    /// accrued subjective CPU bills and failure counts.
    pub fn set_config(
        &mut self,
        config: SubjectiveBillingConfig,
    ) -> Result<(), SubjectiveBillingError> {
        config.validate()?;
        self.config = config;
        Ok(())
    }

    /// Updates `subjective_cpu_leeway_us` (`>= 0`) while preserving all live subjective state.
    pub fn set_subjective_cpu_leeway_us(
        &mut self,
        leeway_us: i32,
    ) -> Result<(), SubjectiveBillingError> {
        validate_subjective_cpu_leeway_us(leeway_us)?;
        self.config.subjective_cpu_leeway_us = leeway_us;
        Ok(())
    }

    /// Returns the active `subjective_cpu_leeway_us` clamped to `>= 0` as `u64`.
    #[must_use]
    pub const fn subjective_cpu_leeway_us(&self) -> u64 {
        self.config.leeway_us_u64()
    }

    /// Atomically validates and applies a [`SubjectiveBillingUpdate`], strictly preserving all
    /// unrelated accounts' accrued subjective CPU bills and failure counts.
    pub fn apply_update(
        &mut self,
        update: &SubjectiveBillingUpdate,
    ) -> Result<(), SubjectiveBillingError> {
        update.validate()?;
        let mut next_cfg = self.config.clone();
        if let Some(v) = update.disable_subjective_billing {
            next_cfg.disable_subjective_billing = v;
        }
        if let Some(v) = update.disable_subjective_api_billing {
            next_cfg.disable_subjective_api_billing = v;
        }
        if let Some(v) = update.disable_subjective_p2p_billing {
            next_cfg.disable_subjective_p2p_billing = v;
        }
        if let Some(ref set) = update.disable_subjective_account_billing {
            next_cfg.disable_subjective_account_billing = set.clone();
        }
        for acct in &update.add_exempt_accounts {
            next_cfg.disable_subjective_account_billing.insert(*acct);
        }
        for acct in &update.remove_exempt_accounts {
            next_cfg.disable_subjective_account_billing.remove(acct);
        }
        if let Some(leeway) = update.subjective_cpu_leeway_us {
            next_cfg.subjective_cpu_leeway_us = leeway;
        }
        if let Some(max_f) = update.subjective_account_max_failures {
            next_cfg.subjective_account_max_failures = max_f;
        }
        if let Some(win) = update.subjective_account_max_failures_window_size {
            next_cfg.subjective_account_max_failures_window_size = win;
        }
        if let Some(decay) = update.subjective_account_decay_time_minutes {
            next_cfg.subjective_account_decay_time_minutes = decay;
        }
        next_cfg.validate()?;
        self.config = next_cfg;

        // Selectively clear ONLY the explicitly requested accounts, preserving all others.
        if !update.clear_accounts.is_empty() {
            let clear_set: BTreeSet<Name> = update.clear_accounts.iter().copied().collect();
            for acct in &clear_set {
                self.accounts.remove(acct);
            }
            self.pending_trxs.retain(|_, tx| {
                tx.accounts.retain(|a| !clear_set.contains(a));
                !tx.accounts.is_empty()
            });
        }
        Ok(())
    }

    /// Returns `true` iff subjective billing is effectively disabled across all lanes:
    /// either the master switch `disable_subjective_billing` is set, OR both
    /// `disable_subjective_api_billing` and `disable_subjective_p2p_billing` are set
    /// (matching Spring `producer_plugin.cpp:1457`).
    #[must_use]
    pub const fn is_effectively_disabled(&self) -> bool {
        self.config.disable_subjective_billing
            || (self.config.disable_subjective_api_billing
                && self.config.disable_subjective_p2p_billing)
    }

    /// Returns `true` iff `account` is exempt from subjective billing (either effectively disabled
    /// across all lanes or present in `disable_subjective_account_billing`).
    #[must_use]
    pub fn is_account_disabled(&self, account: Name) -> bool {
        self.is_effectively_disabled()
            || self
                .config
                .disable_subjective_account_billing
                .contains(&account)
    }

    /// Returns `true` iff subjective billing enforcement/charging is disabled for `(lane, account)`.
    #[must_use]
    pub fn is_lane_disabled_for_account(&self, lane: SubjectiveBillingLane, account: Name) -> bool {
        if self.is_account_disabled(account) {
            return true;
        }
        match lane {
            SubjectiveBillingLane::Api => self.config.disable_subjective_api_billing,
            SubjectiveBillingLane::P2p => self.config.disable_subjective_p2p_billing,
        }
    }

    /// Returns the effective decayed subjective CPU bill (µs) for `account` at `now_us`
    /// (`0` if globally disabled or `account` is exempt), matching Spring `get_subjective_bill`.
    #[must_use]
    pub fn get_subjective_bill(&self, account: Name, now_us: i64) -> u64 {
        if self.is_account_disabled(account) {
            return 0;
        }
        self.get_raw_subjective_bill(account, now_us)
    }

    /// Returns the decayed subjective CPU bill (µs) for `account` on a specific `lane` at `now_us`
    /// (`0` if disabled for that lane or account).
    #[must_use]
    pub fn get_subjective_bill_for_lane(
        &self,
        lane: SubjectiveBillingLane,
        account: Name,
        now_us: i64,
    ) -> u64 {
        self.get_subjective_bill_for_lane_excluding_tx(lane, account, now_us, None)
    }

    /// Returns the decayed subjective CPU bill (µs) for `account` on a specific `lane` at `now_us`,
    /// excluding the pending speculative bill of `exclude_trx_id` if that transaction is currently
    /// tracked in `pending_trxs` for `account` (`0` if disabled for that lane or account).
    ///
    /// All other pending transactions and all decayed expired/failure charges remain fully counted.
    #[must_use]
    pub fn get_subjective_bill_for_lane_excluding_tx(
        &self,
        lane: SubjectiveBillingLane,
        account: Name,
        now_us: i64,
        exclude_trx_id: Option<Checksum256>,
    ) -> u64 {
        self.get_subjective_bill_for_lane_excluding(lane, account, now_us, exclude_trx_id, 0)
    }

    /// Internal helper for block production: excludes `exclude_trx_id`'s own pending speculative
    /// bill plus `already_included_pending_us` (pending CPU of earlier transactions already
    /// objectively billed in the block currently being produced) while keeping all other pending
    /// transactions and all decayed expired/failure charges fully counted.
    #[must_use]
    pub(crate) fn get_subjective_bill_for_lane_excluding(
        &self,
        lane: SubjectiveBillingLane,
        account: Name,
        now_us: i64,
        exclude_trx_id: Option<Checksum256>,
        already_included_pending_us: u64,
    ) -> u64 {
        if self.is_lane_disabled_for_account(lane, account) {
            return 0;
        }
        let Some(entry) = self.accounts.get(&account) else {
            return 0;
        };
        let own_pending_us = exclude_trx_id
            .and_then(|tx_id| self.pending_trxs.get(&tx_id))
            .filter(|pending| pending.accounts.contains(&account))
            .map_or(0, |pending| pending.billed_cpu_us);
        let effective_pending_us = entry
            .pending_cpu_us
            .saturating_sub(own_pending_us.saturating_add(already_included_pending_us));
        effective_pending_us
            .saturating_add(entry.decayed_expired_cpu_us(now_us, self.config.decay_time_us()))
    }

    /// Returns the billed accounts and pending speculative CPU (µs) tracked for `trx_id`, if any.
    #[must_use]
    pub(crate) fn pending_tx_bill(&self, trx_id: &Checksum256) -> Option<(&[Name], u64)> {
        self.pending_trxs
            .get(trx_id)
            .map(|pending| (pending.accounts.as_slice(), pending.billed_cpu_us))
    }

    /// Returns the underlying decayed subjective CPU bill (µs) for `account` ignoring enable flags.
    #[must_use]
    pub fn get_raw_subjective_bill(&self, account: Name, now_us: i64) -> u64 {
        let Some(entry) = self.accounts.get(&account) else {
            return 0;
        };
        entry
            .pending_cpu_us
            .saturating_add(entry.decayed_expired_cpu_us(now_us, self.config.decay_time_us()))
    }

    /// Returns the number of verified failures recorded for `account` in the active window at
    /// `current_block_num`.
    #[must_use]
    pub fn failures_in_window(&self, account: Name, current_block_num: u32) -> u32 {
        let Some(entry) = self.accounts.get(&account) else {
            return 0;
        };
        entry.failures_in_window(
            current_block_num,
            self.config.subjective_account_max_failures_window_size,
        )
    }

    /// Returns `Some((account, failure_count))` if any billed account in `accounts` has reached
    /// `subjective_account_max_failures` in the active window on `lane` and should be throttled.
    #[must_use]
    pub fn check_failure_throttle(
        &self,
        lane: SubjectiveBillingLane,
        accounts: &[Name],
        current_block_num: u32,
    ) -> Option<(Name, u32)> {
        let max_failures = self.config.subjective_account_max_failures;
        if max_failures == 0 {
            return None;
        }
        for &acct in accounts {
            if self.is_lane_disabled_for_account(lane, acct) {
                continue;
            }
            let count = self.failures_in_window(acct, current_block_num);
            if count >= max_failures {
                return Some((acct, count));
            }
        }
        None
    }

    /// Returns `true` iff leeway debt applies to `account`: the master switch
    /// `disable_subjective_billing` is off and the account is not listed in
    /// `disable_subjective_account_billing`. The per-lane switches do not turn it off.
    #[must_use]
    pub fn leeway_debt_applies_to(&self, account: Name) -> bool {
        !self.config.disable_subjective_billing
            && !self
                .config
                .disable_subjective_account_billing
                .contains(&account)
    }

    /// Returns the decayed leeway debt (µs) of `account` at `now_us` (`0` where
    /// [`Self::leeway_debt_applies_to`] is `false`).
    #[must_use]
    pub fn leeway_debt_us(&self, account: Name, now_us: i64) -> u64 {
        if !self.leeway_debt_applies_to(account) {
            return 0;
        }
        self.accounts.get(&account).map_or(0, |entry| {
            entry.decayed_leeway_debt_us(now_us, self.config.decay_time_us())
        })
    }

    /// Returns the leeway (µs) a transaction billed to `accounts` gets at `now_us`:
    /// `subjective_cpu_leeway_us` less the largest leeway debt among `accounts`.
    #[must_use]
    pub fn effective_leeway_us(&self, accounts: &[Name], now_us: i64) -> u64 {
        let debt_us = accounts
            .iter()
            .map(|&acct| self.leeway_debt_us(acct, now_us))
            .max()
            .unwrap_or(0);
        self.subjective_cpu_leeway_us().saturating_sub(debt_us)
    }

    /// Records the CPU a failed transaction ran beyond `objective_limit_us`, the objective CPU
    /// limit of its billed accounts when it was admitted, as leeway debt.
    ///
    /// The leeway lets an account with too little CPU start a transaction so that it can rent CPU
    /// in that transaction (Spring `transaction_context.cpp:227`). On a lane where subjective
    /// billing is on, a failed attempt is billed by [`Self::record_failure`] and the account's
    /// next attempt is refused up front. On a lane where it is off (the default for both lanes,
    /// as in Spring), nothing is billed, so every attempt would run for a full leeway again.
    /// Leeway debt closes that gap and nothing else: only the part of a failed transaction that
    /// ran on the leeway is counted, on lanes `record_failure` skips. It decays over
    /// `subjective_account_decay_time_minutes`, never exceeds one leeway, and is subtracted from
    /// the leeway of the account's later transactions by [`Self::effective_leeway_us`].
    ///
    /// A transaction that succeeds is never counted, and neither is one that fails within the
    /// CPU its account already has. This is local node policy, a deliberate addition to Spring,
    /// and never part of block validation.
    ///
    /// ## SB-08 Guard
    /// If `authorization_verified == false`, this method is an unconditional no-op.
    #[allow(clippy::too_many_arguments)]
    pub fn record_leeway_overrun(
        &mut self,
        lane: SubjectiveBillingLane,
        accounts: &[Name],
        elapsed_us: u64,
        objective_limit_us: u64,
        now_us: i64,
        block_num: u32,
        authorization_verified: bool,
    ) {
        if !authorization_verified || accounts.is_empty() {
            return;
        }
        let leeway_us = self.subjective_cpu_leeway_us();
        let overrun_us = elapsed_us.saturating_sub(objective_limit_us).min(leeway_us);
        if overrun_us == 0 {
            return;
        }
        let decay_time_us = self.config.decay_time_us();
        let mut touched = false;
        for &acct in accounts {
            // Where the lane bills failures, `record_failure` has already charged this attempt.
            if !self.leeway_debt_applies_to(acct) || !self.is_lane_disabled_for_account(lane, acct)
            {
                continue;
            }
            if !self.accounts.contains_key(&acct) {
                self.ensure_account_capacity(block_num, now_us);
            }
            let entry = self.accounts.entry(acct).or_default();
            entry.add_leeway_debt_us(overrun_us, now_us, decay_time_us, leeway_us);
            touched = true;
        }
        if touched {
            self.enforce_account_cap(block_num, now_us);
        }
    }

    /// Records a failed transaction's subjective CPU bill and increments failure-rate counters.
    ///
    /// ## SB-08 Guard
    /// If `authorization_verified == false`, this method is an unconditional no-op: **zero**
    /// subjective CPU is billed and **zero** failure counts are incremented.
    pub fn record_failure(
        &mut self,
        lane: SubjectiveBillingLane,
        accounts: &[Name],
        elapsed_us: u64,
        now_us: i64,
        block_num: u32,
        authorization_verified: bool,
    ) {
        if authorization_verified {
            self.charge_expired_cpu(lane, accounts, elapsed_us, now_us, block_num, true);
        }
    }

    /// Records the subjective CPU bill of an undone producer priority lane attempt: the
    /// transaction ran in the lane and was stopped by the lane's per-transaction cap or failed
    /// there, and goes back to FIFO. Billed like a failure, but counts no failure: only FIFO
    /// decides whether the transaction fails.
    ///
    /// ## SB-08 Guard
    /// If `authorization_verified == false`, this method is an unconditional no-op.
    pub fn record_priority_lane_attempt(
        &mut self,
        lane: SubjectiveBillingLane,
        accounts: &[Name],
        elapsed_us: u64,
        now_us: i64,
        block_num: u32,
        authorization_verified: bool,
    ) {
        if authorization_verified {
            self.charge_expired_cpu(lane, accounts, elapsed_us, now_us, block_num, false);
        }
    }

    /// Adds `elapsed_us` of decaying subjective CPU to every account the origin lane bills, and
    /// a failure to each when `count_failure`.
    fn charge_expired_cpu(
        &mut self,
        lane: SubjectiveBillingLane,
        accounts: &[Name],
        elapsed_us: u64,
        now_us: i64,
        block_num: u32,
        count_failure: bool,
    ) {
        let decay_time_us = self.config.decay_time_us();
        let window_size = self.config.subjective_account_max_failures_window_size;
        let mut touched = false;
        for &acct in accounts {
            if self.is_lane_disabled_for_account(lane, acct) {
                continue;
            }
            if !self.accounts.contains_key(&acct) {
                self.ensure_account_capacity(block_num, now_us);
            }
            let entry = self.accounts.entry(acct).or_default();
            entry.add_expired_cpu_us(elapsed_us, now_us, decay_time_us);
            if count_failure {
                entry.record_failure(block_num, window_size, now_us);
            }
            touched = true;
        }
        if touched {
            self.enforce_account_cap(block_num, now_us);
        }
    }

    /// Checks whether the pending speculative transaction ledger can accept a new entry for
    /// `(lane, accounts)`. First prunes any expired pending entries; if the ledger is STILL at
    /// `max_pending_trxs`, returns [`SubjectiveBillingError::PendingLedgerFull`] so callers
    /// refuse speculative admission rather than silently admitting unbilled transactions.
    pub fn ensure_pending_capacity(
        &mut self,
        lane: SubjectiveBillingLane,
        accounts: &[Name],
        now_us: i64,
        block_num: u32,
    ) -> Result<(), SubjectiveBillingError> {
        let needs_tracking = accounts
            .iter()
            .any(|&a| !self.is_lane_disabled_for_account(lane, a));
        if !needs_tracking || self.pending_trxs.len() < self.max_pending_trxs {
            return Ok(());
        }
        self.expire_pending_trxs(now_us, block_num);
        if self.pending_trxs.len() >= self.max_pending_trxs {
            return Err(SubjectiveBillingError::PendingLedgerFull {
                limit: self.max_pending_trxs,
            });
        }
        Ok(())
    }

    /// Records pending subjective CPU for a speculatively accepted transaction on `Api`/`P2p`
    /// lanes (never during block production, where succeeded transactions are billed objectively
    /// on-chain).
    ///
    /// Returns [`SubjectiveBillingError::PendingLedgerFull`] if the pending ledger remains full
    /// after pruning expired entries so callers never silently admit an unbilled transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn record_speculative_success(
        &mut self,
        lane: SubjectiveBillingLane,
        trx_id: Checksum256,
        expiration_us: i64,
        accounts: &[Name],
        elapsed_us: u64,
        now_us: i64,
        block_num: u32,
    ) -> Result<(), SubjectiveBillingError> {
        if accounts.is_empty() || elapsed_us == 0 {
            return Ok(());
        }
        if self.pending_trxs.contains_key(&trx_id) {
            return Ok(());
        }
        let billed_accounts: Vec<Name> = accounts
            .iter()
            .copied()
            .filter(|&a| !self.is_lane_disabled_for_account(lane, a))
            .collect();
        if billed_accounts.is_empty() {
            return Ok(());
        }
        if self.pending_trxs.len() >= self.max_pending_trxs {
            self.expire_pending_trxs(now_us, block_num);
            if self.pending_trxs.len() >= self.max_pending_trxs {
                return Err(SubjectiveBillingError::PendingLedgerFull {
                    limit: self.max_pending_trxs,
                });
            }
        }
        for &acct in &billed_accounts {
            if !self.accounts.contains_key(&acct) {
                self.ensure_account_capacity(block_num, now_us);
            }
            let entry = self.accounts.entry(acct).or_default();
            entry.pending_cpu_us = entry.pending_cpu_us.saturating_add(elapsed_us);
            entry.last_activity_time_us = entry.last_activity_time_us.max(now_us);
        }
        self.pending_trxs.insert(
            trx_id,
            PendingSubjectiveTx {
                accounts: billed_accounts,
                billed_cpu_us: elapsed_us,
                expiration_us,
            },
        );
        if self.pending_trxs.len() > PENDING_TRXS_SHRINK_STEADY_FLOOR
            || self.pending_trxs.len().saturating_mul(8) > self.pending_trxs.capacity()
        {
            self.pending_trxs_quiet_blocks = 0;
        }
        self.enforce_account_cap(block_num, now_us);
        Ok(())
    }

    /// Cleans up pending subjective entries included in a newly committed block, transitions
    /// expired speculative entries into the decaying accumulator, and prunes fully-decayed
    /// accounts and expired failure windows.
    pub fn on_block_committed(
        &mut self,
        included_trx_ids: &[Checksum256],
        block_num: u32,
        block_time_us: i64,
    ) {
        for trx_id in included_trx_ids {
            if let Some(pending) = self.pending_trxs.remove(trx_id) {
                for acct in pending.accounts {
                    if let Some(entry) = self.accounts.get_mut(&acct) {
                        entry.pending_cpu_us =
                            entry.pending_cpu_us.saturating_sub(pending.billed_cpu_us);
                    }
                }
            }
        }
        self.expire_pending_trxs(block_time_us, block_num);
        self.prune_decayed_accounts(block_num, block_time_us);
        self.maybe_shrink_pending_trxs();
    }

    /// Shrinks an oversized `pending_trxs` hash table back toward [`PENDING_TRXS_SHRINK_STEADY_FLOOR`]
    /// only after [`PENDING_TRXS_SHRINK_QUIET_BLOCKS`] consecutive quiet blocks where occupancy
    /// remained empty or far below capacity (`len * 8 <= capacity`), avoiding per-block churn.
    fn maybe_shrink_pending_trxs(&mut self) {
        let cap = self.pending_trxs.capacity();
        let len = self.pending_trxs.len();
        if cap <= PENDING_TRXS_SHRINK_HIGH_WATER || len.saturating_mul(8) > cap {
            self.pending_trxs_quiet_blocks = 0;
            return;
        }
        self.pending_trxs_quiet_blocks = self.pending_trxs_quiet_blocks.saturating_add(1);
        if self.pending_trxs_quiet_blocks >= PENDING_TRXS_SHRINK_QUIET_BLOCKS {
            let target = len.saturating_mul(2).max(PENDING_TRXS_SHRINK_STEADY_FLOOR);
            self.pending_trxs.shrink_to(target);
            self.pending_trxs_quiet_blocks = 0;
            #[cfg(test)]
            {
                self.pending_trxs_shrink_count += 1;
            }
        }
    }

    /// Transitions pending speculative transactions with `expiration_us <= now_us` into the decaying
    /// failure/expired accumulator, matching Spring `subjective_billing::remove_expired`.
    fn expire_pending_trxs(&mut self, now_us: i64, block_num: u32) {
        if self.pending_trxs.is_empty() {
            return;
        }
        let decay_time_us = self.config.decay_time_us();
        let expired_ids: Vec<Checksum256> = self
            .pending_trxs
            .iter()
            .filter_map(|(&id, tx)| (tx.expiration_us <= now_us).then_some(id))
            .collect();
        for id in expired_ids {
            if let Some(tx) = self.pending_trxs.remove(&id) {
                for acct in tx.accounts {
                    if let Some(entry) = self.accounts.get_mut(&acct) {
                        entry.pending_cpu_us =
                            entry.pending_cpu_us.saturating_sub(tx.billed_cpu_us);
                        entry.add_expired_cpu_us(tx.billed_cpu_us, now_us, decay_time_us);
                    }
                }
            }
        }
        self.prune_decayed_accounts(block_num, now_us);
    }

    /// Prunes expired failure buckets and removes accounts with zero effective subjective state.
    pub fn prune_decayed_accounts(&mut self, current_block_num: u32, now_us: i64) {
        let window_size = self.config.subjective_account_max_failures_window_size;
        let cfg = &self.config;
        self.accounts.retain(|_, entry| {
            entry.prune_failures(current_block_num, window_size);
            !entry.is_empty_at(current_block_num, now_us, cfg)
        });
    }

    /// Ensures there is room for at least one new account entry before inserting.
    fn ensure_account_capacity(&mut self, current_block_num: u32, now_us: i64) {
        if self.accounts.len() < self.max_accounts {
            return;
        }
        self.prune_decayed_accounts(current_block_num, now_us);
        while self.accounts.len() >= self.max_accounts {
            // Evict the oldest inactive account (preferring those with no pending speculative txs).
            let victim = self
                .accounts
                .iter()
                .min_by_key(|(_, st)| (st.pending_cpu_us > 0, st.last_activity_time_us))
                .map(|(&name, _)| name);
            let Some(victim) = victim else {
                break;
            };
            self.accounts.remove(&victim);
            self.pending_trxs.retain(|_, tx| {
                tx.accounts.retain(|a| *a != victim);
                !tx.accounts.is_empty()
            });
        }
    }

    fn enforce_account_cap(&mut self, current_block_num: u32, now_us: i64) {
        if self.accounts.len() > self.max_accounts {
            self.ensure_account_capacity(current_block_num, now_us);
        }
    }

    /// Returns the number of accounts currently tracked in memory.
    #[must_use]
    pub fn tracked_account_count(&self) -> usize {
        self.accounts.len()
    }

    /// Returns the number of pending speculative transactions currently tracked in memory.
    #[must_use]
    pub fn pending_transaction_count(&self) -> usize {
        self.pending_trxs.len()
    }

    /// Returns the allocated bucket capacity of the `pending_trxs` hash map.
    #[must_use]
    pub fn pending_trxs_capacity(&self) -> usize {
        self.pending_trxs.capacity()
    }

    /// Returns a conservative allocated byte estimate for the `pending_trxs` hash table.
    #[must_use]
    pub fn pending_trxs_allocated_bytes(&self) -> usize {
        self.pending_trxs.capacity().saturating_mul(
            std::mem::size_of::<Checksum256>() + std::mem::size_of::<PendingSubjectiveTx>(),
        )
    }

    /// Builds a [`SubjectiveBillingSnapshot`] for `/v1/producer/get_subjective_billing`.
    #[must_use]
    pub fn snapshot(
        &self,
        account: Option<Name>,
        current_block_num: u32,
        now_us: i64,
    ) -> SubjectiveBillingSnapshot {
        let account_status = account.map(|acct| {
            let exempt = self
                .config
                .disable_subjective_account_billing
                .contains(&acct);
            let leeway_debt_us = self.leeway_debt_us(acct, now_us);
            let (pending_cpu_us, decayed_failure_cpu_us, failures_in_window) =
                self.accounts.get(&acct).map_or((0, 0, 0), |entry| {
                    (
                        entry.pending_cpu_us,
                        entry.decayed_expired_cpu_us(now_us, self.config.decay_time_us()),
                        entry.failures_in_window(
                            current_block_num,
                            self.config.subjective_account_max_failures_window_size,
                        ),
                    )
                });
            let raw_subjective_cpu_bill_us = pending_cpu_us.saturating_add(decayed_failure_cpu_us);
            let subjective_cpu_bill_us = if self.is_account_disabled(acct) {
                0
            } else {
                raw_subjective_cpu_bill_us
            };
            let throttled = !self.is_account_disabled(acct)
                && self.config.subjective_account_max_failures > 0
                && failures_in_window >= self.config.subjective_account_max_failures;
            SubjectiveAccountStatus {
                account: acct,
                exempt,
                subjective_cpu_bill_us,
                raw_subjective_cpu_bill_us,
                pending_cpu_us,
                decayed_failure_cpu_us,
                failures_in_window,
                throttled,
                leeway_debt_us,
            }
        });
        SubjectiveBillingSnapshot {
            config: self.config.clone(),
            tracked_accounts: self.accounts.len(),
            pending_transactions: self.pending_trxs.len(),
            account: account_status,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn n(s: &str) -> Name {
        Name::from_str(s).expect("valid name")
    }

    #[test]
    fn sb08_unverified_auth_never_bills_or_counts_failures() {
        let mut eng = SubjectiveBillingEngine::new(SubjectiveBillingConfig {
            disable_subjective_api_billing: false,
            ..SubjectiveBillingConfig::default()
        });
        let alice = n("alice");
        let t0 = 1_000_000_000_i64;

        // Unverified auth must be a strict no-op.
        eng.record_failure(SubjectiveBillingLane::Api, &[alice], 5_000, t0, 10, false);
        eng.record_failure(SubjectiveBillingLane::P2p, &[alice], 9_000, t0, 10, false);
        assert_eq!(eng.get_subjective_bill(alice, t0), 0);
        assert_eq!(eng.failures_in_window(alice, 10), 0);
        assert_eq!(eng.tracked_account_count(), 0);

        // Verified auth on the same account actively bills and counts.
        eng.record_failure(SubjectiveBillingLane::Api, &[alice], 5_000, t0, 10, true);
        assert_eq!(eng.get_subjective_bill(alice, t0), 5_000);
        assert_eq!(eng.failures_in_window(alice, 10), 1);
    }

    #[test]
    fn decay_and_failure_window_and_throttle_behavior() {
        let mut eng = SubjectiveBillingEngine::new(SubjectiveBillingConfig {
            disable_subjective_api_billing: false,
            subjective_account_decay_time_minutes: 10,
            subjective_account_max_failures: 3,
            subjective_account_max_failures_window_size: 2,
            ..SubjectiveBillingConfig::default()
        });
        let alice = n("alice");
        let t0 = 1_000_000_000_i64;

        for _ in 0..3 {
            eng.record_failure(SubjectiveBillingLane::Api, &[alice], 1_000, t0, 100, true);
        }
        assert_eq!(eng.get_subjective_bill(alice, t0), 3_000);
        assert_eq!(
            eng.check_failure_throttle(SubjectiveBillingLane::Api, &[alice], 100),
            Some((alice, 3))
        );
        // Still within 2-block window at block 101.
        assert_eq!(
            eng.check_failure_throttle(SubjectiveBillingLane::Api, &[alice], 101),
            Some((alice, 3))
        );
        // Window expires at block 102.
        assert_eq!(
            eng.check_failure_throttle(SubjectiveBillingLane::Api, &[alice], 102),
            None
        );

        // Half decay (5 minutes = 300_000_000 us) -> 1_500 us.
        let t_half = t0 + 5 * US_PER_MINUTE as i64;
        assert_eq!(eng.get_subjective_bill(alice, t_half), 1_500);

        // Full decay (10 minutes) -> 0 us and pruned on block commit.
        let t_full = t0 + 10 * US_PER_MINUTE as i64;
        assert_eq!(eng.get_subjective_bill(alice, t_full), 0);
        eng.on_block_committed(&[], 102, t_full);
        assert_eq!(eng.tracked_account_count(), 0);
    }

    #[test]
    fn live_update_preserves_unrelated_accounts_and_selectively_clears() {
        let mut eng = SubjectiveBillingEngine::new(SubjectiveBillingConfig {
            disable_subjective_api_billing: false,
            ..SubjectiveBillingConfig::default()
        });
        let a = n("alice");
        let b = n("bob");
        let c = n("carol");
        let t0 = 1_000_000_000_i64;

        eng.record_failure(SubjectiveBillingLane::Api, &[a], 2_000, t0, 50, true);
        eng.record_failure(SubjectiveBillingLane::Api, &[b], 4_000, t0, 50, true);
        eng.record_failure(SubjectiveBillingLane::Api, &[b], 1_000, t0, 50, true);

        // Add carol to exemptions + clear only alice; bob MUST stay intact!
        eng.apply_update(&SubjectiveBillingUpdate {
            add_exempt_accounts: vec![c],
            clear_accounts: vec![a],
            ..SubjectiveBillingUpdate::default()
        })
        .unwrap();

        assert_eq!(eng.get_subjective_bill(a, t0), 0);
        assert_eq!(eng.failures_in_window(a, 50), 0);
        assert_eq!(eng.get_subjective_bill(b, t0), 5_000);
        assert_eq!(eng.failures_in_window(b, 50), 2);
        assert!(eng.is_account_disabled(c));
    }

    #[test]
    fn bounded_account_table_evicts_decayed_and_caps_memory() {
        let mut eng = SubjectiveBillingEngine::with_max_accounts(
            SubjectiveBillingConfig {
                disable_subjective_api_billing: false,
                subjective_account_decay_time_minutes: 1,
                ..SubjectiveBillingConfig::default()
            },
            3,
        );
        let t0 = 1_000_000_000_i64;
        for (idx, name) in ["acct1", "acct2", "acct3", "acct4", "acct5"]
            .iter()
            .enumerate()
        {
            eng.record_failure(
                SubjectiveBillingLane::Api,
                &[n(name)],
                1_000,
                t0 + idx as i64 * 1_000,
                10,
                true,
            );
        }
        assert!(eng.tracked_account_count() <= 3);
    }

    #[test]
    fn pending_ledger_cap_refuses_admission_instead_of_silently_unbilling() {
        let mut eng = SubjectiveBillingEngine::with_limits(
            SubjectiveBillingConfig {
                disable_subjective_api_billing: false,
                ..SubjectiveBillingConfig::default()
            },
            10,
            2,
        );
        let alice = n("alice");
        let t0 = 1_000_000_000_i64;
        let id1 = Checksum256::from_bytes([1u8; 32]);
        let id2 = Checksum256::from_bytes([2u8; 32]);
        let id3 = Checksum256::from_bytes([3u8; 32]);

        eng.record_speculative_success(
            SubjectiveBillingLane::Api,
            id1,
            t0 + 10_000_000,
            &[alice],
            200,
            t0,
            10,
        )
        .unwrap();
        eng.record_speculative_success(
            SubjectiveBillingLane::Api,
            id2,
            t0 + 60_000_000,
            &[alice],
            200,
            t0,
            10,
        )
        .unwrap();

        // At cap with unexpired entries -> MUST refuse admission rather than silently admitting unbilled.
        assert!(matches!(
            eng.ensure_pending_capacity(SubjectiveBillingLane::Api, &[alice], t0, 10),
            Err(SubjectiveBillingError::PendingLedgerFull { limit: 2 })
        ));
        assert!(matches!(
            eng.record_speculative_success(
                SubjectiveBillingLane::Api,
                id3,
                t0 + 60_000_000,
                &[alice],
                200,
                t0,
                10,
            ),
            Err(SubjectiveBillingError::PendingLedgerFull { limit: 2 })
        ));

        // Once id1 expires at t0 + 10s, capacity frees up cleanly and id3 is accepted.
        let t_later = t0 + 15_000_000;
        eng.ensure_pending_capacity(SubjectiveBillingLane::Api, &[alice], t_later, 40)
            .expect("expired pending tx should be pruned to free capacity");
        eng.record_speculative_success(
            SubjectiveBillingLane::Api,
            id3,
            t_later + 60_000_000,
            &[alice],
            200,
            t_later,
            40,
        )
        .unwrap();
        assert_eq!(eng.pending_transaction_count(), 2);
    }

    #[test]
    fn spring_defaults_disable_subjective_billing_globally_when_both_lanes_disabled() {
        let mut eng = SubjectiveBillingEngine::default();
        assert!(eng.is_effectively_disabled());
        let alice = n("alice");
        let t0 = 1_000_000_000_i64;
        eng.record_failure(SubjectiveBillingLane::Api, &[alice], 500, t0, 10, true);
        eng.record_failure(SubjectiveBillingLane::P2p, &[alice], 500, t0, 10, true);
        assert_eq!(eng.get_subjective_bill(alice, t0), 0);
        assert_eq!(eng.failures_in_window(alice, 10), 0);
    }

    #[test]
    fn get_subjective_bill_for_lane_excluding_tx_excludes_only_target_tx() {
        let mut eng = SubjectiveBillingEngine::new(SubjectiveBillingConfig {
            disable_subjective_api_billing: false,
            disable_subjective_p2p_billing: true,
            ..SubjectiveBillingConfig::default()
        });
        let alice = n("alice");
        let bob = n("bob");
        let t0 = 1_000_000_000_i64;
        let exp = t0 + 60_000_000;
        let tx_a = Checksum256::from_bytes([0xA1; 32]);
        let tx_b = Checksum256::from_bytes([0xB2; 32]);
        let tx_bob = Checksum256::from_bytes([0xC3; 32]);
        let tx_unknown = Checksum256::from_bytes([0xD4; 32]);

        eng.record_speculative_success(
            SubjectiveBillingLane::Api,
            tx_a,
            exp,
            &[alice],
            2_000,
            t0,
            10,
        )
        .unwrap();
        eng.record_speculative_success(
            SubjectiveBillingLane::Api,
            tx_b,
            exp,
            &[alice],
            5_000,
            t0,
            10,
        )
        .unwrap();
        eng.record_speculative_success(
            SubjectiveBillingLane::Api,
            tx_bob,
            exp,
            &[bob],
            3_000,
            t0,
            10,
        )
        .unwrap();
        eng.record_failure(SubjectiveBillingLane::Api, &[alice], 1_500, t0, 10, true);

        // Full bill includes both pending txs (2_000 + 5_000) and failure charge (1_500).
        assert_eq!(
            eng.get_subjective_bill_for_lane(SubjectiveBillingLane::Api, alice, t0),
            8_500
        );
        assert_eq!(
            eng.get_subjective_bill_for_lane_excluding_tx(
                SubjectiveBillingLane::Api,
                alice,
                t0,
                None,
            ),
            8_500
        );

        // Excluding tx_a subtracts ONLY tx_a's pending CPU; tx_b and expired failure CPU remain.
        assert_eq!(
            eng.get_subjective_bill_for_lane_excluding_tx(
                SubjectiveBillingLane::Api,
                alice,
                t0,
                Some(tx_a),
            ),
            6_500
        );
        // Excluding tx_b subtracts ONLY tx_b's pending CPU; tx_a and expired failure CPU remain.
        assert_eq!(
            eng.get_subjective_bill_for_lane_excluding_tx(
                SubjectiveBillingLane::Api,
                alice,
                t0,
                Some(tx_b),
            ),
            3_500
        );
        // Excluding another account's pending tx or an unknown tx changes nothing for alice.
        assert_eq!(
            eng.get_subjective_bill_for_lane_excluding_tx(
                SubjectiveBillingLane::Api,
                alice,
                t0,
                Some(tx_bob),
            ),
            8_500
        );
        assert_eq!(
            eng.get_subjective_bill_for_lane_excluding_tx(
                SubjectiveBillingLane::Api,
                alice,
                t0,
                Some(tx_unknown),
            ),
            8_500
        );
        // Disabled lane always returns 0.
        assert_eq!(
            eng.get_subjective_bill_for_lane_excluding_tx(
                SubjectiveBillingLane::P2p,
                alice,
                t0,
                Some(tx_a),
            ),
            0
        );
        // Excluding tx_b plus already-included tx_a clears pending CPU without ever eating into
        // the decayed failure CPU charge.
        assert_eq!(
            eng.get_subjective_bill_for_lane_excluding(
                SubjectiveBillingLane::Api,
                alice,
                t0,
                Some(tx_b),
                2_000,
            ),
            1_500
        );
        assert_eq!(
            eng.get_subjective_bill_for_lane_excluding(
                SubjectiveBillingLane::Api,
                alice,
                t0,
                Some(tx_b),
                99_999,
            ),
            1_500
        );
    }

    #[test]
    fn leeway_debt_counts_only_verified_overruns_on_lanes_that_do_not_bill() {
        let alice = n("alice");
        let t0 = 1_000_000_000_i64;
        let leeway = SubjectiveBillingEngine::default().subjective_cpu_leeway_us();

        // Spring defaults: both lanes off, so `record_failure` charges nothing.
        let mut eng = SubjectiveBillingEngine::default();
        assert_eq!(eng.effective_leeway_us(&[alice], t0), leeway);

        // SB-08: an attempt whose authorization was not verified is never counted.
        eng.record_leeway_overrun(
            SubjectiveBillingLane::Api,
            &[alice],
            5_000,
            0,
            t0,
            10,
            false,
        );
        assert_eq!(eng.leeway_debt_us(alice, t0), 0);
        assert_eq!(eng.tracked_account_count(), 0);

        // A failure within the CPU the account already has is never counted.
        eng.record_leeway_overrun(
            SubjectiveBillingLane::Api,
            &[alice],
            5_000,
            5_000,
            t0,
            10,
            true,
        );
        eng.record_leeway_overrun(
            SubjectiveBillingLane::Api,
            &[alice],
            5_000,
            u64::MAX,
            t0,
            10,
            true,
        );
        assert_eq!(eng.leeway_debt_us(alice, t0), 0);
        assert_eq!(eng.tracked_account_count(), 0);

        // Only the part beyond the objective limit is counted.
        eng.record_leeway_overrun(
            SubjectiveBillingLane::Api,
            &[alice],
            5_000,
            1_200,
            t0,
            10,
            true,
        );
        assert_eq!(eng.leeway_debt_us(alice, t0), 3_800);
        assert_eq!(eng.effective_leeway_us(&[alice], t0), leeway - 3_800);
        // The largest debt among the billed accounts decides.
        assert_eq!(
            eng.effective_leeway_us(&[n("bob"), alice], t0),
            leeway - 3_800
        );
        assert_eq!(eng.effective_leeway_us(&[n("bob")], t0), leeway);
        // It is not a subjective bill and not a failure count.
        assert_eq!(eng.get_raw_subjective_bill(alice, t0), 0);
        assert_eq!(eng.failures_in_window(alice, 10), 0);
        let status = eng.snapshot(Some(alice), 10, t0).account.unwrap();
        assert_eq!(status.leeway_debt_us, 3_800);
        assert_eq!(status.subjective_cpu_bill_us, 0);
        assert!(!status.throttled);

        // Where the lane bills failures, `record_failure` already charges the attempt.
        let mut billed = SubjectiveBillingEngine::new(SubjectiveBillingConfig {
            disable_subjective_api_billing: false,
            ..SubjectiveBillingConfig::default()
        });
        billed.record_leeway_overrun(SubjectiveBillingLane::Api, &[alice], 5_000, 0, t0, 10, true);
        assert_eq!(billed.leeway_debt_us(alice, t0), 0);
        // The P2P lane of the same engine still does not bill, so it is counted there.
        billed.record_leeway_overrun(SubjectiveBillingLane::P2p, &[alice], 5_000, 0, t0, 10, true);
        assert_eq!(billed.leeway_debt_us(alice, t0), 5_000);

        // The master switch turns it off, for recording and for reading.
        let mut off = SubjectiveBillingEngine::new(SubjectiveBillingConfig {
            disable_subjective_billing: true,
            ..SubjectiveBillingConfig::default()
        });
        off.record_leeway_overrun(SubjectiveBillingLane::Api, &[alice], 5_000, 0, t0, 10, true);
        assert_eq!(off.tracked_account_count(), 0);
        assert_eq!(off.effective_leeway_us(&[alice], t0), leeway);

        // So does listing the account as exempt.
        let mut exempt = SubjectiveBillingEngine::new(SubjectiveBillingConfig {
            disable_subjective_account_billing: BTreeSet::from([alice]),
            ..SubjectiveBillingConfig::default()
        });
        exempt.record_leeway_overrun(SubjectiveBillingLane::Api, &[alice], 5_000, 0, t0, 10, true);
        assert_eq!(exempt.tracked_account_count(), 0);
        assert_eq!(exempt.effective_leeway_us(&[alice], t0), leeway);
        assert_eq!(
            exempt
                .snapshot(Some(alice), 10, t0)
                .account
                .unwrap()
                .leeway_debt_us,
            0
        );
    }

    #[test]
    fn leeway_debt_never_exceeds_one_leeway_decays_and_is_pruned() {
        let alice = n("alice");
        let t0 = 1_000_000_000_i64;
        let mut eng = SubjectiveBillingEngine::default();
        let leeway = eng.subjective_cpu_leeway_us();
        let decay_us = i64::try_from(eng.config().decay_time_us()).unwrap();

        // One attempt is counted for at most one leeway, however long it took.
        eng.record_leeway_overrun(
            SubjectiveBillingLane::Api,
            &[alice],
            10 * leeway,
            0,
            t0,
            10,
            true,
        );
        assert_eq!(eng.leeway_debt_us(alice, t0), leeway);
        // More failures do not push the debt past one leeway.
        for _ in 0..5 {
            eng.record_leeway_overrun(
                SubjectiveBillingLane::Api,
                &[alice],
                leeway,
                0,
                t0,
                10,
                true,
            );
        }
        assert_eq!(eng.leeway_debt_us(alice, t0), leeway);
        assert_eq!(eng.effective_leeway_us(&[alice], t0), 0);
        assert_eq!(eng.tracked_account_count(), 1);

        // It decays linearly over the configured decay time.
        assert_eq!(eng.leeway_debt_us(alice, t0 + decay_us / 2), leeway / 2);
        assert_eq!(
            eng.effective_leeway_us(&[alice], t0 + decay_us / 2),
            leeway - leeway / 2
        );
        assert_eq!(eng.leeway_debt_us(alice, t0 + decay_us), 0);

        // An account kept only for its leeway debt stays tracked until the debt is gone.
        eng.prune_decayed_accounts(20, t0 + decay_us / 2);
        assert_eq!(eng.tracked_account_count(), 1);
        eng.prune_decayed_accounts(30, t0 + decay_us);
        assert_eq!(eng.tracked_account_count(), 0);
        assert_eq!(eng.effective_leeway_us(&[alice], t0 + decay_us), leeway);
    }

    #[test]
    fn leeway_debt_is_cleared_with_the_account_and_stays_within_the_account_cap() {
        let t0 = 1_000_000_000_i64;
        let mut eng =
            SubjectiveBillingEngine::with_max_accounts(SubjectiveBillingConfig::default(), 4);
        let leeway = eng.subjective_cpu_leeway_us();
        for i in 0..32u64 {
            let acct = n(&format!(
                "acct{}{}",
                (b'a' + (i / 5) as u8) as char,
                1 + i % 5
            ));
            eng.record_leeway_overrun(
                SubjectiveBillingLane::Api,
                &[acct],
                leeway,
                0,
                t0 + i64::try_from(i).unwrap(),
                10,
                true,
            );
            assert!(eng.tracked_account_count() <= 4);
        }

        let alice = n("alice");
        eng.record_leeway_overrun(
            SubjectiveBillingLane::Api,
            &[alice],
            leeway,
            0,
            t0 + 100,
            10,
            true,
        );
        assert_eq!(eng.effective_leeway_us(&[alice], t0 + 100), 0);
        // An operator clears one account's state, leeway debt included.
        eng.apply_update(&SubjectiveBillingUpdate {
            clear_accounts: vec![alice],
            ..SubjectiveBillingUpdate::default()
        })
        .unwrap();
        assert_eq!(eng.effective_leeway_us(&[alice], t0 + 100), leeway);
    }

    fn synthetic_trx_id(seed: u64) -> Checksum256 {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&seed.to_le_bytes());
        Checksum256::from_bytes(bytes)
    }

    #[test]
    fn pending_trxs_shrinks_after_burst_drain_with_hysteresis_and_preserves_caps() {
        let mut eng = SubjectiveBillingEngine::with_limits(
            SubjectiveBillingConfig {
                disable_subjective_api_billing: false,
                ..SubjectiveBillingConfig::default()
            },
            1_024,
            10_000,
        );
        let alice = n("alice");
        let t0 = 1_000_000_000_i64;

        // 1. Burst 8,400 pending speculative transactions and drain them on block commit.
        let mut burst_ids = Vec::with_capacity(8_400);
        for i in 0..8_400u64 {
            let id = synthetic_trx_id(i + 1);
            eng.record_speculative_success(
                SubjectiveBillingLane::Api,
                id,
                t0 + 60_000_000,
                &[alice],
                100,
                t0,
                1,
            )
            .unwrap();
            burst_ids.push(id);
        }
        let peak_cap = eng.pending_trxs_capacity();
        let peak_bytes = eng.pending_trxs_allocated_bytes();
        assert!(peak_cap > PENDING_TRXS_SHRINK_HIGH_WATER);

        // Drain all 8,400 transactions in block 2 (1 quiet block so far -> must NOT shrink yet).
        eng.on_block_committed(&burst_ids, 2, t0 + 500_000);
        assert_eq!(eng.pending_transaction_count(), 0);
        assert_eq!(eng.pending_trxs_shrink_count, 0);
        assert!(eng.pending_trxs_capacity() > peak_cap / 2);

        // 2. Adversarial alternating burst/drain must NOT cause per-block shrink churn.
        let mut blk = 3u32;
        for round in 0..3u64 {
            for _ in 0..(PENDING_TRXS_SHRINK_QUIET_BLOCKS - 2) {
                eng.on_block_committed(&[], blk, t0 + i64::from(blk) * 500_000);
                blk += 1;
            }
            assert_eq!(eng.pending_trxs_shrink_count, 0);
            assert!(eng.pending_trxs_capacity() > PENDING_TRXS_SHRINK_HIGH_WATER);

            // Push enough entries to exceed steady floor and reset quiet counter.
            let mut round_ids = Vec::new();
            for j in 0..(PENDING_TRXS_SHRINK_STEADY_FLOOR as u64 + 8) {
                let id = synthetic_trx_id(100_000 + round * 1_000 + j);
                eng.record_speculative_success(
                    SubjectiveBillingLane::Api,
                    id,
                    t0 + 600_000_000,
                    &[alice],
                    50,
                    t0 + i64::from(blk) * 500_000,
                    blk,
                )
                .unwrap();
                round_ids.push(id);
            }
            eng.on_block_committed(&round_ids, blk, t0 + i64::from(blk) * 500_000);
            blk += 1;
        }
        assert_eq!(eng.pending_trxs_shrink_count, 0);
        assert!(eng.pending_trxs_capacity() > PENDING_TRXS_SHRINK_HIGH_WATER);

        // 3. After `PENDING_TRXS_SHRINK_QUIET_BLOCKS` consecutive quiet blocks, capacity shrinks.
        for _ in 0..PENDING_TRXS_SHRINK_QUIET_BLOCKS {
            eng.on_block_committed(&[], blk, t0 + i64::from(blk) * 500_000);
            blk += 1;
        }
        assert_eq!(eng.pending_trxs_shrink_count, 1);
        let shrunk_cap = eng.pending_trxs_capacity();
        let shrunk_bytes = eng.pending_trxs_allocated_bytes();
        assert!(shrunk_cap < peak_cap);
        assert!(shrunk_cap <= PENDING_TRXS_SHRINK_HIGH_WATER);
        assert!(shrunk_bytes < peak_bytes / 4);

        // 4. Steady traffic below high-water never shrinks every block.
        for i in 0..32u64 {
            let id = synthetic_trx_id(500_000 + i);
            eng.record_speculative_success(
                SubjectiveBillingLane::Api,
                id,
                t0 + 600_000_000,
                &[alice],
                50,
                t0 + i64::from(blk) * 500_000,
                blk,
            )
            .unwrap();
            eng.on_block_committed(&[id], blk, t0 + i64::from(blk) * 500_000);
            blk += 1;
            assert_eq!(eng.pending_trxs_shrink_count, 1);
            assert!(eng.pending_trxs_capacity() <= PENDING_TRXS_SHRINK_HIGH_WATER);
        }

        // 5. Pending-cap refusal and oldest-inactive account eviction remain strictly preserved.
        let mut capped = SubjectiveBillingEngine::with_limits(
            SubjectiveBillingConfig {
                disable_subjective_api_billing: false,
                ..SubjectiveBillingConfig::default()
            },
            2,
            2,
        );
        let bob = n("bob");
        let carol = n("carol");
        capped
            .record_speculative_success(
                SubjectiveBillingLane::Api,
                synthetic_trx_id(1),
                t0 + 60_000_000,
                &[alice],
                100,
                t0,
                1,
            )
            .unwrap();
        capped
            .record_speculative_success(
                SubjectiveBillingLane::Api,
                synthetic_trx_id(2),
                t0 + 60_000_000,
                &[bob],
                100,
                t0 + 1,
                1,
            )
            .unwrap();
        assert!(matches!(
            capped.record_speculative_success(
                SubjectiveBillingLane::Api,
                synthetic_trx_id(3),
                t0 + 60_000_000,
                &[carol],
                100,
                t0 + 2,
                1,
            ),
            Err(SubjectiveBillingError::PendingLedgerFull { limit: 2 })
        ));
        // Evict bob's pending tx so bob becomes inactive (pending_cpu_us == 0), then add carol:
        // bob must be evicted first because alice still has pending_cpu_us > 0.
        capped.on_block_committed(&[synthetic_trx_id(2)], 2, t0 + 10);
        capped.record_failure(SubjectiveBillingLane::Api, &[bob], 25, t0 + 11, 2, true);
        capped.record_failure(SubjectiveBillingLane::Api, &[carol], 25, t0 + 12, 2, true);
        assert_eq!(capped.tracked_account_count(), 2);
        assert!(capped.get_raw_subjective_bill(alice, t0 + 12) > 0);
        assert_eq!(capped.get_raw_subjective_bill(bob, t0 + 12), 0);
        assert!(capped.get_raw_subjective_bill(carol, t0 + 12) > 0);
    }
}

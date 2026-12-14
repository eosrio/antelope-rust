//! Decoupled [`HostBackend`] trait, [`HostError`] taxonomy, secondary index key types,
//! and [`InMemoryHostBackend`] test double.
//!
//! `HostBackend` is intentionally decoupled from `antelope-state` so execution-layer crates
//! compile and test independently while `antelope-chain`'s `ChainController` implements
//! `HostBackend` directly over `ChainState` + `ActionDbContext`.

use std::collections::{BTreeMap, BTreeSet};

use antelope_primitives::{Checksum256, Name};
use antelope_softfloat::{F64Bits, F128Bits};
use antelope_wasm_engine::TrapKind;
use thiserror::Error;

use crate::memory::PointerError;
use crate::registry::ActivationGate;

/// Canonical Spring builtin protocol feature digest for `DISABLE_DEFERRED_TRXS_STAGE_1`
/// (`libraries/chain/protocol_feature_manager.cpp:276-285`):
/// `440c3efaaab212c387ce967c574dc813851cf8332d041beb418dfaf55facd5a9`.
///
/// When activated, `env.send_deferred` unpacks the transaction and returns cleanly as a no-op
/// and `env.cancel_deferred` returns `0` (`false`) without modifying state.
pub const DISABLE_DEFERRED_TRXS_STAGE_1_DIGEST: Checksum256 = Checksum256([
    0x44, 0x0c, 0x3e, 0xfa, 0xaa, 0xb2, 0x12, 0xc3, 0x87, 0xce, 0x96, 0x7c, 0x57, 0x4d, 0xc8, 0x13,
    0x85, 0x1c, 0xf8, 0x33, 0x2d, 0x04, 0x1b, 0xeb, 0x41, 0x8d, 0xfa, 0xf5, 0x5f, 0xac, 0xd5, 0xa9,
]);

/// Structured errors returned by [`HostBackend`] and [`crate::HostRuntime`] dispatch.
#[derive(Debug, Clone, Eq, PartialEq, Error)]
pub enum HostError {
    /// Contract called an `env.*` intrinsic that is not yet implemented.
    ///
    /// Never silently succeeds: always aborts execution cleanly.
    #[error("unimplemented host intrinsic `{name}`")]
    UnimplementedIntrinsic { name: &'static str },
    /// Contract called an unknown `env.*` symbol outside the 197-entry registry.
    #[error("unknown host intrinsic `{symbol}`")]
    UnknownIntrinsic { symbol: String },
    /// Contract called a profile-gated `env.*` intrinsic while its activation gate is inactive.
    #[error("host intrinsic `{name}` requires inactive activation gate {gate:?}")]
    FeatureGateInactive {
        gate: ActivationGate,
        name: &'static str,
    },
    /// Linear memory pointer validation failed (`eos-vm` guard-page rules).
    #[error("pointer validation error: {0}")]
    Pointer(#[from] PointerError),
    /// Contract failed `eosio_assert` or `eosio_assert_message`.
    #[error("assertion failure with message: {message}")]
    AssertionFailed { message: String },
    /// Contract failed `eosio_assert_code`.
    #[error("assertion failure with error code: {code}")]
    AssertionCode { code: u64 },
    /// Contract called `eosio_assert_code` / `eosio_assert_code_name_what_message` with a
    /// reserved system error code (`>= 10^19`, exception code `3050011`).
    #[error("eosio_assert_code called with reserved error code: {code}")]
    RestrictedErrorCode { code: u64 },
    /// Contract failed Ultra `eosio_assert_code_name_what_message` (exception type `3050015`).
    #[error("assertion failure with message: {message}")]
    AssertionCodeNameWhatMessage {
        error_code: u64,
        name: String,
        what: String,
        message: String,
    },
    /// Ultra `set_tx_ranking_algorithm` rejected an unknown algorithm (`>= 2`, code `4010000`).
    #[error("{reason}")]
    UltraTxQueueRanking { reason: String },
    /// Ultra `send_deferred` / `cancel_deferred` blocked by `DISABLE_DEFERRED` (code `4050000`).
    #[error("{reason}")]
    UltraDisallowedDeferredIntrinsic { reason: String },
    /// Contract called `env.abort()`.
    #[error("abort() called")]
    AbortCalled,
    /// Non-context-free intrinsic invoked inside a context-free action.
    #[error("intrinsic `{name}` cannot be called from a context-free action")]
    ContextFreeViolation { name: &'static str },
    /// Privileged intrinsic invoked by a non-privileged account.
    #[error("account `{receiver}` does not have privilege to call `{name}`")]
    PrivilegedRequired { receiver: Name, name: &'static str },
    /// Contract attempted to mutate state during a read-only transaction.
    #[error("read-only transaction cannot execute `{op}`")]
    ReadOnlyViolation { op: &'static str },
    /// Missing required account/permission authorization.
    #[error("missing authority of {account}")]
    MissingAuthority { account: Name },
    /// Database access, iterator, ownership, or payer violation.
    #[error("database error: {reason}")]
    Database { reason: String },
    /// Cryptographic validation, recovery, or hash assertion failure.
    #[error("crypto error: {reason}")]
    Crypto { reason: String },
    /// Arithmetic trap (e.g., 128-bit integer division or modulo by zero).
    #[error("arithmetic error: {reason}")]
    Arithmetic { reason: &'static str },
    /// Transaction wall-clock deadline exceeded during host execution.
    #[error("transaction execution deadline exceeded")]
    DeadlineExceeded,
    /// General consensus host execution error (invalid argument, serialization, limit).
    #[error("{reason}")]
    Execution { reason: String },
}

impl From<HostError> for TrapKind {
    fn from(err: HostError) -> Self {
        match err {
            HostError::Pointer(pe) => TrapKind::from(pe),
            HostError::DeadlineExceeded => TrapKind::DeadlineExceeded,
            HostError::Arithmetic {
                reason: "divide by zero",
            } => TrapKind::IntegerDivisionByZero,
            other => TrapKind::HostAbort {
                message: other.to_string(),
            },
        }
    }
}

/// Metadata returned by [`HostBackend::get_code_hash`] for `env.get_code_hash`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Default)]
pub struct CodeHashInfo {
    /// Account's `account_metadata_object::code_sequence`.
    pub code_sequence: u64,
    /// Account's current `code_hash` (`Checksum256::ZERO` if no code deployed).
    pub code_hash: Checksum256,
    /// Deployed VM type (`0` = Antelope WASM).
    pub vm_type: u8,
    /// Deployed VM version (`0` = legacy SoftFloat profile).
    pub vm_version: u8,
}

/// Secondary table index family discriminator.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum DbSecondaryKind {
    Idx64,
    Idx128,
    Idx256,
    IdxDouble,
    IdxLongDouble,
}

/// Typed secondary index key value passed across [`HostBackend`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum DbSecondaryKey {
    /// 64-bit unsigned integer secondary key (`db_idx64_*`).
    Idx64(u64),
    /// 128-bit unsigned integer secondary key (`db_idx128_*`).
    Idx128(u128),
    /// 256-bit secondary key as two little-endian `u128` words (`db_idx256_*`).
    Idx256([u128; 2]),
    /// IEEE-754 binary64 secondary key as raw `u64` bits (`db_idx_double_*`).
    IdxDouble(u64),
    /// IEEE-754 binary128 secondary key as raw `[lo, hi]` bits (`db_idx_long_double_*`).
    IdxLongDouble([u64; 2]),
}

impl DbSecondaryKey {
    /// Returns the index family of this secondary key.
    pub const fn kind(self) -> DbSecondaryKind {
        match self {
            Self::Idx64(_) => DbSecondaryKind::Idx64,
            Self::Idx128(_) => DbSecondaryKind::Idx128,
            Self::Idx256(_) => DbSecondaryKind::Idx256,
            Self::IdxDouble(_) => DbSecondaryKind::IdxDouble,
            Self::IdxLongDouble(_) => DbSecondaryKind::IdxLongDouble,
        }
    }

    /// Returns `true` if this key is a floating-point NaN (`db_idx_double` / `db_idx_long_double`).
    pub const fn is_nan(self) -> bool {
        match self {
            Self::IdxDouble(bits) => F64Bits(bits).is_nan(),
            Self::IdxLongDouble(words) => F128Bits(words).is_nan(),
            Self::Idx64(_) | Self::Idx128(_) | Self::Idx256(_) => false,
        }
    }
}

/// Clean, state-decoupled host backend trait consumed by [`crate::HostRuntime`].
///
/// Pure deterministic intrinsics (memory ops, 43 compiler builtins, `sha256`/`sha1`/`sha512`/
/// `ripemd160`/`recover_key`/`assert_recover_key`/`k1_recover`, `eosio_assert*`, `eosio_exit`,
/// `abort`, console formatting) are implemented directly inside `antelope-host`.
///
/// Chain-context, authorization, inline actions, privileged operations, and 60 database
/// iterator operations delegate through this trait.
pub trait HostBackend {
    // =========================================================================
    // Action / Execution Context
    // =========================================================================

    /// Current executing contract account (`current_receiver`).
    fn receiver(&self) -> Name;

    /// Raw packed action payload (`read_action_data`, `action_data_size`).
    fn action_data(&self) -> &[u8];

    /// Records the action return value (`set_action_return_value`), enforcing
    /// `max_action_return_value_size` when not read-only.
    fn set_action_return_value(&mut self, data: &[u8]) -> Result<(), HostError>;

    /// Pending block timestamp in microseconds since Unix epoch (`current_time`).
    fn current_time_us(&self) -> u64;

    /// Transaction publication time in microseconds since Unix epoch (`publication_time`).
    fn publication_time_us(&self) -> u64;

    /// Current pending block number (`get_block_num`).
    fn block_num(&self) -> u32;

    /// Inline action sender account, or `Name::EMPTY` for top-level actions (`get_sender`).
    fn sender(&self) -> Name;

    /// Returns whether the protocol feature identified by `feature_digest` is activated.
    fn is_feature_activated(&self, feature_digest: &Checksum256) -> bool;

    /// Looks up code deployment metadata for `account` (`get_code_hash`).
    fn get_code_hash(&self, account: Name) -> Result<CodeHashInfo, HostError>;

    /// Returns `true` when executing inside a read-only transaction.
    fn is_read_only(&self) -> bool {
        false
    }

    /// Returns `true` when executing a context-free action.
    fn is_context_free(&self) -> bool {
        false
    }

    /// Returns `true` when executing inside a speculative block-production session
    /// (controls Spring's subjective `mod_exp` operand size guards in `crypto.cpp:160-176`).
    /// Defaults to `false` so non-speculative block validation/replay is unaffected.
    fn is_speculative_block(&self) -> bool {
        false
    }

    /// Returns `true` if `self.receiver()` is a privileged account (`privileged_check`).
    fn is_privileged_receiver(&self) -> bool {
        false
    }

    /// Number of activated key types (`protocol_state_object::num_supported_key_types`).
    /// Defaults to `3` (`K1`, `R1`, `WebAuthn`).
    fn num_supported_key_types(&self) -> u32 {
        3
    }

    /// Returns `true` when Modern Execution Profile `(0, 1)` cross-chain cryptographic
    /// verification intrinsics ([`ActivationGate::ModernCryptoV1`]: `ed25519_verify`,
    /// `schnorr_bip340_verify`, `p256_verify`) are active for the current action.
    ///
    /// Defaults to `false` so Legacy Profile `(0, 0)` chains strictly reject these intrinsics.
    fn is_modern_crypto_v1_active(&self) -> bool {
        false
    }

    /// RSA verification is available only through an exact per-chain opt-in.
    fn is_rsa_sha256_verify_active(&self) -> bool {
        false
    }

    /// V2 is an independent, exact symbol allowlist. A v1 opt-in never grants v2.
    fn is_modern_crypto_v2_active(&self, _name: &str) -> bool {
        false
    }

    /// Returns `true` when `env.ed25519_verify` is active for the current action (either via
    /// [`Self::is_modern_crypto_v1_active`] OR via chain-spec genesis `custom_intrinsics`, e.g.
    /// Alcor Testnet). Defaults to [`Self::is_modern_crypto_v1_active`] so non-Alcor chains remain
    /// strictly locked.
    fn is_ed25519_verify_active(&self) -> bool {
        self.is_modern_crypto_v1_active()
    }

    /// Checks whether the transaction wall-clock deadline has been exceeded (`checktime`).
    fn check_deadline(&self) -> Result<(), TrapKind> {
        Ok(())
    }

    /// Returns `true` when contract console output capture is enabled.
    fn contracts_console(&self) -> bool {
        false
    }

    /// Appends text to the action console buffer when [`Self::contracts_console`] is `true`.
    fn console_append(&mut self, _text: &str) {}

    // =========================================================================
    // Authorization & Permissions
    // =========================================================================

    /// Asserts that `account` authorized the current action (`require_auth`).
    fn require_auth(&mut self, account: Name) -> Result<(), HostError>;

    /// Asserts that `(account, permission)` authorized the current action (`require_auth2`).
    fn require_auth2(&mut self, account: Name, permission: Name) -> Result<(), HostError>;

    /// Returns whether `account` authorized the current action (`has_auth`).
    fn has_auth(&self, account: Name) -> bool;

    /// Adds `recipient` to the action's notification set (`require_recipient`).
    fn require_recipient(&mut self, recipient: Name) -> Result<(), HostError>;

    /// Returns whether `account` exists in chain state (`is_account`).
    fn is_account(&self, account: Name) -> bool;

    /// Checks whether `provided_keys` + `provided_perms` satisfy the packed `trx_bytes`
    /// (`check_transaction_authorization`).
    fn check_transaction_authorization(
        &mut self,
        _trx_bytes: &[u8],
        _pubkeys_bytes: &[u8],
        _perms_bytes: &[u8],
    ) -> Result<bool, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "check_transaction_authorization",
        })
    }

    /// Checks whether `provided_keys` + `provided_perms` + `delay_us` satisfy
    /// `(account, permission)` (`check_permission_authorization`).
    fn check_permission_authorization(
        &mut self,
        _account: Name,
        _permission: Name,
        _pubkeys_bytes: &[u8],
        _perms_bytes: &[u8],
        _delay_us: u64,
    ) -> Result<bool, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "check_permission_authorization",
        })
    }

    /// Returns `last_used` timestamp in microseconds since epoch (`get_permission_last_used`).
    fn get_permission_last_used(
        &self,
        _account: Name,
        _permission: Name,
    ) -> Result<i64, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "get_permission_last_used",
        })
    }

    /// Returns account creation timestamp in microseconds since epoch (`get_account_creation_time`).
    fn get_account_creation_time(&self, _account: Name) -> Result<i64, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "get_account_creation_time",
        })
    }

    // =========================================================================
    // Inline Actions & Context-Free Transaction Inspection
    // =========================================================================

    /// Queues a packed inline action (`send_inline`), enforcing `max_inline_action_size`.
    fn send_inline(&mut self, serialized_action: &[u8]) -> Result<(), HostError>;

    /// Queues a packed context-free inline action (`send_context_free_inline`).
    fn send_context_free_inline(&mut self, serialized_action: &[u8]) -> Result<(), HostError>;

    /// Schedules a deferred transaction (`send_deferred`) when `DISABLE_DEFERRED_TRXS_STAGE_1`
    /// is **not** activated.
    ///
    /// When [`DISABLE_DEFERRED_TRXS_STAGE_1_DIGEST`] is active, [`crate::HostRuntime`]
    /// validates pointers and unpacks `Transaction`, then returns `Ok(())` without calling this.
    fn send_deferred(
        &mut self,
        _sender_id: u128,
        _payer: Name,
        _serialized_trx: &[u8],
        _replace_existing: bool,
    ) -> Result<(), HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "send_deferred",
        })
    }

    /// Cancels a scheduled deferred transaction (`cancel_deferred`) when
    /// `DISABLE_DEFERRED_TRXS_STAGE_1` is **not** activated, returning `true` if one existed.
    fn cancel_deferred(&mut self, _sender_id: u128) -> Result<bool, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "cancel_deferred",
        })
    }

    /// Returns canonical `fc::raw`-packed transaction bytes (`read_transaction`, `transaction_size`).
    fn packed_transaction_bytes(&self) -> Result<Vec<u8>, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "read_transaction",
        })
    }

    /// Transaction expiration timestamp in seconds since epoch (`expiration`).
    fn transaction_expiration_sec(&self) -> Result<u32, HostError> {
        Err(HostError::UnimplementedIntrinsic { name: "expiration" })
    }

    /// Transaction `ref_block_num` (`tapos_block_num`).
    fn tapos_block_num(&self) -> Result<u32, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "tapos_block_num",
        })
    }

    /// Transaction `ref_block_prefix` (`tapos_block_prefix`).
    fn tapos_block_prefix(&self) -> Result<u32, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "tapos_block_prefix",
        })
    }

    /// Returns packed action bytes for `(action_type: 0=cfa|1=action, index)` or `None` if OOB.
    fn get_action_bytes(
        &self,
        _action_type: u32,
        _index: u32,
    ) -> Result<Option<Vec<u8>>, HostError> {
        Err(HostError::UnimplementedIntrinsic { name: "get_action" })
    }

    /// Returns context-free data blob at `index`, or `None` if OOB.
    fn get_context_free_data(&self, _index: u32) -> Result<Option<Vec<u8>>, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "get_context_free_data",
        })
    }

    // =========================================================================
    // Privileged & Producer APIs (required for `eosio::onblock` / `claimrewards`)
    // =========================================================================

    /// Returns whether `account` has privileged status (`is_privileged`).
    fn is_privileged(&self, _account: Name) -> Result<bool, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "is_privileged",
        })
    }

    /// Sets privileged status on `account` (`set_privileged`).
    fn set_privileged(&mut self, _account: Name, _is_priv: bool) -> Result<(), HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "set_privileged",
        })
    }

    /// Updates `(ram_bytes, net_weight, cpu_weight)` resource limits (`set_resource_limits`).
    fn set_resource_limits(
        &mut self,
        _account: Name,
        _ram_bytes: i64,
        _net_weight: i64,
        _cpu_weight: i64,
    ) -> Result<(), HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "set_resource_limits",
        })
    }

    /// Reads `(ram_bytes, net_weight, cpu_weight)` resource limits (`get_resource_limits`).
    fn get_resource_limits(&self, _account: Name) -> Result<(i64, i64, i64), HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "get_resource_limits",
        })
    }

    /// Returns the active producer account names (`get_active_producers`).
    fn get_active_producers(&self) -> Result<Vec<Name>, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "get_active_producers",
        })
    }

    /// Legacy v0 `set_proposed_producers(packed_schedule) -> version_or_neg1`.
    fn set_proposed_producers(&mut self, _packed: &[u8]) -> Result<i64, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "set_proposed_producers",
        })
    }

    /// Extended `set_proposed_producers_ex(format, packed_schedule) -> version_or_neg1`.
    fn set_proposed_producers_ex(
        &mut self,
        _format: u64,
        _packed: &[u8],
    ) -> Result<i64, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "set_proposed_producers_ex",
        })
    }

    /// Returns `fc::raw`-packed `chain_config_v0` bytes (`get_blockchain_parameters_packed`).
    fn get_blockchain_parameters_packed(&self) -> Result<Vec<u8>, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "get_blockchain_parameters_packed",
        })
    }

    /// Unpacks and updates `chain_config_v0` (`set_blockchain_parameters_packed`).
    fn set_blockchain_parameters_packed(&mut self, _packed: &[u8]) -> Result<(), HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "set_blockchain_parameters_packed",
        })
    }

    /// Returns `fc::raw`-packed extensible chain parameters selected by `packed_parameter_ids`
    /// (`get_parameters_packed`, `BLOCKCHAIN_PARAMETERS`).
    fn get_parameters_packed(&self, _packed_parameter_ids: &[u8]) -> Result<Vec<u8>, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "get_parameters_packed",
        })
    }

    /// Unpacks and updates extensible chain parameters (`set_parameters_packed`,
    /// `BLOCKCHAIN_PARAMETERS`).
    fn set_parameters_packed(&mut self, _packed_parameters: &[u8]) -> Result<(), HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "set_parameters_packed",
        })
    }

    /// Returns `fc::raw`-packed `(version, wasm_config)` bytes (`get_wasm_parameters_packed`).
    fn get_wasm_parameters_packed(&self, _max_version: u32) -> Result<Vec<u8>, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "get_wasm_parameters_packed",
        })
    }

    /// Updates `wasm_configuration` (`set_wasm_parameters_packed`).
    fn set_wasm_parameters_packed(&mut self, _packed: &[u8]) -> Result<(), HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "set_wasm_parameters_packed",
        })
    }

    /// Preactivates a protocol feature digest (`preactivate_feature`).
    fn preactivate_feature(&mut self, _digest: &Checksum256) -> Result<(), HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "preactivate_feature",
        })
    }

    /// Sets the proposed Savanna finalizer policy (`set_finalizers`).
    fn set_finalizers(&mut self, _format: u64, _packed: &[u8]) -> Result<(), HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "set_finalizers",
        })
    }

    // =========================================================================
    // Ultra (`ProtocolProfile::UltraV1`) Privileged Resource & Ranking API
    // =========================================================================

    /// Reads `resource_usage_object.ram_usage` for `account` (`env.get_account_ram_usage`).
    fn get_account_ram_usage(&self, _account: Name) -> Result<i64, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "get_account_ram_usage",
        })
    }

    /// Computes account CPU/power `used` (or `-1` when unlimited) (`env.get_account_power_usage`).
    fn get_account_power_usage(&self, _account: Name) -> Result<i64, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "get_account_power_usage",
        })
    }

    /// Updates Ultra's `resource_limits_config_object.tx_ranking_algorithm` (`0` or `1`)
    /// inside the active transaction undo session (`env.set_tx_ranking_algorithm`).
    fn set_tx_ranking_algorithm(&mut self, _algo: u32) -> Result<(), HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "set_tx_ranking_algorithm",
        })
    }

    // =========================================================================
    // Database Primary Index API (db_*_i64, all 10 ops)
    // Aligns 1:1 with `antelope_state::ActionDbContext`.
    // =========================================================================

    fn db_store_i64(
        &mut self,
        scope: Name,
        table: Name,
        payer: Name,
        id: u64,
        data: &[u8],
    ) -> Result<i32, HostError>;

    fn db_update_i64(&mut self, iterator: i32, payer: Name, data: &[u8]) -> Result<(), HostError>;

    fn db_remove_i64(&mut self, iterator: i32) -> Result<(), HostError>;

    fn db_get_i64(&self, iterator: i32) -> Result<Vec<u8>, HostError>;

    /// Zero-copy variant of [`Self::db_get_i64`]: when `dst` is empty, returns the full row
    /// byte length without copying; otherwise copies `min(dst.len(), data.len())` bytes directly
    /// into `dst` (WASM linear memory) and returns the copied byte count.
    fn db_get_i64_into(&self, iterator: i32, dst: &mut [u8]) -> Result<usize, HostError> {
        let data = self.db_get_i64(iterator)?;
        if dst.is_empty() {
            return Ok(data.len());
        }
        let copy_len = dst.len().min(data.len());
        dst[..copy_len].copy_from_slice(&data[..copy_len]);
        Ok(copy_len)
    }

    fn db_next_i64(&mut self, iterator: i32) -> Result<(i32, Option<u64>), HostError>;

    fn db_previous_i64(&mut self, iterator: i32) -> Result<(i32, Option<u64>), HostError>;

    fn db_find_i64(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        id: u64,
    ) -> Result<i32, HostError>;

    fn db_lowerbound_i64(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        id: u64,
    ) -> Result<i32, HostError>;

    fn db_upperbound_i64(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        id: u64,
    ) -> Result<i32, HostError>;

    fn db_end_i64(&mut self, code: Name, scope: Name, table: Name) -> Result<i32, HostError>;

    // =========================================================================
    // Database Secondary Index API (idx64, idx128, idx256, idx_double, idx_long_double)
    // Aligns 1:1 with `antelope_state::ActionDbContext`.
    // =========================================================================

    fn db_sec_store(
        &mut self,
        scope: Name,
        table: Name,
        payer: Name,
        id: u64,
        secondary: DbSecondaryKey,
    ) -> Result<i32, HostError>;

    fn db_sec_update(
        &mut self,
        kind: DbSecondaryKind,
        iterator: i32,
        payer: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(), HostError>;

    fn db_sec_remove(&mut self, kind: DbSecondaryKind, iterator: i32) -> Result<(), HostError>;

    fn db_sec_find_primary(
        &mut self,
        kind: DbSecondaryKind,
        code: Name,
        scope: Name,
        table: Name,
        primary: u64,
    ) -> Result<(i32, Option<DbSecondaryKey>), HostError>;

    fn db_sec_find_secondary(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(i32, Option<u64>), HostError>;

    fn db_sec_lowerbound(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(i32, Option<(u64, DbSecondaryKey)>), HostError>;

    fn db_sec_upperbound(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(i32, Option<(u64, DbSecondaryKey)>), HostError>;

    fn db_sec_end(
        &mut self,
        kind: DbSecondaryKind,
        code: Name,
        scope: Name,
        table: Name,
    ) -> Result<i32, HostError>;

    fn db_sec_next(
        &mut self,
        kind: DbSecondaryKind,
        iterator: i32,
    ) -> Result<(i32, Option<u64>), HostError>;

    fn db_sec_previous(
        &mut self,
        kind: DbSecondaryKind,
        iterator: i32,
    ) -> Result<(i32, Option<u64>), HostError>;

    // =========================================================================
    // Wire `sysio` v1 Host Intrinsics (defaulting to UnimplementedIntrinsic so
    // Spring-only test backends remain unaffected).
    // =========================================================================

    /// Wire `env.get_ram_usage(account)` (`webassembly/system.cpp:28-30`).
    fn get_ram_usage(&self, _account: Name) -> Result<i64, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "get_ram_usage",
        })
    }

    /// Wire `env.get_permission_lower_bound(account, permission, buffer)`
    /// (`webassembly/permission.cpp:77-109`).
    ///
    /// Returns `-1` when no permission `>= (account, permission)` exists for `account`;
    /// otherwise copies up to `buf.len()` bytes of FC-packed `(name, parent_name,
    /// last_updated, authority)` into `buf` and returns the full serialized byte length.
    fn get_permission_lower_bound(
        &self,
        _account: Name,
        _permission: Name,
        _buf: &mut [u8],
    ) -> Result<i32, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "get_permission_lower_bound",
        })
    }

    fn kv_set(
        &mut self,
        _table_id: u32,
        _payer: Name,
        _key: &[u8],
        _value: &[u8],
    ) -> Result<i64, HostError> {
        Err(HostError::UnimplementedIntrinsic { name: "kv_set" })
    }

    fn kv_get(
        &self,
        _table_id: u32,
        _code: Name,
        _key: &[u8],
        _out: &mut [u8],
    ) -> Result<i32, HostError> {
        Err(HostError::UnimplementedIntrinsic { name: "kv_get" })
    }

    fn kv_erase(&mut self, _table_id: u32, _key: &[u8]) -> Result<i64, HostError> {
        Err(HostError::UnimplementedIntrinsic { name: "kv_erase" })
    }

    fn kv_contains(&self, _table_id: u32, _code: Name, _key: &[u8]) -> Result<i32, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "kv_contains",
        })
    }

    fn kv_it_create(
        &mut self,
        _table_id: u32,
        _code: Name,
        _prefix: &[u8],
    ) -> Result<u32, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "kv_it_create",
        })
    }

    fn kv_it_destroy(&mut self, _handle: u32) -> Result<(), HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "kv_it_destroy",
        })
    }

    fn kv_it_status(&mut self, _handle: u32) -> Result<i32, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "kv_it_status",
        })
    }

    fn kv_it_next(&mut self, _handle: u32) -> Result<i32, HostError> {
        Err(HostError::UnimplementedIntrinsic { name: "kv_it_next" })
    }

    fn kv_it_prev(&mut self, _handle: u32) -> Result<i32, HostError> {
        Err(HostError::UnimplementedIntrinsic { name: "kv_it_prev" })
    }

    fn kv_it_lower_bound(&mut self, _handle: u32, _key: &[u8]) -> Result<i32, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "kv_it_lower_bound",
        })
    }

    fn kv_it_key(
        &mut self,
        _handle: u32,
        _offset: u32,
        _dest: &mut [u8],
    ) -> Result<(i32, u32), HostError> {
        Err(HostError::UnimplementedIntrinsic { name: "kv_it_key" })
    }

    fn kv_it_value(
        &mut self,
        _handle: u32,
        _offset: u32,
        _dest: &mut [u8],
    ) -> Result<(i32, u32), HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "kv_it_value",
        })
    }

    fn kv_idx_store(
        &mut self,
        _payer: Name,
        _table_id: u32,
        _pri_key: &[u8],
        _sec_key: &[u8],
    ) -> Result<(), HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "kv_idx_store",
        })
    }

    fn kv_idx_remove(
        &mut self,
        _table_id: u32,
        _pri_key: &[u8],
        _sec_key: &[u8],
    ) -> Result<(), HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "kv_idx_remove",
        })
    }

    fn kv_idx_update(
        &mut self,
        _payer: Name,
        _table_id: u32,
        _pri_key: &[u8],
        _old_sec_key: &[u8],
        _new_sec_key: &[u8],
    ) -> Result<(), HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "kv_idx_update",
        })
    }

    fn kv_idx_find_secondary(
        &mut self,
        _code: Name,
        _table_id: u32,
        _sec_key: &[u8],
    ) -> Result<i32, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "kv_idx_find_secondary",
        })
    }

    fn kv_idx_lower_bound(
        &mut self,
        _code: Name,
        _table_id: u32,
        _sec_key: &[u8],
    ) -> Result<i32, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "kv_idx_lower_bound",
        })
    }

    fn kv_idx_next(&mut self, _handle: u32) -> Result<i32, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "kv_idx_next",
        })
    }

    fn kv_idx_prev(&mut self, _handle: u32) -> Result<i32, HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "kv_idx_prev",
        })
    }

    fn kv_idx_key(
        &mut self,
        _handle: u32,
        _offset: u32,
        _dest: &mut [u8],
    ) -> Result<(i32, u32), HostError> {
        Err(HostError::UnimplementedIntrinsic { name: "kv_idx_key" })
    }

    fn kv_idx_primary_key(
        &mut self,
        _handle: u32,
        _offset: u32,
        _dest: &mut [u8],
    ) -> Result<(i32, u32), HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "kv_idx_primary_key",
        })
    }

    fn kv_idx_destroy(&mut self, _handle: u32) -> Result<(), HostError> {
        Err(HostError::UnimplementedIntrinsic {
            name: "kv_idx_destroy",
        })
    }
}

// =============================================================================
// Standalone In-Memory Test Backend (for execution-layer unit & integration tests)
// =============================================================================

#[derive(Default)]
struct SimpleItrCache {
    table_to_end: BTreeMap<(u64, u64, u64), i32>,
    end_to_table: BTreeMap<i32, (u64, u64, u64)>,
    next_end: i32,
    slots: Vec<Option<(u64, u64, u64, u64)>>,
    key_to_itr: BTreeMap<(u64, u64, u64, u64), i32>,
}

impl SimpleItrCache {
    fn new() -> Self {
        Self {
            next_end: -2,
            ..Self::default()
        }
    }

    fn cache_table(&mut self, t: (u64, u64, u64)) -> i32 {
        if let Some(&end) = self.table_to_end.get(&t) {
            return end;
        }
        let end = self.next_end;
        self.next_end -= 1;
        self.table_to_end.insert(t, end);
        self.end_to_table.insert(end, t);
        end
    }

    fn add(&mut self, k: (u64, u64, u64, u64)) -> i32 {
        if let Some(&itr) = self.key_to_itr.get(&k) {
            return itr;
        }
        let itr = self.slots.len() as i32;
        self.slots.push(Some(k));
        self.key_to_itr.insert(k, itr);
        itr
    }

    fn get(&self, itr: i32) -> Result<(u64, u64, u64, u64), HostError> {
        if itr < 0 {
            return Err(HostError::Database {
                reason: format!("invalid iterator {itr}"),
            });
        }
        self.slots
            .get(itr as usize)
            .and_then(|v| *v)
            .ok_or_else(|| HostError::Database {
                reason: format!("invalid or removed iterator {itr}"),
            })
    }

    fn remove(&mut self, itr: i32) -> Result<(), HostError> {
        let k = self.get(itr)?;
        self.slots[itr as usize] = None;
        self.key_to_itr.remove(&k);
        Ok(())
    }
}

/// Table coordinate `(code, scope, table)` for [`InMemoryHostBackend`].
pub type InMemoryTableKey = (u64, u64, u64);
/// Primary key-value rows `primary_key -> (payer, payload)` for [`InMemoryHostBackend`].
pub type InMemoryKvRows = BTreeMap<u64, (Name, Vec<u8>)>;
/// `idx64` rows `primary_key -> (payer, secondary_key)` for [`InMemoryHostBackend`].
pub type InMemoryIdx64Rows = BTreeMap<u64, (Name, u64)>;

/// Minimal in-memory [`HostBackend`] implementation for standalone execution tests.
pub struct InMemoryHostBackend {
    pub receiver: Name,
    pub sender: Name,
    pub action_data: Vec<u8>,
    pub return_value: Vec<u8>,
    pub current_time_us: u64,
    pub publication_time_us: u64,
    pub block_num: u32,
    pub read_only: bool,
    pub context_free: bool,
    pub is_speculative_block: bool,
    pub modern_crypto_v1_active: bool,
    pub modern_crypto_v2_active: bool,
    pub rsa_sha256_verify_active: bool,
    pub privileged_receiver: bool,
    pub capture_console: bool,
    pub console: String,
    pub deadline_exceeded: bool,
    pub accounts: BTreeSet<Name>,
    pub auths: BTreeSet<(Name, Option<Name>)>,
    pub recipients: Vec<Name>,
    pub inline_actions: Vec<Vec<u8>>,
    pub cf_inline_actions: Vec<Vec<u8>>,
    pub deferred_transactions: BTreeMap<u128, (Name, Vec<u8>)>,
    pub activated_features: BTreeSet<Checksum256>,
    pub preactivated_features: Vec<Checksum256>,
    pub code_hashes: BTreeMap<Name, CodeHashInfo>,
    pub active_producers: Vec<Name>,
    pub blockchain_params: Vec<u8>,
    pub parameters_packed: Vec<u8>,
    pub wasm_parameters_packed: Vec<u8>,
    pub privileged_accounts: BTreeSet<Name>,
    pub resource_limits: BTreeMap<Name, (i64, i64, i64)>,
    pub kv_tables: BTreeMap<InMemoryTableKey, InMemoryKvRows>,
    pub idx64_tables: BTreeMap<InMemoryTableKey, InMemoryIdx64Rows>,
    kv_cache: SimpleItrCache,
    idx64_cache: SimpleItrCache,
}

impl InMemoryHostBackend {
    /// Creates a new [`InMemoryHostBackend`] executing for `receiver`.
    pub fn new(receiver: Name) -> Self {
        let mut accounts = BTreeSet::new();
        accounts.insert(receiver);
        Self {
            receiver,
            sender: Name::EMPTY,
            action_data: Vec::new(),
            return_value: Vec::new(),
            current_time_us: 1_700_000_000_000_000,
            publication_time_us: 1_700_000_000_000_000,
            block_num: 1,
            read_only: false,
            context_free: false,
            is_speculative_block: false,
            modern_crypto_v1_active: false,
            modern_crypto_v2_active: false,
            rsa_sha256_verify_active: false,
            privileged_receiver: false,
            capture_console: true,
            console: String::new(),
            deadline_exceeded: false,
            accounts,
            auths: BTreeSet::new(),
            recipients: Vec::new(),
            inline_actions: Vec::new(),
            cf_inline_actions: Vec::new(),
            deferred_transactions: BTreeMap::new(),
            activated_features: BTreeSet::new(),
            preactivated_features: Vec::new(),
            code_hashes: BTreeMap::new(),
            active_producers: Vec::new(),
            blockchain_params: Vec::new(),
            parameters_packed: Vec::new(),
            wasm_parameters_packed: Vec::new(),
            privileged_accounts: BTreeSet::new(),
            resource_limits: BTreeMap::new(),
            kv_tables: BTreeMap::new(),
            idx64_tables: BTreeMap::new(),
            kv_cache: SimpleItrCache::new(),
            idx64_cache: SimpleItrCache::new(),
        }
    }
}

impl HostBackend for InMemoryHostBackend {
    fn receiver(&self) -> Name {
        self.receiver
    }

    fn action_data(&self) -> &[u8] {
        &self.action_data
    }

    fn set_action_return_value(&mut self, data: &[u8]) -> Result<(), HostError> {
        self.return_value = data.to_vec();
        Ok(())
    }

    fn current_time_us(&self) -> u64 {
        self.current_time_us
    }

    fn publication_time_us(&self) -> u64 {
        self.publication_time_us
    }

    fn block_num(&self) -> u32 {
        self.block_num
    }

    fn sender(&self) -> Name {
        self.sender
    }

    fn is_feature_activated(&self, feature_digest: &Checksum256) -> bool {
        self.activated_features.contains(feature_digest)
    }

    fn get_code_hash(&self, account: Name) -> Result<CodeHashInfo, HostError> {
        Ok(self.code_hashes.get(&account).copied().unwrap_or_default())
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn is_context_free(&self) -> bool {
        self.context_free
    }

    fn is_speculative_block(&self) -> bool {
        self.is_speculative_block
    }

    fn is_modern_crypto_v1_active(&self) -> bool {
        self.modern_crypto_v1_active
    }

    fn is_modern_crypto_v2_active(&self, _name: &str) -> bool {
        self.modern_crypto_v2_active
    }

    fn is_rsa_sha256_verify_active(&self) -> bool {
        self.rsa_sha256_verify_active
    }

    fn is_privileged_receiver(&self) -> bool {
        self.privileged_receiver
    }

    fn check_deadline(&self) -> Result<(), TrapKind> {
        if self.deadline_exceeded {
            Err(TrapKind::DeadlineExceeded)
        } else {
            Ok(())
        }
    }

    fn contracts_console(&self) -> bool {
        self.capture_console
    }

    fn console_append(&mut self, text: &str) {
        self.console.push_str(text);
    }

    fn require_auth(&mut self, account: Name) -> Result<(), HostError> {
        if self.has_auth(account) {
            Ok(())
        } else {
            Err(HostError::MissingAuthority { account })
        }
    }

    fn require_auth2(&mut self, account: Name, permission: Name) -> Result<(), HostError> {
        if self.auths.contains(&(account, Some(permission)))
            || self.auths.contains(&(account, None))
        {
            Ok(())
        } else {
            Err(HostError::MissingAuthority { account })
        }
    }

    fn has_auth(&self, account: Name) -> bool {
        self.auths.iter().any(|(a, _)| *a == account)
    }

    fn require_recipient(&mut self, recipient: Name) -> Result<(), HostError> {
        if !self.recipients.contains(&recipient) {
            self.recipients.push(recipient);
        }
        Ok(())
    }

    fn is_account(&self, account: Name) -> bool {
        self.accounts.contains(&account)
    }

    fn send_inline(&mut self, serialized_action: &[u8]) -> Result<(), HostError> {
        self.inline_actions.push(serialized_action.to_vec());
        Ok(())
    }

    fn send_context_free_inline(&mut self, serialized_action: &[u8]) -> Result<(), HostError> {
        self.cf_inline_actions.push(serialized_action.to_vec());
        Ok(())
    }

    fn send_deferred(
        &mut self,
        sender_id: u128,
        payer: Name,
        serialized_trx: &[u8],
        replace_existing: bool,
    ) -> Result<(), HostError> {
        if !replace_existing && self.deferred_transactions.contains_key(&sender_id) {
            return Err(HostError::Execution {
                reason: format!("deferred transaction with sender_id {sender_id} already exists"),
            });
        }
        self.deferred_transactions
            .insert(sender_id, (payer, serialized_trx.to_vec()));
        Ok(())
    }

    fn cancel_deferred(&mut self, sender_id: u128) -> Result<bool, HostError> {
        Ok(self.deferred_transactions.remove(&sender_id).is_some())
    }

    fn is_privileged(&self, account: Name) -> Result<bool, HostError> {
        Ok(self.privileged_accounts.contains(&account))
    }

    fn set_privileged(&mut self, account: Name, is_priv: bool) -> Result<(), HostError> {
        if is_priv {
            self.privileged_accounts.insert(account);
        } else {
            self.privileged_accounts.remove(&account);
        }
        Ok(())
    }

    fn set_resource_limits(
        &mut self,
        account: Name,
        ram_bytes: i64,
        net_weight: i64,
        cpu_weight: i64,
    ) -> Result<(), HostError> {
        self.resource_limits
            .insert(account, (ram_bytes, net_weight, cpu_weight));
        Ok(())
    }

    fn get_resource_limits(&self, account: Name) -> Result<(i64, i64, i64), HostError> {
        Ok(self
            .resource_limits
            .get(&account)
            .copied()
            .unwrap_or((-1, -1, -1)))
    }

    fn get_active_producers(&self) -> Result<Vec<Name>, HostError> {
        Ok(self.active_producers.clone())
    }

    fn set_proposed_producers(&mut self, _packed: &[u8]) -> Result<i64, HostError> {
        Ok(-1)
    }

    fn set_proposed_producers_ex(
        &mut self,
        _format: u64,
        _packed: &[u8],
    ) -> Result<i64, HostError> {
        Ok(-1)
    }

    fn get_blockchain_parameters_packed(&self) -> Result<Vec<u8>, HostError> {
        Ok(self.blockchain_params.clone())
    }

    fn set_blockchain_parameters_packed(&mut self, packed: &[u8]) -> Result<(), HostError> {
        self.blockchain_params = packed.to_vec();
        Ok(())
    }

    fn get_parameters_packed(&self, _packed_parameter_ids: &[u8]) -> Result<Vec<u8>, HostError> {
        Ok(self.parameters_packed.clone())
    }

    fn set_parameters_packed(&mut self, packed_parameters: &[u8]) -> Result<(), HostError> {
        self.parameters_packed = packed_parameters.to_vec();
        Ok(())
    }

    fn get_wasm_parameters_packed(&self, _max_version: u32) -> Result<Vec<u8>, HostError> {
        Ok(self.wasm_parameters_packed.clone())
    }

    fn set_wasm_parameters_packed(&mut self, packed: &[u8]) -> Result<(), HostError> {
        self.wasm_parameters_packed = packed.to_vec();
        Ok(())
    }

    fn preactivate_feature(&mut self, digest: &Checksum256) -> Result<(), HostError> {
        if self.activated_features.contains(digest) || self.preactivated_features.contains(digest) {
            return Err(HostError::Execution {
                reason: "protocol feature is already activated or preactivated".to_owned(),
            });
        }
        self.preactivated_features.push(*digest);
        Ok(())
    }

    fn db_store_i64(
        &mut self,
        scope: Name,
        table: Name,
        payer: Name,
        id: u64,
        data: &[u8],
    ) -> Result<i32, HostError> {
        let tkey = (self.receiver.as_u64(), scope.as_u64(), table.as_u64());
        let rows = self.kv_tables.entry(tkey).or_default();
        if rows.contains_key(&id) {
            return Err(HostError::Database {
                reason: format!("duplicate primary key {id}"),
            });
        }
        rows.insert(id, (payer, data.to_vec()));
        self.kv_cache.cache_table(tkey);
        Ok(self.kv_cache.add((tkey.0, tkey.1, tkey.2, id)))
    }

    fn db_update_i64(&mut self, iterator: i32, payer: Name, data: &[u8]) -> Result<(), HostError> {
        let (code, scope, table, pk) = self.kv_cache.get(iterator)?;
        if code != self.receiver.as_u64() {
            return Err(HostError::Database {
                reason: "db access violation".to_owned(),
            });
        }
        let rows = self
            .kv_tables
            .get_mut(&(code, scope, table))
            .ok_or_else(|| HostError::Database {
                reason: "table missing".to_owned(),
            })?;
        let entry = rows.get_mut(&pk).ok_or_else(|| HostError::Database {
            reason: "row missing".to_owned(),
        })?;
        if payer != Name::EMPTY {
            entry.0 = payer;
        }
        entry.1 = data.to_vec();
        Ok(())
    }

    fn db_remove_i64(&mut self, iterator: i32) -> Result<(), HostError> {
        let (code, scope, table, pk) = self.kv_cache.get(iterator)?;
        if code != self.receiver.as_u64() {
            return Err(HostError::Database {
                reason: "db access violation".to_owned(),
            });
        }
        let tkey = (code, scope, table);
        if let Some(rows) = self.kv_tables.get_mut(&tkey) {
            rows.remove(&pk);
            if rows.is_empty() {
                self.kv_tables.remove(&tkey);
            }
        }
        self.kv_cache.remove(iterator)
    }

    fn db_get_i64(&self, iterator: i32) -> Result<Vec<u8>, HostError> {
        let (code, scope, table, pk) = self.kv_cache.get(iterator)?;
        self.kv_tables
            .get(&(code, scope, table))
            .and_then(|rows| rows.get(&pk))
            .map(|(_, v)| v.clone())
            .ok_or_else(|| HostError::Database {
                reason: "row missing".to_owned(),
            })
    }

    fn db_next_i64(&mut self, iterator: i32) -> Result<(i32, Option<u64>), HostError> {
        if iterator < -1 {
            return Ok((-1, None));
        }
        let (code, scope, table, pk) = self.kv_cache.get(iterator)?;
        let tkey = (code, scope, table);
        let next_pk = self
            .kv_tables
            .get(&tkey)
            .and_then(|rows| {
                rows.range((std::ops::Bound::Excluded(pk), std::ops::Bound::Unbounded))
                    .next()
            })
            .map(|(&k, _)| k);
        match next_pk {
            Some(k) => Ok((self.kv_cache.add((code, scope, table, k)), Some(k))),
            None => Ok((self.kv_cache.cache_table(tkey), None)),
        }
    }

    fn db_previous_i64(&mut self, iterator: i32) -> Result<(i32, Option<u64>), HostError> {
        if iterator < -1 {
            let tkey = self
                .kv_cache
                .end_to_table
                .get(&iterator)
                .copied()
                .ok_or_else(|| HostError::Database {
                    reason: "not a valid end iterator".to_owned(),
                })?;
            let last_pk = self
                .kv_tables
                .get(&tkey)
                .and_then(|rows| rows.keys().next_back().copied());
            return match last_pk {
                Some(k) => Ok((self.kv_cache.add((tkey.0, tkey.1, tkey.2, k)), Some(k))),
                None => Ok((-1, None)),
            };
        }
        let (code, scope, table, pk) = self.kv_cache.get(iterator)?;
        let prev_pk = self
            .kv_tables
            .get(&(code, scope, table))
            .and_then(|rows| rows.range(..pk).next_back())
            .map(|(&k, _)| k);
        match prev_pk {
            Some(k) => Ok((self.kv_cache.add((code, scope, table, k)), Some(k))),
            None => Ok((-1, None)),
        }
    }

    fn db_find_i64(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        id: u64,
    ) -> Result<i32, HostError> {
        let tkey = (code.as_u64(), scope.as_u64(), table.as_u64());
        let Some(rows) = self.kv_tables.get(&tkey) else {
            return Ok(-1);
        };
        let end_itr = self.kv_cache.cache_table(tkey);
        if rows.contains_key(&id) {
            Ok(self.kv_cache.add((tkey.0, tkey.1, tkey.2, id)))
        } else {
            Ok(end_itr)
        }
    }

    fn db_lowerbound_i64(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        id: u64,
    ) -> Result<i32, HostError> {
        let tkey = (code.as_u64(), scope.as_u64(), table.as_u64());
        let Some(rows) = self.kv_tables.get(&tkey) else {
            return Ok(-1);
        };
        let end_itr = self.kv_cache.cache_table(tkey);
        match rows.range(id..).next() {
            Some((&pk, _)) => Ok(self.kv_cache.add((tkey.0, tkey.1, tkey.2, pk))),
            None => Ok(end_itr),
        }
    }

    fn db_upperbound_i64(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        id: u64,
    ) -> Result<i32, HostError> {
        let tkey = (code.as_u64(), scope.as_u64(), table.as_u64());
        let Some(rows) = self.kv_tables.get(&tkey) else {
            return Ok(-1);
        };
        let end_itr = self.kv_cache.cache_table(tkey);
        match rows
            .range((std::ops::Bound::Excluded(id), std::ops::Bound::Unbounded))
            .next()
        {
            Some((&pk, _)) => Ok(self.kv_cache.add((tkey.0, tkey.1, tkey.2, pk))),
            None => Ok(end_itr),
        }
    }

    fn db_end_i64(&mut self, code: Name, scope: Name, table: Name) -> Result<i32, HostError> {
        let tkey = (code.as_u64(), scope.as_u64(), table.as_u64());
        if !self.kv_tables.contains_key(&tkey) {
            return Ok(-1);
        }
        Ok(self.kv_cache.cache_table(tkey))
    }

    fn db_sec_store(
        &mut self,
        scope: Name,
        table: Name,
        payer: Name,
        id: u64,
        secondary: DbSecondaryKey,
    ) -> Result<i32, HostError> {
        match secondary {
            DbSecondaryKey::Idx64(sk) => {
                let tkey = (self.receiver.as_u64(), scope.as_u64(), table.as_u64());
                let rows = self.idx64_tables.entry(tkey).or_default();
                if rows.contains_key(&id) {
                    return Err(HostError::Database {
                        reason: "duplicate idx64 primary".to_owned(),
                    });
                }
                rows.insert(id, (payer, sk));
                self.idx64_cache.cache_table(tkey);
                Ok(self.idx64_cache.add((tkey.0, tkey.1, tkey.2, id)))
            }
            _ => Err(HostError::UnimplementedIntrinsic {
                name: "in_memory_sec_store",
            }),
        }
    }

    fn db_sec_update(
        &mut self,
        kind: DbSecondaryKind,
        iterator: i32,
        payer: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(), HostError> {
        match (kind, secondary) {
            (DbSecondaryKind::Idx64, DbSecondaryKey::Idx64(sk)) => {
                let (code, scope, table, pk) = self.idx64_cache.get(iterator)?;
                if code != self.receiver.as_u64() {
                    return Err(HostError::Database {
                        reason: "db access violation".to_owned(),
                    });
                }
                let entry = self
                    .idx64_tables
                    .get_mut(&(code, scope, table))
                    .and_then(|r| r.get_mut(&pk))
                    .ok_or_else(|| HostError::Database {
                        reason: "idx64 row missing".to_owned(),
                    })?;
                if payer != Name::EMPTY {
                    entry.0 = payer;
                }
                entry.1 = sk;
                Ok(())
            }
            _ => Err(HostError::UnimplementedIntrinsic {
                name: "in_memory_sec_update",
            }),
        }
    }

    fn db_sec_remove(&mut self, kind: DbSecondaryKind, iterator: i32) -> Result<(), HostError> {
        match kind {
            DbSecondaryKind::Idx64 => {
                let (code, scope, table, pk) = self.idx64_cache.get(iterator)?;
                if code != self.receiver.as_u64() {
                    return Err(HostError::Database {
                        reason: "db access violation".to_owned(),
                    });
                }
                let tkey = (code, scope, table);
                if let Some(rows) = self.idx64_tables.get_mut(&tkey) {
                    rows.remove(&pk);
                    if rows.is_empty() {
                        self.idx64_tables.remove(&tkey);
                    }
                }
                self.idx64_cache.remove(iterator)
            }
            _ => Err(HostError::UnimplementedIntrinsic {
                name: "in_memory_sec_remove",
            }),
        }
    }

    fn db_sec_find_primary(
        &mut self,
        kind: DbSecondaryKind,
        code: Name,
        scope: Name,
        table: Name,
        primary: u64,
    ) -> Result<(i32, Option<DbSecondaryKey>), HostError> {
        match kind {
            DbSecondaryKind::Idx64 => {
                let tkey = (code.as_u64(), scope.as_u64(), table.as_u64());
                let Some(rows) = self.idx64_tables.get(&tkey) else {
                    return Ok((-1, None));
                };
                let end_itr = self.idx64_cache.cache_table(tkey);
                match rows.get(&primary) {
                    Some(&(_, sk)) => Ok((
                        self.idx64_cache.add((tkey.0, tkey.1, tkey.2, primary)),
                        Some(DbSecondaryKey::Idx64(sk)),
                    )),
                    None => Ok((end_itr, None)),
                }
            }
            _ => Err(HostError::UnimplementedIntrinsic {
                name: "in_memory_sec_find_primary",
            }),
        }
    }

    fn db_sec_find_secondary(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(i32, Option<u64>), HostError> {
        match secondary {
            DbSecondaryKey::Idx64(target) => {
                let tkey = (code.as_u64(), scope.as_u64(), table.as_u64());
                let Some(rows) = self.idx64_tables.get(&tkey) else {
                    return Ok((-1, None));
                };
                let end_itr = self.idx64_cache.cache_table(tkey);
                let found = rows
                    .iter()
                    .filter(|&(_, &(_, sk))| sk == target)
                    .map(|(&pk, _)| pk)
                    .min();
                match found {
                    Some(pk) => Ok((self.idx64_cache.add((tkey.0, tkey.1, tkey.2, pk)), Some(pk))),
                    None => Ok((end_itr, None)),
                }
            }
            _ => Err(HostError::UnimplementedIntrinsic {
                name: "in_memory_sec_find_secondary",
            }),
        }
    }

    fn db_sec_lowerbound(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(i32, Option<(u64, DbSecondaryKey)>), HostError> {
        match secondary {
            DbSecondaryKey::Idx64(target) => {
                let tkey = (code.as_u64(), scope.as_u64(), table.as_u64());
                let Some(rows) = self.idx64_tables.get(&tkey) else {
                    return Ok((-1, None));
                };
                let end_itr = self.idx64_cache.cache_table(tkey);
                let found = rows
                    .iter()
                    .filter(|&(_, &(_, sk))| sk >= target)
                    .map(|(&pk, &(_, sk))| (sk, pk))
                    .min();
                match found {
                    Some((sk, pk)) => Ok((
                        self.idx64_cache.add((tkey.0, tkey.1, tkey.2, pk)),
                        Some((pk, DbSecondaryKey::Idx64(sk))),
                    )),
                    None => Ok((end_itr, None)),
                }
            }
            _ => Err(HostError::UnimplementedIntrinsic {
                name: "in_memory_sec_lowerbound",
            }),
        }
    }

    fn db_sec_upperbound(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(i32, Option<(u64, DbSecondaryKey)>), HostError> {
        match secondary {
            DbSecondaryKey::Idx64(target) => {
                let tkey = (code.as_u64(), scope.as_u64(), table.as_u64());
                let Some(rows) = self.idx64_tables.get(&tkey) else {
                    return Ok((-1, None));
                };
                let end_itr = self.idx64_cache.cache_table(tkey);
                let found = rows
                    .iter()
                    .filter(|&(_, &(_, sk))| sk > target)
                    .map(|(&pk, &(_, sk))| (sk, pk))
                    .min();
                match found {
                    Some((sk, pk)) => Ok((
                        self.idx64_cache.add((tkey.0, tkey.1, tkey.2, pk)),
                        Some((pk, DbSecondaryKey::Idx64(sk))),
                    )),
                    None => Ok((end_itr, None)),
                }
            }
            _ => Err(HostError::UnimplementedIntrinsic {
                name: "in_memory_sec_upperbound",
            }),
        }
    }

    fn db_sec_end(
        &mut self,
        kind: DbSecondaryKind,
        code: Name,
        scope: Name,
        table: Name,
    ) -> Result<i32, HostError> {
        match kind {
            DbSecondaryKind::Idx64 => {
                let tkey = (code.as_u64(), scope.as_u64(), table.as_u64());
                if !self.idx64_tables.contains_key(&tkey) {
                    return Ok(-1);
                }
                Ok(self.idx64_cache.cache_table(tkey))
            }
            _ => Err(HostError::UnimplementedIntrinsic {
                name: "in_memory_sec_end",
            }),
        }
    }

    fn db_sec_next(
        &mut self,
        kind: DbSecondaryKind,
        iterator: i32,
    ) -> Result<(i32, Option<u64>), HostError> {
        match kind {
            DbSecondaryKind::Idx64 => {
                if iterator < -1 {
                    return Ok((-1, None));
                }
                let (code, scope, table, pk) = self.idx64_cache.get(iterator)?;
                let tkey = (code, scope, table);
                let Some(rows) = self.idx64_tables.get(&tkey) else {
                    return Ok((self.idx64_cache.cache_table(tkey), None));
                };
                let Some(&(_, cur_sk)) = rows.get(&pk) else {
                    return Err(HostError::Database {
                        reason: "idx64 row missing".to_owned(),
                    });
                };
                let next = rows
                    .iter()
                    .map(|(&p, &(_, sk))| (sk, p))
                    .filter(|&(sk, p)| (sk, p) > (cur_sk, pk))
                    .min();
                match next {
                    Some((_, npk)) => {
                        Ok((self.idx64_cache.add((code, scope, table, npk)), Some(npk)))
                    }
                    None => Ok((self.idx64_cache.cache_table(tkey), None)),
                }
            }
            _ => Err(HostError::UnimplementedIntrinsic {
                name: "in_memory_sec_next",
            }),
        }
    }

    fn db_sec_previous(
        &mut self,
        kind: DbSecondaryKind,
        iterator: i32,
    ) -> Result<(i32, Option<u64>), HostError> {
        match kind {
            DbSecondaryKind::Idx64 => {
                if iterator < -1 {
                    let tkey = self
                        .idx64_cache
                        .end_to_table
                        .get(&iterator)
                        .copied()
                        .ok_or_else(|| HostError::Database {
                            reason: "invalid end iterator".to_owned(),
                        })?;
                    let last = self
                        .idx64_tables
                        .get(&tkey)
                        .and_then(|rows| rows.iter().map(|(&p, &(_, sk))| (sk, p)).max());
                    return match last {
                        Some((_, lpk)) => Ok((
                            self.idx64_cache.add((tkey.0, tkey.1, tkey.2, lpk)),
                            Some(lpk),
                        )),
                        None => Ok((-1, None)),
                    };
                }
                let (code, scope, table, pk) = self.idx64_cache.get(iterator)?;
                let tkey = (code, scope, table);
                let Some(rows) = self.idx64_tables.get(&tkey) else {
                    return Ok((-1, None));
                };
                let Some(&(_, cur_sk)) = rows.get(&pk) else {
                    return Err(HostError::Database {
                        reason: "idx64 row missing".to_owned(),
                    });
                };
                let prev = rows
                    .iter()
                    .map(|(&p, &(_, sk))| (sk, p))
                    .filter(|&(sk, p)| (sk, p) < (cur_sk, pk))
                    .max();
                match prev {
                    Some((_, ppk)) => {
                        Ok((self.idx64_cache.add((code, scope, table, ppk)), Some(ppk)))
                    }
                    None => Ok((-1, None)),
                }
            }
            _ => Err(HostError::UnimplementedIntrinsic {
                name: "in_memory_sec_previous",
            }),
        }
    }
}

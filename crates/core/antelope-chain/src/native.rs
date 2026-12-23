//! Native `eosio` system contract action handlers (`eosio_contract.cpp:67-460`) and the
//! immutable startup [`NativeActionRegistry`] with declared profile-module overrides.
//!
//! In Spring (`apply_context.cpp:86-109`), native handlers execute on `receiver == eosio`
//! and `act.account == eosio` **before** any deployed `eosio` system-contract WASM runs
//! (with `setcode` skipping WASM unless `FORWARD_SETCODE` is activated).
//!
//! # Registry Invariants
//! - Core fills a compile-time static table ([`CORE_NATIVE_ACTIONS`]) reproducing Spring's exact
//!   8 native handlers, `setcode` forwarding, read-only restrictions, and immutable per-native
//!   authorization wiring (`authority.rs`). Per-action lookup is a `const`-keyed integer `match`
//!   plus O(1) array indexing with zero string hashing and zero heap allocation.
//! - Profile modules may override core native handlers only by explicitly declaring each core
//!   native action name in [`ProfileNativeActionOverrides::declared_overrides`] and supplying a
//!   matching plain function pointer ([`NativeActionHandler`]). Undeclared handlers, non-core
//!   names, duplicate declarations/handlers, unfulfilled declarations, or any override on
//!   built-in `"spring"` all fail startup closed.
//! - Core authorization (`authority.rs`) always runs strictly before native dispatch and cannot
//!   be skipped, weakened, or reordered by any override.
//! - Overrides receive the exact same [`NativeActionContext`] as core handlers (no wider), read
//!   protocol rules strictly from the block's [`RuleFlags`], and bill RAM through the same core
//!   accounting path.
//! - Panics inside profile override handlers are caught via [`std::panic::catch_unwind`] and
//!   surfaced as [`ChainError::LocalFault`] so the node stops cleanly as a local fault instead
//!   of producing a failed transaction receipt or consensus block rejection.

use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, OnceLock};

use antelope_crypto::{
    FnDsa512PublicKey, FnDsa1024PublicKey, LmsPublicKey, MlDsa65PublicKey, sha256,
    validate_em_public_key,
};
use antelope_primitives::{
    Action, ChainSpec, Checksum256, CodecError, FcDecode, FcReader, Name, PermissionLevel,
    SPRING_PROFILE_ID, WirePublicKey,
};
use antelope_state::backend::FinalizedBackend;
use antelope_state::keys::{encode_permission_key, encode_permission_link_key};
use antelope_state::ram::{
    BILLABLE_SIZE_PERMISSION, BILLABLE_SIZE_PERMISSION_LINK, setabi_ram_delta, setcode_ram_delta,
};
use antelope_state::state::ChainState;
use antelope_state::store::StateError;
use antelope_state::tables::StorageSlot;
use antelope_state::types::{
    AccountMetadataRow, AccountRow, CodeRow, GeneratedTransactionRow, GlobalPropertyRow,
    PermissionLinkRow, ResourceLimitsRow, ResourceUsageRow, UsageAccumulator,
};
use thiserror::Error;

use crate::authority::{
    Authority, SystemAccounts, validate_authority_key_types_for_spec, well_known_name,
};
use crate::controller::ChainError;
use crate::features::{FeatureSet, ProtocolFeatureRegistry, RuleFlags};
use crate::filter_lists::TransactionFilterLists;
use crate::state_adapter::{
    ACCOUNT_FLAG_PRIVILEGED, ChainPermissionRow, chain_newaccount_ram_delta,
    chain_permission_billable_size, get_chain_permission, is_account_privileged,
    put_chain_permission,
};

/// Callback validating non-empty contract WASM bytecode during `eosio::setcode`.
pub type WasmValidatorFn<'a> = &'a dyn Fn(&[u8]) -> Result<(), ChainError>;

/// Compile-time canonical [`Name`] for `eosio::newaccount`.
pub const NATIVE_ACTION_NEWACCOUNT: Name = Name::from_raw(Name::encode_unchecked("newaccount"));
/// Compile-time canonical [`Name`] for `eosio::setcode`.
pub const NATIVE_ACTION_SETCODE: Name = Name::from_raw(Name::encode_unchecked("setcode"));
/// Compile-time canonical [`Name`] for `eosio::setabi`.
pub const NATIVE_ACTION_SETABI: Name = Name::from_raw(Name::encode_unchecked("setabi"));
/// Compile-time canonical [`Name`] for `eosio::updateauth`.
pub const NATIVE_ACTION_UPDATEAUTH: Name = Name::from_raw(Name::encode_unchecked("updateauth"));
/// Compile-time canonical [`Name`] for `eosio::deleteauth`.
pub const NATIVE_ACTION_DELETEAUTH: Name = Name::from_raw(Name::encode_unchecked("deleteauth"));
/// Compile-time canonical [`Name`] for `eosio::linkauth`.
pub const NATIVE_ACTION_LINKAUTH: Name = Name::from_raw(Name::encode_unchecked("linkauth"));
/// Compile-time canonical [`Name`] for `eosio::unlinkauth`.
pub const NATIVE_ACTION_UNLINKAUTH: Name = Name::from_raw(Name::encode_unchecked("unlinkauth"));
/// Compile-time canonical [`Name`] for `eosio::canceldelay`.
pub const NATIVE_ACTION_CANCELDELAY: Name = Name::from_raw(Name::encode_unchecked("canceldelay"));

/// Special core authorization check wired in `authority.rs` for unlinkable native actions.
///
/// Immutable core metadata: no profile module override may skip, weaken, reorder, or replace
/// core native action authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoreNativeAuthRule {
    /// Spring `authorization_manager.cpp:329-349` (`eosio::updateauth`).
    UpdateAuth,
    /// Spring `authorization_manager.cpp:351-368` (`eosio::deleteauth`).
    DeleteAuth,
    /// Spring `authorization_manager.cpp:370-405` (`eosio::linkauth`).
    LinkAuth,
    /// Spring `authorization_manager.cpp:407-430` (`eosio::unlinkauth`).
    UnlinkAuth,
    /// Spring `authorization_manager.cpp:432-472` (`eosio::canceldelay`).
    CancelDelay,
}

/// Canonical enumeration of Spring's 8 core native system-contract actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(usize)]
pub enum CoreNativeAction {
    /// `eosio::newaccount`.
    NewAccount = 0,
    /// `eosio::setcode`.
    SetCode = 1,
    /// `eosio::setabi`.
    SetAbi = 2,
    /// `eosio::updateauth`.
    UpdateAuth = 3,
    /// `eosio::deleteauth`.
    DeleteAuth = 4,
    /// `eosio::linkauth`.
    LinkAuth = 5,
    /// `eosio::unlinkauth`.
    UnlinkAuth = 6,
    /// `eosio::canceldelay`.
    CancelDelay = 7,
}

impl CoreNativeAction {
    /// Total number of core Spring native actions.
    pub const COUNT: usize = 8;

    /// All core native actions in canonical static table order.
    pub const ALL: [Self; Self::COUNT] = [
        Self::NewAccount,
        Self::SetCode,
        Self::SetAbi,
        Self::UpdateAuth,
        Self::DeleteAuth,
        Self::LinkAuth,
        Self::UnlinkAuth,
        Self::CancelDelay,
    ];

    /// Resolves a core native action directly from its 64-bit [`Name`] via a pure integer
    /// `match` (zero string hashing, zero parsing, zero heap allocation).
    #[inline]
    #[must_use]
    pub const fn from_name(name: Name) -> Option<Self> {
        const NEWACCOUNT: u64 = NATIVE_ACTION_NEWACCOUNT.as_u64();
        const SETCODE: u64 = NATIVE_ACTION_SETCODE.as_u64();
        const SETABI: u64 = NATIVE_ACTION_SETABI.as_u64();
        const UPDATEAUTH: u64 = NATIVE_ACTION_UPDATEAUTH.as_u64();
        const DELETEAUTH: u64 = NATIVE_ACTION_DELETEAUTH.as_u64();
        const LINKAUTH: u64 = NATIVE_ACTION_LINKAUTH.as_u64();
        const UNLINKAUTH: u64 = NATIVE_ACTION_UNLINKAUTH.as_u64();
        const CANCELDELAY: u64 = NATIVE_ACTION_CANCELDELAY.as_u64();
        match name.as_u64() {
            NEWACCOUNT => Some(Self::NewAccount),
            SETCODE => Some(Self::SetCode),
            SETABI => Some(Self::SetAbi),
            UPDATEAUTH => Some(Self::UpdateAuth),
            DELETEAUTH => Some(Self::DeleteAuth),
            LINKAUTH => Some(Self::LinkAuth),
            UNLINKAUTH => Some(Self::UnlinkAuth),
            CANCELDELAY => Some(Self::CancelDelay),
            _ => None,
        }
    }

    /// Resolves a core native action from its exact canonical lowercase ASCII action name
    /// (used strictly at startup when validating module override declarations).
    #[must_use]
    pub fn from_str_exact(name: &str) -> Option<Self> {
        match name {
            "newaccount" => Some(Self::NewAccount),
            "setcode" => Some(Self::SetCode),
            "setabi" => Some(Self::SetAbi),
            "updateauth" => Some(Self::UpdateAuth),
            "deleteauth" => Some(Self::DeleteAuth),
            "linkauth" => Some(Self::LinkAuth),
            "unlinkauth" => Some(Self::UnlinkAuth),
            "canceldelay" => Some(Self::CancelDelay),
            _ => None,
        }
    }

    /// Fixed table index in `0..Self::COUNT`.
    #[inline]
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Static core specification entry in [`CORE_NATIVE_ACTIONS`].
    #[inline]
    #[must_use]
    pub const fn spec(self) -> &'static CoreNativeActionSpec {
        &CORE_NATIVE_ACTIONS[self.index()]
    }

    /// Canonical lowercase action name string.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.spec().name_str
    }

    /// Compile-time canonical [`Name`].
    #[inline]
    #[must_use]
    pub const fn name(self) -> Name {
        self.spec().name
    }
}

/// One immutable entry in core's static Spring native action table ([`CORE_NATIVE_ACTIONS`]).
#[derive(Clone, Copy)]
pub struct CoreNativeActionSpec {
    /// Core native action identifier.
    pub action: CoreNativeAction,
    /// Exact canonical action name string.
    pub name_str: &'static str,
    /// Compile-time canonical [`Name`].
    pub name: Name,
    /// Core Spring native action handler function pointer.
    pub handler: NativeActionHandler,
    /// `true` iff this action cannot be linked to a minimum permission (`authority.rs`).
    pub unlinkable: bool,
    /// Special core authorization rule evaluated in `authority.rs` before execution (`None` uses
    /// standard `lookup_minimum_permission_for_system`).
    pub special_auth: Option<CoreNativeAuthRule>,
    /// `true` iff this native action is disallowed inside read-only transactions.
    pub disallowed_in_read_only: bool,
}

impl fmt::Debug for CoreNativeActionSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoreNativeActionSpec")
            .field("action", &self.action)
            .field("name_str", &self.name_str)
            .field("name", &self.name)
            .field("unlinkable", &self.unlinkable)
            .field("special_auth", &self.special_auth)
            .field("disallowed_in_read_only", &self.disallowed_in_read_only)
            .finish_non_exhaustive()
    }
}

/// Core's static Spring native action table, indexed directly by [`CoreNativeAction::index`].
///
/// Reproduces Spring's exact 8 native handlers, `setcode` forwarding (`RuleFlags`), read-only
/// disallow rules, and immutable `authority.rs` authorization rules.
pub const CORE_NATIVE_ACTIONS: [CoreNativeActionSpec; CoreNativeAction::COUNT] = [
    CoreNativeActionSpec {
        action: CoreNativeAction::NewAccount,
        name_str: "newaccount",
        name: NATIVE_ACTION_NEWACCOUNT,
        handler: apply_newaccount,
        unlinkable: false,
        special_auth: None,
        disallowed_in_read_only: true,
    },
    CoreNativeActionSpec {
        action: CoreNativeAction::SetCode,
        name_str: "setcode",
        name: NATIVE_ACTION_SETCODE,
        handler: apply_setcode,
        unlinkable: false,
        special_auth: None,
        disallowed_in_read_only: true,
    },
    CoreNativeActionSpec {
        action: CoreNativeAction::SetAbi,
        name_str: "setabi",
        name: NATIVE_ACTION_SETABI,
        handler: apply_setabi,
        unlinkable: false,
        special_auth: None,
        disallowed_in_read_only: true,
    },
    CoreNativeActionSpec {
        action: CoreNativeAction::UpdateAuth,
        name_str: "updateauth",
        name: NATIVE_ACTION_UPDATEAUTH,
        handler: apply_updateauth,
        unlinkable: true,
        special_auth: Some(CoreNativeAuthRule::UpdateAuth),
        disallowed_in_read_only: true,
    },
    CoreNativeActionSpec {
        action: CoreNativeAction::DeleteAuth,
        name_str: "deleteauth",
        name: NATIVE_ACTION_DELETEAUTH,
        handler: apply_deleteauth,
        unlinkable: true,
        special_auth: Some(CoreNativeAuthRule::DeleteAuth),
        disallowed_in_read_only: true,
    },
    CoreNativeActionSpec {
        action: CoreNativeAction::LinkAuth,
        name_str: "linkauth",
        name: NATIVE_ACTION_LINKAUTH,
        handler: apply_linkauth,
        unlinkable: true,
        special_auth: Some(CoreNativeAuthRule::LinkAuth),
        disallowed_in_read_only: true,
    },
    CoreNativeActionSpec {
        action: CoreNativeAction::UnlinkAuth,
        name_str: "unlinkauth",
        name: NATIVE_ACTION_UNLINKAUTH,
        handler: apply_unlinkauth,
        unlinkable: true,
        special_auth: Some(CoreNativeAuthRule::UnlinkAuth),
        disallowed_in_read_only: true,
    },
    CoreNativeActionSpec {
        action: CoreNativeAction::CancelDelay,
        name_str: "canceldelay",
        name: NATIVE_ACTION_CANCELDELAY,
        handler: apply_canceldelay,
        unlinkable: true,
        special_auth: Some(CoreNativeAuthRule::CancelDelay),
        disallowed_in_read_only: true,
    },
];

/// Key/value byte pair returned by read-only slot scans on [`NativeActionState`].
pub type SlotScanEntry = (Vec<u8>, Vec<u8>);

/// Type-erased chain state surface exposed to both core native action handlers and declared
/// profile overrides.
///
/// Scoped strictly to the exact state operations core native handlers perform — no wider.
pub trait NativeActionState {
    /// Looks up an `account_object` row by raw account name.
    fn get_account(&self, name: u64) -> Result<Option<AccountRow>, StateError>;
    /// Writes an `account_object` row.
    fn put_account(&mut self, row: &AccountRow) -> Result<(), StateError>;
    /// Looks up an `account_metadata_object` row by raw account name.
    fn get_account_metadata(&self, name: u64) -> Result<Option<AccountMetadataRow>, StateError>;
    /// Writes an `account_metadata_object` row.
    fn put_account_metadata(&mut self, row: &AccountMetadataRow) -> Result<(), StateError>;
    /// Looks up a `code_object` row by `(code_hash, vm_type, vm_version)`.
    fn get_code(
        &self,
        code_hash: &[u8; 32],
        vm_type: u8,
        vm_version: u8,
    ) -> Result<Option<CodeRow>, StateError>;
    /// Writes a `code_object` row.
    fn put_code(&mut self, row: &CodeRow) -> Result<(), StateError>;
    /// Deletes a `code_object` row.
    fn delete_code(
        &mut self,
        code_hash: &[u8; 32],
        vm_type: u8,
        vm_version: u8,
    ) -> Result<bool, StateError>;
    /// Reads a `permission_object` row (merging `last_used` from `permission_usage_object`).
    fn get_chain_permission(
        &self,
        owner: u64,
        name: u64,
    ) -> Result<Option<ChainPermissionRow>, ChainError>;
    /// Writes a `permission_object` row (and synchronizes `permission_usage_object`).
    fn put_chain_permission(&mut self, row: &ChainPermissionRow) -> Result<(), ChainError>;
    /// Deletes a `permission_object` row.
    fn delete_permission(&mut self, owner: u64, name: u64) -> Result<bool, StateError>;
    /// Reads a `permission_link_object` row.
    fn get_permission_link(
        &self,
        account: u64,
        code: u64,
        message_type: u64,
    ) -> Result<Option<PermissionLinkRow>, StateError>;
    /// Writes a `permission_link_object` row.
    fn put_permission_link(&mut self, row: &PermissionLinkRow) -> Result<(), StateError>;
    /// Deletes a `permission_link_object` row.
    fn delete_permission_link(
        &mut self,
        account: u64,
        code: u64,
        message_type: u64,
    ) -> Result<bool, StateError>;
    /// Reads the singleton `global_property_object` row.
    fn get_global_property(&self) -> Result<Option<GlobalPropertyRow>, StateError>;
    /// Writes a `resource_limits_object` row.
    fn put_resource_limits(&mut self, row: &ResourceLimitsRow) -> Result<(), StateError>;
    /// Writes a `resource_usage_object` row.
    fn put_resource_usage(&mut self, row: &ResourceUsageRow) -> Result<(), StateError>;
    /// Reads a `generated_transaction_object` row by `(sender, sender_id)`.
    fn get_generated_transaction_by_sender_id(
        &self,
        sender: u64,
        sender_id: u128,
    ) -> Result<Option<GeneratedTransactionRow>, StateError>;
    /// Deletes a `generated_transaction_object` row by `trx_id`.
    fn delete_generated_transaction(&mut self, trx_id: &[u8; 32]) -> Result<bool, StateError>;
    /// Read-only `lower_bound` scan in a core [`StorageSlot`].
    fn lower_bound_slot(
        &self,
        slot: StorageSlot,
        key: &[u8],
    ) -> Result<Option<SlotScanEntry>, StateError>;
    /// Read-only `upper_bound` scan in a core [`StorageSlot`].
    fn upper_bound_slot(
        &self,
        slot: StorageSlot,
        key: &[u8],
    ) -> Result<Option<SlotScanEntry>, StateError>;
    /// Returns `true` iff `account` has `ACCOUNT_FLAG_PRIVILEGED` set.
    fn is_account_privileged(&self, account: Name) -> Result<bool, ChainError>;
    /// Unit-test-only helper allowing in-crate intra-block / rollback tests to write a profile
    /// module table row inside a transaction undo session without widening production
    /// `NativeActionState`.
    #[cfg(test)]
    fn put_module_table_row_for_test(
        &mut self,
        table: &str,
        key: &[u8],
        value: Vec<u8>,
    ) -> Result<(), StateError>;
}

impl<B: FinalizedBackend> NativeActionState for ChainState<B> {
    fn get_account(&self, name: u64) -> Result<Option<AccountRow>, StateError> {
        ChainState::get_account(self, name)
    }

    fn put_account(&mut self, row: &AccountRow) -> Result<(), StateError> {
        ChainState::put_account(self, row)
    }

    fn get_account_metadata(&self, name: u64) -> Result<Option<AccountMetadataRow>, StateError> {
        ChainState::get_account_metadata(self, name)
    }

    fn put_account_metadata(&mut self, row: &AccountMetadataRow) -> Result<(), StateError> {
        ChainState::put_account_metadata(self, row)
    }

    fn get_code(
        &self,
        code_hash: &[u8; 32],
        vm_type: u8,
        vm_version: u8,
    ) -> Result<Option<CodeRow>, StateError> {
        ChainState::get_code(self, code_hash, vm_type, vm_version)
    }

    fn put_code(&mut self, row: &CodeRow) -> Result<(), StateError> {
        ChainState::put_code(self, row)
    }

    fn delete_code(
        &mut self,
        code_hash: &[u8; 32],
        vm_type: u8,
        vm_version: u8,
    ) -> Result<bool, StateError> {
        ChainState::delete_code(self, code_hash, vm_type, vm_version)
    }

    fn get_chain_permission(
        &self,
        owner: u64,
        name: u64,
    ) -> Result<Option<ChainPermissionRow>, ChainError> {
        get_chain_permission(self, owner, name)
    }

    fn put_chain_permission(&mut self, row: &ChainPermissionRow) -> Result<(), ChainError> {
        put_chain_permission(self, row)
    }

    fn delete_permission(&mut self, owner: u64, name: u64) -> Result<bool, StateError> {
        ChainState::delete_permission(self, owner, name)
    }

    fn get_permission_link(
        &self,
        account: u64,
        code: u64,
        message_type: u64,
    ) -> Result<Option<PermissionLinkRow>, StateError> {
        ChainState::get_permission_link(self, account, code, message_type)
    }

    fn put_permission_link(&mut self, row: &PermissionLinkRow) -> Result<(), StateError> {
        ChainState::put_permission_link(self, row)
    }

    fn delete_permission_link(
        &mut self,
        account: u64,
        code: u64,
        message_type: u64,
    ) -> Result<bool, StateError> {
        ChainState::delete_permission_link(self, account, code, message_type)
    }

    fn get_global_property(&self) -> Result<Option<GlobalPropertyRow>, StateError> {
        ChainState::get_global_property(self)
    }

    fn put_resource_limits(&mut self, row: &ResourceLimitsRow) -> Result<(), StateError> {
        ChainState::put_resource_limits(self, row)
    }

    fn put_resource_usage(&mut self, row: &ResourceUsageRow) -> Result<(), StateError> {
        ChainState::put_resource_usage(self, row)
    }

    fn get_generated_transaction_by_sender_id(
        &self,
        sender: u64,
        sender_id: u128,
    ) -> Result<Option<GeneratedTransactionRow>, StateError> {
        ChainState::get_generated_transaction_by_sender_id(self, sender, sender_id)
    }

    fn delete_generated_transaction(&mut self, trx_id: &[u8; 32]) -> Result<bool, StateError> {
        ChainState::delete_generated_transaction(self, trx_id)
    }

    fn lower_bound_slot(
        &self,
        slot: StorageSlot,
        key: &[u8],
    ) -> Result<Option<SlotScanEntry>, StateError> {
        ChainState::lower_bound_slot(self, slot, key)
    }

    fn upper_bound_slot(
        &self,
        slot: StorageSlot,
        key: &[u8],
    ) -> Result<Option<SlotScanEntry>, StateError> {
        ChainState::upper_bound_slot(self, slot, key)
    }

    fn is_account_privileged(&self, account: Name) -> Result<bool, ChainError> {
        is_account_privileged(self, account)
    }

    #[cfg(test)]
    fn put_module_table_row_for_test(
        &mut self,
        table: &str,
        key: &[u8],
        value: Vec<u8>,
    ) -> Result<(), StateError> {
        ChainState::put_module_table_row(self, table, key, value)
    }
}

/// Maximum number of RAM delta entries a profile native action override may return in a single
/// [`NativeActionOutput::ram_deltas`].
///
/// Core enforces this cap along with authorizing-account and checked-arithmetic invariants before
/// applying any RAM delta returned by an override.
pub const MAX_NATIVE_OVERRIDE_RAM_DELTAS: usize = 16;

/// Output returned by a [`NativeActionHandler`] (core Spring handler or declared profile override).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NativeActionOutput {
    /// `true` iff WASM execution must be skipped for this action (`setcode` pre-`FORWARD_SETCODE`).
    pub skip_wasm: bool,
    /// Ordered signed `(account, ram_delta)` entries billed through core's RAM accounting path.
    pub ram_deltas: Vec<(Name, i64)>,
}

/// Execution context passed identically to core Spring native handlers and declared profile
/// overrides — no wider.
///
/// Protocol rule predicates come strictly from the block's [`RuleFlags`] (never from
/// `FeatureSet::*_enabled()`).
pub struct NativeActionContext<'a> {
    state: &'a mut dyn NativeActionState,
    rule_flags: RuleFlags,
    feature_registry: &'a ProtocolFeatureRegistry,
    block_num: u32,
    pending_block_time_us: i64,
    pending_block_slot: u32,
    spec: Option<&'a ChainSpec>,
    sys: SystemAccounts,
    wasm_validator: Option<WasmValidatorFn<'a>>,
    filter_lists: Option<&'a TransactionFilterLists>,
    action: CoreNativeAction,
}

impl<'a> NativeActionContext<'a> {
    /// Shared view of the current transaction undo session's chain state.
    #[inline]
    #[must_use]
    pub fn state(&self) -> &dyn NativeActionState {
        self.state
    }

    /// Mutable view of the current transaction undo session's chain state.
    #[inline]
    pub fn state_mut(&mut self) -> &mut dyn NativeActionState {
        self.state
    }

    /// Per-block [`RuleFlags`] computed once from the fork parent and verified header activations.
    #[inline]
    #[must_use]
    pub const fn rule_flags(&self) -> RuleFlags {
        self.rule_flags
    }

    /// Returns `true` iff protocol feature `digest` (core or profile-registered) is activated in
    /// this block's [`RuleFlags`].
    #[inline]
    #[must_use]
    pub fn is_feature_digest_active(&self, digest: &Checksum256) -> bool {
        self.rule_flags
            .is_digest_active(digest, self.feature_registry)
    }

    /// Current block height being executed.
    #[inline]
    #[must_use]
    pub const fn block_num(&self) -> u32 {
        self.block_num
    }

    /// Current pending block timestamp in microseconds since Unix epoch.
    #[inline]
    #[must_use]
    pub const fn pending_block_time_us(&self) -> i64 {
        self.pending_block_time_us
    }

    /// Current pending block wire slot (`account_object::creation_date`).
    #[inline]
    #[must_use]
    pub const fn pending_block_slot(&self) -> u32 {
        self.pending_block_slot
    }

    /// Active [`ChainSpec`], when dispatched on a spec-bound controller/executor.
    #[inline]
    #[must_use]
    pub const fn chain_spec(&self) -> Option<&ChainSpec> {
        self.spec
    }

    /// Resolved system account names (`eosio` / `eosio.*` or configured system prefix).
    #[inline]
    #[must_use]
    pub const fn system_accounts(&self) -> SystemAccounts {
        self.sys
    }

    /// Core native action currently being dispatched.
    #[inline]
    #[must_use]
    pub const fn action(&self) -> CoreNativeAction {
        self.action
    }

    /// Runs core's `setcode` WASM validator callback on non-empty bytecode, if configured.
    pub fn validate_wasm(&self, code: &[u8]) -> Result<(), ChainError> {
        if let Some(validate) = self.wasm_validator {
            validate(code)?;
        }
        Ok(())
    }

    /// Enforces core's local-policy authority key blacklist (active only on speculative/producing
    /// paths, never during peer block validation or replay).
    pub fn check_authority_key_blacklist(&self, auth: &Authority) -> Result<(), ChainError> {
        check_authority_key_blacklist(self.filter_lists, auth, self.block_num)
    }

    /// Enforces that `act.authorization` includes `actor`, matching core's `require_auth`.
    pub fn require_actor_auth(&self, act: &Action, actor: Name) -> Result<(), ChainError> {
        require_actor_auth(act, actor, self.block_num)
    }

    /// Delegates directly to the core Spring handler for [`Self::action`] without re-entering
    /// any profile override.
    pub fn invoke_core_handler(&mut self, act: &Action) -> Result<NativeActionOutput, ChainError> {
        (self.action.spec().handler)(self, act)
    }
}

/// Stateless plain function pointer implementing a core native action or a declared profile
/// override.
///
/// Receives the exact same [`NativeActionContext`] as core native handlers (no captured state, no
/// wider context). Returning `Err(...)` fails the action identically to a core native handler;
/// panicking inside an override is caught via [`std::panic::catch_unwind`] and surfaced as
/// [`ChainError::LocalFault`].
pub type NativeActionHandler =
    fn(&mut NativeActionContext<'_>, &Action) -> Result<NativeActionOutput, ChainError>;

/// One native action override binding supplied by a profile module.
#[derive(Clone, Copy)]
pub struct NativeActionOverride {
    /// Exact canonical core native action name (e.g. `"setabi"`).
    pub action_name: &'static str,
    /// Stateless plain function pointer implementing the override.
    pub handler: NativeActionHandler,
}

impl NativeActionOverride {
    /// Declares an override handler binding for core native action `action_name`.
    #[must_use]
    pub const fn new(action_name: &'static str, handler: NativeActionHandler) -> Self {
        Self {
            action_name,
            handler,
        }
    }
}

impl fmt::Debug for NativeActionOverride {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeActionOverride")
            .field("action_name", &self.action_name)
            .finish_non_exhaustive()
    }
}

impl PartialEq for NativeActionOverride {
    fn eq(&self, other: &Self) -> bool {
        self.action_name == other.action_name && std::ptr::fn_addr_eq(self.handler, other.handler)
    }
}

impl Eq for NativeActionOverride {}

/// Static native action override declarations and handler bindings returned by a profile module.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProfileNativeActionOverrides {
    /// Static descriptor of core native action names declared as overridden by this module.
    ///
    /// Every registered override handler MUST appear here by exact name, every name here MUST
    /// identify a core native action, and duplicates fail startup closed.
    pub declared_overrides: &'static [&'static str],
    /// Override handler bindings for the declared native actions.
    pub overrides: &'static [NativeActionOverride],
}

impl ProfileNativeActionOverrides {
    /// No native action overrides (core Spring handlers run unmodified).
    pub const NONE: Self = Self {
        declared_overrides: &[],
        overrides: &[],
    };

    /// Returns `true` iff no declarations and no override handlers are present.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.declared_overrides.is_empty() && self.overrides.is_empty()
    }
}

/// Active declared override record exposed for startup logging and inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeclaredNativeActionOverride {
    /// Profile identifier owning this override.
    pub profile_id: &'static str,
    /// Core native action being overridden.
    pub action: CoreNativeAction,
    /// Exact canonical action name string.
    pub action_name: &'static str,
    /// Module version string from the declaring profile module's descriptor.
    pub module_version: &'static str,
}

/// Startup refusal raised while validating a profile module's native action override declarations
/// and handler bindings.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NativeActionRegistryError {
    /// Built-in `"spring"` profile attempted to declare or register a native action override.
    #[error("built-in 'spring' profile may not override native action '{action_name}'")]
    SpringOverridesForbidden {
        /// Offending action name.
        action_name: &'static str,
    },
    /// Module declared or registered an override for a name that is not a core native action.
    #[error(
        "profile '{profile_id}' declared native action override '{action_name}', which is not a core native action"
    )]
    NotCoreNativeAction {
        /// Declaring profile ID.
        profile_id: &'static str,
        /// Invalid action name.
        action_name: &'static str,
    },
    /// Module registered a handler for a core native action that was not declared in its static
    /// descriptor.
    #[error(
        "profile '{profile_id}' registered override handler for core native action '{action_name}' without declaring it"
    )]
    UndeclaredOverride {
        /// Declaring profile ID.
        profile_id: &'static str,
        /// Undeclared core native action name.
        action_name: &'static str,
    },
    /// Module declared the same native action override more than once.
    #[error("profile '{profile_id}' declared duplicate native action override '{action_name}'")]
    DuplicateOverrideDeclaration {
        /// Declaring profile ID.
        profile_id: &'static str,
        /// Duplicate action name.
        action_name: &'static str,
    },
    /// Module registered two override handlers for the same native action.
    #[error(
        "profile '{profile_id}' registered duplicate override handler for native action '{action_name}'"
    )]
    DuplicateOverrideHandler {
        /// Declaring profile ID.
        profile_id: &'static str,
        /// Duplicate action name.
        action_name: &'static str,
    },
    /// Module declared a native action override in its static descriptor but supplied no handler.
    #[error(
        "profile '{profile_id}' declared native action override '{action_name}' without supplying a handler"
    )]
    MissingOverrideHandler {
        /// Declaring profile ID.
        profile_id: &'static str,
        /// Declared action name missing a handler.
        action_name: &'static str,
    },
}

/// Startup builder constructing an immutable, fail-closed [`NativeActionRegistry`].
pub struct NativeActionRegistryBuilder {
    profile_id: &'static str,
    module_version: &'static str,
    declared: [bool; CoreNativeAction::COUNT],
    overrides: [Option<NativeActionHandler>; CoreNativeAction::COUNT],
    declared_order: Vec<CoreNativeAction>,
}

impl fmt::Debug for NativeActionRegistryBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeActionRegistryBuilder")
            .field("profile_id", &self.profile_id)
            .field("module_version", &self.module_version)
            .field("declared_order", &self.declared_order)
            .finish_non_exhaustive()
    }
}

impl NativeActionRegistryBuilder {
    /// Creates a builder for `(profile_id, module_version)` validated against the static
    /// `declared_overrides` action name list.
    ///
    /// Fails closed on:
    /// - any override declaration on built-in `"spring"`,
    /// - any declared name that is not a core native action,
    /// - any duplicate declaration of one native action name.
    pub fn new(
        profile_id: &'static str,
        module_version: &'static str,
        declared_overrides: &[&'static str],
    ) -> Result<Self, NativeActionRegistryError> {
        let mut declared = [false; CoreNativeAction::COUNT];
        let mut declared_order = Vec::with_capacity(declared_overrides.len());
        for &action_name in declared_overrides {
            if profile_id == SPRING_PROFILE_ID {
                return Err(NativeActionRegistryError::SpringOverridesForbidden { action_name });
            }
            let Some(action) = CoreNativeAction::from_str_exact(action_name) else {
                return Err(NativeActionRegistryError::NotCoreNativeAction {
                    profile_id,
                    action_name,
                });
            };
            if declared[action.index()] {
                return Err(NativeActionRegistryError::DuplicateOverrideDeclaration {
                    profile_id,
                    action_name,
                });
            }
            declared[action.index()] = true;
            declared_order.push(action);
        }
        Ok(Self {
            profile_id,
            module_version,
            declared,
            overrides: [None; CoreNativeAction::COUNT],
            declared_order,
        })
    }

    /// Registers a stateless override handler for `action_name`.
    ///
    /// Fails closed on:
    /// - any override on built-in `"spring"`,
    /// - an action name that is not a core native action,
    /// - an action name that was not declared in `declared_overrides`,
    /// - a second override handler for the same action name.
    pub fn register_override(
        &mut self,
        action_name: &'static str,
        handler: NativeActionHandler,
    ) -> Result<&mut Self, NativeActionRegistryError> {
        if self.profile_id == SPRING_PROFILE_ID {
            return Err(NativeActionRegistryError::SpringOverridesForbidden { action_name });
        }
        let Some(action) = CoreNativeAction::from_str_exact(action_name) else {
            return Err(NativeActionRegistryError::NotCoreNativeAction {
                profile_id: self.profile_id,
                action_name,
            });
        };
        if !self.declared[action.index()] {
            return Err(NativeActionRegistryError::UndeclaredOverride {
                profile_id: self.profile_id,
                action_name,
            });
        }
        if self.overrides[action.index()].is_some() {
            return Err(NativeActionRegistryError::DuplicateOverrideHandler {
                profile_id: self.profile_id,
                action_name,
            });
        }
        self.overrides[action.index()] = Some(handler);
        Ok(self)
    }

    /// Finalizes the immutable [`NativeActionRegistry`], failing closed if any declared override
    /// was never supplied a handler.
    pub fn build(self) -> Result<NativeActionRegistry, NativeActionRegistryError> {
        let mut declared_overrides = Vec::with_capacity(self.declared_order.len());
        for action in self.declared_order {
            if self.overrides[action.index()].is_none() {
                return Err(NativeActionRegistryError::MissingOverrideHandler {
                    profile_id: self.profile_id,
                    action_name: action.as_str(),
                });
            }
            declared_overrides.push(DeclaredNativeActionOverride {
                profile_id: self.profile_id,
                action,
                action_name: action.as_str(),
                module_version: self.module_version,
            });
        }
        let has_any_override = !declared_overrides.is_empty();
        Ok(NativeActionRegistry {
            profile_id: self.profile_id,
            module_version: self.module_version,
            overrides: self.overrides,
            declared_overrides,
            has_any_override,
        })
    }
}

/// Immutable startup registry dispatching core Spring native actions and declared profile
/// overrides with zero per-action string hashing and zero heap allocation.
pub struct NativeActionRegistry {
    profile_id: &'static str,
    module_version: &'static str,
    overrides: [Option<NativeActionHandler>; CoreNativeAction::COUNT],
    declared_overrides: Vec<DeclaredNativeActionOverride>,
    has_any_override: bool,
}

impl fmt::Debug for NativeActionRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeActionRegistry")
            .field("profile_id", &self.profile_id)
            .field("module_version", &self.module_version)
            .field("declared_overrides", &self.declared_overrides)
            .finish()
    }
}

impl NativeActionRegistry {
    /// Core's built-in Spring registry with zero overrides.
    #[must_use]
    pub const fn spring() -> Self {
        Self {
            profile_id: SPRING_PROFILE_ID,
            module_version: antelope_primitives::SPRING_MODULE_VERSION,
            overrides: [None; CoreNativeAction::COUNT],
            declared_overrides: Vec::new(),
            has_any_override: false,
        }
    }

    /// Shared immutable singleton for core's built-in Spring registry.
    #[must_use]
    pub fn spring_shared() -> Arc<Self> {
        static SPRING: OnceLock<Arc<NativeActionRegistry>> = OnceLock::new();
        Arc::clone(SPRING.get_or_init(|| Arc::new(Self::spring())))
    }

    /// Static reference to core's built-in Spring registry.
    #[must_use]
    pub fn spring_ref() -> &'static Self {
        static SPRING: OnceLock<NativeActionRegistry> = OnceLock::new();
        SPRING.get_or_init(Self::spring)
    }

    /// Validates and constructs an immutable [`NativeActionRegistry`] from a profile module's
    /// static [`ProfileNativeActionOverrides`] declaration.
    pub fn from_profile_overrides(
        profile_id: &'static str,
        module_version: &'static str,
        profile_overrides: ProfileNativeActionOverrides,
    ) -> Result<Self, NativeActionRegistryError> {
        let mut builder = NativeActionRegistryBuilder::new(
            profile_id,
            module_version,
            profile_overrides.declared_overrides,
        )?;
        for ov in profile_overrides.overrides {
            builder.register_override(ov.action_name, ov.handler)?;
        }
        builder.build()
    }

    /// Profile identifier that owns this registry.
    #[inline]
    #[must_use]
    pub const fn profile_id(&self) -> &'static str {
        self.profile_id
    }

    /// Module version string stamped on active override logs and diagnostics.
    #[inline]
    #[must_use]
    pub const fn module_version(&self) -> &'static str {
        self.module_version
    }

    /// Returns `true` iff this registry belongs to core's built-in `"spring"` profile.
    #[inline]
    #[must_use]
    pub fn is_spring(&self) -> bool {
        self.profile_id == SPRING_PROFILE_ID
    }

    /// Returns `true` iff at least one core native action override is active.
    #[inline]
    #[must_use]
    pub const fn has_overrides(&self) -> bool {
        self.has_any_override
    }

    /// Lists all active declared overrides in deterministic registration order.
    #[inline]
    #[must_use]
    pub fn declared_overrides(&self) -> &[DeclaredNativeActionOverride] {
        &self.declared_overrides
    }

    /// O(1) array lookup returning the override handler for `action`, if declared for this profile.
    #[inline]
    #[must_use]
    pub const fn override_for(&self, action: CoreNativeAction) -> Option<NativeActionHandler> {
        self.overrides[action.index()]
    }

    /// Verifies strictly that this registry's owning profile matches `spec_profile`.
    pub fn verify_matches_spec_profile(&self, spec_profile: &str) -> Result<(), ChainError> {
        if self.profile_id != spec_profile {
            return Err(ChainError::Spec(format!(
                "native action registry for profile '{}' cannot be used with chain spec profile '{spec_profile}'",
                self.profile_id
            )));
        }
        Ok(())
    }

    /// Verifies strictly that this registry's owning profile matches `spec_profile`.
    ///
    /// Fail-closed for every profile (including override-free registries): a controller running a
    /// non-Spring profile MUST install a registry matching its own `profile_id` rather than
    /// silently falling back to Spring's default registry.
    ///
    /// Returns [`ChainError::LocalFault`] so a node-local wiring mismatch stops the node cleanly
    /// instead of rejecting peer blocks as consensus-invalid.
    #[inline]
    pub fn verify_dispatch_allowed_for_spec(&self, spec_profile: &str) -> Result<(), ChainError> {
        self.verify_dispatch_allowed_for_spec_at(spec_profile, 0)
    }

    /// Same as [`Self::verify_dispatch_allowed_for_spec`], stamping `block_num` on the resulting
    /// [`ChainError::LocalFault`].
    #[inline]
    pub fn verify_dispatch_allowed_for_spec_at(
        &self,
        spec_profile: &str,
        block_num: u32,
    ) -> Result<(), ChainError> {
        if self.profile_id != spec_profile {
            return Err(ChainError::LocalFault {
                block_num,
                component: format!("native_action_registry({})", self.profile_id),
                reason: format!(
                    "native action registry for profile '{}' cannot be used with chain spec profile '{spec_profile}'",
                    self.profile_id
                ),
            });
        }
        Ok(())
    }
}

fn format_panic_payload(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

/// Context passed into [`dispatch_native_action`].
pub struct NativeActionCtx<'a, B: FinalizedBackend> {
    /// Mutable chain state inside the current transaction undo session.
    pub state: &'a mut ChainState<B>,
    /// Active protocol features at the current block.
    pub features: &'a FeatureSet,
    /// Per-block [`RuleFlags`] computed once from the fork parent's state plus verified block activations.
    pub rule_flags: RuleFlags,
    /// Current block number (for diagnostics and `code_object::first_block_used`).
    pub block_num: u32,
    /// Current pending block timestamp in microseconds since Unix epoch.
    pub pending_block_time_us: i64,
    /// Current pending block wire slot (`account_object::creation_date`).
    pub pending_block_slot: u32,
    /// Optional WASM validator invoked by `eosio::setcode` on non-empty code.
    pub wasm_validator: Option<WasmValidatorFn<'a>>,
}

/// Result of attempting native handler dispatch for an action.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NativeDispatchOutcome {
    /// `true` iff a native handler matched `(receiver, act.account, act.name)`.
    pub handled: bool,
    /// `true` iff WASM execution must be skipped for this action (`setcode` pre-`FORWARD_SETCODE`).
    pub skip_wasm: bool,
    /// Ordered signed `(account, ram_delta)` entries to bill through the action/tx RAM tracker.
    pub ram_deltas: Vec<(Name, i64)>,
}

fn require_actor_auth(act: &Action, actor: Name, block_num: u32) -> Result<(), ChainError> {
    if act.authorization.iter().any(|a| a.actor == actor) {
        Ok(())
    } else {
        Err(ChainError::ValidationFailed {
            block_num,
            reason: format!("missing authority of {actor}"),
        })
    }
}

fn decode_err(block_num: u32, action_name: &str, err: CodecError) -> ChainError {
    ChainError::ValidationFailed {
        block_num,
        reason: format!("failed decoding native eosio::{action_name} payload: {err}"),
    }
}

/// Validates Spring `eosio::chain::validate(const authority&)` invariants
/// (`authority.hpp:309-353`):
/// - `keys.len() + accounts.len() + waits.len() <= 65_536` (`1 << 16`),
/// - `threshold > 0`,
/// - strictly ascending `keys`, `accounts`, and `waits` (zero weights ARE permitted),
/// - `waits.first().wait_sec > 0` when `waits` is non-empty,
/// - cumulative `total_weight >= threshold`.
pub fn validate_authority(auth: &Authority, block_num: u32) -> Result<(), ChainError> {
    let total_entries = auth
        .keys
        .len()
        .saturating_add(auth.accounts.len())
        .saturating_add(auth.waits.len());
    if total_entries > (1usize << 16) {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: format!("authority entry count {total_entries} exceeds 65536"),
        });
    }
    if auth.threshold == 0 {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: "authority threshold must be > 0".into(),
        });
    }
    let mut total_weight = 0u64;
    for (idx, kw) in auth.keys.iter().enumerate() {
        if idx > 0 && auth.keys[idx - 1].key >= kw.key {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: "authority keys must be strictly ascending".into(),
            });
        }
        total_weight = total_weight.saturating_add(u64::from(kw.weight));
    }
    for (idx, aw) in auth.accounts.iter().enumerate() {
        if idx > 0 && auth.accounts[idx - 1].permission >= aw.permission {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: "authority accounts must be strictly ascending".into(),
            });
        }
        total_weight = total_weight.saturating_add(u64::from(aw.weight));
    }
    if auth.waits.first().is_some_and(|w| w.wait_sec == 0) {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: "authority wait_sec must be > 0".into(),
        });
    }
    for (idx, ww) in auth.waits.iter().enumerate() {
        if idx > 0 && auth.waits[idx - 1].wait_sec >= ww.wait_sec {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: "authority waits must be strictly ascending".into(),
            });
        }
        total_weight = total_weight.saturating_add(u64::from(ww.weight));
    }
    if total_weight < u64::from(auth.threshold) {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "authority total weight {total_weight} < threshold {}",
                auth.threshold
            ),
        });
    }
    Ok(())
}

fn validate_authority_precondition(
    state: &dyn NativeActionState,
    auth: &Authority,
    code_permission: Name,
    block_num: u32,
) -> Result<(), ChainError> {
    let owner = well_known_name("owner");
    let active = well_known_name("active");
    for a in &auth.accounts {
        if state.get_account(a.permission.actor.as_u64())?.is_none() {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: format!(
                    "authority references non-existent account {}",
                    a.permission.actor
                ),
            });
        }
        if a.permission.permission == owner
            || a.permission.permission == active
            || a.permission.permission == code_permission
        {
            continue;
        }
        if state
            .get_chain_permission(
                a.permission.actor.as_u64(),
                a.permission.permission.as_u64(),
            )?
            .is_none()
        {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: format!(
                    "authority references non-existent permission {}@{}",
                    a.permission.actor, a.permission.permission
                ),
            });
        }
    }
    Ok(())
}

/// Returns `true` iff `(receiver, act.account, act.name)` has a native system contract handler
/// (matching Spring `apply_context::exec_one` `find_apply_handler`).
#[inline]
#[must_use]
pub(crate) fn has_native_action_handler(sys: SystemAccounts, receiver: Name, act: &Action) -> bool {
    receiver == sys.system_account
        && act.account == sys.system_account
        && CoreNativeAction::from_name(act.name).is_some()
}

/// Dispatches native `eosio` system contract actions (`eosio_contract.cpp`) using core's built-in
/// Spring native action table.
pub fn dispatch_native_action<B: FinalizedBackend>(
    ctx: &mut NativeActionCtx<'_, B>,
    receiver: Name,
    act: &Action,
) -> Result<NativeDispatchOutcome, ChainError> {
    dispatch_native_action_inner(
        ctx,
        None,
        SystemAccounts::eosio_default(),
        receiver,
        act,
        None,
        NativeActionRegistry::spring_ref(),
    )
}

/// Dispatches native `eosio` system contract actions while strictly enforcing
/// `spec.extensions.key_types` on `newaccount` / `updateauth` authorities using core's built-in
/// Spring native action table.
pub fn dispatch_native_action_for_spec<B: FinalizedBackend>(
    ctx: &mut NativeActionCtx<'_, B>,
    spec: &ChainSpec,
    receiver: Name,
    act: &Action,
) -> Result<NativeDispatchOutcome, ChainError> {
    dispatch_native_action_with_registry(
        ctx,
        Some(spec),
        receiver,
        act,
        NativeActionRegistry::spring_ref(),
    )
}

/// Dispatches native system contract actions through an explicit startup [`NativeActionRegistry`].
///
/// Refuses fail-closed if `registry` carries overrides for a profile other than `spec`'s active
/// profile. Panics inside a declared profile override are caught and returned as
/// [`ChainError::LocalFault`].
pub fn dispatch_native_action_with_registry<B: FinalizedBackend>(
    ctx: &mut NativeActionCtx<'_, B>,
    spec: Option<&ChainSpec>,
    receiver: Name,
    act: &Action,
    registry: &NativeActionRegistry,
) -> Result<NativeDispatchOutcome, ChainError> {
    let sys = match spec {
        Some(s) => SystemAccounts::from_identity(&s.identity).map_err(|e| {
            ChainError::ValidationFailed {
                block_num: ctx.block_num,
                reason: format!("invalid chain spec identity: {e}"),
            }
        })?,
        None => SystemAccounts::eosio_default(),
    };
    dispatch_native_action_inner(ctx, spec, sys, receiver, act, None, registry)
}

/// Hot-path variant of [`dispatch_native_action_with_registry`] reusing a pre-resolved
/// [`SystemAccounts`] without per-action string formatting or name parsing.
///
/// `filter_lists` MUST be `Some(...)` ONLY for speculative signed transactions and local block
/// production (NEVER during peer block validation, fork switches, or replay).
pub(crate) fn dispatch_native_action_for_spec_and_system<B: FinalizedBackend>(
    ctx: &mut NativeActionCtx<'_, B>,
    spec: &ChainSpec,
    sys: SystemAccounts,
    receiver: Name,
    act: &Action,
    filter_lists: Option<&TransactionFilterLists>,
    registry: &NativeActionRegistry,
) -> Result<NativeDispatchOutcome, ChainError> {
    dispatch_native_action_inner(ctx, Some(spec), sys, receiver, act, filter_lists, registry)
}

/// Enforces Spring `eosio_contract.cpp:56-60` `check_key_list` on public keys written into
/// authorities by `eosio::newaccount` / `eosio::updateauth` (local policy only).
fn check_authority_key_blacklist(
    filter_lists: Option<&TransactionFilterLists>,
    auth: &Authority,
    block_num: u32,
) -> Result<(), ChainError> {
    let Some(filters) = filter_lists else {
        return Ok(());
    };
    if filters.key_blacklist.is_empty() {
        return Ok(());
    }
    for kw in &auth.keys {
        filters.check_key_list(&kw.key, block_num)?;
    }
    Ok(())
}

fn validate_authority_keys_policy(
    auth: &Authority,
    spec: Option<&ChainSpec>,
    rule_flags: RuleFlags,
    block_num: u32,
) -> Result<(), ChainError> {
    if let Some(chain_spec) = spec {
        return validate_authority_key_types_for_spec(auth, chain_spec, block_num);
    }
    let allow_em_ed = rule_flags.em_ed_keys_enabled();
    let allow_pq = rule_flags.is_pq_signatures_enabled();
    for kw in &auth.keys {
        match &kw.key {
            WirePublicKey::Em(bytes) => {
                if !allow_em_ed {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: "EM key type is not enabled".into(),
                    });
                }
                validate_em_public_key(bytes).map_err(|e| ChainError::ValidationFailed {
                    block_num,
                    reason: format!("invalid EM public key: {e}"),
                })?;
            }
            WirePublicKey::Ed(_) if !allow_em_ed => {
                return Err(ChainError::ValidationFailed {
                    block_num,
                    reason: "ED key type is not enabled".into(),
                });
            }
            WirePublicKey::MlDsa(_) if !allow_pq => {
                return Err(ChainError::ValidationFailed {
                    block_num,
                    reason: "MLDSA key type is not enabled".into(),
                });
            }
            WirePublicKey::MlDsa65(bytes) => {
                if !allow_pq {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: "MLDSA65 key type is not enabled".into(),
                    });
                }
                MlDsa65PublicKey::from_slice(bytes.as_slice()).map_err(|e| {
                    ChainError::ValidationFailed {
                        block_num,
                        reason: format!("invalid ML-DSA-65 public key: {e}"),
                    }
                })?;
            }
            WirePublicKey::FnDsa512(bytes) => {
                if !allow_pq {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: "FNDSA512 key type is not enabled".into(),
                    });
                }
                FnDsa512PublicKey::from_slice(bytes.as_slice()).map_err(|e| {
                    ChainError::ValidationFailed {
                        block_num,
                        reason: format!("invalid FN-DSA-512 public key: {e}"),
                    }
                })?;
            }
            WirePublicKey::FnDsa1024(bytes) => {
                if !allow_pq {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: "FNDSA1024 key type is not enabled".into(),
                    });
                }
                FnDsa1024PublicKey::from_slice(bytes.as_slice()).map_err(|e| {
                    ChainError::ValidationFailed {
                        block_num,
                        reason: format!("invalid FN-DSA-1024 public key: {e}"),
                    }
                })?;
            }
            WirePublicKey::Lms(bytes) => {
                if !allow_pq {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: "LMS key type is not enabled".into(),
                    });
                }
                LmsPublicKey::from_slice(bytes.as_slice()).map_err(|e| {
                    ChainError::ValidationFailed {
                        block_num,
                        reason: format!("invalid LMS public key: {e}"),
                    }
                })?;
            }
            // `TR` exists only on chains whose spec names it.
            WirePublicKey::Tr(_) => {
                return Err(ChainError::ValidationFailed {
                    block_num,
                    reason: "TR key type is not enabled".into(),
                });
            }
            // Match Alcor `authorization_manager.cpp:147-156`: curve-point validation
            // during authority storage applies only to `EM`, not `ED`.
            _ => {}
        }
    }
    Ok(())
}

/// Decodes the leading actor `Name` from a core native action payload and enforces core's actor
/// authorization check strictly BEFORE any profile override handler runs.
///
/// All 8 core native action payloads begin with the target actor's `Name` (`creator` for
/// `newaccount`, `canceling_auth.actor` for `canceldelay`, and `account` for `setcode`, `setabi`,
/// `updateauth`, `deleteauth`, `linkauth`, and `unlinkauth`). Running this check in core ensures
/// no profile override can skip or weaken actor authorization by omitting `require_actor_auth`.
fn enforce_core_native_actor_auth(
    native_action: CoreNativeAction,
    act: &Action,
    block_num: u32,
) -> Result<(), ChainError> {
    let mut r = FcReader::new(&act.data);
    let actor = match native_action {
        CoreNativeAction::CancelDelay => {
            PermissionLevel::fc_decode(&mut r)
                .map_err(|e| decode_err(block_num, native_action.as_str(), e))?
                .actor
        }
        CoreNativeAction::NewAccount
        | CoreNativeAction::SetCode
        | CoreNativeAction::SetAbi
        | CoreNativeAction::UpdateAuth
        | CoreNativeAction::DeleteAuth
        | CoreNativeAction::LinkAuth
        | CoreNativeAction::UnlinkAuth => {
            Name::fc_decode(&mut r).map_err(|e| decode_err(block_num, native_action.as_str(), e))?
        }
    };
    require_actor_auth(act, actor, block_num)
}

/// Validates RAM deltas returned by a profile native action override before core applies them.
///
/// Enforces:
/// 1. Entry count `<= MAX_NATIVE_OVERRIDE_RAM_DELTAS`.
/// 2. Every positive RAM delta (`delta > 0`) names an account present in `act.authorization`.
/// 3. Per-account cumulative delta uses checked `i64` arithmetic (no wrap/overflow).
fn validate_override_ram_deltas(
    act: &Action,
    ram_deltas: &[(Name, i64)],
    block_num: u32,
) -> Result<(), ChainError> {
    if ram_deltas.len() > MAX_NATIVE_OVERRIDE_RAM_DELTAS {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "native action override returned {} RAM deltas, exceeding maximum {}",
                ram_deltas.len(),
                MAX_NATIVE_OVERRIDE_RAM_DELTAS
            ),
        });
    }
    let mut totals: [(Name, i64); MAX_NATIVE_OVERRIDE_RAM_DELTAS] =
        [(Name::EMPTY, 0); MAX_NATIVE_OVERRIDE_RAM_DELTAS];
    let mut totals_len = 0usize;
    for &(account, delta) in ram_deltas {
        if delta > 0 && !act.authorization.iter().any(|p| p.actor == account) {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: format!(
                    "native action override attempted to charge positive RAM delta ({delta}) to non-authorizing account {account}"
                ),
            });
        }
        if let Some((_, sum)) = totals[..totals_len]
            .iter_mut()
            .find(|(acct, _)| *acct == account)
        {
            *sum = sum
                .checked_add(delta)
                .ok_or_else(|| ChainError::ValidationFailed {
                    block_num,
                    reason: format!(
                        "native action override RAM delta overflow for account {account}"
                    ),
                })?;
        } else {
            totals[totals_len] = (account, delta);
            totals_len += 1;
        }
    }
    Ok(())
}

fn dispatch_native_action_inner<B: FinalizedBackend>(
    ctx: &mut NativeActionCtx<'_, B>,
    spec: Option<&ChainSpec>,
    sys: SystemAccounts,
    receiver: Name,
    act: &Action,
    filter_lists: Option<&TransactionFilterLists>,
    registry: &NativeActionRegistry,
) -> Result<NativeDispatchOutcome, ChainError> {
    debug_assert_eq!(
        ctx.rule_flags.verify_matches_feature_set(ctx.features),
        Ok(()),
        "NativeActionCtx RuleFlags diverged from FeatureSet at block #{}",
        ctx.block_num
    );
    if receiver != sys.system_account || act.account != sys.system_account {
        return Ok(NativeDispatchOutcome::default());
    }

    let Some(native_action) = CoreNativeAction::from_name(act.name) else {
        return Ok(NativeDispatchOutcome::default());
    };

    if let Some(chain_spec) = spec {
        registry.verify_dispatch_allowed_for_spec_at(
            chain_spec.extensions.profile.as_str(),
            ctx.block_num,
        )?;
    }

    let block_num = ctx.block_num;
    let mut handler_ctx = NativeActionContext {
        state: ctx.state,
        rule_flags: ctx.rule_flags,
        feature_registry: ctx.features.registry(),
        block_num,
        pending_block_time_us: ctx.pending_block_time_us,
        pending_block_slot: ctx.pending_block_slot,
        spec,
        sys,
        wasm_validator: ctx.wasm_validator,
        filter_lists,
        action: native_action,
    };

    let output = if let Some(override_handler) = registry.override_for(native_action) {
        enforce_core_native_actor_auth(native_action, act, block_num)?;
        let out = match catch_unwind(AssertUnwindSafe(|| override_handler(&mut handler_ctx, act))) {
            Ok(res) => res?,
            Err(panic_payload) => {
                let panic_msg = format_panic_payload(panic_payload.as_ref());
                return Err(ChainError::LocalFault {
                    block_num,
                    component: format!(
                        "native_action_override({}::{} v{})",
                        registry.profile_id(),
                        native_action.as_str(),
                        registry.module_version(),
                    ),
                    reason: format!("panic caught in native action override: {panic_msg}"),
                });
            }
        };
        validate_override_ram_deltas(act, &out.ram_deltas, block_num)?;
        out
    } else {
        (native_action.spec().handler)(&mut handler_ctx, act)?
    };

    Ok(NativeDispatchOutcome {
        handled: true,
        skip_wasm: output.skip_wasm,
        ram_deltas: output.ram_deltas,
    })
}

fn apply_newaccount(
    ctx: &mut NativeActionContext<'_>,
    act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    let mut r = FcReader::new(&act.data);
    let creator =
        Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "newaccount", e))?;
    let name = Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "newaccount", e))?;
    let owner =
        Authority::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "newaccount", e))?;
    let active =
        Authority::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "newaccount", e))?;

    require_actor_auth(act, creator, ctx.block_num)?;
    validate_authority(&owner, ctx.block_num)?;
    validate_authority(&active, ctx.block_num)?;
    validate_authority_keys_policy(&owner, ctx.spec, ctx.rule_flags, ctx.block_num)?;
    validate_authority_keys_policy(&active, ctx.spec, ctx.rule_flags, ctx.block_num)?;
    check_authority_key_blacklist(ctx.filter_lists, &owner, ctx.block_num)?;
    check_authority_key_blacklist(ctx.filter_lists, &active, ctx.block_num)?;

    let name_str = name.to_string();
    if name.is_empty() || name_str.len() > 12 {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("invalid newaccount name '{name_str}'"),
        });
    }
    let creator_priv = ctx.state.is_account_privileged(creator)?;
    if !creator_priv && ctx.sys.has_system_prefix(name) {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!(
                "only privileged accounts can create '{}*' accounts",
                ctx.sys.account_prefix()
            ),
        });
    }
    if ctx.state.get_account(name.as_u64())?.is_some() {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("account {name} already exists"),
        });
    }

    ctx.state.put_account(&AccountRow {
        name: name.as_u64(),
        creation_date: ctx.pending_block_slot,
        abi: Vec::new(),
    })?;
    ctx.state.put_account_metadata(&AccountMetadataRow {
        name: name.as_u64(),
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

    validate_authority_precondition(ctx.state, &owner, ctx.sys.code_permission, ctx.block_num)?;
    validate_authority_precondition(ctx.state, &active, ctx.sys.code_permission, ctx.block_num)?;

    let owner_perm = well_known_name("owner").as_u64();
    let active_perm = well_known_name("active").as_u64();

    ctx.state.put_chain_permission(&ChainPermissionRow {
        parent: 0,
        owner: name.as_u64(),
        name: owner_perm,
        last_updated: ctx.pending_block_time_us,
        last_used: ctx.pending_block_time_us,
        auth: owner.clone(),
    })?;
    ctx.state.put_chain_permission(&ChainPermissionRow {
        parent: owner_perm,
        owner: name.as_u64(),
        name: active_perm,
        last_updated: ctx.pending_block_time_us,
        last_used: ctx.pending_block_time_us,
        auth: active.clone(),
    })?;
    ctx.state.put_resource_limits(&ResourceLimitsRow {
        owner: name.as_u64(),
        net_weight: -1,
        cpu_weight: -1,
        ram_bytes: -1,
    })?;
    ctx.state.put_resource_usage(&ResourceUsageRow {
        owner: name.as_u64(),
        net_usage: UsageAccumulator::default(),
        cpu_usage: UsageAccumulator::default(),
        ram_usage: 0,
    })?;

    let ram_delta = chain_newaccount_ram_delta(&owner, &active);
    Ok(NativeActionOutput {
        skip_wasm: false,
        ram_deltas: vec![(name, ram_delta)],
    })
}

fn apply_setcode(
    ctx: &mut NativeActionContext<'_>,
    act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    let mut r = FcReader::new(&act.data);
    let account = Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "setcode", e))?;
    let vmtype = u8::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "setcode", e))?;
    let vmversion = u8::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "setcode", e))?;
    let code = Vec::<u8>::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "setcode", e))?;

    require_actor_auth(act, account, ctx.block_num)?;
    let allow_modern_profile = ctx.rule_flags.is_pq_signatures_enabled()
        || ctx.spec.is_some_and(|s| {
            s.extensions
                .custom_intrinsics
                .iter()
                .any(|n| n == "mldsa_verify" || n == "lms_verify" || n == "fndsa_verify")
        });
    let valid_profile =
        (vmtype == 0 && vmversion == 0) || (allow_modern_profile && vmtype == 0 && vmversion == 1);
    if !valid_profile {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("invalid vmtype={vmtype}/vmversion={vmversion} in setcode"),
        });
    }

    let code_hash = if code.is_empty() {
        Checksum256::ZERO
    } else {
        if let Some(validate) = ctx.wasm_validator {
            validate(&code)?;
        }
        sha256(&code)
    };

    let mut meta = ctx
        .state
        .get_account_metadata(account.as_u64())?
        .ok_or_else(|| ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("setcode account {account} metadata missing"),
        })?;
    let existing_code = meta.code_hash != [0u8; 32];
    if code.is_empty() && !existing_code {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("contract {account} is already cleared"),
        });
    }

    let mut old_len = 0usize;
    if existing_code {
        let mut old_entry = ctx
            .state
            .get_code(&meta.code_hash, meta.vm_type, meta.vm_version)?
            .ok_or_else(|| ChainError::ValidationFailed {
                block_num: ctx.block_num,
                reason: "missing existing code_object during setcode".into(),
            })?;
        if old_entry.code_hash == *code_hash.as_bytes() {
            return Err(ChainError::ValidationFailed {
                block_num: ctx.block_num,
                reason: format!("contract {account} is already running this version of code"),
            });
        }
        old_len = old_entry.code.len();
        if old_entry.code_ref_count <= 1 {
            ctx.state
                .delete_code(&meta.code_hash, meta.vm_type, meta.vm_version)?;
        } else {
            old_entry.code_ref_count -= 1;
            ctx.state.put_code(&old_entry)?;
        }
    }

    if !code.is_empty() {
        let raw_hash = *code_hash.as_bytes();
        if let Some(mut entry) = ctx.state.get_code(&raw_hash, vmtype, vmversion)? {
            entry.code_ref_count = entry.code_ref_count.saturating_add(1);
            ctx.state.put_code(&entry)?;
        } else {
            ctx.state.put_code(&CodeRow {
                code_hash: raw_hash,
                code: code.clone(),
                code_ref_count: 1,
                first_block_used: ctx.block_num,
                vm_type: vmtype,
                vm_version: vmversion,
            })?;
        }
    }

    meta.code_sequence = meta.code_sequence.saturating_add(1);
    meta.code_hash = *code_hash.as_bytes();
    meta.vm_type = vmtype;
    meta.vm_version = vmversion;
    meta.last_code_update = ctx.pending_block_time_us;
    ctx.state.put_account_metadata(&meta)?;

    let delta = setcode_ram_delta(old_len, code.len());
    let forward = ctx.rule_flags.forward_setcode_enabled();
    Ok(NativeActionOutput {
        skip_wasm: !forward,
        ram_deltas: if delta != 0 {
            vec![(account, delta)]
        } else {
            Vec::new()
        },
    })
}

fn apply_setabi(
    ctx: &mut NativeActionContext<'_>,
    act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    let mut r = FcReader::new(&act.data);
    let account = Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "setabi", e))?;
    let abi = Vec::<u8>::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "setabi", e))?;

    require_actor_auth(act, account, ctx.block_num)?;
    let mut acct =
        ctx.state
            .get_account(account.as_u64())?
            .ok_or_else(|| ChainError::ValidationFailed {
                block_num: ctx.block_num,
                reason: format!("setabi account {account} missing"),
            })?;
    let old_len = acct.abi.len();
    let new_len = abi.len();
    acct.abi = abi;
    ctx.state.put_account(&acct)?;

    let mut meta = ctx
        .state
        .get_account_metadata(account.as_u64())?
        .ok_or_else(|| ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("setabi account {account} metadata missing"),
        })?;
    meta.abi_sequence = meta.abi_sequence.saturating_add(1);
    ctx.state.put_account_metadata(&meta)?;

    let delta = setabi_ram_delta(old_len, new_len);
    Ok(NativeActionOutput {
        skip_wasm: false,
        ram_deltas: if delta != 0 {
            vec![(account, delta)]
        } else {
            Vec::new()
        },
    })
}

fn apply_updateauth(
    ctx: &mut NativeActionContext<'_>,
    act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    let mut r = FcReader::new(&act.data);
    let account =
        Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "updateauth", e))?;
    let permission =
        Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "updateauth", e))?;
    let parent = Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "updateauth", e))?;
    let auth =
        Authority::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "updateauth", e))?;

    require_actor_auth(act, account, ctx.block_num)?;
    let perm_str = permission.to_string();
    if permission.is_empty() || ctx.sys.has_system_prefix(permission) || permission == parent {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("invalid updateauth permission '{perm_str}' / parent '{parent}'"),
        });
    }
    if ctx.state.get_account(account.as_u64())?.is_none() {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("updateauth account {account} missing"),
        });
    }
    validate_authority(&auth, ctx.block_num)?;
    validate_authority_keys_policy(&auth, ctx.spec, ctx.rule_flags, ctx.block_num)?;
    check_authority_key_blacklist(ctx.filter_lists, &auth, ctx.block_num)?;

    let owner = well_known_name("owner");
    let active = well_known_name("active");
    if permission == active && parent != owner {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: "cannot change active authority's parent from owner".into(),
        });
    }
    if permission == owner && !parent.is_empty() {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: "cannot change owner authority's parent".into(),
        });
    }
    if permission != owner && parent.is_empty() {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: "only owner permission can have empty parent".into(),
        });
    }
    if let Some(last_wait) = auth.waits.last()
        && let Some(gp) = ctx.state.get_global_property()?
        && last_wait.wait_sec > gp.configuration.max_transaction_delay
    {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!(
                "wait delay {} exceeds max_transaction_delay {}",
                last_wait.wait_sec, gp.configuration.max_transaction_delay
            ),
        });
    }

    validate_authority_precondition(ctx.state, &auth, ctx.sys.code_permission, ctx.block_num)?;

    let parent_raw = if permission == owner {
        0u64
    } else {
        if ctx
            .state
            .get_chain_permission(account.as_u64(), parent.as_u64())?
            .is_none()
        {
            return Err(ChainError::ValidationFailed {
                block_num: ctx.block_num,
                reason: format!("parent permission {account}@{parent} does not exist"),
            });
        }
        parent.as_u64()
    };

    let new_size = chain_permission_billable_size(&auth) as i64;

    if let Some(mut existing) = ctx
        .state
        .get_chain_permission(account.as_u64(), permission.as_u64())?
    {
        if existing.parent != parent_raw {
            return Err(ChainError::ValidationFailed {
                block_num: ctx.block_num,
                reason: "changing parent authority is not supported".into(),
            });
        }
        let old_size = chain_permission_billable_size(&existing.auth) as i64;
        existing.auth = auth;
        existing.last_updated = ctx.pending_block_time_us;
        ctx.state.put_chain_permission(&existing)?;
        Ok(NativeActionOutput {
            skip_wasm: false,
            ram_deltas: vec![(account, new_size - old_size)],
        })
    } else {
        ctx.state.put_chain_permission(&ChainPermissionRow {
            parent: parent_raw,
            owner: account.as_u64(),
            name: permission.as_u64(),
            last_updated: ctx.pending_block_time_us,
            last_used: ctx.pending_block_time_us,
            auth,
        })?;
        Ok(NativeActionOutput {
            skip_wasm: false,
            ram_deltas: vec![(account, new_size)],
        })
    }
}

fn apply_deleteauth(
    ctx: &mut NativeActionContext<'_>,
    act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    let mut r = FcReader::new(&act.data);
    let account =
        Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "deleteauth", e))?;
    let permission =
        Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "deleteauth", e))?;

    require_actor_auth(act, account, ctx.block_num)?;
    if permission == well_known_name("owner") || permission == well_known_name("active") {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("cannot delete {permission} authority"),
        });
    }

    // Check for permission links targeting this permission (`eosio_contract.cpp:343-349`).
    let owner_prefix = account.as_u64().to_be_bytes();
    let start_link = encode_permission_link_key(account.as_u64(), 0, 0);
    let mut link_entry = ctx
        .state
        .lower_bound_slot(StorageSlot::PermissionLink, &start_link)?;
    while let Some((key, _)) = link_entry {
        if key.len() != 24 || key[0..8] != owner_prefix {
            break;
        }
        let code = u64::from_be_bytes(key[8..16].try_into().expect("8 bytes"));
        let msg_type = u64::from_be_bytes(key[16..24].try_into().expect("8 bytes"));
        if let Some(link) = ctx
            .state
            .get_permission_link(account.as_u64(), code, msg_type)?
            && link.required_permission == permission.as_u64()
        {
            return Err(ChainError::ValidationFailed {
                block_num: ctx.block_num,
                reason: format!(
                    "cannot delete a linked authority {account}@{permission}; linked to {}::{}",
                    Name::from_raw(code),
                    Name::from_raw(msg_type)
                ),
            });
        }
        link_entry = ctx
            .state
            .upper_bound_slot(StorageSlot::PermissionLink, &key)?;
    }

    let existing = ctx
        .state
        .get_chain_permission(account.as_u64(), permission.as_u64())?
        .ok_or_else(|| ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("permission {account}@{permission} not found"),
        })?;

    // Check for child permissions (`authorization_manager.cpp:240-245`).
    let start_perm = encode_permission_key(account.as_u64(), 0);
    let mut perm_entry = ctx
        .state
        .lower_bound_slot(StorageSlot::Permission, &start_perm)?;
    while let Some((key, _)) = perm_entry {
        if key.len() != 16 || key[0..8] != owner_prefix {
            break;
        }
        let child_name = u64::from_be_bytes(key[8..16].try_into().expect("8 bytes"));
        if let Some(perm) = ctx
            .state
            .get_chain_permission(account.as_u64(), child_name)?
            && perm.parent == permission.as_u64()
        {
            return Err(ChainError::ValidationFailed {
                block_num: ctx.block_num,
                reason: format!(
                    "cannot remove permission {account}@{permission} which has child permission {}",
                    Name::from_raw(child_name)
                ),
            });
        }
        perm_entry = ctx.state.upper_bound_slot(StorageSlot::Permission, &key)?;
    }

    let old_size = chain_permission_billable_size(&existing.auth) as i64;
    ctx.state
        .delete_permission(account.as_u64(), permission.as_u64())?;
    debug_assert!(old_size >= BILLABLE_SIZE_PERMISSION as i64);
    Ok(NativeActionOutput {
        skip_wasm: false,
        ram_deltas: vec![(account, -old_size)],
    })
}

/// Pre-activation `ONLY_LINK_TO_EXISTING_PERMISSION` fallback matching Spring's
/// `db.find<permission_object, by_name>(requirement)` (`eosio_contract.cpp:389`).
///
/// Scans `StorageSlot::Permission` (keyed by `(owner_be, name_be)`) through `NativeActionState`'s
/// overlay-aware bounds, jumping at most twice per owner (`(owner, target)` then `(owner + 1, 0)`),
/// so uncommitted `updateauth` inserts and `deleteauth` tombstones in the current block are
/// respected without adding a persistent secondary index for a retired pre-activation code path.
fn permission_exists_by_name(state: &dyn NativeActionState, name: u64) -> Result<bool, ChainError> {
    let mut entry = state.lower_bound_slot(StorageSlot::Permission, &[])?;
    while let Some((key, _)) = entry {
        if key.len() != 16 {
            entry = state.upper_bound_slot(StorageSlot::Permission, &key)?;
            continue;
        }
        let row_owner = u64::from_be_bytes(key[0..8].try_into().expect("8 bytes"));
        let row_name = u64::from_be_bytes(key[8..16].try_into().expect("8 bytes"));
        if row_name == name {
            return Ok(true);
        }
        entry = if row_name < name {
            state.lower_bound_slot(
                StorageSlot::Permission,
                &encode_permission_key(row_owner, name),
            )?
        } else if let Some(next_owner) = row_owner.checked_add(1) {
            state.lower_bound_slot(
                StorageSlot::Permission,
                &encode_permission_key(next_owner, 0),
            )?
        } else {
            None
        };
    }
    Ok(false)
}

fn apply_linkauth(
    ctx: &mut NativeActionContext<'_>,
    act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    let mut r = FcReader::new(&act.data);
    let account = Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "linkauth", e))?;
    let code = Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "linkauth", e))?;
    let msg_type = Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "linkauth", e))?;
    let requirement =
        Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "linkauth", e))?;

    if requirement.is_empty() {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: "required permission cannot be empty".into(),
        });
    }
    require_actor_auth(act, account, ctx.block_num)?;
    if ctx.state.get_account(account.as_u64())?.is_none()
        || ctx.state.get_account(code.as_u64())?.is_none()
    {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("linkauth references non-existent account ({account} or {code})"),
        });
    }
    if requirement != ctx.sys.any_permission {
        let has_own_permission = ctx
            .state
            .get_chain_permission(account.as_u64(), requirement.as_u64())?
            .is_some();
        let permission_exists = if ctx.rule_flags.only_link_to_existing_permission_enabled() {
            has_own_permission
        } else {
            has_own_permission || permission_exists_by_name(ctx.state, requirement.as_u64())?
        };
        if !permission_exists {
            return Err(ChainError::ValidationFailed {
                block_num: ctx.block_num,
                reason: format!("linkauth requirement permission {account}@{requirement} missing"),
            });
        }
    }

    if let Some(mut link) =
        ctx.state
            .get_permission_link(account.as_u64(), code.as_u64(), msg_type.as_u64())?
    {
        if link.required_permission == requirement.as_u64() {
            return Err(ChainError::ValidationFailed {
                block_num: ctx.block_num,
                reason: "linkauth new requirement matches existing requirement".into(),
            });
        }
        link.required_permission = requirement.as_u64();
        ctx.state.put_permission_link(&link)?;
        Ok(NativeActionOutput {
            skip_wasm: false,
            ram_deltas: Vec::new(),
        })
    } else {
        ctx.state.put_permission_link(&PermissionLinkRow {
            account: account.as_u64(),
            code: code.as_u64(),
            message_type: msg_type.as_u64(),
            required_permission: requirement.as_u64(),
        })?;
        Ok(NativeActionOutput {
            skip_wasm: false,
            ram_deltas: vec![(account, BILLABLE_SIZE_PERMISSION_LINK as i64)],
        })
    }
}

fn apply_unlinkauth(
    ctx: &mut NativeActionContext<'_>,
    act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    let mut r = FcReader::new(&act.data);
    let account =
        Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "unlinkauth", e))?;
    let code = Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "unlinkauth", e))?;
    let msg_type =
        Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "unlinkauth", e))?;

    require_actor_auth(act, account, ctx.block_num)?;
    let removed =
        ctx.state
            .delete_permission_link(account.as_u64(), code.as_u64(), msg_type.as_u64())?;
    if !removed {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("no permission link found for ({account}, {code}, {msg_type})"),
        });
    }
    Ok(NativeActionOutput {
        skip_wasm: false,
        ram_deltas: vec![(account, -(BILLABLE_SIZE_PERMISSION_LINK as i64))],
    })
}

pub(crate) fn delayed_sender_id(id: &Checksum256) -> u128 {
    // Spring transaction_id_to_sender_id forms uint128(hi = _hash[3], lo = _hash[2]).
    u128::from_le_bytes(id.as_bytes()[16..].try_into().expect("last 128 bits"))
}

fn apply_canceldelay(
    ctx: &mut NativeActionContext<'_>,
    act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    let mut r = FcReader::new(&act.data);
    let canceling_auth = PermissionLevel::fc_decode(&mut r)
        .map_err(|e| decode_err(ctx.block_num, "canceldelay", e))?;
    let trx_id =
        Checksum256::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "canceldelay", e))?;
    require_actor_auth(act, canceling_auth.actor, ctx.block_num)?;
    if ctx.rule_flags.disable_deferred_trxs_stage1_enabled() {
        return Ok(NativeActionOutput {
            skip_wasm: false,
            ram_deltas: Vec::new(),
        });
    }
    // Authorization has checked the original transaction. Only delayed user
    // inputs have a null sender. Never cancel a contract's generated row.
    let Some(row) = ctx
        .state
        .get_generated_transaction_by_sender_id(0, delayed_sender_id(&trx_id))?
    else {
        return Ok(NativeActionOutput {
            skip_wasm: false,
            ram_deltas: Vec::new(),
        });
    };
    ctx.state.delete_generated_transaction(&row.trx_id)?;
    let refund = antelope_state::generated_trx_billable_size(row.packed_trx.len()) as i64;
    Ok(NativeActionOutput {
        skip_wasm: false,
        ram_deltas: vec![(Name::from_raw(row.payer), -refund)],
    })
}

/// Ensures `account_metadata_object::flags` privileged helper constant matches Spring.
pub const fn is_privileged_flag(flags: u32) -> bool {
    (flags & ACCOUNT_FLAG_PRIVILEGED) != 0
}

#[cfg(test)]
mod tests {
    use antelope_primitives::{FcEncode, FcWriter, KeyWeight, WirePublicKey};
    use antelope_state::ReversibleLimits;
    use antelope_state::types::PermissionRow;

    use super::*;
    use crate::features::ProtocolFeature;
    use crate::state_adapter::chain_authority_to_state;

    #[test]
    fn canceldelay_refunds_only_delayed_inputs_before_disable_stage_one() {
        use antelope_state::types::GeneratedTransactionRow;
        let alice = well_known_name("alice");
        let eosio = well_known_name("eosio");
        let id = Checksum256(std::array::from_fn(|i| i as u8));
        let sender_id = 0x1f1e1d1c_1b1a1918_17161514_13121110;
        assert_eq!(delayed_sender_id(&id), sender_id);
        let auth = PermissionLevel {
            actor: alice,
            permission: well_known_name("active"),
        };
        let mut data = FcWriter::new();
        auth.fc_encode(&mut data).unwrap();
        id.fc_encode(&mut data).unwrap();
        let action = Action {
            account: eosio,
            name: well_known_name("canceldelay"),
            authorization: vec![auth],
            data: data.into_bytes(),
        };
        for disabled in [false, true] {
            let mut state = ChainState::new_in_memory(ReversibleLimits::default());
            let mut features = FeatureSet::empty();
            if disabled {
                features
                    .activate(ProtocolFeature::DisableDeferredTrxsStage1, 1)
                    .unwrap();
            }
            let row = GeneratedTransactionRow {
                trx_id: id.0,
                sender: 0,
                sender_id,
                payer: alice.as_u64(),
                published: 1_000_000,
                delay_until: 2_000_000,
                expiration: 3_000_000,
                packed_trx: vec![42; 10],
            };
            state.put_generated_transaction(&row).unwrap();
            // Same sender ID, different sender. A native cancellation must
            // never remove the entry created by an unrelated contract.
            state
                .put_generated_transaction(&GeneratedTransactionRow {
                    trx_id: [0x42; 32],
                    sender: alice.as_u64(),
                    ..row
                })
                .unwrap();
            let mut ctx = NativeActionCtx {
                state: &mut state,
                features: &features,
                rule_flags: features.rule_flags(),
                block_num: 2,
                pending_block_time_us: 1_500_000,
                pending_block_slot: 3,
                wasm_validator: None,
            };
            let result = dispatch_native_action(&mut ctx, eosio, &action).unwrap();
            assert!(result.handled);
            if disabled {
                assert!(result.ram_deltas.is_empty());
            } else {
                assert_eq!(
                    result.ram_deltas,
                    [(
                        alice,
                        -(antelope_state::generated_trx_billable_size(10) as i64)
                    )]
                );
            }
            assert_eq!(
                ctx.state
                    .get_generated_transaction(&id.0)
                    .unwrap()
                    .is_some(),
                disabled
            );
            assert!(
                ctx.state
                    .get_generated_transaction(&[0x42; 32])
                    .unwrap()
                    .is_some()
            );
            assert!(
                dispatch_native_action(&mut ctx, eosio, &action)
                    .unwrap()
                    .ram_deltas
                    .is_empty()
            );
        }
    }

    #[test]
    fn native_newaccount_updateauth_linkauth_unlinkauth_setcode_setabi_roundtrip() {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let eosio = well_known_name("eosio");
        let alice = well_known_name("alice");
        let active = well_known_name("active");
        let claim = well_known_name("claim");

        state
            .put_account(&AccountRow {
                name: eosio.as_u64(),
                creation_date: 0,
                abi: vec![],
            })
            .unwrap();
        state
            .put_account_metadata(&AccountMetadataRow {
                name: eosio.as_u64(),
                recv_sequence: 0,
                auth_sequence: 0,
                code_sequence: 0,
                abi_sequence: 0,
                code_hash: [0u8; 32],
                last_code_update: 0,
                flags: ACCOUNT_FLAG_PRIVILEGED,
                vm_type: 0,
                vm_version: 0,
            })
            .unwrap();

        let auth = Authority {
            threshold: 1,
            keys: vec![KeyWeight {
                key: WirePublicKey::K1([0x02; 33]),
                weight: 1,
            }],
            accounts: vec![],
            waits: vec![],
        };

        let features = FeatureSet::all_savanna_active(1);

        // 1. newaccount(eosio, alice, auth, auth)
        let mut w = FcWriter::new();
        eosio.fc_encode(&mut w).unwrap();
        alice.fc_encode(&mut w).unwrap();
        auth.fc_encode(&mut w).unwrap();
        auth.fc_encode(&mut w).unwrap();
        let newacct = Action {
            account: eosio,
            name: well_known_name("newaccount"),
            authorization: vec![PermissionLevel {
                actor: eosio,
                permission: active,
            }],
            data: w.into_bytes(),
        };
        let mut ctx = NativeActionCtx {
            state: &mut state,
            features: &features,
            rule_flags: features.rule_flags(),
            block_num: 10,
            pending_block_time_us: 1_000_000,
            pending_block_slot: 2,
            wasm_validator: None,
        };
        let res = dispatch_native_action(&mut ctx, eosio, &newacct).unwrap();
        assert!(res.handled);
        assert_eq!(res.ram_deltas, vec![(alice, 2724)]);
        assert!(ctx.state.get_account(alice.as_u64()).unwrap().is_some());

        // 2. updateauth creating custom permission `claim` under `active`
        let mut w = FcWriter::new();
        alice.fc_encode(&mut w).unwrap();
        claim.fc_encode(&mut w).unwrap();
        active.fc_encode(&mut w).unwrap();
        auth.fc_encode(&mut w).unwrap();
        let upd = Action {
            account: eosio,
            name: well_known_name("updateauth"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: active,
            }],
            data: w.into_bytes(),
        };
        let res = dispatch_native_action(&mut ctx, eosio, &upd).unwrap();
        assert!(res.handled);
        assert_eq!(res.ram_deltas, vec![(alice, 338)]);

        // 3. linkauth + unlinkauth
        let mut w = FcWriter::new();
        alice.fc_encode(&mut w).unwrap();
        eosio.fc_encode(&mut w).unwrap();
        well_known_name("transfer").fc_encode(&mut w).unwrap();
        claim.fc_encode(&mut w).unwrap();
        let link = Action {
            account: eosio,
            name: well_known_name("linkauth"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: active,
            }],
            data: w.into_bytes(),
        };
        let res = dispatch_native_action(&mut ctx, eosio, &link).unwrap();
        assert_eq!(
            res.ram_deltas,
            vec![(alice, BILLABLE_SIZE_PERMISSION_LINK as i64)]
        );

        let mut w = FcWriter::new();
        alice.fc_encode(&mut w).unwrap();
        eosio.fc_encode(&mut w).unwrap();
        well_known_name("transfer").fc_encode(&mut w).unwrap();
        let unlink = Action {
            account: eosio,
            name: well_known_name("unlinkauth"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: active,
            }],
            data: w.into_bytes(),
        };
        let res = dispatch_native_action(&mut ctx, eosio, &unlink).unwrap();
        assert_eq!(
            res.ram_deltas,
            vec![(alice, -(BILLABLE_SIZE_PERMISSION_LINK as i64))]
        );

        // 4. setcode + setabi
        let mut w = FcWriter::new();
        alice.fc_encode(&mut w).unwrap();
        0u8.fc_encode(&mut w).unwrap();
        0u8.fc_encode(&mut w).unwrap();
        vec![0x00u8, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]
            .fc_encode(&mut w)
            .unwrap();
        let setcode = Action {
            account: eosio,
            name: well_known_name("setcode"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: active,
            }],
            data: w.into_bytes(),
        };
        let res = dispatch_native_action(&mut ctx, eosio, &setcode).unwrap();
        assert!(res.handled);
        assert!(!res.skip_wasm); // ForwardSetcode is active in all_savanna_active
        assert_eq!(res.ram_deltas, vec![(alice, 80)]);

        let mut w = FcWriter::new();
        alice.fc_encode(&mut w).unwrap();
        b"abi_v1".to_vec().fc_encode(&mut w).unwrap();
        let setabi = Action {
            account: eosio,
            name: well_known_name("setabi"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: active,
            }],
            data: w.into_bytes(),
        };
        let res = dispatch_native_action(&mut ctx, eosio, &setabi).unwrap();
        assert_eq!(res.ram_deltas, vec![(alice, 6)]);
    }

    #[test]
    fn fork7_validate_authority_zero_weight_wait_zero_and_entry_cap() {
        use crate::authority::{PermissionLevelWeight, WaitWeight};

        let k1 = WirePublicKey::K1([0x02; 33]);
        let k2 = WirePublicKey::K1([0x03; 33]);

        // Zero-weight entries ARE accepted in Spring as long as total_weight >= threshold.
        let zero_weight_auth = Authority {
            threshold: 1,
            keys: vec![
                KeyWeight { key: k1, weight: 0 },
                KeyWeight { key: k2, weight: 1 },
            ],
            accounts: vec![PermissionLevelWeight {
                permission: PermissionLevel {
                    actor: well_known_name("alice"),
                    permission: well_known_name("active"),
                },
                weight: 0,
            }],
            waits: vec![WaitWeight {
                wait_sec: 10,
                weight: 0,
            }],
        };
        validate_authority(&zero_weight_auth, 1).expect("zero weights must be allowed");

        // wait_sec == 0 MUST be rejected (`authority.hpp:343-344`).
        let zero_wait = Authority {
            threshold: 1,
            keys: vec![],
            accounts: vec![],
            waits: vec![WaitWeight {
                wait_sec: 0,
                weight: 1,
            }],
        };
        assert!(validate_authority(&zero_wait, 1).is_err());

        // > 65536 total entries MUST be rejected (`authority.hpp:319-320`).
        let oversized = Authority {
            threshold: 1,
            keys: Vec::new(),
            accounts: Vec::new(),
            waits: (1..=65_537u32)
                .map(|w| WaitWeight {
                    wait_sec: w,
                    weight: 1,
                })
                .collect(),
        };
        assert!(validate_authority(&oversized, 1).is_err());
    }

    #[test]
    fn fork12_deleteauth_rejects_linked_and_parent_permissions() {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let eosio = well_known_name("eosio");
        let alice = well_known_name("alice");
        let active = well_known_name("active");
        let mid = well_known_name("mid");
        let leaf = well_known_name("leaf");
        let features = FeatureSet::all_savanna_active(1);

        let auth = Authority {
            threshold: 1,
            keys: vec![KeyWeight {
                key: WirePublicKey::K1([0x02; 33]),
                weight: 1,
            }],
            accounts: vec![],
            waits: vec![],
        };
        state
            .put_account(&AccountRow {
                name: alice.as_u64(),
                creation_date: 0,
                abi: vec![],
            })
            .unwrap();
        for (perm, parent) in [(active, 0u64), (mid, active.as_u64()), (leaf, mid.as_u64())] {
            state
                .put_permission(&PermissionRow {
                    parent,
                    owner: alice.as_u64(),
                    name: perm.as_u64(),
                    last_updated: 0,
                    last_used: 0,
                    auth: chain_authority_to_state(&auth),
                })
                .unwrap();
        }
        state
            .put_permission_link(&PermissionLinkRow {
                account: alice.as_u64(),
                code: eosio.as_u64(),
                message_type: well_known_name("transfer").as_u64(),
                required_permission: leaf.as_u64(),
            })
            .unwrap();

        let make_del = |perm: Name| {
            let mut w = FcWriter::new();
            alice.fc_encode(&mut w).unwrap();
            perm.fc_encode(&mut w).unwrap();
            Action {
                account: eosio,
                name: well_known_name("deleteauth"),
                authorization: vec![PermissionLevel {
                    actor: alice,
                    permission: active,
                }],
                data: w.into_bytes(),
            }
        };

        let mut ctx = NativeActionCtx {
            state: &mut state,
            features: &features,
            rule_flags: features.rule_flags(),
            block_num: 10,
            pending_block_time_us: 1_000_000,
            pending_block_slot: 2,
            wasm_validator: None,
        };

        // Linked permission `leaf` cannot be deleted.
        assert!(dispatch_native_action(&mut ctx, eosio, &make_del(leaf)).is_err());
        // Parent permission `mid` (has child `leaf`) cannot be deleted.
        assert!(dispatch_native_action(&mut ctx, eosio, &make_del(mid)).is_err());

        // Unlink `leaf`, delete `leaf`, then `mid` can be deleted cleanly.
        ctx.state
            .delete_permission_link(
                alice.as_u64(),
                eosio.as_u64(),
                well_known_name("transfer").as_u64(),
            )
            .unwrap();
        dispatch_native_action(&mut ctx, eosio, &make_del(leaf)).unwrap();
        dispatch_native_action(&mut ctx, eosio, &make_del(mid)).unwrap();
    }

    #[test]
    fn issue155_linkauth_by_name_fallback_respects_overlay_and_feature_gate() {
        use antelope_state::StateStore;
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let eosio = well_known_name("eosio");
        let alice = well_known_name("alice");
        let bob = well_known_name("bob");
        let max_owner = Name::from_raw(u64::MAX);
        let active = well_known_name("active");
        let foreign_perm = well_known_name("bobperm");
        let max_perm = well_known_name("zzzperm");
        let ghost_perm = well_known_name("ghostperm");

        let auth = Authority {
            threshold: 1,
            keys: vec![KeyWeight {
                key: WirePublicKey::K1([0x02; 33]),
                weight: 1,
            }],
            accounts: vec![],
            waits: vec![],
        };
        for acc in [alice, bob, max_owner] {
            state
                .put_account(&AccountRow {
                    name: acc.as_u64(),
                    creation_date: 0,
                    abi: vec![],
                })
                .unwrap();
            state
                .put_permission(&PermissionRow {
                    parent: 0,
                    owner: acc.as_u64(),
                    name: active.as_u64(),
                    last_updated: 0,
                    last_used: 0,
                    auth: chain_authority_to_state(&auth),
                })
                .unwrap();
        }
        // Commit baseline accounts to finalized backend so subsequent writes live in the overlay.
        state
            .commit_reversible_block(1, Checksum256::from_bytes([1u8; 32]))
            .unwrap();
        state.commit_irreversible(1).unwrap();

        let make_link = |msg_type: &str, requirement: Name| {
            let mut w = FcWriter::new();
            alice.fc_encode(&mut w).unwrap();
            bob.fc_encode(&mut w).unwrap();
            well_known_name(msg_type).fc_encode(&mut w).unwrap();
            requirement.fc_encode(&mut w).unwrap();
            Action {
                account: eosio,
                name: well_known_name("linkauth"),
                authorization: vec![PermissionLevel {
                    actor: alice,
                    permission: active,
                }],
                data: w.into_bytes(),
            }
        };

        let pre_features = FeatureSet::empty();
        let post_features = FeatureSet::all_savanna_active(1);

        // 1. Before activation: permission absent on all accounts is rejected even on u64::MAX owner.
        {
            let mut ctx = NativeActionCtx {
                state: &mut state,
                features: &pre_features,
                rule_flags: pre_features.rule_flags(),
                block_num: 2,
                pending_block_time_us: 1_000_000,
                pending_block_slot: 2,
                wasm_validator: None,
            };
            assert!(dispatch_native_action(&mut ctx, eosio, &make_link("ta", ghost_perm)).is_err());
            assert!(
                dispatch_native_action(&mut ctx, eosio, &make_link("ta", foreign_perm)).is_err()
            );
        }

        // 2. Insert `bobperm` on `bob` and `zzzperm` on `u64::MAX` in the live overlay (uncommitted).
        for (owner, perm) in [(bob, foreign_perm), (max_owner, max_perm)] {
            state
                .put_permission(&PermissionRow {
                    parent: active.as_u64(),
                    owner: owner.as_u64(),
                    name: perm.as_u64(),
                    last_updated: 0,
                    last_used: 0,
                    auth: chain_authority_to_state(&auth),
                })
                .unwrap();
        }

        // Pre-activation accepts foreign permissions found via overlay scan (including owner=u64::MAX).
        {
            let mut ctx = NativeActionCtx {
                state: &mut state,
                features: &pre_features,
                rule_flags: pre_features.rule_flags(),
                block_num: 2,
                pending_block_time_us: 1_000_000,
                pending_block_slot: 2,
                wasm_validator: None,
            };
            dispatch_native_action(&mut ctx, eosio, &make_link("tb", foreign_perm)).unwrap();
            dispatch_native_action(&mut ctx, eosio, &make_link("tc", max_perm)).unwrap();
            // Non-existent permission is still rejected.
            assert!(dispatch_native_action(&mut ctx, eosio, &make_link("td", ghost_perm)).is_err());
        }

        // Post-activation rejects foreign permissions immediately.
        {
            let mut ctx = NativeActionCtx {
                state: &mut state,
                features: &post_features,
                rule_flags: post_features.rule_flags(),
                block_num: 2,
                pending_block_time_us: 1_000_000,
                pending_block_slot: 2,
                wasm_validator: None,
            };
            assert!(
                dispatch_native_action(&mut ctx, eosio, &make_link("te", foreign_perm)).is_err()
            );
            assert!(dispatch_native_action(&mut ctx, eosio, &make_link("tf", max_perm)).is_err());
        }

        // 3. Commit `bobperm`, then tombstone-delete it in the next block's overlay:
        //    pre-activation MUST observe the tombstone and reject.
        state
            .commit_reversible_block(2, Checksum256::from_bytes([2u8; 32]))
            .unwrap();
        state.commit_irreversible(2).unwrap();
        assert!(
            state
                .delete_permission(bob.as_u64(), foreign_perm.as_u64())
                .unwrap()
        );
        {
            let mut ctx = NativeActionCtx {
                state: &mut state,
                features: &pre_features,
                rule_flags: pre_features.rule_flags(),
                block_num: 3,
                pending_block_time_us: 2_000_000,
                pending_block_slot: 4,
                wasm_validator: None,
            };
            assert!(
                dispatch_native_action(&mut ctx, eosio, &make_link("tg", foreign_perm)).is_err()
            );
        }
    }
}

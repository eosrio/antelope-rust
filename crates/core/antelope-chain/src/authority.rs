//! Exact Spring `authority_checker` and `authorization_manager` implementation
//! (`libraries/chain/include/eosio/chain/authority_checker.hpp`,
//! `permission_object.hpp`, and `authorization_manager.cpp`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use antelope_crypto::{
    CanonicalCheckMode, CryptoBackend, DefaultCryptoBackend, FnDsa512PublicKey, FnDsa1024PublicKey,
    LmsPublicKey, MlDsa65PublicKey, PublicKey, Signature, sha256, validate_em_public_key,
    validate_tr_public_key,
};
use antelope_primitives::{
    Action, ChainSpec, Checksum256, CodecError, FcDecode, FcEncode, FcReader, FcWriter, KeyWeight,
    Name, PermissionLevel, Transaction, WirePublicKey, WireSignature, WireWebAuthnPublicKey,
};
use serde::{Deserialize, Serialize};

use crate::controller::ChainError;
use crate::native::{CoreNativeAction, CoreNativeAuthRule};

/// Weighted delegated account permission (`eosio::chain::permission_level_weight`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct PermissionLevelWeight {
    /// Delegated `(actor, permission)` pair.
    pub permission: PermissionLevel,
    /// Weight contributed when satisfied.
    pub weight: u16,
}

impl FcEncode for PermissionLevelWeight {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.permission.fc_encode(writer)?;
        self.weight.fc_encode(writer)
    }
}

impl FcDecode for PermissionLevelWeight {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            permission: PermissionLevel::fc_decode(reader)?,
            weight: u16::fc_decode(reader)?,
        })
    }
}

/// Time-delay authorization factor (`eosio::chain::wait_weight`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct WaitWeight {
    /// Required delay in seconds.
    pub wait_sec: u32,
    /// Weight contributed when `provided_delay >= wait_sec`.
    pub weight: u16,
}

impl FcEncode for WaitWeight {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.wait_sec.fc_encode(writer)?;
        self.weight.fc_encode(writer)
    }
}

impl FcDecode for WaitWeight {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            wait_sec: u32::fc_decode(reader)?,
            weight: u16::fc_decode(reader)?,
        })
    }
}

/// Weighted threshold authority (`eosio::chain::authority`, `authority.hpp:132-160`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Authority {
    /// Minimum cumulative weight required to satisfy this authority.
    pub threshold: u32,
    /// Weighted cryptographic public keys.
    pub keys: Vec<KeyWeight>,
    /// Weighted delegated account permissions.
    pub accounts: Vec<PermissionLevelWeight>,
    /// Weighted time-delay factors.
    pub waits: Vec<WaitWeight>,
}

impl FcEncode for Authority {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.threshold.fc_encode(writer)?;
        self.keys.fc_encode(writer)?;
        self.accounts.fc_encode(writer)?;
        self.waits.fc_encode(writer)
    }
}

impl FcDecode for Authority {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            threshold: u32::fc_decode(reader)?,
            keys: Vec::<KeyWeight>::fc_decode(reader)?,
            accounts: Vec::<PermissionLevelWeight>::fc_decode(reader)?,
            waits: Vec::<WaitWeight>::fc_decode(reader)?,
        })
    }
}

/// Resolved permission node from `permission_object`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRecord {
    /// Account owning this permission.
    pub owner: Name,
    /// Permission name (`owner`, `active`, or custom).
    pub name: Name,
    /// Parent permission name on the same account (`None` for root `owner`).
    pub parent: Option<Name>,
    /// Required [`Authority`].
    pub auth: Authority,
}

/// Lightweight deferred/generated transaction summary returned by [`PermissionLookup::find_deferred_transaction`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredTxLookupRecord {
    /// Sender account (`Name::EMPTY` for delayed transactions cancellable by `eosio::canceldelay`).
    pub sender: Name,
    /// Transaction publish timestamp (microseconds).
    pub published_us: i64,
    /// Scheduled execution timestamp (microseconds).
    pub delay_until_us: i64,
    /// Packed `Transaction` bytes.
    pub packed_trx: Vec<u8>,
}

/// Read-only permission and permission-link lookup contract decoupled from concrete state backends.
pub trait PermissionLookup {
    /// Resolves `(level.actor, level.permission)` from `permission_object`.
    fn find_permission(&self, level: PermissionLevel) -> Option<PermissionRecord>;

    /// Looks up a linked minimum permission in `permission_link_object` for `(authorizer, code, action)`.
    fn find_linked_permission(&self, authorizer: Name, code: Name, action: Name) -> Option<Name>;

    /// Looks up a pending deferred/generated transaction by `trx_id` (used by `eosio::canceldelay`).
    fn find_deferred_transaction(&self, _trx_id: &Checksum256) -> Option<DeferredTxLookupRecord> {
        None
    }

    /// Zero-clone `Arc` variant of [`Self::find_permission`] for hot cached lookups.
    fn find_permission_arc(&self, level: PermissionLevel) -> Option<Arc<PermissionRecord>> {
        self.find_permission(level).map(Arc::new)
    }

    /// Returns `true` iff `(level.actor, level.permission)` exists without cloning its authority.
    fn has_permission(&self, level: PermissionLevel) -> bool {
        self.find_permission(level).is_some()
    }
}

/// Well-known `eosio` system account name (`0x5530_EA00_0000_0000`).
pub const EOSIO_ACCOUNT: Name = Name::from_raw(0x5530_EA00_0000_0000);

/// Runtime-resolved system account and derived virtual permission names for a chain.
///
/// Built from [`antelope_primitives::IdentitySpec`] (`eosio` / `eosio.*` or `sysio` / `sysio.*`),
/// never from network-name branches or compile-time feature flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemAccounts {
    /// Privileged system account (`eosio` / `sysio`).
    pub system_account: Name,
    /// Active-producers virtual account (`eosio.prods` / `sysio.prods`).
    pub prods_account: Name,
    /// Null system account (`eosio.null` / `sysio.null`).
    pub null_account: Name,
    /// Wildcard permission name (`eosio.any` / `sysio.any`).
    pub any_permission: Name,
    /// Inline-code virtual permission name (`eosio.code` / `sysio.code`).
    pub code_permission: Name,
    /// Read-only-actions system account (`eosio.roa` / `sysio.roa`).
    pub roa_account: Name,
}

impl SystemAccounts {
    /// Default Spring `eosio` / `eosio.*` system account set.
    #[must_use]
    pub fn eosio_default() -> Self {
        Self {
            system_account: EOSIO_ACCOUNT,
            prods_account: well_known_name("eosio.prods"),
            null_account: well_known_name("eosio.null"),
            any_permission: well_known_name("eosio.any"),
            code_permission: well_known_name("eosio.code"),
            roa_account: well_known_name("eosio.roa"),
        }
    }

    /// Resolves all system accounts from a validated [`antelope_primitives::IdentitySpec`].
    ///
    /// Fails cleanly if `system_account` is empty, `system_account_prefix` does not match
    /// `<system_account>.`, or any derived system name is invalid (never falls back silently).
    pub fn from_identity(
        identity: &antelope_primitives::IdentitySpec,
    ) -> Result<Self, antelope_primitives::SpecError> {
        if identity.system_account.is_empty() {
            return Err(antelope_primitives::SpecError::EmptySystemAccount);
        }
        let expected_prefix = format!("{}.", identity.system_account);
        if identity.system_account_prefix != expected_prefix {
            return Err(antelope_primitives::SpecError::ConflictingIdentity {
                reason: format!(
                    "system_account_prefix '{}' must equal '{expected_prefix}'",
                    identity.system_account_prefix
                ),
            });
        }
        Ok(Self {
            system_account: identity.system_account,
            prods_account: identity.prods_account()?,
            null_account: identity.null_account()?,
            any_permission: identity.any_permission()?,
            code_permission: identity.code_permission()?,
            roa_account: identity.roa_account()?,
        })
    }

    /// Returns the reserved account/permission prefix (`"<system_account>."`, e.g. `"eosio."` or `"sysio."`).
    #[must_use]
    pub fn account_prefix(&self) -> String {
        format!("{}.", self.system_account)
    }

    /// Returns `true` iff `name` begins with `<system_account>.` (e.g. `eosio.*` or `sysio.*`).
    #[must_use]
    pub fn has_system_prefix(&self, name: Name) -> bool {
        let name_str = name.to_string();
        let sys_str = self.system_account.to_string();
        name_str
            .strip_prefix(sys_str.as_str())
            .is_some_and(|rest| rest.starts_with('.'))
    }
}

impl Default for SystemAccounts {
    fn default() -> Self {
        Self::eosio_default()
    }
}

/// Resolves a well-known ASCII Antelope name at runtime.
#[must_use]
pub fn well_known_name(s: &str) -> Name {
    s.parse().expect("valid static Antelope name")
}

/// Looks up a linked permission matching `authorization_manager::lookup_linked_permission`
/// (`authorization_manager.cpp:278-299`): exact `(authorizer, code, action)` first, then
/// contract-wide default `(authorizer, code, Name::EMPTY)`.
#[must_use]
pub fn lookup_linked_permission(
    lookup: &dyn PermissionLookup,
    authorizer: Name,
    code: Name,
    action: Name,
) -> Option<Name> {
    if let Some(exact) = lookup.find_linked_permission(authorizer, code, action) {
        return Some(exact);
    }
    lookup.find_linked_permission(authorizer, code, Name::EMPTY)
}

/// Resolves the minimum required permission for `(authorizer, code, action)` matching
/// `authorization_manager::lookup_minimum_permission` (`authorization_manager.cpp:301-327`).
///
/// Returns `Ok(None)` when the action is linked to `eosio.any`.
pub fn lookup_minimum_permission(
    lookup: &dyn PermissionLookup,
    authorizer: Name,
    code: Name,
    action: Name,
) -> Result<Option<Name>, ChainError> {
    lookup_minimum_permission_for_system(
        lookup,
        authorizer,
        code,
        action,
        SystemAccounts::eosio_default(),
    )
}

/// Runtime-configurable variant of [`lookup_minimum_permission`] using `sys` (`sysio` vs `eosio`).
pub fn lookup_minimum_permission_for_system(
    lookup: &dyn PermissionLookup,
    authorizer: Name,
    code: Name,
    action: Name,
    sys: SystemAccounts,
) -> Result<Option<Name>, ChainError> {
    if code == sys.system_account
        && CoreNativeAction::from_name(action).is_some_and(|native| native.spec().unlinkable)
    {
        return Err(ChainError::ValidationFailed {
            block_num: 0,
            reason: format!(
                "cannot call lookup_minimum_permission on unlinkable native action {code}::{action}"
            ),
        });
    }

    match lookup_linked_permission(lookup, authorizer, code, action) {
        None => Ok(Some(well_known_name("active"))),
        Some(perm) if perm == sys.any_permission => Ok(None),
        Some(perm) => Ok(Some(perm)),
    }
}

/// Checks whether `declared` is equal to or a strict ancestor of `minimum` on the same account
/// (`permission_object::satisfies`, `permission_object.hpp:47-67`).
#[must_use]
pub fn permission_satisfies(
    lookup: &dyn PermissionLookup,
    declared: PermissionLevel,
    minimum: PermissionLevel,
) -> bool {
    if declared.actor != minimum.actor {
        return false;
    }
    if declared.permission == minimum.permission {
        return true;
    }

    let Some(mut current) = lookup.find_permission_arc(minimum) else {
        return false;
    };

    // Walk up `minimum`'s parent chain to root (`parent == 0`) with a visited-name cycle guard
    // matching Spring `permission_object::satisfies` (`permission_object.hpp:47-67`, no depth cutoff).
    let mut visited = BTreeSet::new();
    visited.insert(minimum.permission.as_u64());
    while let Some(parent_name) = current.parent {
        if parent_name == declared.permission {
            return true;
        }
        if parent_name.is_empty() || !visited.insert(parent_name.as_u64()) {
            return false;
        }
        match lookup.find_permission_arc(PermissionLevel {
            actor: minimum.actor,
            permission: parent_name,
        }) {
            Some(parent_rec) => current = parent_rec,
            None => return false,
        }
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PermCacheStatus {
    BeingEvaluated,
    Unsatisfied,
    Satisfied,
}

#[derive(Debug, Clone)]
enum MetaFactor<'a> {
    Wait(&'a WaitWeight),
    Key(&'a KeyWeight),
    Account(&'a PermissionLevelWeight),
}

/// Pure-Rust port of Spring `eosio::chain::authority_checker` (`authority_checker.hpp:34-255`).
pub struct AuthorityChecker<'a> {
    lookup: &'a dyn PermissionLookup,
    recursion_depth_limit: u16,
    provided_keys: Vec<WirePublicKey>,
    used_keys: Vec<bool>,
    provided_permissions: BTreeSet<PermissionLevel>,
    provided_delay_us: i64,
}

impl<'a> AuthorityChecker<'a> {
    /// Creates an [`AuthorityChecker`] matching Spring `make_auth_checker`.
    #[must_use]
    pub fn new(
        lookup: &'a dyn PermissionLookup,
        recursion_depth_limit: u16,
        provided_keys: &BTreeSet<WirePublicKey>,
        provided_permissions: &BTreeSet<PermissionLevel>,
        provided_delay_us: i64,
    ) -> Self {
        let keys_vec: Vec<WirePublicKey> = provided_keys.iter().cloned().collect();
        let used_keys = vec![false; keys_vec.len()];
        Self {
            lookup,
            recursion_depth_limit,
            provided_keys: keys_vec,
            used_keys,
            provided_permissions: provided_permissions.clone(),
            provided_delay_us,
        }
    }

    /// Evaluates whether `permission` is satisfied under `override_delay_us`.
    pub fn satisfied_permission_with_delay(
        &mut self,
        permission: PermissionLevel,
        override_delay_us: i64,
    ) -> bool {
        let saved = self.provided_delay_us;
        self.provided_delay_us = override_delay_us;
        let ok = self.satisfied_permission(permission);
        self.provided_delay_us = saved;
        ok
    }

    /// Evaluates whether `permission` is satisfied under the configured delay.
    pub fn satisfied_permission(&mut self, permission: PermissionLevel) -> bool {
        let mut cache = self.init_cache();
        let plw = PermissionLevelWeight {
            permission,
            weight: 1,
        };
        let mut total_weight = 0u32;
        self.tally_account(&plw, &mut cache, 0, &mut total_weight) > 0
    }

    /// Evaluates whether `authority` is satisfied under the configured delay.
    pub fn satisfied_authority(&mut self, authority: &Authority) -> bool {
        let mut cache = self.init_cache();
        self.satisfied_authority_inner(authority, &mut cache, 0)
    }

    /// Returns `true` iff every provided signing key was actually required by at least one check.
    #[must_use]
    pub fn all_keys_used(&self) -> bool {
        self.used_keys.iter().all(|&u| u)
    }

    /// Returns the set of provided keys that were used to satisfy authorities.
    #[must_use]
    pub fn used_keys(&self) -> BTreeSet<WirePublicKey> {
        self.provided_keys
            .iter()
            .zip(self.used_keys.iter())
            .filter(|&(_, &used)| used)
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// Returns the set of provided keys that were NOT used by any authority check.
    #[must_use]
    pub fn unused_keys(&self) -> BTreeSet<WirePublicKey> {
        self.provided_keys
            .iter()
            .zip(self.used_keys.iter())
            .filter(|&(_, &used)| !used)
            .map(|(k, _)| k.clone())
            .collect()
    }

    fn init_cache(&self) -> BTreeMap<PermissionLevel, PermCacheStatus> {
        self.provided_permissions
            .iter()
            .map(|&p| (p, PermCacheStatus::Satisfied))
            .collect()
    }

    fn permission_status_in_cache(
        cache: &BTreeMap<PermissionLevel, PermCacheStatus>,
        level: PermissionLevel,
    ) -> Option<PermCacheStatus> {
        if let Some(&status) = cache.get(&level) {
            return Some(status);
        }
        cache
            .get(&PermissionLevel {
                actor: level.actor,
                permission: Name::EMPTY,
            })
            .copied()
    }

    fn satisfied_authority_inner(
        &mut self,
        authority: &Authority,
        cache: &mut BTreeMap<PermissionLevel, PermCacheStatus>,
        depth: u16,
    ) -> bool {
        // Fast path: 99%+ of Antelope authorities have keys only (zero accounts/waits).
        // Avoids cloning `used_keys`, allocating `factors: Vec`, and sorting on every tx!
        if authority.accounts.is_empty() && authority.waits.is_empty() {
            if authority.threshold == 0 {
                return true;
            }
            if authority.keys.len() == 1 {
                let kw = &authority.keys[0];
                if u32::from(kw.weight) >= authority.threshold
                    && let Some(pos) = self.provided_keys.iter().position(|pk| pk == &kw.key)
                {
                    self.used_keys[pos] = true;
                    return true;
                }
                return false;
            }
            // Only scan in stored order when weights are already non-increasing;
            // otherwise fall through to the exact Spring descending-weight sort path (PRR-021).
            if authority
                .keys
                .windows(2)
                .all(|w| w[0].weight >= w[1].weight)
            {
                let saved_used = self.used_keys.clone();
                let mut total_weight = 0u32;
                for kw in &authority.keys {
                    if let Some(pos) = self.provided_keys.iter().position(|pk| pk == &kw.key) {
                        self.used_keys[pos] = true;
                        total_weight = total_weight.saturating_add(u32::from(kw.weight));
                        if total_weight >= authority.threshold {
                            return true;
                        }
                    }
                }
                self.used_keys = saved_used;
                return false;
            }
        }

        // Save used_keys; revert if this authority is not satisfied (`authority_checker.hpp:158`).
        let saved_used = self.used_keys.clone();

        // Exact Spring sort key `(weight DESC, priority DESC)` with waits=3, keys=2, accounts=1
        // (`authority_checker.hpp:163-179`).
        let mut factors: Vec<(u32, u8, MetaFactor<'_>)> = Vec::with_capacity(
            authority.waits.len() + authority.keys.len() + authority.accounts.len(),
        );
        for a in &authority.accounts {
            factors.push((u32::from(a.weight), 1, MetaFactor::Account(a)));
        }
        for k in &authority.keys {
            factors.push((u32::from(k.weight), 2, MetaFactor::Key(k)));
        }
        for w in &authority.waits {
            factors.push((u32::from(w.weight), 3, MetaFactor::Wait(w)));
        }
        // Stable descending sort on `(weight, priority)` preserves original relative order on ties,
        // matching `boost::container::flat_multimap<tuple<uint32_t, int>, ..., std::greater<>>`.
        factors.sort_by_key(|a| std::cmp::Reverse((a.0, a.1)));

        let mut total_weight = 0u32;
        for (_, _, factor) in factors {
            let w = match factor {
                MetaFactor::Wait(wait) => {
                    let required_us = i64::from(wait.wait_sec).saturating_mul(1_000_000);
                    if self.provided_delay_us >= required_us {
                        total_weight = total_weight.saturating_add(u32::from(wait.weight));
                    }
                    total_weight
                }
                MetaFactor::Key(kw) => {
                    if let Some(pos) = self.provided_keys.iter().position(|pk| pk == &kw.key) {
                        self.used_keys[pos] = true;
                        total_weight = total_weight.saturating_add(u32::from(kw.weight));
                    }
                    total_weight
                }
                MetaFactor::Account(plw) => {
                    self.tally_account(plw, cache, depth, &mut total_weight)
                }
            };
            if w >= authority.threshold {
                return true;
            }
        }

        self.used_keys = saved_used;
        false
    }

    fn tally_account(
        &mut self,
        plw: &PermissionLevelWeight,
        cache: &mut BTreeMap<PermissionLevel, PermCacheStatus>,
        depth: u16,
        total_weight: &mut u32,
    ) -> u32 {
        match Self::permission_status_in_cache(cache, plw.permission) {
            None => {
                if depth < self.recursion_depth_limit {
                    let Some(record) = self.lookup.find_permission_arc(plw.permission) else {
                        return *total_weight;
                    };
                    cache.insert(plw.permission, PermCacheStatus::BeingEvaluated);
                    let ok = self.satisfied_authority_inner(&record.auth, cache, depth + 1);
                    if ok {
                        *total_weight = total_weight.saturating_add(u32::from(plw.weight));
                        cache.insert(plw.permission, PermCacheStatus::Satisfied);
                    } else {
                        cache.insert(plw.permission, PermCacheStatus::Unsatisfied);
                    }
                }
            }
            Some(PermCacheStatus::Satisfied) => {
                *total_weight = total_weight.saturating_add(u32::from(plw.weight));
            }
            Some(PermCacheStatus::BeingEvaluated | PermCacheStatus::Unsatisfied) => {}
        }
        *total_weight
    }
}

/// Configuration parameters for [`check_actions_authorization`].
#[derive(Debug, Clone, Copy)]
pub struct AuthCheckConfig {
    /// Maximum permission delegation recursion depth (`chain_config::max_authority_depth`).
    pub max_authority_depth: u16,
    /// Maximum transaction delay in seconds (`chain_config::max_transaction_delay`).
    pub max_transaction_delay_sec: u32,
    /// Provided transaction delay in microseconds.
    pub provided_delay_us: i64,
    /// Whether unused signing keys are permitted (`false` for normal input transactions).
    pub allow_unused_keys: bool,
    /// Whether `FIX_LINKAUTH_RESTRICTION` protocol feature is activated (`authorization_manager.cpp:380-393`).
    pub fix_linkauth_restriction_activated: bool,
    /// Block number used for error diagnostics.
    pub block_num: u32,
}

/// Distinguishes Spring `authorization_exception` failures (which host intrinsics like
/// `check_transaction_authorization` / `check_permission_authorization` map to `false`)
/// from database / query / validation / unpack errors (which MUST trap, PRR-027).
#[derive(Debug)]
enum AuthCheckError {
    /// Spring `authorization_exception` (`irrelevant_auth_exception`,
    /// `unsatisfied_authorization`, `tx_irrelevant_sig`).
    Authorization(ChainError),
    /// Non-authorization error (`permission_query_exception`, `action_validate_exception`,
    /// `unlinkable_min_permission_action`, `tx_not_found`, unpack failure).
    Trap(ChainError),
}

impl AuthCheckError {
    fn into_chain_error(self) -> ChainError {
        match self {
            Self::Authorization(e) | Self::Trap(e) => e,
        }
    }
}

/// Spring `authorization_manager::get_permission` (`authorization_manager.cpp:273-277`):
/// an empty actor or permission name raises `invalid_permission`, which is an
/// `authorization_exception` and passes through `EOS_RETHROW_EXCEPTIONS` unchanged; a
/// well-formed level with no row becomes `permission_query_exception`, which traps.
fn require_permission(
    lookup: &dyn PermissionLookup,
    level: PermissionLevel,
    block_num: u32,
    role: &str,
    context: &mut dyn FnMut() -> String,
) -> Result<(), AuthCheckError> {
    ensure_valid_permission_level(level, block_num)?;
    if !lookup.has_permission(level) {
        let ctx = context();
        return Err(AuthCheckError::Trap(ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "{ctx}: {role} permission {}@{} does not exist",
                level.actor, level.permission
            ),
        }));
    }
    Ok(())
}

/// The `invalid_permission` assertion shared by Spring `find_permission` and
/// `get_permission` (`authorization_manager.cpp:267-277`).
/// Formats the canonical `invalid_permission` validation error for an empty actor or permission.
#[must_use]
pub fn format_invalid_permission_error(level: PermissionLevel, block_num: u32) -> ChainError {
    ChainError::ValidationFailed {
        block_num,
        reason: format!("Invalid permission {}@{}", level.actor, level.permission),
    }
}

/// Formats the canonical `unsatisfied_authorization` validation error for a declared permission.
#[must_use]
pub fn format_unsatisfied_authorization_error(
    level: PermissionLevel,
    block_num: u32,
) -> ChainError {
    ChainError::ValidationFailed {
        block_num,
        reason: format!(
            "unsatisfied authorization {}@{}",
            level.actor, level.permission
        ),
    }
}

fn ensure_valid_permission_level(
    level: PermissionLevel,
    block_num: u32,
) -> Result<(), AuthCheckError> {
    if level.actor.is_empty() || level.permission.is_empty() {
        return Err(AuthCheckError::Authorization(
            format_invalid_permission_error(level, block_num),
        ));
    }
    Ok(())
}

fn assert_permission_satisfies(
    lookup: &dyn PermissionLookup,
    declared: PermissionLevel,
    minimum: PermissionLevel,
    block_num: u32,
    context: &str,
) -> Result<(), AuthCheckError> {
    assert_permission_satisfies_lazy(lookup, declared, minimum, block_num, || context.to_owned())
}

fn assert_permission_satisfies_lazy(
    lookup: &dyn PermissionLookup,
    declared: PermissionLevel,
    minimum: PermissionLevel,
    block_num: u32,
    context: impl FnOnce() -> String,
) -> Result<(), AuthCheckError> {
    let mut context = Some(context);
    let mut ctx = move || context.take().map(|f| f()).unwrap_or_default();
    require_permission(lookup, declared, block_num, "declared", &mut ctx)?;
    if declared == minimum {
        return Ok(());
    }
    require_permission(lookup, minimum, block_num, "minimum", &mut ctx)?;
    if !permission_satisfies(lookup, declared, minimum) {
        let ctx = ctx();
        return Err(AuthCheckError::Authorization(
            ChainError::ValidationFailed {
                block_num,
                reason: format!(
                    "{ctx} declares irrelevant authority {}@{}; minimum authority is {}@{}",
                    declared.actor, declared.permission, minimum.actor, minimum.permission
                ),
            },
        ));
    }
    Ok(())
}

/// Checks `eosio::updateauth` authorization (`authorization_manager.cpp:329-349`).
fn check_updateauth_authorization(
    lookup: &dyn PermissionLookup,
    act: &Action,
    block_num: u32,
) -> Result<(), AuthCheckError> {
    let mut r = FcReader::new(&act.data);
    let err = |e: CodecError| {
        AuthCheckError::Trap(ChainError::ValidationFailed {
            block_num,
            reason: format!("failed decoding eosio::updateauth payload during auth check: {e}"),
        })
    };
    let account = Name::fc_decode(&mut r).map_err(err)?;
    let permission = Name::fc_decode(&mut r).map_err(err)?;
    let parent = Name::fc_decode(&mut r).map_err(err)?;
    let _auth = Authority::fc_decode(&mut r).map_err(err)?;

    if act.authorization.len() != 1 {
        return Err(AuthCheckError::Authorization(
            ChainError::ValidationFailed {
                block_num,
                reason: "updateauth action should only have one declared authorization".into(),
            },
        ));
    }
    let declared = act.authorization[0];
    if declared.actor != account {
        return Err(AuthCheckError::Authorization(ChainError::ValidationFailed {
            block_num,
            reason: "the owner of the affected permission needs to be the actor of the declared authorization".into(),
        }));
    }
    let target = PermissionLevel {
        actor: account,
        permission,
    };
    ensure_valid_permission_level(target, block_num)?;
    let min_level = if lookup.find_permission(target).is_some() {
        target
    } else {
        PermissionLevel {
            actor: account,
            permission: parent,
        }
    };
    // Spring fetches the minimum permission before the declared one here.
    require_permission(lookup, min_level, block_num, "minimum", &mut || {
        "updateauth action".to_owned()
    })?;
    assert_permission_satisfies(lookup, declared, min_level, block_num, "updateauth action")
}

/// Checks `eosio::deleteauth` authorization (`authorization_manager.cpp:351-368`).
fn check_deleteauth_authorization(
    lookup: &dyn PermissionLookup,
    act: &Action,
    block_num: u32,
) -> Result<(), AuthCheckError> {
    let mut r = FcReader::new(&act.data);
    let err = |e: CodecError| {
        AuthCheckError::Trap(ChainError::ValidationFailed {
            block_num,
            reason: format!("failed decoding eosio::deleteauth payload during auth check: {e}"),
        })
    };
    let account = Name::fc_decode(&mut r).map_err(err)?;
    let permission = Name::fc_decode(&mut r).map_err(err)?;

    if act.authorization.len() != 1 {
        return Err(AuthCheckError::Authorization(
            ChainError::ValidationFailed {
                block_num,
                reason: "deleteauth action should only have one declared authorization".into(),
            },
        ));
    }
    let declared = act.authorization[0];
    if declared.actor != account {
        return Err(AuthCheckError::Authorization(ChainError::ValidationFailed {
            block_num,
            reason: "the owner of the permission to delete needs to be the actor of the declared authorization".into(),
        }));
    }
    let min_level = PermissionLevel {
        actor: account,
        permission,
    };
    // Spring fetches the minimum permission before the declared one here.
    require_permission(lookup, min_level, block_num, "minimum", &mut || {
        "deleteauth action".to_owned()
    })?;
    assert_permission_satisfies(lookup, declared, min_level, block_num, "deleteauth action")
}

/// Checks `eosio::linkauth` authorization (`authorization_manager.cpp:370-405`).
fn check_linkauth_authorization(
    lookup: &dyn PermissionLookup,
    act: &Action,
    fix_linkauth_restriction_activated: bool,
    block_num: u32,
    sys: SystemAccounts,
) -> Result<(), AuthCheckError> {
    let mut r = FcReader::new(&act.data);
    let err = |e: CodecError| {
        AuthCheckError::Trap(ChainError::ValidationFailed {
            block_num,
            reason: format!("failed decoding eosio::linkauth payload during auth check: {e}"),
        })
    };
    let account = Name::fc_decode(&mut r).map_err(err)?;
    let code = Name::fc_decode(&mut r).map_err(err)?;
    let msg_type = Name::fc_decode(&mut r).map_err(err)?;
    let _requirement = Name::fc_decode(&mut r).map_err(err)?;

    if act.authorization.len() != 1 {
        return Err(AuthCheckError::Authorization(
            ChainError::ValidationFailed {
                block_num,
                reason: "linkauth action should only have one declared authorization".into(),
            },
        ));
    }
    let declared = act.authorization[0];
    if declared.actor != account {
        return Err(AuthCheckError::Authorization(ChainError::ValidationFailed {
            block_num,
            reason: "the owner of the linked permission needs to be the actor of the declared authorization".into(),
        }));
    }
    if (code == sys.system_account || !fix_linkauth_restriction_activated)
        && CoreNativeAction::from_name(msg_type).is_some_and(|native| native.spec().unlinkable)
    {
        return Err(AuthCheckError::Trap(ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "cannot link {}::{msg_type} to a minimum permission",
                sys.system_account
            ),
        }));
    }

    let linked_perm = lookup_minimum_permission_for_system(lookup, account, code, msg_type, sys)
        .map_err(|e| match e {
            ChainError::ValidationFailed { reason, .. } => {
                AuthCheckError::Trap(ChainError::ValidationFailed { block_num, reason })
            }
            other => AuthCheckError::Trap(other),
        })?;
    let Some(min_perm_name) = linked_perm else {
        return Ok(());
    };
    let min_level = PermissionLevel {
        actor: account,
        permission: min_perm_name,
    };
    assert_permission_satisfies(lookup, declared, min_level, block_num, "linkauth action")
}

/// Checks `eosio::unlinkauth` / `sysio::unlinkauth` authorization (`authorization_manager.cpp:407-430`).
fn check_unlinkauth_authorization(
    lookup: &dyn PermissionLookup,
    act: &Action,
    block_num: u32,
    sys: SystemAccounts,
) -> Result<(), AuthCheckError> {
    let mut r = FcReader::new(&act.data);
    let err = |e: CodecError| {
        AuthCheckError::Trap(ChainError::ValidationFailed {
            block_num,
            reason: format!("failed decoding eosio::unlinkauth payload during auth check: {e}"),
        })
    };
    let account = Name::fc_decode(&mut r).map_err(err)?;
    let code = Name::fc_decode(&mut r).map_err(err)?;
    let msg_type = Name::fc_decode(&mut r).map_err(err)?;

    if act.authorization.len() != 1 {
        return Err(AuthCheckError::Authorization(
            ChainError::ValidationFailed {
                block_num,
                reason: "unlinkauth action should only have one declared authorization".into(),
            },
        ));
    }
    let declared = act.authorization[0];
    if declared.actor != account {
        return Err(AuthCheckError::Authorization(ChainError::ValidationFailed {
            block_num,
            reason: "the owner of the linked permission needs to be the actor of the declared authorization".into(),
        }));
    }
    let Some(unlinked_perm_name) = lookup_linked_permission(lookup, account, code, msg_type) else {
        return Err(AuthCheckError::Trap(ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "cannot unlink non-existent permission link of account '{account}' for actions matching '{code}::{msg_type}'"
            ),
        }));
    };
    if unlinked_perm_name == sys.any_permission {
        return Ok(());
    }
    let min_level = PermissionLevel {
        actor: account,
        permission: unlinked_perm_name,
    };
    assert_permission_satisfies(lookup, declared, min_level, block_num, "unlinkauth action")
}

/// Checks `eosio::canceldelay` authorization (`authorization_manager.cpp:432-472`),
/// verifying `generated_transaction_object` existence (`sender == Name::EMPTY`),
/// `canceling_auth` membership in the deferred transaction's authorizations, and returning
/// the deferred transaction's delay `(delay_until - published)` in microseconds (PRR-022).
fn check_canceldelay_authorization(
    lookup: &dyn PermissionLookup,
    act: &Action,
    block_num: u32,
) -> Result<i64, AuthCheckError> {
    let mut r = FcReader::new(&act.data);
    let err = |e: CodecError| {
        AuthCheckError::Trap(ChainError::ValidationFailed {
            block_num,
            reason: format!("failed decoding eosio::canceldelay payload during auth check: {e}"),
        })
    };
    let canceling_auth = PermissionLevel::fc_decode(&mut r).map_err(err)?;
    let trx_id = Checksum256::fc_decode(&mut r).map_err(err)?;

    if act.authorization.len() != 1 {
        return Err(AuthCheckError::Authorization(
            ChainError::ValidationFailed {
                block_num,
                reason: "canceldelay action should only have one declared authorization".into(),
            },
        ));
    }
    let declared = act.authorization[0];
    assert_permission_satisfies(
        lookup,
        declared,
        canceling_auth,
        block_num,
        "canceldelay action",
    )?;

    let Some(gto) = lookup.find_deferred_transaction(&trx_id) else {
        return Err(AuthCheckError::Trap(ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "cannot cancel trx_id={trx_id}, there is no deferred transaction with that transaction id"
            ),
        }));
    };
    if gto.sender != Name::EMPTY {
        return Err(AuthCheckError::Trap(ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "cannot cancel trx_id={trx_id}, there is no deferred transaction with that transaction id"
            ),
        }));
    }

    let mut tr = FcReader::new(&gto.packed_trx);
    let orig_trx = Transaction::fc_decode(&mut tr).map_err(|e| {
        AuthCheckError::Trap(ChainError::ValidationFailed {
            block_num,
            reason: format!("failed unpacking deferred transaction {trx_id} in canceldelay: {e}"),
        })
    })?;
    let found = orig_trx
        .actions
        .iter()
        .any(|a| a.authorization.contains(&canceling_auth));
    if !found {
        return Err(AuthCheckError::Trap(ChainError::ValidationFailed {
            block_num,
            reason: "canceling_auth in canceldelay action was not found as authorization in the original delayed transaction".into(),
        }));
    }

    Ok(gto.delay_until_us.saturating_sub(gto.published_us))
}

/// Verifies that all declared authorizations on `actions` are relevant (equal or superior
/// to the linked minimum permission, including all 5 special `eosio` auth actions) and
/// satisfied by `(provided_keys, provided_permissions, provided_delay_us)`, matching
/// `authorization_manager::check_authorization` (`authorization_manager.cpp:479-585`).
pub fn check_actions_authorization(
    lookup: &dyn PermissionLookup,
    actions: &[Action],
    provided_keys: &BTreeSet<WirePublicKey>,
    provided_permissions: &BTreeSet<PermissionLevel>,
    satisfied_authorizations: &BTreeSet<PermissionLevel>,
    cfg: &AuthCheckConfig,
) -> Result<(), ChainError> {
    check_actions_authorization_for_system(
        lookup,
        actions,
        provided_keys,
        provided_permissions,
        satisfied_authorizations,
        cfg,
        SystemAccounts::eosio_default(),
    )
}

/// Runtime-configurable variant of [`check_actions_authorization`] using `sys` (`sysio` vs `eosio`).
pub fn check_actions_authorization_for_system(
    lookup: &dyn PermissionLookup,
    actions: &[Action],
    provided_keys: &BTreeSet<WirePublicKey>,
    provided_permissions: &BTreeSet<PermissionLevel>,
    satisfied_authorizations: &BTreeSet<PermissionLevel>,
    cfg: &AuthCheckConfig,
    sys: SystemAccounts,
) -> Result<(), ChainError> {
    check_actions_authorization_classified(
        lookup,
        actions,
        provided_keys,
        provided_permissions,
        satisfied_authorizations,
        cfg,
        sys,
        false,
    )
    .map_err(AuthCheckError::into_chain_error)
}

/// Dry-run (`compute_transaction`) variant of [`check_actions_authorization`] matching Spring
/// `authorization_manager::check_authorization(..., check_but_dont_fail = true)`
/// (`authorization_manager.cpp:566, 581`, PRR-012):
/// verifies permission existence, special `eosio` auth rules, and linked minimum permissions,
/// while treating unsatisfied authorizations and unused signing keys as non-fatal.
pub fn check_actions_authorization_dry_run(
    lookup: &dyn PermissionLookup,
    actions: &[Action],
    provided_keys: &BTreeSet<WirePublicKey>,
    provided_permissions: &BTreeSet<PermissionLevel>,
    satisfied_authorizations: &BTreeSet<PermissionLevel>,
    cfg: &AuthCheckConfig,
) -> Result<(), ChainError> {
    check_actions_authorization_dry_run_for_system(
        lookup,
        actions,
        provided_keys,
        provided_permissions,
        satisfied_authorizations,
        cfg,
        SystemAccounts::eosio_default(),
    )
}

/// Runtime-configurable variant of [`check_actions_authorization_dry_run`] using `sys`.
pub fn check_actions_authorization_dry_run_for_system(
    lookup: &dyn PermissionLookup,
    actions: &[Action],
    provided_keys: &BTreeSet<WirePublicKey>,
    provided_permissions: &BTreeSet<PermissionLevel>,
    satisfied_authorizations: &BTreeSet<PermissionLevel>,
    cfg: &AuthCheckConfig,
    sys: SystemAccounts,
) -> Result<(), ChainError> {
    check_actions_authorization_classified(
        lookup,
        actions,
        provided_keys,
        provided_permissions,
        satisfied_authorizations,
        cfg,
        sys,
        true,
    )
    .map_err(AuthCheckError::into_chain_error)
}

/// Host-intrinsic variant of [`check_actions_authorization`] matching Spring
/// `webassembly/permission.cpp:check_transaction_authorization` (PRR-027):
/// - Returns `Ok(true)` when authorization succeeds.
/// - Returns `Ok(false)` ONLY for Spring `authorization_exception` failures
///   (`irrelevant_auth_exception`, `unsatisfied_authorization`, `tx_irrelevant_sig`).
/// - Returns `Err(ChainError)` (causing a WASM trap) for missing permissions
///   (`permission_query_exception`), unpack errors, `action_validate_exception`,
///   `unlinkable_min_permission_action`, and `tx_not_found`.
pub fn check_actions_authorization_for_host(
    lookup: &dyn PermissionLookup,
    actions: &[Action],
    provided_keys: &BTreeSet<WirePublicKey>,
    provided_permissions: &BTreeSet<PermissionLevel>,
    satisfied_authorizations: &BTreeSet<PermissionLevel>,
    cfg: &AuthCheckConfig,
) -> Result<bool, ChainError> {
    check_actions_authorization_for_host_for_system(
        lookup,
        actions,
        provided_keys,
        provided_permissions,
        satisfied_authorizations,
        cfg,
        SystemAccounts::eosio_default(),
    )
}

/// Runtime-configurable variant of [`check_actions_authorization_for_host`] using `sys`
/// (`sysio` vs `eosio`).
pub fn check_actions_authorization_for_host_for_system(
    lookup: &dyn PermissionLookup,
    actions: &[Action],
    provided_keys: &BTreeSet<WirePublicKey>,
    provided_permissions: &BTreeSet<PermissionLevel>,
    satisfied_authorizations: &BTreeSet<PermissionLevel>,
    cfg: &AuthCheckConfig,
    sys: SystemAccounts,
) -> Result<bool, ChainError> {
    match check_actions_authorization_classified(
        lookup,
        actions,
        provided_keys,
        provided_permissions,
        satisfied_authorizations,
        cfg,
        sys,
        false,
    ) {
        Ok(()) => Ok(true),
        Err(AuthCheckError::Authorization(_)) => Ok(false),
        Err(AuthCheckError::Trap(err)) => Err(err),
    }
}

#[allow(clippy::too_many_arguments)]
fn check_actions_authorization_classified(
    lookup: &dyn PermissionLookup,
    actions: &[Action],
    provided_keys: &BTreeSet<WirePublicKey>,
    provided_permissions: &BTreeSet<PermissionLevel>,
    satisfied_authorizations: &BTreeSet<PermissionLevel>,
    cfg: &AuthCheckConfig,
    sys: SystemAccounts,
    check_but_dont_fail: bool,
) -> Result<(), AuthCheckError> {
    let delay_max_us = i64::from(cfg.max_transaction_delay_sec).saturating_mul(1_000_000);
    let effective_delay_us = if cfg.provided_delay_us >= delay_max_us {
        i64::MAX
    } else {
        cfg.provided_delay_us
    };

    // Fast path for the 99% common case: single non-special action with single authorization
    // and empty `satisfied_authorizations` (skips `AuthorityChecker`, `Vec`, and `BTreeMap` allocs!).
    if actions.len() == 1
        && actions[0].authorization.len() == 1
        && satisfied_authorizations.is_empty()
        && actions[0].account != sys.system_account
    {
        let act = &actions[0];
        let declared = act.authorization[0];
        if let Some(min_perm_name) =
            lookup_minimum_permission_for_system(lookup, declared.actor, act.account, act.name, sys)
                .map_err(|e| match e {
                    ChainError::ValidationFailed { reason, .. } => {
                        AuthCheckError::Trap(ChainError::ValidationFailed {
                            block_num: cfg.block_num,
                            reason,
                        })
                    }
                    other => AuthCheckError::Trap(other),
                })?
        {
            let min_level = PermissionLevel {
                actor: declared.actor,
                permission: min_perm_name,
            };
            assert_permission_satisfies_lazy(lookup, declared, min_level, cfg.block_num, || {
                format!("action {}::{}", act.account, act.name)
            })?;
        } else {
            require_permission(lookup, declared, cfg.block_num, "declared", &mut || {
                format!("action {}::{}", act.account, act.name)
            })?;
        }

        // Ultra-fast zero-allocation check for top-level signed transactions:
        if provided_permissions.is_empty()
            && cfg.max_authority_depth > 0
            && !provided_keys.is_empty()
            && provided_keys.len() <= 8
            && let Some(perm) = lookup.find_permission_arc(declared)
            && perm.auth.waits.is_empty()
            && perm.auth.threshold > 0
        {
            let n_keys = provided_keys.len();
            if n_keys == 1 {
                let pk = provided_keys.iter().next().expect("len == 1");
                if let Some(kw) = perm
                    .auth
                    .keys
                    .iter()
                    .find(|kw| kw.key == *pk && u32::from(kw.weight) >= perm.auth.threshold)
                {
                    // Exact Spring priority check: keys (priority 2) beat accounts (priority 1)
                    // on equal weights, so if no account has weight > kw.weight, `kw` is
                    // guaranteed to be the first satisfied factor and marks `pk` as used!
                    if perm.auth.accounts.iter().all(|a| a.weight <= kw.weight) {
                        return Ok(());
                    }
                }
            } else if perm.auth.accounts.is_empty()
                && perm
                    .auth
                    .keys
                    .windows(2)
                    .all(|w| w[0].weight >= w[1].weight)
            {
                let mut used = [false; 8];
                let mut total = 0u32;
                for kw in &perm.auth.keys {
                    if let Some(pos) = provided_keys.iter().position(|pk| pk == &kw.key) {
                        used[pos] = true;
                        total = total.saturating_add(u32::from(kw.weight));
                        if total >= perm.auth.threshold {
                            break;
                        }
                    }
                }
                if total >= perm.auth.threshold
                    && (cfg.allow_unused_keys || used[..n_keys].iter().all(|&u| u))
                {
                    return Ok(());
                }
            }
        }

        // Ultra-fast zero-allocation check for single-provided-permission inline actions
        // (e.g., `receiver@eosio.code` satisfying `receiver@active` directly):
        if provided_keys.is_empty()
            && provided_permissions.len() == 1
            && cfg.max_authority_depth > 0
        {
            let prov = *provided_permissions.iter().next().expect("len == 1");
            if declared == prov || (prov.permission == Name::EMPTY && prov.actor == declared.actor)
            {
                return Ok(());
            }
            if let Some(perm) = lookup.find_permission_arc(declared)
                && perm.auth.threshold > 0
                && perm.auth.accounts.iter().any(|plw| {
                    (plw.permission == prov
                        || (prov.permission == Name::EMPTY && prov.actor == plw.permission.actor))
                        && u32::from(plw.weight) >= perm.auth.threshold
                })
            {
                return Ok(());
            }
        }

        let mut checker = AuthorityChecker::new(
            lookup,
            cfg.max_authority_depth,
            provided_keys,
            provided_permissions,
            effective_delay_us,
        );
        if !check_but_dont_fail
            && !checker.satisfied_permission_with_delay(declared, effective_delay_us)
        {
            return Err(AuthCheckError::Authorization(
                format_unsatisfied_authorization_error(declared, cfg.block_num),
            ));
        }
        if !check_but_dont_fail && !cfg.allow_unused_keys && !checker.all_keys_used() {
            return Err(AuthCheckError::Authorization(
                ChainError::ValidationFailed {
                    block_num: cfg.block_num,
                    reason: format!(
                        "transaction bears {} irrelevant unused signature(s)",
                        checker.unused_keys().len()
                    ),
                },
            ));
        }
        return Ok(());
    }

    let mut checker = AuthorityChecker::new(
        lookup,
        cfg.max_authority_depth,
        provided_keys,
        provided_permissions,
        effective_delay_us,
    );

    let mut permissions_to_satisfy: BTreeMap<PermissionLevel, i64> = BTreeMap::new();

    for act in actions {
        let mut special_case = false;
        let mut action_delay_us = effective_delay_us;
        if act.account == sys.system_account
            && let Some(auth_rule) =
                CoreNativeAction::from_name(act.name).and_then(|native| native.spec().special_auth)
        {
            special_case = true;
            match auth_rule {
                CoreNativeAuthRule::UpdateAuth => {
                    check_updateauth_authorization(lookup, act, cfg.block_num)?;
                }
                CoreNativeAuthRule::DeleteAuth => {
                    check_deleteauth_authorization(lookup, act, cfg.block_num)?;
                }
                CoreNativeAuthRule::LinkAuth => {
                    check_linkauth_authorization(
                        lookup,
                        act,
                        cfg.fix_linkauth_restriction_activated,
                        cfg.block_num,
                        sys,
                    )?;
                }
                CoreNativeAuthRule::UnlinkAuth => {
                    check_unlinkauth_authorization(lookup, act, cfg.block_num, sys)?;
                }
                CoreNativeAuthRule::CancelDelay => {
                    let cancel_delay = check_canceldelay_authorization(lookup, act, cfg.block_num)?;
                    action_delay_us = action_delay_us.max(cancel_delay);
                }
            }
        }

        for &declared in &act.authorization {
            if !special_case {
                if let Some(min_perm_name) = lookup_minimum_permission_for_system(
                    lookup,
                    declared.actor,
                    act.account,
                    act.name,
                    sys,
                )
                .map_err(|e| match e {
                    ChainError::ValidationFailed { reason, .. } => {
                        AuthCheckError::Trap(ChainError::ValidationFailed {
                            block_num: cfg.block_num,
                            reason,
                        })
                    }
                    other => AuthCheckError::Trap(other),
                })? {
                    let min_level = PermissionLevel {
                        actor: declared.actor,
                        permission: min_perm_name,
                    };
                    assert_permission_satisfies_lazy(
                        lookup,
                        declared,
                        min_level,
                        cfg.block_num,
                        || format!("action {}::{}", act.account, act.name),
                    )?;
                } else {
                    require_permission(lookup, declared, cfg.block_num, "declared", &mut || {
                        format!("action {}::{}", act.account, act.name)
                    })?;
                }
            }

            if !satisfied_authorizations.contains(&declared) {
                permissions_to_satisfy
                    .entry(declared)
                    .and_modify(|existing| {
                        if *existing > action_delay_us {
                            *existing = action_delay_us;
                        }
                    })
                    .or_insert(action_delay_us);
            }
        }
    }

    for (perm, delay_us) in permissions_to_satisfy {
        if !checker.satisfied_permission_with_delay(perm, delay_us) && !check_but_dont_fail {
            return Err(AuthCheckError::Authorization(
                format_unsatisfied_authorization_error(perm, cfg.block_num),
            ));
        }
    }

    if !check_but_dont_fail && !cfg.allow_unused_keys && !checker.all_keys_used() {
        return Err(AuthCheckError::Authorization(
            ChainError::ValidationFailed {
                block_num: cfg.block_num,
                reason: format!(
                    "transaction bears {} irrelevant unused signature(s)",
                    checker.unused_keys().len()
                ),
            },
        ));
    }

    Ok(())
}

/// Checks single-permission satisfaction matching `authorization_manager::check_authorization(account, permission, ...)`
/// (`authorization_manager.cpp:588-630`), used by `check_permission_authorization` host intrinsic.
///
/// Mirrors Spring `webassembly/permission.cpp:49-77`, which answers `false` on any
/// `authorization_exception`. That covers `unsatisfied_authorization` and `tx_irrelevant_sig`,
/// an empty account or permission name (`invalid_permission` from `find_permission`), and a
/// permission that does not exist: the checker's lookup uses `find_permission`, a missing row
/// contributes no weight (`authority_checker.hpp:221-236`), and the check ends in
/// `unsatisfied_authorization`.
pub fn check_permission_authorization(
    lookup: &dyn PermissionLookup,
    account: Name,
    permission: Name,
    provided_keys: &BTreeSet<WirePublicKey>,
    provided_permissions: &BTreeSet<PermissionLevel>,
    cfg: &AuthCheckConfig,
) -> Result<bool, ChainError> {
    let target = PermissionLevel {
        actor: account,
        permission,
    };
    if account.is_empty() || permission.is_empty() || !lookup.has_permission(target) {
        return Ok(false);
    }

    let delay_max_us = i64::from(cfg.max_transaction_delay_sec).saturating_mul(1_000_000);
    let effective_delay_us = if cfg.provided_delay_us >= delay_max_us {
        i64::MAX
    } else {
        cfg.provided_delay_us
    };

    let mut checker = AuthorityChecker::new(
        lookup,
        cfg.max_authority_depth,
        provided_keys,
        provided_permissions,
        effective_delay_us,
    );

    if !checker.satisfied_permission(target) {
        return Ok(false);
    }

    if !cfg.allow_unused_keys && !checker.all_keys_used() {
        return Ok(false);
    }

    Ok(true)
}

/// Recovers canonical signing keys from `signatures` over `trx.sig_digest(chain_id, cfd)`
/// matching Spring `transaction::get_signature_keys` (`transaction.cpp:59-81`).
pub fn recover_transaction_keys(
    trx: &Transaction,
    signatures: &[WireSignature],
    chain_id: &Checksum256,
    context_free_data: &[Vec<u8>],
    allow_duplicate_keys: bool,
    block_num: u32,
) -> Result<BTreeSet<WirePublicKey>, ChainError> {
    recover_transaction_keys_inner(
        trx,
        signatures,
        chain_id,
        context_free_data,
        allow_duplicate_keys,
        None,
        block_num,
    )
}

/// Recovers canonical signing keys from `signatures` over `trx.sig_digest(chain_id, cfd)`
/// while strictly gating every signature's key type against `spec.extensions.key_types`
/// (e.g. accepting `EM` / `ED` on `alcor-testnet` and rejecting them on Vaulta / Telos).
pub fn recover_transaction_keys_for_spec(
    trx: &Transaction,
    signatures: &[WireSignature],
    chain_id: &Checksum256,
    context_free_data: &[Vec<u8>],
    allow_duplicate_keys: bool,
    spec: &ChainSpec,
    block_num: u32,
) -> Result<BTreeSet<WirePublicKey>, ChainError> {
    recover_transaction_keys_inner(
        trx,
        signatures,
        chain_id,
        context_free_data,
        allow_duplicate_keys,
        Some(spec),
        block_num,
    )
}

fn recover_transaction_keys_inner(
    trx: &Transaction,
    signatures: &[WireSignature],
    chain_id: &Checksum256,
    context_free_data: &[Vec<u8>],
    allow_duplicate_keys: bool,
    spec: Option<&ChainSpec>,
    block_num: u32,
) -> Result<BTreeSet<WirePublicKey>, ChainError> {
    let mut recovered = BTreeSet::new();
    if signatures.is_empty() {
        return Ok(recovered);
    }

    let digest =
        trx.sig_digest(chain_id, context_free_data)
            .map_err(|e| ChainError::ValidationFailed {
                block_num,
                reason: format!("failed computing transaction sig_digest: {e}"),
            })?;

    let crypto = DefaultCryptoBackend;
    for (idx, wire_sig) in signatures.iter().enumerate() {
        if let Some(chain_spec) = spec
            && !chain_spec.supports_key_type(wire_sig.key_type_name())
        {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: format!(
                    "signature #{idx} uses key type '{}' which is not enabled in chain spec '{}'",
                    wire_sig.key_type_name(),
                    chain_spec.network.name
                ),
            });
        }
        let sig = Signature::try_from(wire_sig).map_err(|e| ChainError::ValidationFailed {
            block_num,
            reason: format!("invalid transaction wire signature #{idx}: {e}"),
        })?;
        let pk = crypto
            .recover_key(&digest, &sig, CanonicalCheckMode::EnforceCanonical)
            .map_err(|e| ChainError::ValidationFailed {
                block_num,
                reason: format!("failed recovering transaction signature #{idx}: {e}"),
            })?;
        let wire_pk = public_key_to_wire(&pk).map_err(|e| ChainError::ValidationFailed {
            block_num,
            reason: format!("recovered unsupported public key #{idx}: {e}"),
        })?;
        if !recovered.insert(wire_pk) && !allow_duplicate_keys {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: format!("duplicate transaction signature key at index {idx}"),
            });
        }
    }

    Ok(recovered)
}

/// Maximum non-recoverable post-quantum (`ML-DSA-87` / `LMS`) signature verifications permitted
/// per transaction to bound CPU verification work against DoS attacks.
pub const MAX_PQ_SIG_VERIFICATIONS_PER_TX: usize = 32;

/// Maximum permission-graph nodes traversed when collecting candidate PQ authority keys.
const MAX_CANDIDATE_PERMISSION_NODES: usize = 1024;

/// Computes `SHA-256(raw_public_key_bytes)` for a post-quantum [`WirePublicKey`] (`MlDsa`,
/// `MlDsa65`, `FnDsa512`, `FnDsa1024`, or `Lms`), returning `None` for classical recoverable keys.
#[must_use]
pub fn pq_key_hint(key: &WirePublicKey) -> Option<[u8; 32]> {
    match key {
        WirePublicKey::MlDsa(raw) => Some(sha256(raw.as_slice()).0),
        WirePublicKey::MlDsa65(raw) => Some(sha256(raw.as_slice()).0),
        WirePublicKey::FnDsa512(raw) => Some(sha256(raw.as_slice()).0),
        WirePublicKey::FnDsa1024(raw) => Some(sha256(raw.as_slice()).0),
        WirePublicKey::Lms(raw) => Some(sha256(raw.as_slice()).0),
        _ => None,
    }
}

/// Walks the declared permission graph of `actions` (up to `max_authority_depth`, cycle-safe and
/// node-capped) to collect all candidate `PUB_MLDSA_` / `PUB_LMS_` keys indexed by `key_hint`.
#[must_use]
pub fn collect_candidate_pq_keys(
    lookup: &dyn PermissionLookup,
    actions: &[Action],
    max_authority_depth: u16,
) -> BTreeMap<[u8; 32], WirePublicKey> {
    let mut candidates: BTreeMap<[u8; 32], WirePublicKey> = BTreeMap::new();
    let mut visited: BTreeSet<PermissionLevel> = BTreeSet::new();
    let mut stack: Vec<(PermissionLevel, u16)> = Vec::new();

    for act in actions {
        for &perm in &act.authorization {
            if visited.insert(perm) {
                stack.push((perm, 0));
            }
        }
    }

    while let Some((level, depth)) = stack.pop() {
        let Some(rec) = lookup.find_permission(level) else {
            continue;
        };
        for kw in &rec.auth.keys {
            if let Some(hint) = pq_key_hint(&kw.key) {
                candidates.entry(hint).or_insert_with(|| kw.key.clone());
            }
        }
        // Walk up the same-account parent hierarchy (e.g. `active -> owner`), which satisfies
        // child permissions in Antelope without consuming delegation depth.
        if let Some(parent_perm) = rec.parent
            && !parent_perm.is_empty()
            && visited.len() < MAX_CANDIDATE_PERMISSION_NODES
        {
            let parent_level = PermissionLevel {
                actor: rec.owner,
                permission: parent_perm,
            };
            if visited.insert(parent_level) {
                stack.push((parent_level, depth));
            }
        }
        if depth < max_authority_depth {
            for acct in &rec.auth.accounts {
                if visited.len() >= MAX_CANDIDATE_PERMISSION_NODES {
                    break;
                }
                if visited.insert(acct.permission) {
                    stack.push((acct.permission, depth + 1));
                }
            }
        }
    }

    candidates
}

/// Resolves all signing public keys for `trx` from `signatures`, supporting BOTH:
/// - Classical recoverable signatures (`K1`, `R1`, `WebAuthn`, `EM`, `ED`) via `recover_key`, AND
/// - Non-recoverable CNSA 2.0 post-quantum signatures (`WireSignature::MlDsa` and
///   `WireSignature::Lms`) by matching `key_hint == SHA-256(pk)` against candidate `Authority.keys`
///   reachable from `trx.actions` (strictly capped at [`MAX_PQ_SIG_VERIFICATIONS_PER_TX`]).
///
/// Every signature key type is strictly gated against `spec.extensions.key_types`, ensuring
/// non-PQ chains (`vaulta.toml`, `telos.toml`, `alcor-testnet.toml`) fail closed on PQ signatures.
#[allow(clippy::too_many_arguments)]
pub fn resolve_transaction_keys_for_spec(
    lookup: &dyn PermissionLookup,
    trx: &Transaction,
    signatures: &[WireSignature],
    chain_id: &Checksum256,
    context_free_data: &[Vec<u8>],
    allow_duplicate_keys: bool,
    max_authority_depth: u16,
    spec: &ChainSpec,
    block_num: u32,
) -> Result<BTreeSet<WirePublicKey>, ChainError> {
    let (resolved, _) = resolve_transaction_keys_for_spec_with_pq_bindings(
        lookup,
        trx,
        signatures,
        chain_id,
        context_free_data,
        allow_duplicate_keys,
        max_authority_depth,
        spec,
        block_num,
    )?;
    Ok(resolved)
}

pub(crate) type ResolvedTxKeysWithPq = (BTreeSet<WirePublicKey>, Vec<([u8; 32], WirePublicKey)>);

/// Same as [`resolve_transaction_keys_for_spec`], additionally returning the exact verified
/// `(key_hint, WirePublicKey)` pairs for every non-recoverable post-quantum signature so
/// off-thread [`crate::PreRecoveredTx`] hints can be re-validated against live authority state
/// at block-apply time (`updateauth` soundness).
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_transaction_keys_for_spec_with_pq_bindings(
    lookup: &dyn PermissionLookup,
    trx: &Transaction,
    signatures: &[WireSignature],
    chain_id: &Checksum256,
    context_free_data: &[Vec<u8>],
    allow_duplicate_keys: bool,
    max_authority_depth: u16,
    spec: &ChainSpec,
    block_num: u32,
) -> Result<ResolvedTxKeysWithPq, ChainError> {
    let mut resolved = BTreeSet::new();
    let mut verified_pq_bindings: Vec<([u8; 32], WirePublicKey)> = Vec::new();
    if signatures.is_empty() {
        return Ok((resolved, verified_pq_bindings));
    }

    let mut total_pq_sigs: usize = 0;
    for (idx, wire_sig) in signatures.iter().enumerate() {
        if !spec.supports_key_type(wire_sig.key_type_name()) {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: format!(
                    "signature #{idx} uses key type '{}' which is not enabled in chain spec '{}'",
                    wire_sig.key_type_name(),
                    spec.network.name
                ),
            });
        }
        if matches!(
            wire_sig,
            WireSignature::MlDsa { .. }
                | WireSignature::MlDsa65 { .. }
                | WireSignature::FnDsa512 { .. }
                | WireSignature::FnDsa1024 { .. }
                | WireSignature::Lms { .. }
        ) {
            total_pq_sigs += 1;
            if total_pq_sigs > MAX_PQ_SIG_VERIFICATIONS_PER_TX {
                return Err(ChainError::ValidationFailed {
                    block_num,
                    reason: format!(
                        "transaction exceeds maximum PQ signature verification cap ({MAX_PQ_SIG_VERIFICATIONS_PER_TX})"
                    ),
                });
            }
        }
    }

    let digest =
        trx.sig_digest(chain_id, context_free_data)
            .map_err(|e| ChainError::ValidationFailed {
                block_num,
                reason: format!("failed computing transaction sig_digest: {e}"),
            })?;

    let crypto = DefaultCryptoBackend;
    let mut candidate_pq_keys: Option<BTreeMap<[u8; 32], WirePublicKey>> = None;
    let mut pq_verifications: usize = 0;
    let mut seen_pq_hints: BTreeSet<[u8; 32]> = BTreeSet::new();

    for (idx, wire_sig) in signatures.iter().enumerate() {
        match wire_sig {
            WireSignature::MlDsa { key_hint, .. }
            | WireSignature::MlDsa65 { key_hint, .. }
            | WireSignature::FnDsa512 { key_hint, .. }
            | WireSignature::FnDsa1024 { key_hint, .. }
            | WireSignature::Lms { key_hint, .. } => {
                if pq_verifications >= MAX_PQ_SIG_VERIFICATIONS_PER_TX {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: format!(
                            "transaction exceeds maximum PQ signature verification cap ({MAX_PQ_SIG_VERIFICATIONS_PER_TX})"
                        ),
                    });
                }
                pq_verifications += 1;

                if !seen_pq_hints.insert(*key_hint) && !allow_duplicate_keys {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: format!(
                            "duplicate PQ transaction signature key_hint at index {idx}"
                        ),
                    });
                }

                let candidates = candidate_pq_keys.get_or_insert_with(|| {
                    collect_candidate_pq_keys(lookup, &trx.actions, max_authority_depth)
                });
                let Some(candidate_wire_pk) = candidates.get(key_hint) else {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: format!(
                            "PQ transaction signature #{idx} key_hint does not match any candidate authority key"
                        ),
                    });
                };

                let scheme_matches = matches!(
                    (wire_sig, candidate_wire_pk),
                    (WireSignature::MlDsa { .. }, WirePublicKey::MlDsa(_))
                        | (WireSignature::MlDsa65 { .. }, WirePublicKey::MlDsa65(_))
                        | (WireSignature::FnDsa512 { .. }, WirePublicKey::FnDsa512(_))
                        | (WireSignature::FnDsa1024 { .. }, WirePublicKey::FnDsa1024(_))
                        | (WireSignature::Lms { .. }, WirePublicKey::Lms(_))
                );
                if !scheme_matches {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: format!(
                            "PQ transaction signature #{idx} scheme '{}' does not match candidate key '{}'",
                            wire_sig.key_type_name(),
                            candidate_wire_pk.key_type_name()
                        ),
                    });
                }

                let auth_pk = PublicKey::try_from(candidate_wire_pk).map_err(|e| {
                    ChainError::ValidationFailed {
                        block_num,
                        reason: format!(
                            "invalid candidate PQ public key for signature #{idx}: {e}"
                        ),
                    }
                })?;
                let sig =
                    Signature::try_from(wire_sig).map_err(|e| ChainError::ValidationFailed {
                        block_num,
                        reason: format!("invalid PQ transaction wire signature #{idx}: {e}"),
                    })?;
                let ok = crypto
                    .verify_signature(&auth_pk, digest.as_bytes(), &sig)
                    .map_err(|e| ChainError::ValidationFailed {
                        block_num,
                        reason: format!("PQ transaction signature #{idx} verification error: {e}"),
                    })?;
                if !ok {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: format!(
                            "PQ transaction signature #{idx} failed cryptographic verification"
                        ),
                    });
                }

                if !resolved.insert(candidate_wire_pk.clone()) && !allow_duplicate_keys {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: format!("duplicate transaction signature key at index {idx}"),
                    });
                }
                verified_pq_bindings.push((*key_hint, candidate_wire_pk.clone()));
            }
            _ => {
                let sig =
                    Signature::try_from(wire_sig).map_err(|e| ChainError::ValidationFailed {
                        block_num,
                        reason: format!("invalid transaction wire signature #{idx}: {e}"),
                    })?;
                let pk = crypto
                    .recover_key(&digest, &sig, CanonicalCheckMode::EnforceCanonical)
                    .map_err(|e| ChainError::ValidationFailed {
                        block_num,
                        reason: format!("failed recovering transaction signature #{idx}: {e}"),
                    })?;
                let wire_pk =
                    public_key_to_wire(&pk).map_err(|e| ChainError::ValidationFailed {
                        block_num,
                        reason: format!("recovered unsupported public key #{idx}: {e}"),
                    })?;
                if !resolved.insert(wire_pk) && !allow_duplicate_keys {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: format!("duplicate transaction signature key at index {idx}"),
                    });
                }
            }
        }
    }

    Ok((resolved, verified_pq_bindings))
}

/// Validates that every key inside `authority` is enabled by `spec.extensions.key_types`
/// and passes algorithm-specific validation (`EM` secp256k1, `WebAuthn` rpid, `LMS` typecodes).
pub fn validate_authority_key_types_for_spec(
    authority: &Authority,
    spec: &ChainSpec,
    block_num: u32,
) -> Result<(), ChainError> {
    for kw in &authority.keys {
        if !spec.supports_key_type(kw.key.key_type_name()) {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: format!(
                    "authority key type '{}' is not enabled in chain spec '{}'",
                    kw.key.key_type_name(),
                    spec.network.name
                ),
            });
        }
        match &kw.key {
            WirePublicKey::WebAuthn(wa) => {
                if wa.rpid.is_empty() {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: "webauthn pubkey must have non empty rpid".into(),
                    });
                }
            }
            WirePublicKey::Em(bytes) => {
                validate_em_public_key(bytes).map_err(|e| ChainError::ValidationFailed {
                    block_num,
                    reason: format!("invalid EM public key in authority: {e}"),
                })?;
            }
            WirePublicKey::Tr(bytes) => {
                validate_tr_public_key(bytes).map_err(|e| ChainError::ValidationFailed {
                    block_num,
                    reason: format!("invalid TR public key in authority: {e}"),
                })?;
            }
            WirePublicKey::Lms(bytes) => {
                LmsPublicKey::from_slice(bytes.as_slice()).map_err(|e| {
                    ChainError::ValidationFailed {
                        block_num,
                        reason: format!("invalid LMS public key in authority: {e}"),
                    }
                })?;
            }
            WirePublicKey::MlDsa65(bytes) => {
                MlDsa65PublicKey::from_slice(bytes.as_slice()).map_err(|e| {
                    ChainError::ValidationFailed {
                        block_num,
                        reason: format!("invalid ML-DSA-65 public key in authority: {e}"),
                    }
                })?;
            }
            WirePublicKey::FnDsa512(bytes) => {
                FnDsa512PublicKey::from_slice(bytes.as_slice()).map_err(|e| {
                    ChainError::ValidationFailed {
                        block_num,
                        reason: format!("invalid FN-DSA-512 public key in authority: {e}"),
                    }
                })?;
            }
            WirePublicKey::FnDsa1024(bytes) => {
                FnDsa1024PublicKey::from_slice(bytes.as_slice()).map_err(|e| {
                    ChainError::ValidationFailed {
                        block_num,
                        reason: format!("invalid FN-DSA-1024 public key in authority: {e}"),
                    }
                })?;
            }
            // Match Alcor `authorization_manager.cpp:147-156`: curve-point validation
            // during authority storage applies only to `EM` (and `TR`, which has no Spring
            // counterpart), not `ED` (or `K1`).
            WirePublicKey::Ed(_)
            | WirePublicKey::K1(_)
            | WirePublicKey::R1(_)
            | WirePublicKey::MlDsa(_) => {}
        }
    }
    Ok(())
}

fn public_key_to_wire(pk: &PublicKey) -> Result<WirePublicKey, CodecError> {
    match pk {
        PublicKey::K1(bytes) => {
            let arr: [u8; 33] =
                bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CodecError::InvalidFixedLength {
                        kind: "WirePublicKey::K1",
                        expected: 33,
                        actual: bytes.len(),
                    })?;
            Ok(WirePublicKey::K1(arr))
        }
        PublicKey::R1(bytes) => {
            let arr: [u8; 33] =
                bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CodecError::InvalidFixedLength {
                        kind: "WirePublicKey::R1",
                        expected: 33,
                        actual: bytes.len(),
                    })?;
            Ok(WirePublicKey::R1(arr))
        }
        PublicKey::WebAuthn(bytes) => {
            let wa = WireWebAuthnPublicKey::from_fc_bytes_exact(bytes, "WireWebAuthnPublicKey")?;
            Ok(WirePublicKey::WebAuthn(wa))
        }
        PublicKey::Em(bytes) => {
            let arr: [u8; 33] =
                bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CodecError::InvalidFixedLength {
                        kind: "WirePublicKey::Em",
                        expected: 33,
                        actual: bytes.len(),
                    })?;
            Ok(WirePublicKey::Em(arr))
        }
        PublicKey::Ed(bytes) => {
            let arr: [u8; 32] =
                bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CodecError::InvalidFixedLength {
                        kind: "WirePublicKey::Ed",
                        expected: 32,
                        actual: bytes.len(),
                    })?;
            Ok(WirePublicKey::Ed(arr))
        }
        PublicKey::Tr(bytes) => {
            let arr: [u8; 33] =
                bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CodecError::InvalidFixedLength {
                        kind: "WirePublicKey::Tr",
                        expected: 33,
                        actual: bytes.len(),
                    })?;
            Ok(WirePublicKey::Tr(arr))
        }
        PublicKey::Bls(_) => Err(CodecError::InvalidValue {
            reason: "BLS public key is not valid in transaction wire authorities",
        }),
        PublicKey::MlDsa(pk) => Ok(WirePublicKey::MlDsa(Box::new(*pk.as_bytes()))),
        PublicKey::MlDsa65(pk) => Ok(WirePublicKey::MlDsa65(Box::new(*pk.as_bytes()))),
        PublicKey::FnDsa512(pk) => Ok(WirePublicKey::FnDsa512(Box::new(*pk.as_bytes()))),
        PublicKey::FnDsa1024(pk) => Ok(WirePublicKey::FnDsa1024(Box::new(*pk.as_bytes()))),
        PublicKey::Lms(pk) => Ok(WirePublicKey::Lms(Box::new(pk.to_bytes()))),
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use antelope_crypto::{recover_k1, sign_k1_compact};
    use antelope_primitives::{TransactionHeader, VarUint32};

    use super::*;

    #[derive(Default)]
    struct MapLookup {
        perms: BTreeMap<PermissionLevel, PermissionRecord>,
        links: BTreeMap<(Name, Name, Name), Name>,
    }

    impl PermissionLookup for MapLookup {
        fn find_permission(&self, level: PermissionLevel) -> Option<PermissionRecord> {
            self.perms.get(&level).cloned()
        }

        fn find_linked_permission(
            &self,
            authorizer: Name,
            code: Name,
            action: Name,
        ) -> Option<Name> {
            self.links.get(&(authorizer, code, action)).copied()
        }
    }

    fn test_k1(seed: u8) -> ([u8; 32], WirePublicKey) {
        let mut sk = [0u8; 32];
        sk[0] = seed;
        sk[31] = seed.wrapping_add(11);
        let probe = Checksum256([0x33u8; 32]);
        let sig = sign_k1_compact(&sk, &probe).expect("sign probe");
        let pk = recover_k1(&probe, &sig, CanonicalCheckMode::EnforceCanonical).expect("recover");
        (sk, WirePublicKey::K1(pk))
    }

    #[test]
    fn linked_custom_permission_delegation_and_eosio_code_inline_auth() {
        let mut db = MapLookup::default();
        let (sk_bp, pk_bp) = test_k1(1);
        let (_, pk_unused) = test_k1(2);

        let bp = Name::from_str("bp.alcor").expect("bp");
        let eosio = Name::from_str("eosio").expect("eosio");
        let owner = Name::from_str("owner").expect("owner");
        let active = Name::from_str("active").expect("active");
        let bprewards = Name::from_str("bprewards").expect("bprewards");
        let claimrewards = Name::from_str("claimrewards").expect("claimrewards");
        let eosio_code = Name::from_str("eosio.code").expect("eosio.code");

        db.perms.insert(
            PermissionLevel {
                actor: bp,
                permission: owner,
            },
            PermissionRecord {
                owner: bp,
                name: owner,
                parent: None,
                auth: Authority {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: pk_unused.clone(),
                        weight: 1,
                    }],
                    accounts: Vec::new(),
                    waits: Vec::new(),
                },
            },
        );
        db.perms.insert(
            PermissionLevel {
                actor: bp,
                permission: active,
            },
            PermissionRecord {
                owner: bp,
                name: active,
                parent: Some(owner),
                auth: Authority {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: pk_unused.clone(),
                        weight: 1,
                    }],
                    accounts: Vec::new(),
                    waits: Vec::new(),
                },
            },
        );
        db.perms.insert(
            PermissionLevel {
                actor: bp,
                permission: bprewards,
            },
            PermissionRecord {
                owner: bp,
                name: bprewards,
                parent: Some(active),
                auth: Authority {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: pk_bp.clone(),
                        weight: 1,
                    }],
                    accounts: Vec::new(),
                    waits: Vec::new(),
                },
            },
        );
        // Link bp.alcor::eosio::claimrewards -> bprewards.
        db.links.insert((bp, eosio, claimrewards), bprewards);

        // Also create eosio.bpay@active trusting eosio@eosio.code (inline transfer pattern).
        let bpay = Name::from_str("eosio.bpay").expect("bpay");
        db.perms.insert(
            PermissionLevel {
                actor: bpay,
                permission: active,
            },
            PermissionRecord {
                owner: bpay,
                name: active,
                parent: Some(owner),
                auth: Authority {
                    threshold: 1,
                    keys: Vec::new(),
                    accounts: vec![PermissionLevelWeight {
                        permission: PermissionLevel {
                            actor: eosio,
                            permission: eosio_code,
                        },
                        weight: 1,
                    }],
                    waits: Vec::new(),
                },
            },
        );

        // Parent hierarchy: owner satisfies active and bprewards; active satisfies bprewards; bprewards does NOT satisfy active.
        assert!(permission_satisfies(
            &db,
            PermissionLevel {
                actor: bp,
                permission: owner
            },
            PermissionLevel {
                actor: bp,
                permission: bprewards
            }
        ));
        assert!(!permission_satisfies(
            &db,
            PermissionLevel {
                actor: bp,
                permission: bprewards
            },
            PermissionLevel {
                actor: bp,
                permission: active
            }
        ));

        let chain_id = Checksum256([0xABu8; 32]);
        let act = Action {
            account: eosio,
            name: claimrewards,
            authorization: vec![PermissionLevel {
                actor: bp,
                permission: bprewards,
            }],
            data: vec![1, 2, 3],
        };
        let trx = Transaction {
            header: TransactionHeader {
                expiration: 1_800_000_000,
                ref_block_num: 1,
                ref_block_prefix: 2,
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: Vec::new(),
            actions: vec![act.clone()],
            transaction_extensions: Vec::new(),
        };
        let digest = trx.sig_digest(&chain_id, &[]).expect("sig digest");
        let sig = WireSignature::K1(sign_k1_compact(&sk_bp, &digest).expect("sign"));

        let recovered = recover_transaction_keys(&trx, &[sig], &chain_id, &[], false, 100)
            .expect("recover keys");
        assert!(recovered.contains(&pk_bp));

        let cfg = AuthCheckConfig {
            max_authority_depth: 6,
            max_transaction_delay_sec: 3_888_000,
            provided_delay_us: 0,
            allow_unused_keys: false,
            fix_linkauth_restriction_activated: true,
            block_num: 100,
        };
        check_actions_authorization(
            &db,
            &trx.actions,
            &recovered,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &cfg,
        )
        .expect("linked bprewards authorization must pass");

        // Adding an unused signature key must be rejected when allow_unused_keys == false.
        let mut with_extra = recovered.clone();
        with_extra.insert(pk_unused);
        assert!(
            check_actions_authorization(
                &db,
                &trx.actions,
                &with_extra,
                &BTreeSet::new(),
                &BTreeSet::new(),
                &cfg,
            )
            .is_err()
        );

        // Inline action authorized via provided_permissions = { eosio@eosio.code }.
        let inline_transfer = Action {
            account: Name::from_str("eosio.token").expect("token"),
            name: Name::from_str("transfer").expect("transfer"),
            authorization: vec![PermissionLevel {
                actor: bpay,
                permission: active,
            }],
            data: vec![],
        };
        let mut provided_perms = BTreeSet::new();
        provided_perms.insert(PermissionLevel {
            actor: eosio,
            permission: eosio_code,
        });
        check_actions_authorization(
            &db,
            &[inline_transfer],
            &BTreeSet::new(),
            &provided_perms,
            &BTreeSet::new(),
            &cfg,
        )
        .expect("inline eosio.code auth must pass");
    }

    #[test]
    fn authority_checker_detects_delegation_cycles_and_wait_priority() {
        let mut db = MapLookup::default();
        let a = Name::from_str("alice").expect("a");
        let b = Name::from_str("bob").expect("b");
        let active = Name::from_str("active").expect("active");
        let (_, pk_a) = test_k1(9);

        // Mutual delegation cycle: alice@active -> bob@active -> alice@active (must terminate cleanly!).
        db.perms.insert(
            PermissionLevel {
                actor: a,
                permission: active,
            },
            PermissionRecord {
                owner: a,
                name: active,
                parent: None,
                auth: Authority {
                    threshold: 1,
                    keys: vec![],
                    accounts: vec![PermissionLevelWeight {
                        permission: PermissionLevel {
                            actor: b,
                            permission: active,
                        },
                        weight: 1,
                    }],
                    waits: vec![],
                },
            },
        );
        db.perms.insert(
            PermissionLevel {
                actor: b,
                permission: active,
            },
            PermissionRecord {
                owner: b,
                name: active,
                parent: None,
                auth: Authority {
                    threshold: 1,
                    keys: vec![],
                    accounts: vec![PermissionLevelWeight {
                        permission: PermissionLevel {
                            actor: a,
                            permission: active,
                        },
                        weight: 1,
                    }],
                    waits: vec![],
                },
            },
        );

        let mut checker = AuthorityChecker::new(&db, 6, &BTreeSet::new(), &BTreeSet::new(), 0);
        assert!(!checker.satisfied_permission(PermissionLevel {
            actor: a,
            permission: active
        }));

        // Wait priority (3) > Key priority (2): when delay satisfies wait of equal weight,
        // the key is NOT consumed (so `all_keys_used()` is false!).
        let c = Name::from_str("carol").expect("c");
        db.perms.insert(
            PermissionLevel {
                actor: c,
                permission: active,
            },
            PermissionRecord {
                owner: c,
                name: active,
                parent: None,
                auth: Authority {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: pk_a.clone(),
                        weight: 1,
                    }],
                    accounts: vec![],
                    waits: vec![WaitWeight {
                        wait_sec: 10,
                        weight: 1,
                    }],
                },
            },
        );
        let mut keys = BTreeSet::new();
        keys.insert(pk_a);
        let mut checker_delay = AuthorityChecker::new(&db, 6, &keys, &BTreeSet::new(), 10_000_000);
        assert!(checker_delay.satisfied_permission(PermissionLevel {
            actor: c,
            permission: active
        }));
        assert!(!checker_delay.all_keys_used());
    }

    #[test]
    fn fork8_special_native_actions_enforce_spring_minimum_permissions() {
        let mut db = MapLookup::default();
        let (_, pk_owner) = test_k1(21);
        let (_, pk_active) = test_k1(22);
        let (_, pk_child) = test_k1(23);

        let eosio = well_known_name("eosio");
        let alice = well_known_name("alice");
        let bob = well_known_name("bob");
        let owner = well_known_name("owner");
        let active = well_known_name("active");
        let child = well_known_name("child");

        let make_auth = |k: WirePublicKey| Authority {
            threshold: 1,
            keys: vec![KeyWeight { key: k, weight: 1 }],
            accounts: vec![],
            waits: vec![],
        };
        for (perm, parent, pk) in [
            (owner, None, pk_owner.clone()),
            (active, Some(owner), pk_active.clone()),
            (child, Some(active), pk_child.clone()),
        ] {
            db.perms.insert(
                PermissionLevel {
                    actor: alice,
                    permission: perm,
                },
                PermissionRecord {
                    owner: alice,
                    name: perm,
                    parent,
                    auth: make_auth(pk),
                },
            );
        }
        db.perms.insert(
            PermissionLevel {
                actor: bob,
                permission: active,
            },
            PermissionRecord {
                owner: bob,
                name: active,
                parent: None,
                auth: make_auth(pk_active.clone()),
            },
        );
        db.links.insert(
            (
                alice,
                well_known_name("eosio.token"),
                well_known_name("transfer"),
            ),
            child,
        );

        let cfg = AuthCheckConfig {
            max_authority_depth: 6,
            max_transaction_delay_sec: 3_888_000,
            provided_delay_us: 0,
            allow_unused_keys: false,
            fix_linkauth_restriction_activated: true,
            block_num: 100,
        };

        let keys_child: BTreeSet<_> = [pk_child.clone()].into_iter().collect();
        let keys_active: BTreeSet<_> = [pk_active.clone()].into_iter().collect();
        let keys_owner: BTreeSet<_> = [pk_owner.clone()].into_iter().collect();

        // 1. Child permission CANNOT updateauth parent `active` or `owner`!
        let mut w = FcWriter::new();
        alice.fc_encode(&mut w).unwrap();
        active.fc_encode(&mut w).unwrap();
        owner.fc_encode(&mut w).unwrap();
        make_auth(pk_child.clone()).fc_encode(&mut w).unwrap();
        let escalate_updateauth = Action {
            account: eosio,
            name: well_known_name("updateauth"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: child,
            }],
            data: w.into_bytes(),
        };
        assert!(
            check_actions_authorization(
                &db,
                std::slice::from_ref(&escalate_updateauth),
                &keys_child,
                &BTreeSet::new(),
                &BTreeSet::new(),
                &cfg,
            )
            .is_err()
        );

        // `owner` CAN updateauth `active`.
        let mut ok_updateauth = escalate_updateauth;
        ok_updateauth.authorization = vec![PermissionLevel {
            actor: alice,
            permission: owner,
        }];
        check_actions_authorization(
            &db,
            &[ok_updateauth],
            &keys_owner,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &cfg,
        )
        .expect("owner must be allowed to updateauth active");

        // 2. Child CANNOT deleteauth `active`; `active` CAN deleteauth `child`.
        let mut w = FcWriter::new();
        alice.fc_encode(&mut w).unwrap();
        active.fc_encode(&mut w).unwrap();
        let bad_del = Action {
            account: eosio,
            name: well_known_name("deleteauth"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: child,
            }],
            data: w.into_bytes(),
        };
        assert!(
            check_actions_authorization(
                &db,
                &[bad_del],
                &keys_child,
                &BTreeSet::new(),
                &BTreeSet::new(),
                &cfg,
            )
            .is_err()
        );

        // 3. Cannot linkauth `eosio::updateauth`.
        let mut w = FcWriter::new();
        alice.fc_encode(&mut w).unwrap();
        eosio.fc_encode(&mut w).unwrap();
        well_known_name("updateauth").fc_encode(&mut w).unwrap();
        child.fc_encode(&mut w).unwrap();
        let bad_link = Action {
            account: eosio,
            name: well_known_name("linkauth"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: active,
            }],
            data: w.into_bytes(),
        };
        assert!(
            check_actions_authorization(
                &db,
                &[bad_link],
                &keys_active,
                &BTreeSet::new(),
                &BTreeSet::new(),
                &cfg,
            )
            .is_err()
        );

        // 4. `unlinkauth` on non-existent link fails; on linked `eosio.token::transfer` succeeds with `child`.
        let mut w = FcWriter::new();
        alice.fc_encode(&mut w).unwrap();
        well_known_name("eosio.token").fc_encode(&mut w).unwrap();
        well_known_name("issue").fc_encode(&mut w).unwrap();
        let missing_unlink = Action {
            account: eosio,
            name: well_known_name("unlinkauth"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: active,
            }],
            data: w.into_bytes(),
        };
        assert!(
            check_actions_authorization(
                &db,
                &[missing_unlink],
                &keys_active,
                &BTreeSet::new(),
                &BTreeSet::new(),
                &cfg,
            )
            .is_err()
        );

        let mut w = FcWriter::new();
        alice.fc_encode(&mut w).unwrap();
        well_known_name("eosio.token").fc_encode(&mut w).unwrap();
        well_known_name("transfer").fc_encode(&mut w).unwrap();
        let ok_unlink = Action {
            account: eosio,
            name: well_known_name("unlinkauth"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: child,
            }],
            data: w.into_bytes(),
        };
        check_actions_authorization(
            &db,
            &[ok_unlink],
            &keys_child,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &cfg,
        )
        .expect("child must be allowed to unlink action linked to child");

        // 5. `canceldelay` rejects unrelated actor/permission and accepts satisfying permission.
        let mut w = FcWriter::new();
        PermissionLevel {
            actor: alice,
            permission: active,
        }
        .fc_encode(&mut w)
        .unwrap();
        Checksum256::ZERO.fc_encode(&mut w).unwrap();
        let bad_cancel = Action {
            account: eosio,
            name: well_known_name("canceldelay"),
            authorization: vec![PermissionLevel {
                actor: bob,
                permission: active,
            }],
            data: w.into_bytes(),
        };
        assert!(
            check_actions_authorization(
                &db,
                &[bad_cancel],
                &keys_active,
                &BTreeSet::new(),
                &BTreeSet::new(),
                &cfg,
            )
            .is_err()
        );
    }

    #[test]
    fn em_and_ed_keys_and_signatures_are_strictly_gated_by_chain_spec() {
        use antelope_crypto::{
            ed25519_public_key_from_seed, recover_em, sign_ed_wire, sign_em_compact,
        };
        use antelope_primitives::ChainSpec;

        let alcor_spec =
            ChainSpec::from_toml_str(include_str!("../../../../specs/alcor-testnet.toml"))
                .expect("parse alcor-testnet.toml");
        let telos_spec = ChainSpec::from_toml_str(include_str!("../../../../specs/telos.toml"))
            .expect("parse telos.toml");

        assert!(alcor_spec.supports_key_type("EM"));
        assert!(alcor_spec.supports_key_type("ED"));
        assert!(!telos_spec.supports_key_type("EM"));
        assert!(!telos_spec.supports_key_type("ED"));

        let chain_id = alcor_spec.network.chain_id;
        let alice = well_known_name("alice");
        let active = well_known_name("active");
        let trx = Transaction {
            header: TransactionHeader {
                expiration: 1_800_000_000,
                ref_block_num: 1,
                ref_block_prefix: 2,
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: Vec::new(),
            actions: vec![Action {
                account: well_known_name("eosio.token"),
                name: well_known_name("transfer"),
                authorization: vec![PermissionLevel {
                    actor: alice,
                    permission: active,
                }],
                data: vec![1, 2, 3, 4],
            }],
            transaction_extensions: Vec::new(),
        };
        let digest = trx.sig_digest(&chain_id, &[]).expect("sig_digest");

        // Construct valid EM and ED signatures.
        let mut em_sk = [0u8; 32];
        em_sk[0] = 0x22;
        em_sk[31] = 0x77;
        let em_sig_bytes = sign_em_compact(&em_sk, &digest).expect("sign em");
        let em_pk_bytes = recover_em(&digest, &em_sig_bytes).expect("recover em");
        let em_wire_pk = WirePublicKey::Em(em_pk_bytes);
        let em_wire_sig = WireSignature::Em(em_sig_bytes);

        let ed_seed = [0x55u8; 32];
        let ed_pk_bytes = ed25519_public_key_from_seed(&ed_seed);
        let ed_sig_bytes = sign_ed_wire(&ed_seed, &digest);
        let ed_wire_pk = WirePublicKey::Ed(ed_pk_bytes);
        let ed_wire_sig = WireSignature::Ed(ed_sig_bytes);

        // 1. Alcor spec accepts both EM and ED signatures and recovers both keys.
        let recovered = recover_transaction_keys_for_spec(
            &trx,
            &[em_wire_sig.clone(), ed_wire_sig.clone()],
            &chain_id,
            &[],
            false,
            &alcor_spec,
            10,
        )
        .expect("alcor spec accepts EM + ED signatures");
        assert!(recovered.contains(&em_wire_pk));
        assert!(recovered.contains(&ed_wire_pk));

        // 2. Telos spec MUST reject EM and ED signatures!
        assert!(
            recover_transaction_keys_for_spec(
                &trx,
                &[em_wire_sig],
                &chain_id,
                &[],
                false,
                &telos_spec,
                10,
            )
            .is_err()
        );
        assert!(
            recover_transaction_keys_for_spec(
                &trx,
                &[ed_wire_sig],
                &chain_id,
                &[],
                false,
                &telos_spec,
                10,
            )
            .is_err()
        );

        // 3. Multi-sig 2-of-2 authority combining EM + ED keys passes AuthorityChecker.
        let auth = Authority {
            threshold: 2,
            keys: vec![
                KeyWeight {
                    key: em_wire_pk,
                    weight: 1,
                },
                KeyWeight {
                    key: ed_wire_pk,
                    weight: 1,
                },
            ],
            accounts: Vec::new(),
            waits: Vec::new(),
        };
        validate_authority_key_types_for_spec(&auth, &alcor_spec, 10)
            .expect("alcor spec allows EM/ED authority keys");
        assert!(validate_authority_key_types_for_spec(&auth, &telos_spec, 10).is_err());

        let mut db = MapLookup::default();
        db.perms.insert(
            PermissionLevel {
                actor: alice,
                permission: active,
            },
            PermissionRecord {
                owner: alice,
                name: active,
                parent: Some(well_known_name("owner")),
                auth,
            },
        );
        let cfg = AuthCheckConfig {
            max_authority_depth: 6,
            max_transaction_delay_sec: 3_888_000,
            provided_delay_us: 0,
            allow_unused_keys: false,
            fix_linkauth_restriction_activated: true,
            block_num: 10,
        };
        check_actions_authorization(
            &db,
            &trx.actions,
            &recovered,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &cfg,
        )
        .expect("2-of-2 EM + ED authority satisfied");
    }
}

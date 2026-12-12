//! Bridges `antelope-host`'s [`HostBackend`] directly onto `antelope-state`'s
//! [`ChainState`] + [`ActionDbContext`] + [`ActionIteratorCaches`] and `antelope-chain`'s
//! authority, resource-limit, and producer/finalizer state adapters.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use antelope_finality::{FinalizerAuthority, FinalizerPolicy};
use antelope_host::{CodeHashInfo, DbSecondaryKey, DbSecondaryKind, HostBackend, HostError};
use antelope_primitives::{
    Action, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, Checksum256, FcDecode,
    FcEncode, FcReader, FcWriter, KeyWeight, Name, PermissionLevel, ProducerAuthority, TimingSpec,
    Transaction, VarUint32, WireBlsPublicKey, WirePublicKey,
};
use antelope_state::StateError;
use antelope_state::backend::FinalizedBackend;
use antelope_state::iterators::{ActionIteratorCaches, EndIteratorTarget, TableIteratorCache};
use antelope_state::keys::{Float64Key, Float128Key, Key256};
use antelope_state::ram::RamDeltaList;
use antelope_state::state::{ChainState, StackRamDeltas};
use antelope_state::types::{self as storage, ResourceLimitsRow, WasmConfig as StateWasmConfig};

use crate::authority::{
    AuthCheckConfig, DeferredTxLookupRecord, PermissionLookup, PermissionRecord,
    check_actions_authorization, check_actions_authorization_for_host,
    check_permission_authorization, lookup_minimum_permission, permission_satisfies,
    well_known_name,
};
use crate::features::{FeatureSet, ProtocolFeature};
use crate::state_adapter::{
    ACCOUNT_FLAG_PRIVILEGED, StatePermissionLookup, add_pending_ram_usage,
    apply_blockchain_parameters_v0, encode_blockchain_parameters_v0,
    get_chain_permission_without_usage, is_account_privileged, validate_chain_config_v0,
    validate_chain_config_v1,
};

#[path = "deferred_host.rs"]
mod deferred_host;

type PermCacheMap = HashMap<(u64, u64), Option<Arc<PermissionRecord>>>;
type PermLinkCacheMap = HashMap<(u64, u64, u64), Option<Name>>;

/// Block-scoped shared read-through cache for `Account`, `Permission` (zero-clone `Arc`),
/// and `PermissionLink` lookups, shared between [`crate::exec`] transaction validation and
/// [`ApplyHostBackend`] (`is_account` / `send_inline`).
///
/// Uses `std::collections::hash_map::RandomState` (keyed SipHash) to prevent adversarial
/// contract-chosen hash-collision DoS (PRR-036).
pub(crate) struct BlockAuthCache {
    permissions: RefCell<PermCacheMap>,
    perm_links: RefCell<PermLinkCacheMap>,
    existing_accounts: RefCell<HashSet<u64>>,
}

impl BlockAuthCache {
    pub(crate) fn new() -> Self {
        Self {
            permissions: RefCell::new(HashMap::new()),
            perm_links: RefCell::new(HashMap::new()),
            existing_accounts: RefCell::new(HashSet::new()),
        }
    }

    #[inline]
    pub(crate) fn invalidate_permissions(&self) {
        self.permissions.borrow_mut().clear();
        self.perm_links.borrow_mut().clear();
    }

    #[inline]
    pub(crate) fn invalidate_all(&self) {
        self.permissions.borrow_mut().clear();
        self.perm_links.borrow_mut().clear();
        self.existing_accounts.borrow_mut().clear();
    }

    #[inline]
    pub(crate) fn account_row_exists<B: FinalizedBackend>(
        &self,
        state: &ChainState<B>,
        account: Name,
    ) -> Result<bool, StateError> {
        let raw = account.as_u64();
        if self.existing_accounts.borrow().contains(&raw) {
            return Ok(true);
        }
        let key = antelope_state::keys::encode_u64_key(raw);
        let exists = state.slot_exists(antelope_state::tables::StorageSlot::Account, &key)?;
        if exists {
            self.existing_accounts.borrow_mut().insert(raw);
        }
        Ok(exists)
    }

    #[inline]
    pub(crate) fn account_or_meta_exists<B: FinalizedBackend>(
        &self,
        state: &ChainState<B>,
        account: Name,
    ) -> Result<bool, StateError> {
        if self.account_row_exists(state, account)? {
            return Ok(true);
        }
        let key = antelope_state::keys::encode_u64_key(account.as_u64());
        state.slot_exists(antelope_state::tables::StorageSlot::AccountMetadata, &key)
    }

    #[inline]
    pub(crate) fn find_permission_arc<B: FinalizedBackend>(
        &self,
        state: &ChainState<B>,
        level: PermissionLevel,
    ) -> Option<Arc<PermissionRecord>> {
        let key = (level.actor.as_u64(), level.permission.as_u64());
        if let Some(cached) = self.permissions.borrow().get(&key) {
            return cached.clone();
        }
        let rec = get_chain_permission_without_usage(state, key.0, key.1)
            .ok()
            .flatten()
            .map(|row| {
                Arc::new(PermissionRecord {
                    owner: Name::from_raw(row.owner),
                    name: Name::from_raw(row.name),
                    parent: (row.parent != 0).then(|| Name::from_raw(row.parent)),
                    auth: row.auth,
                })
            });
        self.permissions.borrow_mut().insert(key, rec.clone());
        rec
    }

    #[inline]
    pub(crate) fn has_permission<B: FinalizedBackend>(
        &self,
        state: &ChainState<B>,
        level: PermissionLevel,
    ) -> bool {
        let key = (level.actor.as_u64(), level.permission.as_u64());
        if let Some(cached) = self.permissions.borrow().get(&key) {
            return cached.is_some();
        }
        self.find_permission_arc(state, level).is_some()
    }

    #[inline]
    pub(crate) fn find_linked_permission<B: FinalizedBackend>(
        &self,
        state: &ChainState<B>,
        authorizer: Name,
        code: Name,
        action: Name,
    ) -> Option<Name> {
        let key = (authorizer.as_u64(), code.as_u64(), action.as_u64());
        if let Some(&cached) = self.perm_links.borrow().get(&key) {
            return cached;
        }
        let found = state
            .get_permission_link(key.0, key.1, key.2)
            .ok()
            .flatten()
            .map(|row| Name::from_raw(row.required_permission));
        self.perm_links.borrow_mut().insert(key, found);
        found
    }
}

pub(crate) struct CachedStatePermissionLookup<'a, B: FinalizedBackend> {
    pub(crate) state: &'a ChainState<B>,
    pub(crate) cache: &'a BlockAuthCache,
}

impl<B: FinalizedBackend> PermissionLookup for CachedStatePermissionLookup<'_, B> {
    #[inline]
    fn find_permission(&self, level: PermissionLevel) -> Option<PermissionRecord> {
        self.cache
            .find_permission_arc(self.state, level)
            .map(|arc| (*arc).clone())
    }

    #[inline]
    fn find_permission_arc(&self, level: PermissionLevel) -> Option<Arc<PermissionRecord>> {
        self.cache.find_permission_arc(self.state, level)
    }

    #[inline]
    fn has_permission(&self, level: PermissionLevel) -> bool {
        self.cache.has_permission(self.state, level)
    }

    #[inline]
    fn find_linked_permission(&self, authorizer: Name, code: Name, action: Name) -> Option<Name> {
        self.cache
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

fn state_err(err: antelope_state::StateError) -> HostError {
    HostError::Database {
        reason: err.to_string(),
    }
}

fn f128_words_to_bytes(words: [u64; 2]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&words[0].to_le_bytes());
    out[8..16].copy_from_slice(&words[1].to_le_bytes());
    out
}

fn f128_bytes_to_words(bytes: [u8; 16]) -> [u64; 2] {
    [
        u64::from_le_bytes(bytes[0..8].try_into().expect("8 bytes")),
        u64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes")),
    ]
}

/// Maximum number of finalizers in a Savanna `set_finalizers` policy (`config.hpp:141`).
pub const MAX_FINALIZERS: usize = 64 * 1024;

/// Maximum byte length of a finalizer description in `set_finalizers` (`config.hpp:142`).
pub const MAX_FINALIZER_DESCRIPTION_SIZE: usize = 256;

const INLINE_TABLE_CACHE_SLOTS: usize = 8;
const INLINE_SEC_KEY_CACHE_SLOTS: usize = 8;

const FAMILY_KV: usize = 0;
const FAMILY_IDX64: usize = 1;
const FAMILY_IDX128: usize = 2;
const FAMILY_IDX256: usize = 3;
const FAMILY_IDX_DOUBLE: usize = 4;
const FAMILY_IDX_LONG_DOUBLE: usize = 5;

#[inline]
const fn sec_kind_family(kind: DbSecondaryKind) -> usize {
    match kind {
        DbSecondaryKind::Idx64 => FAMILY_IDX64,
        DbSecondaryKind::Idx128 => FAMILY_IDX128,
        DbSecondaryKind::Idx256 => FAMILY_IDX256,
        DbSecondaryKind::IdxDouble => FAMILY_IDX_DOUBLE,
        DbSecondaryKind::IdxLongDouble => FAMILY_IDX_LONG_DOUBLE,
    }
}

#[derive(Debug, Clone, Copy)]
struct TableCacheSlot {
    key: (u64, u64, u64),
    /// `Some((payer, count))` when `table_id_object` exists; `None` when verified absent.
    info: Option<(u64, u32)>,
    /// Cached negative end iterators (`<= -2`) per index family, or `0` if not yet populated.
    end_itrs: [i32; 6],
}

impl TableCacheSlot {
    const EMPTY: Self = Self {
        key: (0, 0, 0),
        info: None,
        end_itrs: [0; 6],
    };
}

/// Zero-heap-allocation per-action inline cache for `table_id_object` `(code, scope, table) ->
/// Option<(payer, count)>` plus per-family end iterators.
///
/// Strictly scoped to one [`ApplyHostBackend`] lifetime (exclusive `&mut ChainState`), updated
/// on every primary/secondary store or remove that creates, increments, decrements, or erases
/// a `table_id_object`, and dropped before any `UndoSession` rollback or notified/inline action.
#[derive(Debug)]
struct InlineTableCache {
    slots: [TableCacheSlot; INLINE_TABLE_CACHE_SLOTS],
    len: u8,
    next_evict: u8,
}

impl InlineTableCache {
    #[inline]
    const fn new() -> Self {
        Self {
            slots: [TableCacheSlot::EMPTY; INLINE_TABLE_CACHE_SLOTS],
            len: 0,
            next_evict: 0,
        }
    }

    #[inline]
    fn find_idx(&self, key: (u64, u64, u64)) -> Option<usize> {
        let count = usize::from(self.len);
        self.slots[..count].iter().position(|slot| slot.key == key)
    }

    #[inline]
    fn is_known_missing(&self, key: (u64, u64, u64)) -> bool {
        self.find_idx(key)
            .is_some_and(|idx| self.slots[idx].info.is_none())
    }

    #[inline]
    fn get_mut(&mut self, key: (u64, u64, u64)) -> Option<&mut TableCacheSlot> {
        let idx = self.find_idx(key)?;
        Some(&mut self.slots[idx])
    }

    #[inline]
    fn put_and_get_mut(
        &mut self,
        key: (u64, u64, u64),
        info: Option<(u64, u32)>,
    ) -> &mut TableCacheSlot {
        if let Some(idx) = self.find_idx(key) {
            self.slots[idx].info = info;
            if info.is_none() {
                // Table was deleted (`count == 0`); clear stale cached end iterators so any
                // subsequent re-creation allocates a fresh incarnation end iterator (PRR-004).
                self.slots[idx].end_itrs = [0; 6];
            }
            return &mut self.slots[idx];
        }
        let idx = if usize::from(self.len) < INLINE_TABLE_CACHE_SLOTS {
            let i = usize::from(self.len);
            self.len += 1;
            i
        } else {
            let i = usize::from(self.next_evict);
            self.next_evict = (self.next_evict + 1) & ((INLINE_TABLE_CACHE_SLOTS as u8) - 1);
            i
        };
        self.slots[idx] = TableCacheSlot {
            key,
            info,
            end_itrs: [0; 6],
        };
        &mut self.slots[idx]
    }

    #[inline]
    fn put(&mut self, key: (u64, u64, u64), info: Option<(u64, u32)>) {
        let _ = self.put_and_get_mut(key, info);
    }

    #[inline]
    fn invalidate(&mut self, key: (u64, u64, u64)) {
        if let Some(idx) = self.find_idx(key) {
            let last = usize::from(self.len) - 1;
            self.slots[idx] = self.slots[last];
            self.len -= 1;
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct SecKeyCacheSlot {
    kind: DbSecondaryKind,
    row: (u64, u64, u64, u64),
    secondary: DbSecondaryKey,
}

impl SecKeyCacheSlot {
    const EMPTY: Self = Self {
        kind: DbSecondaryKind::Idx64,
        row: (0, 0, 0, 0),
        secondary: DbSecondaryKey::Idx64(0),
    };
}

/// Zero-heap-allocation per-action inline cache mapping recently visited secondary-index
/// rows `(kind, (code, scope, table, pk)) -> DbSecondaryKey` so `db_idx*_next` and
/// `db_idx*_previous` skip redundant `idx*_find_primary` B+tree lookups.
///
/// Strictly invalidated before every `db_sec_update` and `db_sec_remove`.
#[derive(Debug)]
struct InlineSecKeyCache {
    slots: [SecKeyCacheSlot; INLINE_SEC_KEY_CACHE_SLOTS],
    len: u8,
    next_evict: u8,
}

impl InlineSecKeyCache {
    #[inline]
    const fn new() -> Self {
        Self {
            slots: [SecKeyCacheSlot::EMPTY; INLINE_SEC_KEY_CACHE_SLOTS],
            len: 0,
            next_evict: 0,
        }
    }

    #[inline]
    fn get(&self, kind: DbSecondaryKind, row: (u64, u64, u64, u64)) -> Option<DbSecondaryKey> {
        let count = usize::from(self.len);
        self.slots[..count]
            .iter()
            .find(|slot| slot.kind == kind && slot.row == row)
            .map(|slot| slot.secondary)
    }

    #[inline]
    fn put(&mut self, kind: DbSecondaryKind, row: (u64, u64, u64, u64), secondary: DbSecondaryKey) {
        let count = usize::from(self.len);
        for slot in &mut self.slots[..count] {
            if slot.kind == kind && slot.row == row {
                slot.secondary = secondary;
                return;
            }
        }
        let idx = if count < INLINE_SEC_KEY_CACHE_SLOTS {
            self.len += 1;
            count
        } else {
            let i = usize::from(self.next_evict);
            self.next_evict = (self.next_evict + 1) & ((INLINE_SEC_KEY_CACHE_SLOTS as u8) - 1);
            i
        };
        self.slots[idx] = SecKeyCacheSlot {
            kind,
            row,
            secondary,
        };
    }

    #[inline]
    fn invalidate(&mut self, kind: DbSecondaryKind, row: (u64, u64, u64, u64)) {
        let count = usize::from(self.len);
        for idx in 0..count {
            if self.slots[idx].kind == kind && self.slots[idx].row == row {
                let last = count - 1;
                self.slots[idx] = self.slots[last];
                self.len -= 1;
                return;
            }
        }
    }
}

#[inline]
fn family_cache_ref(caches: &ActionIteratorCaches, family: usize) -> &TableIteratorCache {
    match family {
        FAMILY_KV => &caches.kv,
        FAMILY_IDX64 => &caches.idx64,
        FAMILY_IDX128 => &caches.idx128,
        FAMILY_IDX256 => &caches.idx256,
        FAMILY_IDX_DOUBLE => &caches.idx_double,
        FAMILY_IDX_LONG_DOUBLE => &caches.idx_long_double,
        _ => unreachable!("invalid iterator family"),
    }
}

#[inline]
fn family_cache_mut(caches: &mut ActionIteratorCaches, family: usize) -> &mut TableIteratorCache {
    match family {
        FAMILY_KV => &mut caches.kv,
        FAMILY_IDX64 => &mut caches.idx64,
        FAMILY_IDX128 => &mut caches.idx128,
        FAMILY_IDX256 => &mut caches.idx256,
        FAMILY_IDX_DOUBLE => &mut caches.idx_double,
        FAMILY_IDX_LONG_DOUBLE => &mut caches.idx_long_double,
        _ => unreachable!("invalid iterator family"),
    }
}

enum CacheBacking<'a> {
    Owned(Box<ActionIteratorCaches>),
    Borrowed(&'a mut ActionIteratorCaches),
}

impl CacheBacking<'_> {
    fn as_ref(&self) -> &ActionIteratorCaches {
        match self {
            Self::Owned(c) => c,
            Self::Borrowed(c) => c,
        }
    }

    fn as_mut(&mut self) -> &mut ActionIteratorCaches {
        match self {
            Self::Owned(c) => c,
            Self::Borrowed(c) => c,
        }
    }
}

type KvRowKey = (u64, u64, u64, u64);

/// Chronological action-scheduling event emitted during a single WASM `apply()` execution,
/// preserving exact Spring call interleaving between `require_recipient`,
/// `send_context_free_inline`, and `send_inline` so action ordinals match Spring bit-for-bit
/// (`apply_context.cpp:289-299, 390-416, 646-664`, PRR-020).
#[derive(Debug, Clone)]
pub enum ScheduledHostEvent {
    /// Newly added notification recipient via `require_recipient`.
    Notify(Name),
    /// Queued context-free inline action via `send_context_free_inline`.
    CfaInline(Action),
    /// Queued regular inline action via `send_inline`.
    Inline(Action),
}

/// Per-action execution context implementing [`HostBackend`] over live [`ChainState`].
pub struct ApplyHostBackend<'a, B: FinalizedBackend> {
    state: &'a mut ChainState<B>,
    caches: CacheBacking<'a>,
    features: &'a FeatureSet,
    timing: TimingSpec,
    active_producers: &'a [ProducerAuthority],
    last_proposed_producers: &'a [ProducerAuthority],
    next_proposer_version: u32,
    // Some(true) for legacy transition blocks in which proposals are ignored.
    legacy_producer_proposals: Option<bool>,
    receiver: Name,
    act: &'a Action,
    sender: Name,
    context_free: bool,
    privileged: bool,
    read_only: bool,
    block_num: u32,
    pending_block_time_us: i64,
    publication_time_us: i64,
    trx: &'a Transaction,
    enclosing_transaction_id: Option<Checksum256>,
    context_free_data: &'a [Vec<u8>],
    max_action_return_value_size: u32,
    max_inline_action_size: u32,
    max_authority_depth: u16,
    max_transaction_delay_sec: u32,
    contracts_console: bool,
    is_speculative_block: bool,
    execution_deadline: Option<std::time::Instant>,
    cancel_flag: Option<&'a std::sync::atomic::AtomicBool>,
    cached_num_supported_key_types: Option<u32>,
    ed25519_verify_enabled: bool,
    custom_intrinsics: &'a [String],
    // Pending `set_resource_limits` overrides (deferred to `finish_block` totals, PRR-002):
    tx_pending_limits: Option<&'a mut BTreeMap<u64, ResourceLimitsRow>>,
    block_pending_limits: Option<&'a BTreeMap<u64, ResourceLimitsRow>>,
    local_pending_limits: BTreeMap<u64, ResourceLimitsRow>,
    // Mutable execution outputs drained after `apply()` completes:
    return_value: Vec<u8>,
    console: String,
    already_notified: BTreeSet<Name>,
    already_notified_slice: &'a [Name],
    new_notified: Vec<Name>,
    inline_actions: Vec<Action>,
    cfa_inline_actions: Vec<Action>,
    scheduled_events: Vec<ScheduledHostEvent>,
    remaining_net: u64,
    deferred_net_usage: u64,
    rejected_deferred_net_usage: Option<u64>,
    ram_deltas: RamDeltaList,
    validate_ram_usage: BTreeSet<Name>,
    proposed_schedule: Option<Vec<ProducerAuthority>>,
    proposed_finalizers: Option<FinalizerPolicy>,
    // Per-action zero-allocation DB hot-path caches (dropped before undo/notify/inline):
    table_cache: InlineTableCache,
    last_kv_key: Option<KvRowKey>,
    sec_key_cache: InlineSecKeyCache,
    auth_cache: Option<&'a BlockAuthCache>,
}

/// Immutable per-action parameters for [`ApplyHostBackend::new`].
pub struct ApplyActionParams<'a> {
    /// Active protocol features at the current block.
    pub features: &'a FeatureSet,
    /// Chain slot timing parameters (used by `get_account_creation_time`).
    pub timing: TimingSpec,
    /// Active proposer schedule (`get_active_producers`).
    pub active_producers: &'a [ProducerAuthority],
    /// Most recently proposed/pending/active producer schedule (for deduping `set_proposed_producers`).
    pub last_proposed_producers: &'a [ProducerAuthority],
    /// Next schedule version returned if `set_proposed_producers` proposes a new schedule.
    pub next_proposer_version: u32,
    /// Executing contract account (`receiver`).
    pub receiver: Name,
    /// Action payload being executed.
    pub act: &'a Action,
    /// Inline sender account, or `Name::EMPTY` for top-level actions.
    pub sender: Name,
    /// `true` iff this action is a context-free action.
    pub context_free: bool,
    /// `true` iff `receiver` is privileged.
    pub privileged: bool,
    /// `true` iff running inside a read-only transaction.
    pub read_only: bool,
    /// Current block number.
    pub block_num: u32,
    /// Pending block timestamp in microseconds since Unix epoch.
    pub pending_block_time_us: i64,
    /// Transaction publication time in microseconds since Unix epoch.
    pub publication_time_us: i64,
    /// Enclosing transaction (for `read_transaction` / `get_action` / `tapos_*`).
    pub trx: &'a Transaction,
    /// Context-free data blobs (for `get_context_free_data`).
    pub context_free_data: &'a [Vec<u8>],
    /// `chain_config::max_action_return_value_size`.
    pub max_action_return_value_size: u32,
    /// `chain_config::max_inline_action_size`.
    pub max_inline_action_size: u32,
    /// `chain_config::max_authority_depth`.
    pub max_authority_depth: u16,
    /// `chain_config::max_transaction_delay`.
    pub max_transaction_delay_sec: u32,
    /// Whether to capture `prints*` console output.
    pub contracts_console: bool,
    /// `true` during speculative block production (`controller::is_speculative_block`),
    /// `false` during deterministic block validation / snapshot-forward replay.
    pub is_speculative_block: bool,
    /// Accounts already scheduled for notification in this `apply_context`.
    pub already_notified: BTreeSet<Name>,
}

/// Outputs drained from [`ApplyHostBackend`] once `apply()` finishes.
#[derive(Debug, Default)]
pub struct ApplyHostOutputs {
    /// Action return value bytes set via `set_action_return_value`.
    pub return_value: Vec<u8>,
    /// Captured contract console output.
    pub console: String,
    /// Newly added notification recipients in exact FIFO order.
    pub new_notified: Vec<Name>,
    /// Queued inline actions in exact dispatch order.
    pub inline_actions: Vec<Action>,
    /// Queued context-free inline actions in exact dispatch order.
    pub cfa_inline_actions: Vec<Action>,
    /// Chronological interleaved schedule of notifications, CFA inlines, and regular inlines
    /// matching Spring `apply_context::schedule_action` call order (PRR-020).
    pub scheduled_events: Vec<ScheduledHostEvent>,
    /// Unrounded NET bytes prepaid for retiring transactions created by `send_deferred`.
    pub deferred_net_usage: u64,
    /// Attempted cumulative bytes if `send_deferred` hit the transaction's remaining NET.
    /// Keep this separate from the WASM trap text so block exhaustion cannot be forged.
    pub rejected_deferred_net_usage: Option<u64>,
    /// Signed RAM deltas emitted by DB mutations in this action.
    pub ram_deltas: RamDeltaList,
    /// Accounts whose RAM quota must be verified at transaction finalize.
    pub validate_ram_usage: BTreeSet<Name>,
    /// Proposed producer schedule set via `set_proposed_producers*`, if any.
    pub proposed_schedule: Option<Vec<ProducerAuthority>>,
    /// Proposed Savanna finalizer policy set via `set_finalizers`, if any.
    pub proposed_finalizers: Option<FinalizerPolicy>,
}

impl<'a, B: FinalizedBackend> ApplyHostBackend<'a, B> {
    /// Constructs a fresh [`ApplyHostBackend`] with a dedicated [`ActionIteratorCaches`].
    pub fn new(state: &'a mut ChainState<B>, params: ApplyActionParams<'a>) -> Self {
        Self::from_backing(
            state,
            CacheBacking::Owned(Box::new(ActionIteratorCaches::new())),
            params,
        )
    }

    /// Constructs an [`ApplyHostBackend`] sharing an `apply_context`-scoped
    /// [`ActionIteratorCaches`] across primary and notified receivers (`apply_context.cpp:44-61, 206-214`).
    pub fn with_caches(
        state: &'a mut ChainState<B>,
        caches: &'a mut ActionIteratorCaches,
        params: ApplyActionParams<'a>,
    ) -> Self {
        Self::from_backing(state, CacheBacking::Borrowed(caches), params)
    }

    /// Configures whether this backend executes inside speculative block production
    /// (`controller::is_speculative_block`).
    #[must_use]
    pub const fn with_speculative_block(mut self, speculative: bool) -> Self {
        self.is_speculative_block = speculative;
        self
    }

    /// Supplies the enclosing packed transaction ID for deferred generation contexts.
    #[must_use]
    pub const fn with_enclosing_transaction_id(mut self, id: Checksum256) -> Self {
        self.enclosing_transaction_id = Some(id);
        self
    }

    /// Eager NET allowance remaining at entry to this receiver, in unrounded bytes.
    #[must_use]
    pub const fn with_remaining_net(mut self, bytes: u64) -> Self {
        self.remaining_net = bytes;
        self
    }

    pub(crate) const fn with_legacy_producer_proposals(mut self, transition: Option<bool>) -> Self {
        self.legacy_producer_proposals = transition;
        self
    }

    /// Supplies a block-cached `protocol_state.num_supported_key_types` so `recover_key` /
    /// `assert_recover_key` never re-decode `ProtocolStateRow` on every call.
    #[must_use]
    pub const fn with_num_supported_key_types(mut self, count: u32) -> Self {
        self.cached_num_supported_key_types = Some(count);
        self
    }

    /// Borrows an already-notified account slice instead of cloning a `BTreeSet<Name>` on every
    /// action invocation (zero heap allocation, 100% rollback-safe).
    #[must_use]
    pub const fn with_already_notified_slice(mut self, notified: &'a [Name]) -> Self {
        self.already_notified_slice = notified;
        self
    }

    /// Attaches the block-scoped [`BlockAuthCache`] so `is_account` and `send_inline` share
    /// cached `Account`, `Arc<PermissionRecord>`, and `PermissionLink` lookups with zero
    /// redundant MDBX reads.
    #[must_use]
    pub(crate) const fn with_auth_cache(mut self, cache: &'a BlockAuthCache) -> Self {
        self.auth_cache = Some(cache);
        self
    }

    /// Attaches an absolute per-transaction execution deadline checked by `checktime` and
    /// long-running host intrinsics like interruptible `mod_exp` (`PRR-012` / `PRR-039` / `PRR-040`).
    #[must_use]
    pub const fn with_execution_deadline(mut self, deadline: std::time::Instant) -> Self {
        self.execution_deadline = Some(deadline);
        self
    }

    /// Attaches an optional cooperative cancellation flag checked alongside `execution_deadline`
    /// in [`HostBackend::check_deadline`] (`PRR-012`).
    #[must_use]
    pub const fn with_cancel_flag(mut self, cancel: &'a std::sync::atomic::AtomicBool) -> Self {
        self.cancel_flag = Some(cancel);
        self
    }

    /// Attaches transaction-scoped and block-scoped pending `set_resource_limits` maps so
    /// quota updates remain pending until `finish_block` (`process_account_limit_updates`, PRR-002).
    #[must_use]
    pub fn with_pending_limits(
        mut self,
        tx_pending_limits: &'a mut BTreeMap<u64, ResourceLimitsRow>,
        block_pending_limits: &'a BTreeMap<u64, ResourceLimitsRow>,
    ) -> Self {
        self.tx_pending_limits = Some(tx_pending_limits);
        self.block_pending_limits = Some(block_pending_limits);
        self
    }

    /// Enables or disables standalone `env.ed25519_verify` (e.g. Alcor Testnet genesis custom
    /// intrinsic) without activating the full Modern Crypto V1 suite.
    #[must_use]
    pub const fn with_ed25519_verify_enabled(mut self, enabled: bool) -> Self {
        self.ed25519_verify_enabled = enabled;
        self
    }

    /// Borrow the chain's explicit per-symbol allowlist for runtime dispatch, including
    /// previously cached modules. No V2 symbol is enabled by the VM version alone.
    pub(crate) const fn with_custom_intrinsics(mut self, names: &'a [String]) -> Self {
        self.custom_intrinsics = names;
        self
    }

    /// Returns `true` iff executing inside a speculative block.
    #[must_use]
    pub const fn is_speculative_block(&self) -> bool {
        self.is_speculative_block
    }

    fn from_backing(
        state: &'a mut ChainState<B>,
        caches: CacheBacking<'a>,
        params: ApplyActionParams<'a>,
    ) -> Self {
        Self {
            state,
            caches,
            features: params.features,
            timing: params.timing,
            active_producers: params.active_producers,
            last_proposed_producers: params.last_proposed_producers,
            next_proposer_version: params.next_proposer_version,
            legacy_producer_proposals: None,
            receiver: params.receiver,
            act: params.act,
            sender: params.sender,
            context_free: params.context_free,
            privileged: params.privileged,
            read_only: params.read_only,
            block_num: params.block_num,
            pending_block_time_us: params.pending_block_time_us,
            publication_time_us: params.publication_time_us,
            trx: params.trx,
            enclosing_transaction_id: None,
            context_free_data: params.context_free_data,
            max_action_return_value_size: params.max_action_return_value_size,
            max_inline_action_size: params.max_inline_action_size,
            max_authority_depth: params.max_authority_depth,
            max_transaction_delay_sec: params.max_transaction_delay_sec,
            contracts_console: params.contracts_console,
            is_speculative_block: params.is_speculative_block,
            execution_deadline: None,
            cancel_flag: None,
            cached_num_supported_key_types: None,
            ed25519_verify_enabled: false,
            custom_intrinsics: &[],
            tx_pending_limits: None,
            block_pending_limits: None,
            local_pending_limits: BTreeMap::new(),
            return_value: Vec::new(),
            console: String::new(),
            already_notified: params.already_notified,
            already_notified_slice: &[],
            new_notified: Vec::new(),
            inline_actions: Vec::new(),
            cfa_inline_actions: Vec::new(),
            scheduled_events: Vec::new(),
            remaining_net: u64::MAX,
            deferred_net_usage: 0,
            rejected_deferred_net_usage: None,
            ram_deltas: RamDeltaList::new(),
            validate_ram_usage: BTreeSet::new(),
            proposed_schedule: None,
            proposed_finalizers: None,
            table_cache: InlineTableCache::new(),
            last_kv_key: None,
            sec_key_cache: InlineSecKeyCache::new(),
            auth_cache: None,
        }
    }

    /// Consumes the backend and extracts all outputs accumulated during `apply()`.
    #[must_use]
    pub fn into_outputs(self) -> ApplyHostOutputs {
        ApplyHostOutputs {
            return_value: self.return_value,
            console: self.console,
            new_notified: self.new_notified,
            inline_actions: self.inline_actions,
            cfa_inline_actions: self.cfa_inline_actions,
            scheduled_events: self.scheduled_events,
            deferred_net_usage: self.deferred_net_usage,
            rejected_deferred_net_usage: self.rejected_deferred_net_usage,
            ram_deltas: self.ram_deltas,
            validate_ram_usage: self.validate_ram_usage,
            proposed_schedule: self.proposed_schedule,
            proposed_finalizers: self.proposed_finalizers,
        }
    }

    fn record_stack_ram_deltas(&mut self, deltas: StackRamDeltas) -> Result<(), HostError> {
        let slice = deltas.as_slice();
        if slice.is_empty() {
            return Ok(());
        }
        let enforce_pre_ram_restrictions =
            !self.privileged && !self.features.is_activated(ProtocolFeature::RamRestrictions);
        // Coalesce `add_pending_ram_usage` when both deltas apply to the exact same account
        // (same-sign table create or table erase), while preserving both individual events in
        // `self.ram_deltas`.
        if slice.len() == 2
            && slice[0].account == slice[1].account
            && (slice[0].delta > 0) == (slice[1].delta > 0)
            && let Some(combined) = slice[0].delta.checked_add(slice[1].delta)
        {
            let acct = Name::from_raw(slice[0].account);
            if enforce_pre_ram_restrictions && slice[0].delta > 0 && acct != self.receiver {
                self.require_auth(acct)?;
            }
            add_pending_ram_usage(self.state, acct, combined, self.block_num).map_err(|e| {
                HostError::Execution {
                    reason: e.to_string(),
                }
            })?;
            if slice[0].delta > 0 || slice[1].delta > 0 {
                self.validate_ram_usage.insert(acct);
            }
            for entry in slice {
                self.ram_deltas.push(entry.account, entry.delta);
            }
            return Ok(());
        }
        for entry in slice {
            let acct = Name::from_raw(entry.account);
            if enforce_pre_ram_restrictions && entry.delta > 0 && acct != self.receiver {
                self.require_auth(acct)?;
            }
            add_pending_ram_usage(self.state, acct, entry.delta, self.block_num).map_err(|e| {
                HostError::Execution {
                    reason: e.to_string(),
                }
            })?;
            if entry.delta > 0 {
                self.validate_ram_usage.insert(acct);
            }
            self.ram_deltas.push(entry.account, entry.delta);
        }
        Ok(())
    }

    fn require_writable(&self, op: &'static str) -> Result<(), HostError> {
        if self.read_only {
            return Err(HostError::ReadOnlyViolation { op });
        }
        Ok(())
    }

    #[inline]
    fn check_table_owner(&self, table_code: u64) -> Result<(), HostError> {
        let receiver = self.receiver.as_u64();
        if table_code != receiver {
            return Err(state_err(StateError::TableAccessViolation {
                table_code,
                receiver,
            }));
        }
        Ok(())
    }

    /// Resolves `(code, scope, table)` existence via the per-action inline cache,
    /// returning `Ok(Some(end_itr))` for `family` if the table exists or `Ok(None)` if absent.
    #[inline]
    fn table_end_itr_if_exists(
        &mut self,
        tab: (u64, u64, u64),
        family: usize,
    ) -> Result<Option<i32>, HostError> {
        if let Some(slot) = self.table_cache.get_mut(tab) {
            if slot.info.is_none() {
                return Ok(None);
            }
            let cached_ei = slot.end_itrs[family];
            if cached_ei < -1 {
                return Ok(Some(cached_ei));
            }
            let ei = family_cache_mut(self.caches.as_mut(), family).cache_table(tab);
            slot.end_itrs[family] = ei;
            return Ok(Some(ei));
        }

        let exists = self
            .state
            .slot_exists(
                antelope_state::tables::StorageSlot::TableId,
                &antelope_state::keys::encode_table_key(tab.0, tab.1, tab.2),
            )
            .map_err(state_err)?;
        if !exists {
            self.table_cache.put(tab, None);
            return Ok(None);
        }
        let ei = family_cache_mut(self.caches.as_mut(), family).cache_table(tab);
        let slot = self.table_cache.put_and_get_mut(tab, Some((0, 1)));
        slot.end_itrs[family] = ei;
        Ok(Some(ei))
    }

    /// Records a table as known-present after a direct KV/secondary row probe succeeded (skipping
    /// the redundant `StorageSlot::TableId` lookup while preserving exact Spring `cache_table`
    /// end-iterator assignment order).
    #[inline]
    fn on_table_known_present(&mut self, tab: (u64, u64, u64), family: usize) {
        if let Some(slot) = self.table_cache.get_mut(tab) {
            slot.info = Some((0, 1));
            if slot.end_itrs[family] == 0 {
                slot.end_itrs[family] =
                    family_cache_mut(self.caches.as_mut(), family).cache_table(tab);
            }
            return;
        }
        let ei = family_cache_mut(self.caches.as_mut(), family).cache_table(tab);
        let slot = self.table_cache.put_and_get_mut(tab, Some((0, 1)));
        slot.end_itrs[family] = ei;
    }

    #[inline]
    fn on_table_store(&mut self, tab: (u64, u64, u64), family: usize, payer: u64, count: u32) {
        let slot = self.table_cache.put_and_get_mut(tab, Some((payer, count)));
        if slot.end_itrs[family] == 0 {
            slot.end_itrs[family] = family_cache_mut(self.caches.as_mut(), family).cache_table(tab);
        }
    }
}

impl<B: FinalizedBackend> HostBackend for ApplyHostBackend<'_, B> {
    fn receiver(&self) -> Name {
        self.receiver
    }

    fn action_data(&self) -> &[u8] {
        &self.act.data
    }

    fn set_action_return_value(&mut self, data: &[u8]) -> Result<(), HostError> {
        if !self.read_only && data.len() > self.max_action_return_value_size as usize {
            return Err(HostError::Execution {
                reason: format!(
                    "action return value size {} exceeds max {}",
                    data.len(),
                    self.max_action_return_value_size
                ),
            });
        }
        self.return_value = data.to_vec();
        Ok(())
    }

    fn current_time_us(&self) -> u64 {
        self.pending_block_time_us.max(0) as u64
    }

    fn publication_time_us(&self) -> u64 {
        self.publication_time_us.max(0) as u64
    }

    fn block_num(&self) -> u32 {
        self.block_num
    }

    fn sender(&self) -> Name {
        self.sender
    }

    fn is_feature_activated(&self, feature_digest: &Checksum256) -> bool {
        if self.features.is_digest_activated(feature_digest) {
            return true;
        }
        self.state
            .is_protocol_feature_activated(feature_digest.as_bytes())
            .unwrap_or(false)
    }

    fn get_code_hash(&self, account: Name) -> Result<CodeHashInfo, HostError> {
        let meta = self
            .state
            .get_account_metadata(account.as_u64())
            .map_err(state_err)?;
        let Some(m) = meta else {
            return Ok(CodeHashInfo::default());
        };
        if m.code_hash == [0u8; 32] {
            Ok(CodeHashInfo {
                code_sequence: m.code_sequence,
                code_hash: Checksum256::ZERO,
                vm_type: 0,
                vm_version: 0,
            })
        } else {
            Ok(CodeHashInfo {
                code_sequence: m.code_sequence,
                code_hash: Checksum256::from_bytes(m.code_hash),
                vm_type: m.vm_type,
                vm_version: m.vm_version,
            })
        }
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

    fn is_privileged_receiver(&self) -> bool {
        self.privileged
    }

    fn num_supported_key_types(&self) -> u32 {
        if let Some(cached) = self.cached_num_supported_key_types {
            return cached;
        }
        self.state
            .get_protocol_state()
            .ok()
            .flatten()
            .map_or(3, |ps| ps.num_supported_key_types)
    }

    fn is_ed25519_verify_active(&self) -> bool {
        self.ed25519_verify_enabled
            || self.is_modern_crypto_v1_active()
            || self
                .custom_intrinsics
                .iter()
                .any(|name| name == "ed25519_verify")
    }

    fn is_rsa_sha256_verify_active(&self) -> bool {
        self.custom_intrinsics
            .iter()
            .any(|allowed| allowed == antelope_wasm_frontend::RSA_SHA256_VERIFY_HOST_SIGNATURE.name)
    }

    fn is_modern_crypto_v2_active(&self, name: &str) -> bool {
        self.features.is_modern_crypto_v2_activated()
            || self.custom_intrinsics.iter().any(|allowed| allowed == name)
    }

    fn check_deadline(&self) -> Result<(), antelope_wasm_engine::TrapKind> {
        if let Some(cancel) = self.cancel_flag
            && cancel.load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(antelope_wasm_engine::TrapKind::DeadlineExceeded);
        }
        if let Some(deadline) = self.execution_deadline
            && std::time::Instant::now() >= deadline
        {
            return Err(antelope_wasm_engine::TrapKind::DeadlineExceeded);
        }
        Ok(())
    }

    fn contracts_console(&self) -> bool {
        self.contracts_console
    }

    fn console_append(&mut self, text: &str) {
        if self.contracts_console {
            self.console.push_str(text);
        }
    }

    fn require_auth(&mut self, account: Name) -> Result<(), HostError> {
        if self.has_auth(account) {
            Ok(())
        } else {
            Err(HostError::MissingAuthority { account })
        }
    }

    fn require_auth2(&mut self, account: Name, permission: Name) -> Result<(), HostError> {
        if self
            .act
            .authorization
            .iter()
            .any(|a| a.actor == account && a.permission == permission)
        {
            Ok(())
        } else {
            Err(HostError::MissingAuthority { account })
        }
    }

    fn has_auth(&self, account: Name) -> bool {
        self.act.authorization.iter().any(|a| a.actor == account)
    }

    fn require_recipient(&mut self, recipient: Name) -> Result<(), HostError> {
        if !self.already_notified_slice.is_empty() {
            if !self.already_notified_slice.contains(&recipient)
                && !self.new_notified.contains(&recipient)
            {
                self.new_notified.push(recipient);
                self.scheduled_events
                    .push(ScheduledHostEvent::Notify(recipient));
            }
            return Ok(());
        }
        if self.already_notified.insert(recipient) {
            self.new_notified.push(recipient);
            self.scheduled_events
                .push(ScheduledHostEvent::Notify(recipient));
        }
        Ok(())
    }

    fn is_account(&self, account: Name) -> bool {
        if let Some(cache) = self.auth_cache {
            return cache
                .account_row_exists(self.state, account)
                .unwrap_or(false);
        }
        let key = antelope_state::keys::encode_u64_key(account.as_u64());
        self.state
            .slot_exists(antelope_state::tables::StorageSlot::Account, &key)
            .unwrap_or(false)
    }

    fn check_transaction_authorization(
        &mut self,
        trx_bytes: &[u8],
        pubkeys_bytes: &[u8],
        perms_bytes: &[u8],
    ) -> Result<bool, HostError> {
        let mut tr = FcReader::new(trx_bytes);
        let trx = Transaction::fc_decode(&mut tr).map_err(|e| HostError::Execution {
            reason: format!("unpack transaction in check_transaction_authorization: {e}"),
        })?;
        let num_supported_keys = self.num_supported_key_types();
        let provided_keys: BTreeSet<WirePublicKey> = if pubkeys_bytes.is_empty() {
            BTreeSet::new()
        } else {
            let mut r = FcReader::new(pubkeys_bytes);
            let keys =
                Vec::<WirePublicKey>::fc_decode(&mut r).map_err(|e| HostError::Execution {
                    reason: format!("unpack provided_keys: {e}"),
                })?;
            for pk in &keys {
                if pk.key_type_tag() >= num_supported_keys {
                    return Err(HostError::Execution {
                        reason: format!(
                            "unsupported public key type tag {} in check_transaction_authorization (max < {num_supported_keys})",
                            pk.key_type_tag()
                        ),
                    });
                }
            }
            keys.into_iter().collect()
        };
        let provided_perms: BTreeSet<PermissionLevel> = if perms_bytes.is_empty() {
            BTreeSet::new()
        } else {
            let mut r = FcReader::new(perms_bytes);
            Vec::<PermissionLevel>::fc_decode(&mut r)
                .map_err(|e| HostError::Execution {
                    reason: format!("unpack provided_permissions: {e}"),
                })?
                .into_iter()
                .collect()
        };
        let lookup = StatePermissionLookup(self.state);
        let cfg = AuthCheckConfig {
            max_authority_depth: self.max_authority_depth,
            max_transaction_delay_sec: self.max_transaction_delay_sec,
            provided_delay_us: i64::from(trx.header.delay_sec.0).saturating_mul(1_000_000),
            allow_unused_keys: false,
            fix_linkauth_restriction_activated: self
                .features
                .is_activated(ProtocolFeature::FixLinkauthRestriction),
            block_num: self.block_num,
        };
        check_actions_authorization_for_host(
            &lookup,
            &trx.actions,
            &provided_keys,
            &provided_perms,
            &BTreeSet::new(),
            &cfg,
        )
        .map_err(|e| HostError::Execution {
            reason: e.to_string(),
        })
    }

    fn check_permission_authorization(
        &mut self,
        account: Name,
        permission: Name,
        pubkeys_bytes: &[u8],
        perms_bytes: &[u8],
        delay_us: u64,
    ) -> Result<bool, HostError> {
        let delay_i64 = i64::try_from(delay_us).map_err(|_| HostError::Execution {
            reason: "provided delay is too large".into(),
        })?;
        let num_supported_keys = self.num_supported_key_types();
        let provided_keys: BTreeSet<WirePublicKey> = if pubkeys_bytes.is_empty() {
            BTreeSet::new()
        } else {
            let mut r = FcReader::new(pubkeys_bytes);
            let keys =
                Vec::<WirePublicKey>::fc_decode(&mut r).map_err(|e| HostError::Execution {
                    reason: format!("unpack provided_keys: {e}"),
                })?;
            for pk in &keys {
                if pk.key_type_tag() >= num_supported_keys {
                    return Err(HostError::Execution {
                        reason: format!(
                            "unsupported public key type tag {} in check_permission_authorization (max < {num_supported_keys})",
                            pk.key_type_tag()
                        ),
                    });
                }
            }
            keys.into_iter().collect()
        };
        let provided_perms: BTreeSet<PermissionLevel> = if perms_bytes.is_empty() {
            BTreeSet::new()
        } else {
            let mut r = FcReader::new(perms_bytes);
            Vec::<PermissionLevel>::fc_decode(&mut r)
                .map_err(|e| HostError::Execution {
                    reason: format!("unpack provided_permissions: {e}"),
                })?
                .into_iter()
                .collect()
        };
        let lookup = StatePermissionLookup(self.state);
        let cfg = AuthCheckConfig {
            max_authority_depth: self.max_authority_depth,
            max_transaction_delay_sec: self.max_transaction_delay_sec,
            provided_delay_us: delay_i64,
            allow_unused_keys: false,
            fix_linkauth_restriction_activated: self
                .features
                .is_activated(ProtocolFeature::FixLinkauthRestriction),
            block_num: self.block_num,
        };
        check_permission_authorization(
            &lookup,
            account,
            permission,
            &provided_keys,
            &provided_perms,
            &cfg,
        )
        .map_err(|e| HostError::Execution {
            reason: e.to_string(),
        })
    }

    fn get_permission_last_used(&self, account: Name, permission: Name) -> Result<i64, HostError> {
        let perm = crate::state_adapter::get_chain_permission(
            self.state,
            account.as_u64(),
            permission.as_u64(),
        )
        .map_err(|e| HostError::Execution {
            reason: e.to_string(),
        })?
        .ok_or_else(|| HostError::Execution {
            reason: format!("permission {account}@{permission} not found"),
        })?;
        Ok(perm.last_used)
    }

    fn get_account_creation_time(&self, account: Name) -> Result<i64, HostError> {
        let acct = self
            .state
            .get_account(account.as_u64())
            .map_err(state_err)?
            .ok_or_else(|| HostError::Execution {
                reason: format!("account {account} does not exist"),
            })?;
        self.timing
            .slot_to_timestamp_us(BlockSlot(acct.creation_date))
            .map_err(|e| HostError::Execution {
                reason: format!("creation_date slot conversion failed: {e}"),
            })
    }

    fn send_inline(&mut self, serialized_action: &[u8]) -> Result<(), HostError> {
        // Spring `webassembly/transaction.cpp:send_inline`: strictly `< max_inline_action_size` (PRR-023).
        if serialized_action.len() >= self.max_inline_action_size as usize {
            return Err(HostError::Execution {
                reason: format!(
                    "inline action size {} exceeds max {}",
                    serialized_action.len(),
                    self.max_inline_action_size
                ),
            });
        }
        let mut r = FcReader::new(serialized_action);
        let a = Action::fc_decode(&mut r).map_err(|e| HostError::Execution {
            reason: format!("failed unpacking inline action: {e}"),
        })?;
        if !self.is_account(a.account) {
            return Err(HostError::Execution {
                reason: format!("inline action code account {} does not exist", a.account),
            });
        }
        let cached_lookup;
        let uncached_lookup;
        let lookup: &dyn PermissionLookup = if let Some(cache) = self.auth_cache {
            cached_lookup = CachedStatePermissionLookup {
                state: self.state,
                cache,
            };
            &cached_lookup
        } else {
            uncached_lookup = StatePermissionLookup(self.state);
            &uncached_lookup
        };
        for auth in &a.authorization {
            if !self.is_account(auth.actor) {
                return Err(HostError::Execution {
                    reason: format!(
                        "inline action authorizing actor {} does not exist",
                        auth.actor
                    ),
                });
            }
            if !lookup.has_permission(*auth) {
                return Err(HostError::Execution {
                    reason: format!(
                        "inline action authorization {}@{} does not exist",
                        auth.actor, auth.permission
                    ),
                });
            }
        }
        if !self.privileged && !self.read_only {
            let prov = PermissionLevel {
                actor: self.receiver,
                permission: well_known_name("eosio.code"),
            };
            // Ultra-fast zero-allocation path for 99%+ of inline actions: single auth,
            // non-`eosio` target action, directly satisfied by `receiver@eosio.code`!
            let fast_ok = if a.authorization.len() == 1
                && a.account != well_known_name("eosio")
                && self.max_authority_depth > 0
            {
                let declared = a.authorization[0];
                let min_ok =
                    match lookup_minimum_permission(lookup, declared.actor, a.account, a.name) {
                        Ok(None) => true,
                        Ok(Some(min_perm_name)) => {
                            let min_level = PermissionLevel {
                                actor: declared.actor,
                                permission: min_perm_name,
                            };
                            declared == min_level
                                || (lookup.has_permission(min_level)
                                    && permission_satisfies(lookup, declared, min_level))
                        }
                        Err(_) => false,
                    };
                if min_ok {
                    if declared == prov {
                        true
                    } else if let Some(perm) = lookup.find_permission_arc(declared) {
                        perm.auth.threshold > 0
                            && perm.auth.accounts.iter().any(|plw| {
                                plw.permission == prov
                                    && u32::from(plw.weight) >= perm.auth.threshold
                            })
                    } else {
                        false
                    }
                } else {
                    false
                }
            } else {
                false
            };

            if !fast_ok {
                let mut provided_perms = BTreeSet::new();
                provided_perms.insert(prov);
                let cfg = AuthCheckConfig {
                    max_authority_depth: self.max_authority_depth,
                    max_transaction_delay_sec: self.max_transaction_delay_sec,
                    provided_delay_us: self
                        .pending_block_time_us
                        .saturating_sub(self.publication_time_us),
                    allow_unused_keys: false,
                    fix_linkauth_restriction_activated: self
                        .features
                        .is_activated(ProtocolFeature::FixLinkauthRestriction),
                    block_num: self.block_num,
                };
                check_actions_authorization(
                    lookup,
                    std::slice::from_ref(&a),
                    &BTreeSet::new(),
                    &provided_perms,
                    &BTreeSet::new(),
                    &cfg,
                )
                .map_err(|e| HostError::Execution {
                    reason: e.to_string(),
                })?;
            }
        }
        self.scheduled_events
            .push(ScheduledHostEvent::Inline(a.clone()));
        self.inline_actions.push(a);
        Ok(())
    }

    fn send_context_free_inline(&mut self, serialized_action: &[u8]) -> Result<(), HostError> {
        // Spring `webassembly/transaction.cpp:send_context_free_inline`: strictly `< max_inline_action_size` (PRR-023).
        if serialized_action.len() >= self.max_inline_action_size as usize {
            return Err(HostError::Execution {
                reason: "context-free inline action exceeds max_inline_action_size".into(),
            });
        }
        let mut r = FcReader::new(serialized_action);
        let a = Action::fc_decode(&mut r).map_err(|e| HostError::Execution {
            reason: format!("failed unpacking context-free inline action: {e}"),
        })?;
        if !self.is_account(a.account) {
            return Err(HostError::Execution {
                reason: format!(
                    "context-free inline action account {} does not exist",
                    a.account
                ),
            });
        }
        if !a.authorization.is_empty() {
            return Err(HostError::Execution {
                reason: "context-free actions cannot have authorizations".into(),
            });
        }
        self.scheduled_events
            .push(ScheduledHostEvent::CfaInline(a.clone()));
        self.cfa_inline_actions.push(a);
        Ok(())
    }

    fn send_deferred(
        &mut self,
        sender_id: u128,
        payer: Name,
        serialized_trx: &[u8],
        replace_existing: bool,
    ) -> Result<(), HostError> {
        let trx = Transaction::fc_decode(&mut FcReader::new(serialized_trx)).map_err(|e| {
            HostError::Execution {
                reason: format!("send_deferred failed to unpack transaction: {e}"),
            }
        })?;
        if self
            .features
            .is_activated(ProtocolFeature::DisableDeferredTrxsStage1)
        {
            return Ok(());
        }
        self.require_writable("send_deferred")?;
        self.schedule_deferred_transaction(sender_id, payer, trx, replace_existing)
    }

    fn cancel_deferred(&mut self, sender_id: u128) -> Result<bool, HostError> {
        if self
            .features
            .is_activated(ProtocolFeature::DisableDeferredTrxsStage1)
        {
            return Ok(false);
        }
        self.require_writable("cancel_deferred")?;
        let Some(gto) = self
            .state
            .get_generated_transaction_by_sender_id(self.receiver.as_u64(), sender_id)
            .map_err(state_err)?
        else {
            return Ok(false);
        };
        let mut deltas = StackRamDeltas::new();
        deltas.push(
            gto.payer,
            -(antelope_state::generated_trx_billable_size(gto.packed_trx.len()) as i64),
        );
        self.record_stack_ram_deltas(deltas)?;
        self.state
            .delete_generated_transaction(&gto.trx_id)
            .map_err(state_err)
    }

    fn packed_transaction_bytes(&self) -> Result<Vec<u8>, HostError> {
        self.trx.to_fc_bytes().map_err(|e| HostError::Execution {
            reason: format!("pack transaction: {e}"),
        })
    }

    fn transaction_expiration_sec(&self) -> Result<u32, HostError> {
        Ok(self.trx.header.expiration)
    }

    fn tapos_block_num(&self) -> Result<u32, HostError> {
        Ok(u32::from(self.trx.header.ref_block_num))
    }

    fn tapos_block_prefix(&self) -> Result<u32, HostError> {
        Ok(self.trx.header.ref_block_prefix)
    }

    fn get_action_bytes(&self, action_type: u32, index: u32) -> Result<Option<Vec<u8>>, HostError> {
        let slice = match action_type {
            0 => &self.trx.context_free_actions,
            1 => &self.trx.actions,
            _ => return Ok(None),
        };
        let Some(act) = slice.get(index as usize) else {
            return Ok(None);
        };
        act.to_fc_bytes()
            .map(Some)
            .map_err(|e| HostError::Execution {
                reason: format!("pack action: {e}"),
            })
    }

    fn get_context_free_data(&self, index: u32) -> Result<Option<Vec<u8>>, HostError> {
        Ok(self.context_free_data.get(index as usize).cloned())
    }

    fn is_privileged(&self, account: Name) -> Result<bool, HostError> {
        is_account_privileged(self.state, account).map_err(|e| HostError::Execution {
            reason: e.to_string(),
        })
    }

    fn set_privileged(&mut self, account: Name, is_priv: bool) -> Result<(), HostError> {
        self.require_writable("set_privileged")?;
        let mut meta = self
            .state
            .get_account_metadata(account.as_u64())
            .map_err(state_err)?
            .ok_or_else(|| HostError::Execution {
                reason: format!("account {account} metadata missing"),
            })?;
        if is_priv {
            meta.flags |= ACCOUNT_FLAG_PRIVILEGED;
        } else {
            meta.flags &= !ACCOUNT_FLAG_PRIVILEGED;
        }
        self.state.put_account_metadata(&meta).map_err(state_err)
    }

    fn set_resource_limits(
        &mut self,
        account: Name,
        ram_bytes: i64,
        net_weight: i64,
        cpu_weight: i64,
    ) -> Result<(), HostError> {
        self.require_writable("set_resource_limits")?;
        if ram_bytes < -1 || net_weight < -1 || cpu_weight < -1 {
            return Err(HostError::Execution {
                reason: "invalid negative resource limit (expected >= -1)".into(),
            });
        }
        let owner = account.as_u64();
        let existing = self
            .tx_pending_limits
            .as_deref()
            .and_then(|m| m.get(&owner).copied())
            .or_else(|| self.local_pending_limits.get(&owner).copied())
            .or_else(|| {
                self.block_pending_limits
                    .and_then(|m| m.get(&owner).copied())
            })
            .or(self.state.get_resource_limits(owner).map_err(state_err)?)
            .unwrap_or(ResourceLimitsRow {
                owner,
                net_weight: -1,
                cpu_weight: -1,
                ram_bytes: -1,
            });
        let decreased_ram =
            ram_bytes >= 0 && (existing.ram_bytes < 0 || ram_bytes < existing.ram_bytes);
        // Exact Spring `resource_limits_manager::set_account_limits` (`resource_limits.cpp:259-290`,
        // PRR-002): stage a pending row WITHOUT mutating `resource_limits_state_object::total_*`
        // or the committed `pending=false` row until `finish_block::process_account_limit_updates()`.
        let updated = ResourceLimitsRow {
            owner,
            net_weight,
            cpu_weight,
            ram_bytes,
        };
        if let Some(tx_map) = self.tx_pending_limits.as_deref_mut() {
            tx_map.insert(owner, updated);
        } else {
            self.local_pending_limits.insert(owner, updated);
        }
        if decreased_ram {
            self.validate_ram_usage.insert(account);
        }
        Ok(())
    }

    fn get_resource_limits(&self, account: Name) -> Result<(i64, i64, i64), HostError> {
        let owner = account.as_u64();
        let row = self
            .tx_pending_limits
            .as_deref()
            .and_then(|m| m.get(&owner).copied())
            .or_else(|| self.local_pending_limits.get(&owner).copied())
            .or_else(|| {
                self.block_pending_limits
                    .and_then(|m| m.get(&owner).copied())
            })
            .or(self.state.get_resource_limits(owner).map_err(state_err)?)
            .ok_or_else(|| HostError::Execution {
                reason: format!("resource limits not found for {account}"),
            })?;
        Ok((row.ram_bytes, row.net_weight, row.cpu_weight))
    }

    fn get_active_producers(&self) -> Result<Vec<Name>, HostError> {
        Ok(self
            .active_producers
            .iter()
            .map(|p| p.producer_name)
            .collect())
    }

    fn set_proposed_producers(&mut self, packed: &[u8]) -> Result<i64, HostError> {
        self.require_writable("set_proposed_producers")?;
        let mut r = FcReader::new(packed);
        let legacy =
            Vec::<(Name, WirePublicKey)>::fc_decode(&mut r).map_err(|e| HostError::Execution {
                reason: format!("unpack legacy producer_key schedule: {e}"),
            })?;
        let producers: Vec<ProducerAuthority> = legacy
            .into_iter()
            .map(|(producer_name, key)| ProducerAuthority {
                producer_name,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight { key, weight: 1 }],
                }),
            })
            .collect();
        self.set_proposed_producers_common(producers)
    }

    fn set_proposed_producers_ex(&mut self, format: u64, packed: &[u8]) -> Result<i64, HostError> {
        self.require_writable("set_proposed_producers_ex")?;
        match format {
            0 => self.set_proposed_producers(packed),
            1 => {
                let mut r = FcReader::new(packed);
                let producers = Vec::<ProducerAuthority>::fc_decode(&mut r).map_err(|e| {
                    HostError::Execution {
                        reason: format!("unpack producer_authority schedule: {e}"),
                    }
                })?;
                self.set_proposed_producers_common(producers)
            }
            _ => Err(HostError::Execution {
                reason: format!("unknown producer schedule format {format}"),
            }),
        }
    }

    fn get_blockchain_parameters_packed(&self) -> Result<Vec<u8>, HostError> {
        let gp = self
            .state
            .get_global_property()
            .map_err(state_err)?
            .ok_or_else(|| HostError::Execution {
                reason: "global_property_object missing".into(),
            })?;
        encode_blockchain_parameters_v0(&gp.configuration).map_err(|e| HostError::Execution {
            reason: e.to_string(),
        })
    }

    fn set_blockchain_parameters_packed(&mut self, packed: &[u8]) -> Result<(), HostError> {
        self.require_writable("set_blockchain_parameters_packed")?;
        let mut gp = self
            .state
            .get_global_property()
            .map_err(state_err)?
            .ok_or_else(|| HostError::Execution {
                reason: "global_property_object missing".into(),
            })?;
        let mut next_cfg = gp.configuration;
        apply_blockchain_parameters_v0(&mut next_cfg, packed, self.block_num).map_err(|e| {
            HostError::Execution {
                reason: e.to_string(),
            }
        })?;
        // Exact Spring `chain_config_v0::validate()` (`privileged.cpp:230`, `chain_config.cpp:7-40`).
        validate_chain_config_v0(&next_cfg, self.block_num).map_err(|e| HostError::Execution {
            reason: e.to_string(),
        })?;
        gp.configuration = next_cfg;
        self.state.put_global_property(&gp).map_err(state_err)
    }

    fn get_parameters_packed(&self, packed_parameter_ids: &[u8]) -> Result<Vec<u8>, HostError> {
        let gp = self
            .state
            .get_global_property()
            .map_err(state_err)?
            .ok_or_else(|| HostError::Execution {
                reason: "global_property_object missing".into(),
            })?;
        let cfg = &gp.configuration;
        let mut r = FcReader::new(packed_parameter_ids);
        let ids = Vec::<VarUint32>::fc_decode(&mut r).map_err(|e| HostError::Execution {
            reason: format!("unpack parameter ids: {e}"),
        })?;

        let mut w = FcWriter::new();
        let enc_err = |e: antelope_primitives::CodecError| HostError::Execution {
            reason: e.to_string(),
        };
        VarUint32(ids.len() as u32)
            .fc_encode(&mut w)
            .map_err(enc_err)?;
        let mut visited = [false; 18];
        for uid in ids {
            let id = uid.0 as usize;
            if id >= visited.len() {
                return Err(HostError::Execution {
                    reason: format!("unknown chain_config parameter id {id}"),
                });
            }
            if visited[id] {
                return Err(HostError::Execution {
                    reason: format!("duplicate chain_config parameter id {id}"),
                });
            }
            visited[id] = true;
            if id == 17
                && !self
                    .features
                    .is_activated(ProtocolFeature::ActionReturnValue)
            {
                return Err(HostError::Execution {
                    reason: "config id 17 requires ACTION_RETURN_VALUE protocol feature".into(),
                });
            }
            VarUint32(uid.0).fc_encode(&mut w).map_err(enc_err)?;
            match id {
                0 => cfg.max_block_net_usage.fc_encode(&mut w).map_err(enc_err)?,
                1 => cfg
                    .target_block_net_usage_pct
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                2 => cfg
                    .max_transaction_net_usage
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                3 => cfg
                    .base_per_transaction_net_usage
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                4 => cfg.net_usage_leeway.fc_encode(&mut w).map_err(enc_err)?,
                5 => cfg
                    .context_free_discount_net_usage_num
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                6 => cfg
                    .context_free_discount_net_usage_den
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                7 => cfg.max_block_cpu_usage.fc_encode(&mut w).map_err(enc_err)?,
                8 => cfg
                    .target_block_cpu_usage_pct
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                9 => cfg
                    .max_transaction_cpu_usage
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                10 => cfg
                    .min_transaction_cpu_usage
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                11 => cfg
                    .max_transaction_lifetime
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                12 => cfg
                    .deferred_trx_expiration_window
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                13 => cfg
                    .max_transaction_delay
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                14 => cfg
                    .max_inline_action_size
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                15 => cfg
                    .max_inline_action_depth
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                16 => cfg.max_authority_depth.fc_encode(&mut w).map_err(enc_err)?,
                17 => cfg
                    .max_action_return_value_size
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                _ => unreachable!(),
            }
        }
        Ok(w.into_bytes())
    }

    fn set_parameters_packed(&mut self, packed_parameters: &[u8]) -> Result<(), HostError> {
        self.require_writable("set_parameters_packed")?;
        let mut gp = self
            .state
            .get_global_property()
            .map_err(state_err)?
            .ok_or_else(|| HostError::Execution {
                reason: "global_property_object missing".into(),
            })?;
        let mut r = FcReader::new(packed_parameters);
        let dec_err = |e: antelope_primitives::CodecError| HostError::Execution {
            reason: format!("unpack chain_config parameter: {e}"),
        };
        let count = VarUint32::fc_decode(&mut r).map_err(dec_err)?.0;
        let mut visited = [false; 18];
        for _ in 0..count {
            let id = VarUint32::fc_decode(&mut r).map_err(dec_err)?.0 as usize;
            if id >= visited.len() {
                return Err(HostError::Execution {
                    reason: format!("unknown chain_config parameter id {id}"),
                });
            }
            if visited[id] {
                return Err(HostError::Execution {
                    reason: format!("duplicate chain_config parameter id {id}"),
                });
            }
            visited[id] = true;
            if id == 17
                && !self
                    .features
                    .is_activated(ProtocolFeature::ActionReturnValue)
            {
                return Err(HostError::Execution {
                    reason: "config id 17 requires ACTION_RETURN_VALUE protocol feature".into(),
                });
            }
            let cfg = &mut gp.configuration;
            match id {
                0 => cfg.max_block_net_usage = u64::fc_decode(&mut r).map_err(dec_err)?,
                1 => cfg.target_block_net_usage_pct = u32::fc_decode(&mut r).map_err(dec_err)?,
                2 => cfg.max_transaction_net_usage = u32::fc_decode(&mut r).map_err(dec_err)?,
                3 => {
                    cfg.base_per_transaction_net_usage = u32::fc_decode(&mut r).map_err(dec_err)?
                }
                4 => cfg.net_usage_leeway = u32::fc_decode(&mut r).map_err(dec_err)?,
                5 => {
                    cfg.context_free_discount_net_usage_num =
                        u32::fc_decode(&mut r).map_err(dec_err)?;
                }
                6 => {
                    cfg.context_free_discount_net_usage_den =
                        u32::fc_decode(&mut r).map_err(dec_err)?;
                }
                7 => cfg.max_block_cpu_usage = u32::fc_decode(&mut r).map_err(dec_err)?,
                8 => cfg.target_block_cpu_usage_pct = u32::fc_decode(&mut r).map_err(dec_err)?,
                9 => cfg.max_transaction_cpu_usage = u32::fc_decode(&mut r).map_err(dec_err)?,
                10 => cfg.min_transaction_cpu_usage = u32::fc_decode(&mut r).map_err(dec_err)?,
                11 => cfg.max_transaction_lifetime = u32::fc_decode(&mut r).map_err(dec_err)?,
                12 => {
                    cfg.deferred_trx_expiration_window = u32::fc_decode(&mut r).map_err(dec_err)?
                }
                13 => cfg.max_transaction_delay = u32::fc_decode(&mut r).map_err(dec_err)?,
                14 => cfg.max_inline_action_size = u32::fc_decode(&mut r).map_err(dec_err)?,
                15 => cfg.max_inline_action_depth = u16::fc_decode(&mut r).map_err(dec_err)?,
                16 => cfg.max_authority_depth = u16::fc_decode(&mut r).map_err(dec_err)?,
                17 => cfg.max_action_return_value_size = u32::fc_decode(&mut r).map_err(dec_err)?,
                _ => unreachable!(),
            }
        }
        // Exact Spring `chain_config_v1::validate()` (`privileged.cpp:266`, `chain_config.cpp:42-46`).
        validate_chain_config_v1(&gp.configuration, self.block_num).map_err(|e| {
            HostError::Execution {
                reason: e.to_string(),
            }
        })?;
        self.state.put_global_property(&gp).map_err(state_err)
    }

    fn get_wasm_parameters_packed(&self, _max_version: u32) -> Result<Vec<u8>, HostError> {
        let gp = self
            .state
            .get_global_property()
            .map_err(state_err)?
            .ok_or_else(|| HostError::Execution {
                reason: "global_property_object missing".into(),
            })?;
        let version = 0u32;
        let c = &gp.wasm_configuration;
        let mut w = FcWriter::new();
        for v in [
            version,
            c.max_mutable_global_bytes,
            c.max_table_elements,
            c.max_section_elements,
            c.max_linear_memory_init,
            c.max_func_local_bytes,
            c.max_nested_structures,
            c.max_symbol_bytes,
            c.max_module_bytes,
            c.max_code_bytes,
            c.max_pages,
            c.max_call_depth,
        ] {
            v.fc_encode(&mut w).map_err(|e| HostError::Execution {
                reason: e.to_string(),
            })?;
        }
        Ok(w.into_bytes())
    }

    fn set_wasm_parameters_packed(&mut self, packed: &[u8]) -> Result<(), HostError> {
        self.require_writable("set_wasm_parameters_packed")?;
        let mut r = FcReader::new(packed);
        let dec = |r: &mut FcReader<'_>| {
            u32::fc_decode(r).map_err(|e| HostError::Execution {
                reason: format!("unpack wasm_config: {e}"),
            })
        };
        let version = dec(&mut r)?;
        if version != 0 {
            return Err(HostError::Execution {
                reason: format!("unknown wasm_parameters version {version}"),
            });
        }
        let cfg = StateWasmConfig {
            max_mutable_global_bytes: dec(&mut r)?,
            max_table_elements: dec(&mut r)?,
            max_section_elements: dec(&mut r)?,
            max_linear_memory_init: dec(&mut r)?,
            max_func_local_bytes: dec(&mut r)?,
            max_nested_structures: dec(&mut r)?,
            max_symbol_bytes: dec(&mut r)?,
            max_module_bytes: dec(&mut r)?,
            max_code_bytes: dec(&mut r)?,
            max_pages: dec(&mut r)?,
            max_call_depth: dec(&mut r)?,
        };
        let fe_cfg = state_wasm_config_to_frontend(&cfg);
        fe_cfg.validate().map_err(|e| HostError::Execution {
            reason: e.to_string(),
        })?;
        let mut gp = self
            .state
            .get_global_property()
            .map_err(state_err)?
            .ok_or_else(|| HostError::Execution {
                reason: "global_property_object missing".into(),
            })?;
        gp.wasm_configuration = cfg;
        self.state.put_global_property(&gp).map_err(state_err)
    }

    fn preactivate_feature(&mut self, digest: &Checksum256) -> Result<(), HostError> {
        self.require_writable("preactivate_feature")?;
        let mut ps = self
            .state
            .get_protocol_state()
            .map_err(state_err)?
            .ok_or_else(|| HostError::Execution {
                reason: "protocol_state_object missing".into(),
            })?;
        let activated_in_state: Vec<[u8; 32]> = ps
            .activated_protocol_features
            .iter()
            .map(|f| f.feature_digest)
            .collect();
        // Full Spring `controller::preactivate_feature` validation (`controller.cpp:5260-5355`):
        // rejects unrecognized, disabled, too-early, already-activated, already-preactivated,
        // and unsatisfied-dependency digests.
        self.features
            .validate_preactivate(
                digest,
                self.pending_block_time_us,
                &activated_in_state,
                &ps.preactivated_protocol_features,
            )
            .map_err(|e| HostError::Execution {
                reason: e.to_string(),
            })?;
        ps.preactivated_protocol_features.push(*digest.as_bytes());
        self.state.put_protocol_state(&ps).map_err(state_err)
    }

    fn set_finalizers(&mut self, format: u64, packed: &[u8]) -> Result<(), HostError> {
        self.require_writable("set_finalizers")?;
        if format != 0 {
            return Err(HostError::Execution {
                reason: format!("unknown finalizer policy format {format}"),
            });
        }
        let mut r = FcReader::new(packed);
        let threshold = u64::fc_decode(&mut r).map_err(|e| HostError::Execution {
            reason: format!("unpack finalizer_policy threshold: {e}"),
        })?;
        let count = antelope_primitives::VarUint32::fc_decode(&mut r)
            .map_err(|e| HostError::Execution {
                reason: format!("unpack finalizer count: {e}"),
            })?
            .0 as usize;
        if count == 0 || count > MAX_FINALIZERS {
            return Err(HostError::Execution {
                reason: format!("invalid finalizer count {count} (max {MAX_FINALIZERS})"),
            });
        }
        let mut finalizers = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            let description = String::fc_decode(&mut r).map_err(|e| HostError::Execution {
                reason: format!("unpack finalizer description: {e}"),
            })?;
            if description.len() > MAX_FINALIZER_DESCRIPTION_SIZE {
                return Err(HostError::Execution {
                    reason: format!(
                        "finalizer description length {} exceeds max {}",
                        description.len(),
                        MAX_FINALIZER_DESCRIPTION_SIZE
                    ),
                });
            }
            let weight = u64::fc_decode(&mut r).map_err(|e| HostError::Execution {
                reason: format!("unpack finalizer weight: {e}"),
            })?;
            let pk_bytes = Vec::<u8>::fc_decode(&mut r).map_err(|e| HostError::Execution {
                reason: format!("unpack finalizer public_key: {e}"),
            })?;
            let pk_arr: [u8; 96] = pk_bytes.try_into().map_err(|_| HostError::Execution {
                reason: "invalid BLS public key length (expected 96)".into(),
            })?;
            WireBlsPublicKey(pk_arr)
                .validate_wire_encoding()
                .map_err(|e| HostError::Execution {
                    reason: format!("invalid finalizer BLS public key: {e}"),
                })?;
            finalizers.push(FinalizerAuthority {
                description,
                weight,
                public_key: antelope_crypto::BlsPublicKey(pk_arr),
            });
        }
        let policy = FinalizerPolicy {
            generation: 0,
            threshold,
            finalizers,
        };
        policy.validate().map_err(|e| HostError::Execution {
            reason: e.to_string(),
        })?;
        self.proposed_finalizers = Some(policy);
        Ok(())
    }

    // =========================================================================
    // Database Primary Index API (10 ops — zero-alloc stack-key fast path)
    // =========================================================================

    fn db_store_i64(
        &mut self,
        scope: Name,
        table: Name,
        payer: Name,
        id: u64,
        data: &[u8],
    ) -> Result<i32, HostError> {
        self.require_writable("db_store_i64")?;
        self.last_kv_key = None;
        let code = self.receiver.as_u64();
        let s = scope.as_u64();
        let t = table.as_u64();
        let (deltas, tab) = self
            .state
            .kv_store_fast(code, s, t, payer.as_u64(), id, data)
            .map_err(state_err)?;
        self.on_table_store((code, s, t), FAMILY_KV, tab.payer, tab.count);
        let itr = self.caches.as_mut().kv.add((code, s, t, id));
        self.record_stack_ram_deltas(deltas)?;
        Ok(itr)
    }

    fn db_update_i64(&mut self, iterator: i32, payer: Name, data: &[u8]) -> Result<(), HostError> {
        self.require_writable("db_update_i64")?;
        self.last_kv_key = None;
        let (code, scope, table, pk) = self.caches.as_ref().kv.get(iterator).map_err(state_err)?;
        self.check_table_owner(code)?;
        let deltas = self
            .state
            .kv_update_fast(code, scope, table, pk, payer.as_u64(), data)
            .map_err(state_err)?;
        self.record_stack_ram_deltas(deltas)
    }

    fn db_remove_i64(&mut self, iterator: i32) -> Result<(), HostError> {
        self.require_writable("db_remove_i64")?;
        self.last_kv_key = None;
        let (code, scope, table, pk) = self.caches.as_ref().kv.get(iterator).map_err(state_err)?;
        self.check_table_owner(code)?;
        let (deltas, remaining_tab) = match self.state.kv_remove_fast(code, scope, table, pk) {
            Ok(out) => out,
            Err(err) => {
                self.table_cache.invalidate((code, scope, table));
                return Err(state_err(err));
            }
        };
        self.table_cache.put(
            (code, scope, table),
            remaining_tab.map(|t| (t.payer, t.count)),
        );
        if remaining_tab.is_none() {
            // Table incarnation removed (`count == 0`): retire end iterators across all 6 caches
            // so a re-created table gets a new end iterator (Spring `apply_context.cpp:886-921`, PRR-004).
            self.caches.as_mut().retire_table((code, scope, table));
        }
        self.caches
            .as_mut()
            .kv
            .remove(iterator)
            .map_err(state_err)?;
        self.record_stack_ram_deltas(deltas)
    }

    fn db_get_i64(&self, iterator: i32) -> Result<Vec<u8>, HostError> {
        let row_key = self.caches.as_ref().kv.get(iterator).map_err(state_err)?;
        if self.last_kv_key == Some(row_key) {
            return Ok(self.caches.as_ref().kv_scratch_buf[8..].to_vec());
        }
        self.state
            .kv_get_value(row_key.0, row_key.1, row_key.2, row_key.3)
            .map_err(state_err)?
            .ok_or_else(|| HostError::Database {
                reason: "cached key_value row missing".into(),
            })
    }

    fn db_get_i64_into(&self, iterator: i32, dst: &mut [u8]) -> Result<usize, HostError> {
        let row_key = self.caches.as_ref().kv.get(iterator).map_err(state_err)?;
        if self.last_kv_key == Some(row_key) {
            let payload = &self.caches.as_ref().kv_scratch_buf[8..];
            if dst.is_empty() {
                return Ok(payload.len());
            }
            let copy_len = dst.len().min(payload.len());
            dst[..copy_len].copy_from_slice(&payload[..copy_len]);
            return Ok(copy_len);
        }
        self.state
            .with_kv_value_bytes(row_key.0, row_key.1, row_key.2, row_key.3, |payload| {
                if dst.is_empty() {
                    payload.len()
                } else {
                    let copy_len = dst.len().min(payload.len());
                    dst[..copy_len].copy_from_slice(&payload[..copy_len]);
                    copy_len
                }
            })
            .map_err(state_err)?
            .ok_or_else(|| HostError::Database {
                reason: "cached key_value row missing".into(),
            })
    }

    fn db_next_i64(&mut self, iterator: i32) -> Result<(i32, Option<u64>), HostError> {
        if iterator < -1 {
            return Ok((-1, None));
        }
        let (code, scope, table, pk) = self.caches.as_ref().kv.get(iterator).map_err(state_err)?;
        let Some(next_pk) = self
            .state
            .kv_upperbound_pk_into_buf(
                code,
                scope,
                table,
                pk,
                &mut self.caches.as_mut().kv_scratch_buf,
            )
            .map_err(state_err)?
        else {
            self.last_kv_key = None;
            let ei = self
                .caches
                .as_ref()
                .kv
                .end_iterator_for((code, scope, table))
                .map_err(state_err)?;
            return Ok((ei, None));
        };
        self.last_kv_key = Some((code, scope, table, next_pk));
        let itr = self.caches.as_mut().kv.add((code, scope, table, next_pk));
        Ok((itr, Some(next_pk)))
    }

    fn db_previous_i64(&mut self, iterator: i32) -> Result<(i32, Option<u64>), HostError> {
        if iterator < -1 {
            let tab = match self
                .caches
                .as_ref()
                .kv
                .resolve_end_iterator(iterator)
                .map_err(state_err)?
            {
                Some(EndIteratorTarget::Active(tab)) => tab,
                Some(EndIteratorTarget::Retired) => {
                    self.last_kv_key = None;
                    return Ok((-1, None));
                }
                None => {
                    return Err(state_err(StateError::InvalidIterator(
                        "not a valid end iterator".to_owned(),
                    )));
                }
            };
            let Some(last_pk) = self
                .state
                .kv_last_pk_into_buf(
                    tab.0,
                    tab.1,
                    tab.2,
                    &mut self.caches.as_mut().kv_scratch_buf,
                )
                .map_err(state_err)?
            else {
                self.last_kv_key = None;
                return Ok((-1, None));
            };
            self.last_kv_key = Some((tab.0, tab.1, tab.2, last_pk));
            let itr = self.caches.as_mut().kv.add((tab.0, tab.1, tab.2, last_pk));
            return Ok((itr, Some(last_pk)));
        }
        let (code, scope, table, pk) = self.caches.as_ref().kv.get(iterator).map_err(state_err)?;
        let Some(prev_pk) = self
            .state
            .kv_previous_pk_into_buf(
                code,
                scope,
                table,
                pk,
                &mut self.caches.as_mut().kv_scratch_buf,
            )
            .map_err(state_err)?
        else {
            self.last_kv_key = None;
            return Ok((-1, None));
        };
        self.last_kv_key = Some((code, scope, table, prev_pk));
        let itr = self.caches.as_mut().kv.add((code, scope, table, prev_pk));
        Ok((itr, Some(prev_pk)))
    }

    fn db_find_i64(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        id: u64,
    ) -> Result<i32, HostError> {
        let tab = (code.as_u64(), scope.as_u64(), table.as_u64());
        if self.table_cache.is_known_missing(tab) {
            return Ok(-1);
        }
        if self
            .state
            .kv_probe_into_buf(
                tab.0,
                tab.1,
                tab.2,
                id,
                &mut self.caches.as_mut().kv_scratch_buf,
            )
            .map_err(state_err)?
        {
            self.on_table_known_present(tab, FAMILY_KV);
            self.last_kv_key = Some((tab.0, tab.1, tab.2, id));
            return Ok(self.caches.as_mut().kv.add((tab.0, tab.1, tab.2, id)));
        }
        self.last_kv_key = None;
        let Some(end_itr) = self.table_end_itr_if_exists(tab, FAMILY_KV)? else {
            return Ok(-1);
        };
        Ok(end_itr)
    }

    fn db_lowerbound_i64(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        id: u64,
    ) -> Result<i32, HostError> {
        let tab = (code.as_u64(), scope.as_u64(), table.as_u64());
        if self.table_cache.is_known_missing(tab) {
            return Ok(-1);
        }
        if let Some(pk) = self
            .state
            .kv_lowerbound_pk_into_buf(
                tab.0,
                tab.1,
                tab.2,
                id,
                &mut self.caches.as_mut().kv_scratch_buf,
            )
            .map_err(state_err)?
        {
            self.on_table_known_present(tab, FAMILY_KV);
            self.last_kv_key = Some((tab.0, tab.1, tab.2, pk));
            return Ok(self.caches.as_mut().kv.add((tab.0, tab.1, tab.2, pk)));
        }
        self.last_kv_key = None;
        let Some(end_itr) = self.table_end_itr_if_exists(tab, FAMILY_KV)? else {
            return Ok(-1);
        };
        Ok(end_itr)
    }

    fn db_upperbound_i64(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        id: u64,
    ) -> Result<i32, HostError> {
        let tab = (code.as_u64(), scope.as_u64(), table.as_u64());
        if self.table_cache.is_known_missing(tab) {
            return Ok(-1);
        }
        if let Some(pk) = self
            .state
            .kv_upperbound_pk_into_buf(
                tab.0,
                tab.1,
                tab.2,
                id,
                &mut self.caches.as_mut().kv_scratch_buf,
            )
            .map_err(state_err)?
        {
            self.on_table_known_present(tab, FAMILY_KV);
            self.last_kv_key = Some((tab.0, tab.1, tab.2, pk));
            return Ok(self.caches.as_mut().kv.add((tab.0, tab.1, tab.2, pk)));
        }
        self.last_kv_key = None;
        let Some(end_itr) = self.table_end_itr_if_exists(tab, FAMILY_KV)? else {
            return Ok(-1);
        };
        Ok(end_itr)
    }

    fn db_end_i64(&mut self, code: Name, scope: Name, table: Name) -> Result<i32, HostError> {
        let tab = (code.as_u64(), scope.as_u64(), table.as_u64());
        Ok(self.table_end_itr_if_exists(tab, FAMILY_KV)?.unwrap_or(-1))
    }

    // =========================================================================
    // Database Secondary Index API (50 ops across all 5 index families)
    // =========================================================================

    fn db_sec_store(
        &mut self,
        scope: Name,
        table: Name,
        payer: Name,
        id: u64,
        secondary: DbSecondaryKey,
    ) -> Result<i32, HostError> {
        self.require_writable("db_sec_store")?;
        let code = self.receiver.as_u64();
        let s = scope.as_u64();
        let t = table.as_u64();
        let p = payer.as_u64();
        let kind = secondary.kind();
        let family = sec_kind_family(kind);
        let (deltas, tab) = match secondary {
            DbSecondaryKey::Idx64(v) => self
                .state
                .idx64_store_fast(code, s, t, p, id, v)
                .map_err(state_err)?,
            DbSecondaryKey::Idx128(v) => self
                .state
                .idx128_store_fast(code, s, t, p, id, v)
                .map_err(state_err)?,
            DbSecondaryKey::Idx256(v) => self
                .state
                .idx256_store_fast(code, s, t, p, id, Key256(v))
                .map_err(state_err)?,
            DbSecondaryKey::IdxDouble(bits) => {
                let sec = Float64Key::from_bits(bits)
                    .map_err(StateError::from)
                    .map_err(state_err)?;
                self.state
                    .idx_double_store_fast(code, s, t, p, id, sec)
                    .map_err(state_err)?
            }
            DbSecondaryKey::IdxLongDouble(words) => {
                let sec = Float128Key::from_bytes(f128_words_to_bytes(words))
                    .map_err(StateError::from)
                    .map_err(state_err)?;
                self.state
                    .idx_long_double_store_fast(code, s, t, p, id, sec)
                    .map_err(state_err)?
            }
        };
        self.on_table_store((code, s, t), family, tab.payer, tab.count);
        self.sec_key_cache.put(kind, (code, s, t, id), secondary);
        let itr = family_cache_mut(self.caches.as_mut(), family).add((code, s, t, id));
        self.record_stack_ram_deltas(deltas)?;
        Ok(itr)
    }

    fn db_sec_update(
        &mut self,
        kind: DbSecondaryKind,
        iterator: i32,
        payer: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(), HostError> {
        self.require_writable("db_sec_update")?;
        if kind != secondary.kind() {
            return Err(HostError::Database {
                reason: "secondary index kind mismatch on update".into(),
            });
        }
        // Validate NaN BEFORE iterator lookup (exact Spring precondition order).
        let validated_f64 = match secondary {
            DbSecondaryKey::IdxDouble(bits) => Some(
                Float64Key::from_bits(bits)
                    .map_err(StateError::from)
                    .map_err(state_err)?,
            ),
            _ => None,
        };
        let validated_f128 = match secondary {
            DbSecondaryKey::IdxLongDouble(words) => Some(
                Float128Key::from_bytes(f128_words_to_bytes(words))
                    .map_err(StateError::from)
                    .map_err(state_err)?,
            ),
            _ => None,
        };

        let family = sec_kind_family(kind);
        let row = family_cache_ref(self.caches.as_ref(), family)
            .get(iterator)
            .map_err(state_err)?;
        self.check_table_owner(row.0)?;
        self.sec_key_cache.invalidate(kind, row);
        let p = payer.as_u64();
        let deltas = match secondary {
            DbSecondaryKey::Idx64(v) => self
                .state
                .idx64_update_fast(row.0, row.1, row.2, row.3, p, v)
                .map_err(state_err)?,
            DbSecondaryKey::Idx128(v) => self
                .state
                .idx128_update_fast(row.0, row.1, row.2, row.3, p, v)
                .map_err(state_err)?,
            DbSecondaryKey::Idx256(v) => self
                .state
                .idx256_update_fast(row.0, row.1, row.2, row.3, p, Key256(v))
                .map_err(state_err)?,
            DbSecondaryKey::IdxDouble(_) => self
                .state
                .idx_double_update_fast(
                    row.0,
                    row.1,
                    row.2,
                    row.3,
                    p,
                    validated_f64.expect("validated above"),
                )
                .map_err(state_err)?,
            DbSecondaryKey::IdxLongDouble(_) => self
                .state
                .idx_long_double_update_fast(
                    row.0,
                    row.1,
                    row.2,
                    row.3,
                    p,
                    validated_f128.expect("validated above"),
                )
                .map_err(state_err)?,
        };
        self.sec_key_cache.put(kind, row, secondary);
        self.record_stack_ram_deltas(deltas)
    }

    fn db_sec_remove(&mut self, kind: DbSecondaryKind, iterator: i32) -> Result<(), HostError> {
        self.require_writable("db_sec_remove")?;
        let family = sec_kind_family(kind);
        let row = family_cache_ref(self.caches.as_ref(), family)
            .get(iterator)
            .map_err(state_err)?;
        self.check_table_owner(row.0)?;
        self.sec_key_cache.invalidate(kind, row);
        let res = match kind {
            DbSecondaryKind::Idx64 => self.state.idx64_remove_fast(row.0, row.1, row.2, row.3),
            DbSecondaryKind::Idx128 => self.state.idx128_remove_fast(row.0, row.1, row.2, row.3),
            DbSecondaryKind::Idx256 => self.state.idx256_remove_fast(row.0, row.1, row.2, row.3),
            DbSecondaryKind::IdxDouble => self
                .state
                .idx_double_remove_fast(row.0, row.1, row.2, row.3),
            DbSecondaryKind::IdxLongDouble => self
                .state
                .idx_long_double_remove_fast(row.0, row.1, row.2, row.3),
        };
        let (deltas, remaining_tab) = match res {
            Ok(out) => out,
            Err(err) => {
                self.table_cache.invalidate((row.0, row.1, row.2));
                return Err(state_err(err));
            }
        };
        self.table_cache.put(
            (row.0, row.1, row.2),
            remaining_tab.map(|t| (t.payer, t.count)),
        );
        if remaining_tab.is_none() {
            // Table incarnation removed (`count == 0`): retire end iterators across all 6 caches
            // so a re-created table gets a new end iterator (Spring `apply_context.cpp:886-921`, PRR-004).
            self.caches.as_mut().retire_table((row.0, row.1, row.2));
        }
        family_cache_mut(self.caches.as_mut(), family)
            .remove(iterator)
            .map_err(state_err)?;
        self.record_stack_ram_deltas(deltas)
    }

    fn db_sec_find_primary(
        &mut self,
        kind: DbSecondaryKind,
        code: Name,
        scope: Name,
        table: Name,
        primary: u64,
    ) -> Result<(i32, Option<DbSecondaryKey>), HostError> {
        let tab = (code.as_u64(), scope.as_u64(), table.as_u64());
        let family = sec_kind_family(kind);
        if self.table_cache.is_known_missing(tab) {
            return Ok((-1, None));
        }
        let found: Option<DbSecondaryKey> = match kind {
            DbSecondaryKind::Idx64 => self
                .state
                .idx64_find_primary(tab.0, tab.1, tab.2, primary)
                .map_err(state_err)?
                .map(|r| DbSecondaryKey::Idx64(r.secondary_key)),
            DbSecondaryKind::Idx128 => self
                .state
                .idx128_find_primary(tab.0, tab.1, tab.2, primary)
                .map_err(state_err)?
                .map(|r| DbSecondaryKey::Idx128(r.secondary_key)),
            DbSecondaryKind::Idx256 => self
                .state
                .idx256_find_primary(tab.0, tab.1, tab.2, primary)
                .map_err(state_err)?
                .map(|r| DbSecondaryKey::Idx256(r.secondary_key.0)),
            DbSecondaryKind::IdxDouble => self
                .state
                .idx_double_find_primary(tab.0, tab.1, tab.2, primary)
                .map_err(state_err)?
                .map(|r| DbSecondaryKey::IdxDouble(r.secondary_key.to_bits())),
            DbSecondaryKind::IdxLongDouble => self
                .state
                .idx_long_double_find_primary(tab.0, tab.1, tab.2, primary)
                .map_err(state_err)?
                .map(|r| {
                    DbSecondaryKey::IdxLongDouble(f128_bytes_to_words(r.secondary_key.to_bytes()))
                }),
        };
        let Some(sec) = found else {
            let Some(end_itr) = self.table_end_itr_if_exists(tab, family)? else {
                return Ok((-1, None));
            };
            return Ok((end_itr, None));
        };
        self.on_table_known_present(tab, family);
        self.sec_key_cache
            .put(kind, (tab.0, tab.1, tab.2, primary), sec);
        let itr =
            family_cache_mut(self.caches.as_mut(), family).add((tab.0, tab.1, tab.2, primary));
        Ok((itr, Some(sec)))
    }

    fn db_sec_find_secondary(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(i32, Option<u64>), HostError> {
        let kind = secondary.kind();
        let family = sec_kind_family(kind);
        // Validate NaN BEFORE checking table existence (exact Spring precondition order).
        let validated_f64 = match secondary {
            DbSecondaryKey::IdxDouble(bits) => Some(
                Float64Key::from_bits(bits)
                    .map_err(StateError::from)
                    .map_err(state_err)?,
            ),
            _ => None,
        };
        let validated_f128 = match secondary {
            DbSecondaryKey::IdxLongDouble(words) => Some(
                Float128Key::from_bytes(f128_words_to_bytes(words))
                    .map_err(StateError::from)
                    .map_err(state_err)?,
            ),
            _ => None,
        };
        let tab = (code.as_u64(), scope.as_u64(), table.as_u64());
        if self.table_cache.is_known_missing(tab) {
            return Ok((-1, None));
        }
        let found: Option<(u64, DbSecondaryKey)> = match secondary {
            DbSecondaryKey::Idx64(v) => self
                .state
                .idx64_find_secondary(tab.0, tab.1, tab.2, v)
                .map_err(state_err)?
                .map(|(pk, s)| (pk, DbSecondaryKey::Idx64(s))),
            DbSecondaryKey::Idx128(v) => self
                .state
                .idx128_find_secondary(tab.0, tab.1, tab.2, v)
                .map_err(state_err)?
                .map(|(pk, s)| (pk, DbSecondaryKey::Idx128(s))),
            DbSecondaryKey::Idx256(v) => self
                .state
                .idx256_find_secondary(tab.0, tab.1, tab.2, Key256(v))
                .map_err(state_err)?
                .map(|(pk, s)| (pk, DbSecondaryKey::Idx256(s.0))),
            DbSecondaryKey::IdxDouble(_) => self
                .state
                .idx_double_find_secondary(
                    tab.0,
                    tab.1,
                    tab.2,
                    validated_f64.expect("validated above"),
                )
                .map_err(state_err)?
                .map(|(pk, s)| (pk, DbSecondaryKey::IdxDouble(s.to_bits()))),
            DbSecondaryKey::IdxLongDouble(_) => self
                .state
                .idx_long_double_find_secondary(
                    tab.0,
                    tab.1,
                    tab.2,
                    validated_f128.expect("validated above"),
                )
                .map_err(state_err)?
                .map(|(pk, s)| {
                    (
                        pk,
                        DbSecondaryKey::IdxLongDouble(f128_bytes_to_words(s.to_bytes())),
                    )
                }),
        };
        let Some((pk, found_sec)) = found else {
            let Some(end_itr) = self.table_end_itr_if_exists(tab, family)? else {
                return Ok((-1, None));
            };
            return Ok((end_itr, None));
        };
        self.on_table_known_present(tab, family);
        self.sec_key_cache
            .put(kind, (tab.0, tab.1, tab.2, pk), found_sec);
        let itr = family_cache_mut(self.caches.as_mut(), family).add((tab.0, tab.1, tab.2, pk));
        Ok((itr, Some(pk)))
    }

    fn db_sec_lowerbound(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(i32, Option<(u64, DbSecondaryKey)>), HostError> {
        let kind = secondary.kind();
        let family = sec_kind_family(kind);
        let validated_f64 = match secondary {
            DbSecondaryKey::IdxDouble(bits) => Some(
                Float64Key::from_bits(bits)
                    .map_err(StateError::from)
                    .map_err(state_err)?,
            ),
            _ => None,
        };
        let validated_f128 = match secondary {
            DbSecondaryKey::IdxLongDouble(words) => Some(
                Float128Key::from_bytes(f128_words_to_bytes(words))
                    .map_err(StateError::from)
                    .map_err(state_err)?,
            ),
            _ => None,
        };
        let tab = (code.as_u64(), scope.as_u64(), table.as_u64());
        if self.table_cache.is_known_missing(tab) {
            return Ok((-1, None));
        }
        let found: Option<(u64, DbSecondaryKey)> = match secondary {
            DbSecondaryKey::Idx64(v) => self
                .state
                .idx64_lowerbound(tab.0, tab.1, tab.2, v)
                .map_err(state_err)?
                .map(|(pk, s)| (pk, DbSecondaryKey::Idx64(s))),
            DbSecondaryKey::Idx128(v) => self
                .state
                .idx128_lowerbound(tab.0, tab.1, tab.2, v)
                .map_err(state_err)?
                .map(|(pk, s)| (pk, DbSecondaryKey::Idx128(s))),
            DbSecondaryKey::Idx256(v) => self
                .state
                .idx256_lowerbound(tab.0, tab.1, tab.2, Key256(v))
                .map_err(state_err)?
                .map(|(pk, s)| (pk, DbSecondaryKey::Idx256(s.0))),
            DbSecondaryKey::IdxDouble(_) => self
                .state
                .idx_double_lowerbound(tab.0, tab.1, tab.2, validated_f64.expect("validated above"))
                .map_err(state_err)?
                .map(|(pk, s)| (pk, DbSecondaryKey::IdxDouble(s.to_bits()))),
            DbSecondaryKey::IdxLongDouble(_) => self
                .state
                .idx_long_double_lowerbound(
                    tab.0,
                    tab.1,
                    tab.2,
                    validated_f128.expect("validated above"),
                )
                .map_err(state_err)?
                .map(|(pk, s)| {
                    (
                        pk,
                        DbSecondaryKey::IdxLongDouble(f128_bytes_to_words(s.to_bytes())),
                    )
                }),
        };
        let Some((pk, found_sec)) = found else {
            let Some(end_itr) = self.table_end_itr_if_exists(tab, family)? else {
                return Ok((-1, None));
            };
            return Ok((end_itr, None));
        };
        self.on_table_known_present(tab, family);
        self.sec_key_cache
            .put(kind, (tab.0, tab.1, tab.2, pk), found_sec);
        let itr = family_cache_mut(self.caches.as_mut(), family).add((tab.0, tab.1, tab.2, pk));
        Ok((itr, Some((pk, found_sec))))
    }

    fn db_sec_upperbound(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(i32, Option<(u64, DbSecondaryKey)>), HostError> {
        let kind = secondary.kind();
        let family = sec_kind_family(kind);
        let validated_f64 = match secondary {
            DbSecondaryKey::IdxDouble(bits) => Some(
                Float64Key::from_bits(bits)
                    .map_err(StateError::from)
                    .map_err(state_err)?,
            ),
            _ => None,
        };
        let validated_f128 = match secondary {
            DbSecondaryKey::IdxLongDouble(words) => Some(
                Float128Key::from_bytes(f128_words_to_bytes(words))
                    .map_err(StateError::from)
                    .map_err(state_err)?,
            ),
            _ => None,
        };
        let tab = (code.as_u64(), scope.as_u64(), table.as_u64());
        if self.table_cache.is_known_missing(tab) {
            return Ok((-1, None));
        }
        let found: Option<(u64, DbSecondaryKey)> = match secondary {
            DbSecondaryKey::Idx64(v) => self
                .state
                .idx64_upperbound(tab.0, tab.1, tab.2, v)
                .map_err(state_err)?
                .map(|(pk, s)| (pk, DbSecondaryKey::Idx64(s))),
            DbSecondaryKey::Idx128(v) => self
                .state
                .idx128_upperbound(tab.0, tab.1, tab.2, v)
                .map_err(state_err)?
                .map(|(pk, s)| (pk, DbSecondaryKey::Idx128(s))),
            DbSecondaryKey::Idx256(v) => self
                .state
                .idx256_upperbound(tab.0, tab.1, tab.2, Key256(v))
                .map_err(state_err)?
                .map(|(pk, s)| (pk, DbSecondaryKey::Idx256(s.0))),
            DbSecondaryKey::IdxDouble(_) => self
                .state
                .idx_double_upperbound(tab.0, tab.1, tab.2, validated_f64.expect("validated above"))
                .map_err(state_err)?
                .map(|(pk, s)| (pk, DbSecondaryKey::IdxDouble(s.to_bits()))),
            DbSecondaryKey::IdxLongDouble(_) => self
                .state
                .idx_long_double_upperbound(
                    tab.0,
                    tab.1,
                    tab.2,
                    validated_f128.expect("validated above"),
                )
                .map_err(state_err)?
                .map(|(pk, s)| {
                    (
                        pk,
                        DbSecondaryKey::IdxLongDouble(f128_bytes_to_words(s.to_bytes())),
                    )
                }),
        };
        let Some((pk, found_sec)) = found else {
            let Some(end_itr) = self.table_end_itr_if_exists(tab, family)? else {
                return Ok((-1, None));
            };
            return Ok((end_itr, None));
        };
        self.on_table_known_present(tab, family);
        self.sec_key_cache
            .put(kind, (tab.0, tab.1, tab.2, pk), found_sec);
        let itr = family_cache_mut(self.caches.as_mut(), family).add((tab.0, tab.1, tab.2, pk));
        Ok((itr, Some((pk, found_sec))))
    }

    fn db_sec_end(
        &mut self,
        kind: DbSecondaryKind,
        code: Name,
        scope: Name,
        table: Name,
    ) -> Result<i32, HostError> {
        let tab = (code.as_u64(), scope.as_u64(), table.as_u64());
        Ok(self
            .table_end_itr_if_exists(tab, sec_kind_family(kind))?
            .unwrap_or(-1))
    }

    fn db_sec_next(
        &mut self,
        kind: DbSecondaryKind,
        iterator: i32,
    ) -> Result<(i32, Option<u64>), HostError> {
        if iterator < -1 {
            return Ok((-1, None));
        }
        let family = sec_kind_family(kind);
        let row = family_cache_ref(self.caches.as_ref(), family)
            .get(iterator)
            .map_err(state_err)?;
        let cur_sec = self.resolve_secondary_key(kind, row)?;
        let next: Option<(u64, DbSecondaryKey)> = match cur_sec {
            DbSecondaryKey::Idx64(v) => self
                .state
                .idx64_next(row.0, row.1, row.2, v, row.3)
                .map_err(state_err)?
                .map(|(pk, s)| (pk, DbSecondaryKey::Idx64(s))),
            DbSecondaryKey::Idx128(v) => self
                .state
                .idx128_next(row.0, row.1, row.2, v, row.3)
                .map_err(state_err)?
                .map(|(pk, s)| (pk, DbSecondaryKey::Idx128(s))),
            DbSecondaryKey::Idx256(v) => self
                .state
                .idx256_next(row.0, row.1, row.2, Key256(v), row.3)
                .map_err(state_err)?
                .map(|(pk, s)| (pk, DbSecondaryKey::Idx256(s.0))),
            DbSecondaryKey::IdxDouble(bits) => {
                let sec = Float64Key::from_bits(bits)
                    .map_err(StateError::from)
                    .map_err(state_err)?;
                self.state
                    .idx_double_next(row.0, row.1, row.2, sec, row.3)
                    .map_err(state_err)?
                    .map(|(pk, s)| (pk, DbSecondaryKey::IdxDouble(s.to_bits())))
            }
            DbSecondaryKey::IdxLongDouble(words) => {
                let sec = Float128Key::from_bytes(f128_words_to_bytes(words))
                    .map_err(StateError::from)
                    .map_err(state_err)?;
                self.state
                    .idx_long_double_next(row.0, row.1, row.2, sec, row.3)
                    .map_err(state_err)?
                    .map(|(pk, s)| {
                        (
                            pk,
                            DbSecondaryKey::IdxLongDouble(f128_bytes_to_words(s.to_bytes())),
                        )
                    })
            }
        };
        let Some((next_pk, next_sec)) = next else {
            let ei = family_cache_ref(self.caches.as_ref(), family)
                .end_iterator_for((row.0, row.1, row.2))
                .map_err(state_err)?;
            return Ok((ei, None));
        };
        self.sec_key_cache
            .put(kind, (row.0, row.1, row.2, next_pk), next_sec);
        let itr =
            family_cache_mut(self.caches.as_mut(), family).add((row.0, row.1, row.2, next_pk));
        Ok((itr, Some(next_pk)))
    }

    fn db_sec_previous(
        &mut self,
        kind: DbSecondaryKind,
        iterator: i32,
    ) -> Result<(i32, Option<u64>), HostError> {
        let family = sec_kind_family(kind);
        if iterator < -1 {
            let tab = match family_cache_ref(self.caches.as_ref(), family)
                .resolve_end_iterator(iterator)
                .map_err(state_err)?
            {
                Some(EndIteratorTarget::Active(tab)) => tab,
                Some(EndIteratorTarget::Retired) => {
                    return Ok((-1, None));
                }
                None => {
                    return Err(state_err(StateError::InvalidIterator(
                        "not a valid end iterator".to_owned(),
                    )));
                }
            };
            let last: Option<(u64, DbSecondaryKey)> = match kind {
                DbSecondaryKind::Idx64 => self
                    .state
                    .idx64_last(tab.0, tab.1, tab.2)
                    .map_err(state_err)?
                    .map(|(pk, s)| (pk, DbSecondaryKey::Idx64(s))),
                DbSecondaryKind::Idx128 => self
                    .state
                    .idx128_last(tab.0, tab.1, tab.2)
                    .map_err(state_err)?
                    .map(|(pk, s)| (pk, DbSecondaryKey::Idx128(s))),
                DbSecondaryKind::Idx256 => self
                    .state
                    .idx256_last(tab.0, tab.1, tab.2)
                    .map_err(state_err)?
                    .map(|(pk, s)| (pk, DbSecondaryKey::Idx256(s.0))),
                DbSecondaryKind::IdxDouble => self
                    .state
                    .idx_double_last(tab.0, tab.1, tab.2)
                    .map_err(state_err)?
                    .map(|(pk, s)| (pk, DbSecondaryKey::IdxDouble(s.to_bits()))),
                DbSecondaryKind::IdxLongDouble => self
                    .state
                    .idx_long_double_last(tab.0, tab.1, tab.2)
                    .map_err(state_err)?
                    .map(|(pk, s)| {
                        (
                            pk,
                            DbSecondaryKey::IdxLongDouble(f128_bytes_to_words(s.to_bytes())),
                        )
                    }),
            };
            let Some((pk, sec)) = last else {
                return Ok((-1, None));
            };
            self.sec_key_cache.put(kind, (tab.0, tab.1, tab.2, pk), sec);
            let itr = family_cache_mut(self.caches.as_mut(), family).add((tab.0, tab.1, tab.2, pk));
            return Ok((itr, Some(pk)));
        }

        let row = family_cache_ref(self.caches.as_ref(), family)
            .get(iterator)
            .map_err(state_err)?;
        let cur_sec = self.resolve_secondary_key(kind, row)?;
        let prev: Option<(u64, DbSecondaryKey)> = match cur_sec {
            DbSecondaryKey::Idx64(v) => self
                .state
                .idx64_previous(row.0, row.1, row.2, v, row.3)
                .map_err(state_err)?
                .map(|(pk, s)| (pk, DbSecondaryKey::Idx64(s))),
            DbSecondaryKey::Idx128(v) => self
                .state
                .idx128_previous(row.0, row.1, row.2, v, row.3)
                .map_err(state_err)?
                .map(|(pk, s)| (pk, DbSecondaryKey::Idx128(s))),
            DbSecondaryKey::Idx256(v) => self
                .state
                .idx256_previous(row.0, row.1, row.2, Key256(v), row.3)
                .map_err(state_err)?
                .map(|(pk, s)| (pk, DbSecondaryKey::Idx256(s.0))),
            DbSecondaryKey::IdxDouble(bits) => {
                let sec = Float64Key::from_bits(bits)
                    .map_err(StateError::from)
                    .map_err(state_err)?;
                self.state
                    .idx_double_previous(row.0, row.1, row.2, sec, row.3)
                    .map_err(state_err)?
                    .map(|(pk, s)| (pk, DbSecondaryKey::IdxDouble(s.to_bits())))
            }
            DbSecondaryKey::IdxLongDouble(words) => {
                let sec = Float128Key::from_bytes(f128_words_to_bytes(words))
                    .map_err(StateError::from)
                    .map_err(state_err)?;
                self.state
                    .idx_long_double_previous(row.0, row.1, row.2, sec, row.3)
                    .map_err(state_err)?
                    .map(|(pk, s)| {
                        (
                            pk,
                            DbSecondaryKey::IdxLongDouble(f128_bytes_to_words(s.to_bytes())),
                        )
                    })
            }
        };
        let Some((prev_pk, prev_sec)) = prev else {
            return Ok((-1, None));
        };
        self.sec_key_cache
            .put(kind, (row.0, row.1, row.2, prev_pk), prev_sec);
        let itr =
            family_cache_mut(self.caches.as_mut(), family).add((row.0, row.1, row.2, prev_pk));
        Ok((itr, Some(prev_pk)))
    }
}

impl<B: FinalizedBackend> ApplyHostBackend<'_, B> {
    #[inline]
    fn resolve_secondary_key(
        &mut self,
        kind: DbSecondaryKind,
        row: (u64, u64, u64, u64),
    ) -> Result<DbSecondaryKey, HostError> {
        if let Some(sec) = self.sec_key_cache.get(kind, row) {
            return Ok(sec);
        }
        let sec = match kind {
            DbSecondaryKind::Idx64 => self
                .state
                .idx64_find_primary(row.0, row.1, row.2, row.3)
                .map_err(state_err)?
                .map(|r| DbSecondaryKey::Idx64(r.secondary_key))
                .ok_or_else(|| {
                    state_err(StateError::InvalidIterator(
                        "cached idx64 row missing".to_owned(),
                    ))
                })?,
            DbSecondaryKind::Idx128 => self
                .state
                .idx128_find_primary(row.0, row.1, row.2, row.3)
                .map_err(state_err)?
                .map(|r| DbSecondaryKey::Idx128(r.secondary_key))
                .ok_or_else(|| {
                    state_err(StateError::InvalidIterator(
                        "cached idx128 row missing".to_owned(),
                    ))
                })?,
            DbSecondaryKind::Idx256 => self
                .state
                .idx256_find_primary(row.0, row.1, row.2, row.3)
                .map_err(state_err)?
                .map(|r| DbSecondaryKey::Idx256(r.secondary_key.0))
                .ok_or_else(|| {
                    state_err(StateError::InvalidIterator(
                        "cached idx256 row missing".to_owned(),
                    ))
                })?,
            DbSecondaryKind::IdxDouble => self
                .state
                .idx_double_find_primary(row.0, row.1, row.2, row.3)
                .map_err(state_err)?
                .map(|r| DbSecondaryKey::IdxDouble(r.secondary_key.to_bits()))
                .ok_or_else(|| {
                    state_err(StateError::InvalidIterator(
                        "cached idx_double row missing".to_owned(),
                    ))
                })?,
            DbSecondaryKind::IdxLongDouble => self
                .state
                .idx_long_double_find_primary(row.0, row.1, row.2, row.3)
                .map_err(state_err)?
                .map(|r| {
                    DbSecondaryKey::IdxLongDouble(f128_bytes_to_words(r.secondary_key.to_bytes()))
                })
                .ok_or_else(|| {
                    state_err(StateError::InvalidIterator(
                        "cached idx_long_double row missing".to_owned(),
                    ))
                })?,
        };
        self.sec_key_cache.put(kind, row, sec);
        Ok(sec)
    }

    fn set_proposed_producers_common(
        &mut self,
        producers: Vec<ProducerAuthority>,
    ) -> Result<i64, HostError> {
        const MAX_LEGACY_PRODUCERS: usize = 125;
        const MAX_SAVANNA_PROPOSERS: usize = 64 * 1024;

        let is_savanna = self.legacy_producer_proposals.is_none();
        if producers.is_empty() {
            if self
                .features
                .is_activated(ProtocolFeature::DisallowEmptyProducerSchedule)
            {
                return Err(HostError::Execution {
                    reason: "producer schedule cannot be empty".into(),
                });
            }
            if is_savanna {
                return Ok(-1);
            }
        }
        let max_count = if is_savanna {
            MAX_SAVANNA_PROPOSERS
        } else {
            MAX_LEGACY_PRODUCERS
        };
        if producers.len() > max_count {
            return Err(HostError::Execution {
                reason: format!(
                    "producer schedule length {} exceeds maximum {}",
                    producers.len(),
                    max_count
                ),
            });
        }
        let num_supported_key_types = self.num_supported_key_types();
        let mut seen = BTreeSet::new();
        for p in &producers {
            if !self.is_account(p.producer_name) {
                return Err(HostError::Execution {
                    reason: format!("producer {} does not exist", p.producer_name),
                });
            }
            if !seen.insert(p.producer_name) {
                return Err(HostError::Execution {
                    reason: format!("duplicate producer {}", p.producer_name),
                });
            }
            let BlockSigningAuthority::V0(ref auth_v0) = p.authority;
            let mut seen_keys = BTreeSet::new();
            let mut sum_weights = 0u32;
            for kw in &auth_v0.keys {
                if matches!(kw.key, WirePublicKey::Em(_) | WirePublicKey::Ed(_)) {
                    return Err(HostError::Execution {
                        reason: format!(
                            "producer {} cannot use wallet-only key type '{}' for block signing",
                            p.producer_name,
                            kw.key.key_type_name()
                        ),
                    });
                }
                if kw.key.key_type_tag() >= num_supported_key_types {
                    return Err(HostError::Execution {
                        reason: format!(
                            "producer {} uses an unactivated key type '{}'",
                            p.producer_name,
                            kw.key.key_type_name(),
                        ),
                    });
                }
                let encoded_key = kw.key.to_fc_bytes().map_err(|e| HostError::Execution {
                    reason: format!("failed encoding producer key: {e}"),
                })?;
                if !seen_keys.insert(encoded_key) {
                    return Err(HostError::Execution {
                        reason: format!(
                            "producer schedule includes a duplicated key for {}",
                            p.producer_name
                        ),
                    });
                }
                sum_weights = sum_weights.saturating_add(u32::from(kw.weight));
            }
            if auth_v0.threshold == 0 {
                return Err(HostError::Execution {
                    reason: format!(
                        "producer schedule includes an authority with threshold 0 for {}",
                        p.producer_name
                    ),
                });
            }
            if sum_weights < auth_v0.threshold {
                return Err(HostError::Execution {
                    reason: format!(
                        "producer schedule includes an unsatisfiable authority for {}",
                        p.producer_name
                    ),
                });
            }
        }
        // Under Savanna (`controller.cpp:5727-5729`, `transaction_context.cpp:883-895`),
        // A nonempty `set_proposed_producers*` records the schedule and returns `u32::MAX`;
        // deduplication against the last proposed policy happens later in `assemble_block`
        // (`controller.cpp:491-515, 3469-3479`).
        if is_savanna {
            self.proposed_schedule = Some(producers);
            return Ok(i64::from(u32::MAX));
        }
        if self.legacy_producer_proposals == Some(true) || producers == self.last_proposed_producers
        {
            return Ok(-1);
        }
        let mut global = self
            .state
            .get_global_property()
            .map_err(state_err)?
            .ok_or_else(|| HostError::Execution {
                reason: "missing global properties".into(),
            })?;
        if global
            .proposed_schedule_block_num
            .is_some_and(|height| height != self.block_num)
        {
            return Ok(-1);
        }
        let schedule = encode_legacy_producer_schedule(self.next_proposer_version, producers)?;
        if global.proposed_schedule_block_num.is_some() && global.proposed_schedule == schedule {
            return Ok(-1);
        }
        global.proposed_schedule_block_num = Some(self.block_num);
        global.proposed_schedule = schedule;
        self.state.put_global_property(&global).map_err(state_err)?;
        Ok(i64::from(self.next_proposer_version))
    }
}

fn encode_legacy_producer_schedule(
    version: u32,
    producers: Vec<ProducerAuthority>,
) -> Result<storage::ProducerAuthoritySchedule, HostError> {
    let producers = producers
        .into_iter()
        .map(|producer| {
            let BlockSigningAuthority::V0(authority) = producer.authority;
            let keys = authority
                .keys
                .into_iter()
                .map(|key| {
                    Ok(storage::KeyWeight {
                        key: crate::try_wire_pubkey_to_state(&key.key).ok_or_else(|| {
                            HostError::Execution {
                                reason: "unsupported legacy producer key".into(),
                            }
                        })?,
                        weight: key.weight,
                    })
                })
                .collect::<Result<_, HostError>>()?;
            Ok(storage::ProducerAuthority {
                producer_name: producer.producer_name.as_u64(),
                authority: storage::BlockSigningAuthority::V0 {
                    threshold: authority.threshold,
                    keys,
                },
            })
        })
        .collect::<Result<_, HostError>>()?;
    Ok(storage::ProducerAuthoritySchedule { version, producers })
}

/// Converts `antelope-state`'s `WasmConfig` row into `antelope-wasm-frontend`'s `WasmConfig`.
#[must_use]
pub const fn state_wasm_config_to_frontend(
    cfg: &StateWasmConfig,
) -> antelope_wasm_frontend::WasmConfig {
    antelope_wasm_frontend::WasmConfig {
        max_mutable_global_bytes: cfg.max_mutable_global_bytes,
        max_table_elements: cfg.max_table_elements,
        max_section_elements: cfg.max_section_elements,
        max_linear_memory_init: cfg.max_linear_memory_init,
        max_func_local_bytes: cfg.max_func_local_bytes,
        max_nested_structures: cfg.max_nested_structures,
        max_symbol_bytes: cfg.max_symbol_bytes,
        max_module_bytes: cfg.max_module_bytes,
        max_code_bytes: cfg.max_code_bytes,
        max_pages: cfg.max_pages,
        max_call_depth: cfg.max_call_depth,
    }
}

#[cfg(test)]
mod tests {
    use antelope_crypto::{bls_public_key_from_secret, bls_secret_key_from_seed};
    use antelope_primitives::{TransactionHeader, VarUint32};
    use antelope_state::ReversibleLimits;
    use antelope_state::types::{ResourceUsageRow, UsageAccumulator};

    use super::*;

    fn dummy_trx() -> Transaction {
        Transaction {
            header: TransactionHeader {
                expiration: 1_800_000_000,
                ref_block_num: 0,
                ref_block_prefix: 0,
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: vec![],
            actions: vec![],
            transaction_extensions: vec![],
        }
    }

    pub(super) fn dummy_params<'a>(
        features: &'a FeatureSet,
        act: &'a Action,
        trx: &'a Transaction,
        receiver: Name,
    ) -> ApplyActionParams<'a> {
        ApplyActionParams {
            features,
            timing: TimingSpec {
                block_interval_ms: 500,
                epoch_ms: 946_684_800_000,
                blocks_per_round: 12,
            },
            active_producers: &[],
            last_proposed_producers: &[],
            next_proposer_version: 1,
            receiver,
            act,
            sender: Name::EMPTY,
            context_free: false,
            privileged: true,
            read_only: false,
            block_num: 1,
            pending_block_time_us: 1_000_000,
            publication_time_us: 1_000_000,
            trx,
            context_free_data: &[],
            max_action_return_value_size: 256,
            max_inline_action_size: 524_288,
            max_authority_depth: 6,
            max_transaction_delay_sec: 3_888_000,
            contracts_console: false,
            is_speculative_block: false,
            already_notified: BTreeSet::new(),
        }
    }

    #[test]
    fn producer_proposals_use_block_kind_and_legacy_proposal_height() {
        use antelope_state::types::{AccountRow, GlobalPropertyRow};

        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let alice = well_known_name("alice");
        let bob = well_known_name("bob");
        for name in [alice, bob] {
            state
                .put_account(&AccountRow {
                    name: name.as_u64(),
                    creation_date: 0,
                    abi: vec![],
                })
                .unwrap();
        }
        state
            .put_global_property(&GlobalPropertyRow {
                proposed_schedule_block_num: None,
                proposed_schedule: Default::default(),
                configuration: Default::default(),
                chain_id: [0; 32],
                wasm_configuration: Default::default(),
            })
            .unwrap();
        let features = FeatureSet::all_savanna_active(1);
        let trx = dummy_trx();
        let act = Action {
            account: alice,
            name: well_known_name("noop"),
            authorization: vec![],
            data: vec![],
        };
        let key = antelope_crypto::parse_ecdsa_public_key_str(
            "EOS7o4Tp2bgYndjcqSU4TYjrv7AoCvMrJJ38QGPCrWiy6SDwaeH54",
        )
        .unwrap();
        let alice_schedule = vec![(alice, key.clone())].to_fc_bytes().unwrap();
        let bob_schedule = vec![(bob, key)].to_fc_bytes().unwrap();
        let propose = |state: &mut ChainState<antelope_state::MemBackend>,
                       height,
                       transition,
                       bytes: &[u8]| {
            let mut params = dummy_params(&features, &act, &trx, alice);
            params.block_num = height;
            params.next_proposer_version = 8;
            ApplyHostBackend::new(state, params)
                .with_legacy_producer_proposals(transition)
                .set_proposed_producers(bytes)
                .unwrap()
        };
        assert_eq!(propose(&mut state, 10, Some(false), &alice_schedule), 8);
        assert_eq!(propose(&mut state, 10, Some(false), &alice_schedule), -1);
        assert_eq!(propose(&mut state, 10, Some(false), &bob_schedule), 8);
        assert_eq!(propose(&mut state, 11, Some(false), &alice_schedule), -1);
        // Even a same-block replacement is ignored once transition has started.
        assert_eq!(propose(&mut state, 10, Some(true), &alice_schedule), -1);
        assert_eq!(
            propose(&mut state, 11, None, &alice_schedule),
            i64::from(u32::MAX)
        );
        let global = state.get_global_property().unwrap().unwrap();
        assert_eq!(global.proposed_schedule_block_num, Some(10));
        assert_eq!(global.proposed_schedule.version, 8);
        assert_eq!(
            global.proposed_schedule.producers[0].producer_name,
            bob.as_u64()
        );
    }

    #[test]
    fn legacy_producer_proposals_gate_webauthn_keys() {
        use antelope_primitives::WireWebAuthnPublicKey;
        use antelope_state::types::{AccountRow, GlobalPropertyRow};

        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let alice = well_known_name("alice");
        state
            .put_account(&AccountRow {
                name: alice.as_u64(),
                creation_date: 0,
                abi: vec![],
            })
            .unwrap();
        state
            .put_global_property(&GlobalPropertyRow {
                proposed_schedule_block_num: None,
                proposed_schedule: Default::default(),
                configuration: Default::default(),
                chain_id: [0; 32],
                wasm_configuration: Default::default(),
            })
            .unwrap();
        let features = FeatureSet::empty();
        let trx = dummy_trx();
        let act = Action {
            account: alice,
            name: well_known_name("noop"),
            authorization: vec![],
            data: vec![],
        };
        let WirePublicKey::R1(key_data) = antelope_crypto::PrivateKey::from_r1_bytes([5; 32])
            .unwrap()
            .public_key()
        else {
            panic!("expected a P-256 key");
        };
        let key = WirePublicKey::WebAuthn(WireWebAuthnPublicKey {
            key_data,
            user_verification_type: 1,
            rpid: b"example.org".to_vec(),
        });
        let schedule = vec![(alice, key)].to_fc_bytes().unwrap();
        let propose = |state: &mut ChainState<antelope_state::MemBackend>, key_types| {
            ApplyHostBackend::new(state, dummy_params(&features, &act, &trx, alice))
                .with_legacy_producer_proposals(Some(false))
                .with_num_supported_key_types(key_types)
                .set_proposed_producers(&schedule)
        };
        assert!(matches!(
            propose(&mut state, 2),
            Err(HostError::Execution { reason }) if reason.contains("unactivated key type")
        ));
        assert!(
            state
                .get_global_property()
                .unwrap()
                .unwrap()
                .proposed_schedule_block_num
                .is_none()
        );
        assert_eq!(propose(&mut state, 3).unwrap(), 1);
    }

    #[test]
    fn savanna_without_empty_schedule_feature_does_not_propose_empty_schedule() {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let mut features = FeatureSet::empty();
        features.activate_digest_at(ProtocolFeature::Savanna.default_digest(), 1);
        let trx = dummy_trx();
        let eosio = well_known_name("eosio");
        let act = Action {
            account: eosio,
            name: well_known_name("noop"),
            authorization: vec![],
            data: vec![],
        };
        let mut host =
            ApplyHostBackend::new(&mut state, dummy_params(&features, &act, &trx, eosio));
        let empty = Vec::<ProducerAuthority>::new().to_fc_bytes().unwrap();
        assert_eq!(host.set_proposed_producers_ex(1, &empty).unwrap(), -1);
        assert!(host.into_outputs().proposed_schedule.is_none());
    }

    #[test]
    fn fork9_shared_iterator_caches_and_set_finalizers_limits() {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let alice = well_known_name("alice");
        let bob = well_known_name("bob");
        let tbl = well_known_name("items");
        state
            .put_resource_usage(&ResourceUsageRow {
                owner: alice.as_u64(),
                net_usage: UsageAccumulator::default(),
                cpu_usage: UsageAccumulator::default(),
                ram_usage: 0,
            })
            .unwrap();

        let features = FeatureSet::all_savanna_active(1);
        let trx = dummy_trx();
        let act = Action {
            account: alice,
            name: well_known_name("noop"),
            authorization: vec![],
            data: vec![],
        };

        // 1. Shared `ActionIteratorCaches` across primary (`alice`) and notified (`bob`) receivers.
        let mut shared_caches = ActionIteratorCaches::new();
        let itr = {
            let mut b1 = ApplyHostBackend::with_caches(
                &mut state,
                &mut shared_caches,
                dummy_params(&features, &act, &trx, alice),
            );
            b1.db_store_i64(alice, tbl, alice, 42, b"hello").unwrap()
        };
        {
            let b2 = ApplyHostBackend::with_caches(
                &mut state,
                &mut shared_caches,
                dummy_params(&features, &act, &trx, bob),
            );
            assert_eq!(b2.db_get_i64(itr).unwrap(), b"hello");
        }

        // 2. `set_finalizers` accepts 25 (> 21) valid finalizers and rejects >256B description & invalid BLS key.
        let encode_policy = |threshold: u64, entries: &[(String, u64, [u8; 96])]| {
            let mut w = FcWriter::new();
            threshold.fc_encode(&mut w).unwrap();
            VarUint32(entries.len() as u32).fc_encode(&mut w).unwrap();
            for (desc, weight, pk) in entries {
                desc.fc_encode(&mut w).unwrap();
                weight.fc_encode(&mut w).unwrap();
                pk.to_vec().fc_encode(&mut w).unwrap();
            }
            w.into_bytes()
        };

        let entries_25: Vec<_> = (0u8..25)
            .map(|i| {
                let sk = bls_secret_key_from_seed(&[i.wrapping_add(1); 32]).unwrap();
                let pk = bls_public_key_from_secret(&sk).unwrap();
                (format!("fin-{i}"), 1u64, pk.0)
            })
            .collect();
        let packed_25 = encode_policy(17, &entries_25);
        let mut backend =
            ApplyHostBackend::new(&mut state, dummy_params(&features, &act, &trx, alice));
        backend
            .set_finalizers(0, &packed_25)
            .expect("25 finalizers must be accepted under Spring 65536 cap");

        // Description > 256 bytes rejected.
        let mut bad_desc = vec![entries_25[0].clone()];
        bad_desc[0].0 = "x".repeat(257);
        assert!(
            backend
                .set_finalizers(0, &encode_policy(1, &bad_desc))
                .is_err()
        );

        // Off-curve BLS key rejected.
        let bad_key = vec![("bad".to_owned(), 1u64, [0xFFu8; 96])];
        assert!(
            backend
                .set_finalizers(0, &encode_policy(1, &bad_key))
                .is_err()
        );
    }
}

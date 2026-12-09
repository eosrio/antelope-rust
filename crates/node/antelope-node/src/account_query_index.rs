//! In-memory authorizer index for `/v1/chain/get_accounts_by_authorizers` (PRR-044 phase B).
//!
//! Spring builds `account_query_db` when `enable-account-queries` is set and answers the
//! endpoint from that index instead of scanning every permission. This module does the same:
//!
//! - [`AccountQueryIndex`] maps every authorizer (a public key or an `actor@permission`) to the
//!   set of `(account, permission)` pairs whose authority lists it, plus a side map holding each
//!   permission's threshold and weighted authorizers. A lookup is a few B-tree range reads and
//!   never touches the chain writer or the state backend.
//! - The index is seeded on a background thread from one finalized backend scan of
//!   `StorageSlot::Permission` at the finalized watermark `W` (inside one pinned MVCC read scope
//!   on backends that support it).
//! - It is then maintained from the finalized write sets the controller hands to its
//!   [`StateCommitmentHook`]. [`FanoutCommitmentHook`] composes the node's optional state
//!   commitment hook with the index updater, because the controller has a single hook slot.
//!   Write sets that arrive while the index is seeding are buffered and replayed after the
//!   seed, skipping blocks `<= W`; duplicates are ignored and a missing block triggers a reseed.
//!
//! Results reflect finalized (LIB) state. Spring's index follows head, so a permission change
//! becomes visible here once its block is final.
//!
//! While the index is seeding the endpoint answers HTTP 503 instead of falling back to a scan.
//!
//! Memory stays bounded while the index seeds or finality stalls: at most
//! [`MAX_PENDING_PERMISSION_CHANGES`] buffered permission changes (beyond that the buffer is
//! dropped and the seed must cover it instead), and the node runtime bounds the reversible write
//! sets the controller keeps for an index-only hook to [`account_query_hook_buffer_cap`] blocks.
//! Dropping them fails closed: [`AccountQueryIndex::invalidate_through`] makes the endpoint answer
//! 503 until a seed read at or above the dropped head installs.

use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use antelope_chain::{
    AccountsByAuthorizersCursor, AccountsByAuthorizersRequest, AccountsByAuthorizersResult,
    Authority, AuthorizedAccountEntry, AuthorizerKind, DEFAULT_ACCOUNTS_BY_AUTHORIZERS_LIMIT,
    MAX_ACCOUNTS_BY_AUTHORIZERS_LIMIT,
};
use antelope_primitives::{Checksum256, FcDecode, FcReader, Name, PermissionLevel, WirePublicKey};
use antelope_state::{
    BlockWriteSet, ChainbaseTable, FinalizedBackend, StateCommitmentHook, StateError, StorageSlot,
    TableMutation,
};

/// Rows read per backend page while seeding.
const SEED_PAGE_ROWS: usize = 4_096;

/// Paged seed attempts that may observe a moving watermark (backends without pinned read
/// scopes) before the seeder falls back to one atomic full-slot page.
const SEED_PAGED_ATTEMPTS: u32 = 3;

/// Default wait before retrying a seed that failed or whose watermark was too old.
pub const DEFAULT_RESEED_BACKOFF: Duration = Duration::from_secs(1);

/// Longest wait between attempts after consecutive failed seeds (the backoff doubles from the
/// configured retry backoff up to this).
pub const MAX_RESEED_BACKOFF: Duration = Duration::from_secs(30);

/// Permission changes buffered while the index seeds. Past this the buffer is dropped and the
/// next seed must be read at or above the last buffered block, so a long startup replay or a seed
/// that keeps failing never grows memory without bound.
pub const MAX_PENDING_PERMISSION_CHANGES: usize = 262_144;

/// Floor of the reversible write sets the chain writer lets the controller hold for an
/// index-only commitment hook before dropping them (3 minutes of 0.5 s blocks). Well above
/// normal Savanna finality lag (LIB = head - 2), so only a real finality stall drops them and
/// forces a reseed, whatever `[node].reversible_max_in_memory_blocks` is set to.
pub const MIN_ACCOUNT_QUERY_HOOK_BUFFER_BLOCKS: u32 = 360;

/// Reversible write sets the chain writer keeps for an index-only commitment hook before it
/// drops them: the in-memory reversible block cap (`0` = the default cap), but never fewer than
/// [`MIN_ACCOUNT_QUERY_HOOK_BUFFER_BLOCKS`].
#[must_use]
pub fn account_query_hook_buffer_cap(max_in_memory_blocks: u32) -> usize {
    let cap = match max_in_memory_blocks {
        0 => antelope_state::DEFAULT_MAX_REVERSIBLE_BLOCKS,
        cap => cap,
    };
    cap.max(MIN_ACCOUNT_QUERY_HOOK_BUFFER_BLOCKS) as usize
}

/// Buffered permission changes replayed per write-lock hold when a seed installs; larger
/// buffers are replayed in rounds outside the lock so the chain writer's next delivery never
/// waits for a long replay.
const INSTALL_REPLAY_LOCKED_CHANGES: usize = 4_096;

/// `(account, permission)` owning an authority.
type PermKey = (Name, Name);

/// Threshold and weighted authorizers of one permission, as stored in its authority.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PermEntry {
    threshold: u32,
    /// Account authorizers first, then key authorizers, each in authority order.
    auths: Box<[(AuthorizerKind, u16)]>,
}

impl PermEntry {
    fn from_authority(auth: Authority) -> Self {
        let mut auths = Vec::with_capacity(auth.accounts.len() + auth.keys.len());
        for aw in auth.accounts {
            auths.push((AuthorizerKind::Account(aw.permission), aw.weight));
        }
        for kw in auth.keys {
            auths.push((AuthorizerKind::Key(kw.key), kw.weight));
        }
        Self {
            threshold: auth.threshold,
            auths: auths.into_boxed_slice(),
        }
    }
}

/// The index maps.
#[derive(Debug, Default)]
struct IndexData {
    by_authorizer: BTreeMap<AuthorizerKind, BTreeSet<PermKey>>,
    perms: HashMap<PermKey, PermEntry>,
    /// Sum of authorizer links over all permissions.
    entries: usize,
}

impl IndexData {
    fn remove(&mut self, key: PermKey) {
        let Some(old) = self.perms.remove(&key) else {
            return;
        };
        self.entries = self.entries.saturating_sub(old.auths.len());
        for (auth, _) in old.auths.iter() {
            if let Some(set) = self.by_authorizer.get_mut(auth) {
                set.remove(&key);
                if set.is_empty() {
                    self.by_authorizer.remove(auth);
                }
            }
        }
    }

    fn upsert(&mut self, key: PermKey, entry: PermEntry) {
        self.remove(key);
        self.entries += entry.auths.len();
        for (auth, _) in entry.auths.iter() {
            self.by_authorizer
                .entry(auth.clone())
                .or_default()
                .insert(key);
        }
        self.perms.insert(key, entry);
    }

    fn apply(&mut self, change: PermChange) {
        match change {
            PermChange::Upsert(key, entry) => self.upsert(key, entry),
            PermChange::Delete(key) => self.remove(key),
        }
    }

    /// Rough resident size, reported when a seed completes.
    fn approx_bytes(&self) -> usize {
        const PER_PERMISSION: usize = 96;
        const PER_LINK: usize = 112;
        self.perms.len() * PER_PERMISSION + self.entries * PER_LINK
    }
}

/// One permission change from a finalized write set.
#[derive(Debug, Clone)]
enum PermChange {
    Upsert(PermKey, PermEntry),
    Delete(PermKey),
}

/// Decodes a `StorageSlot::Permission` key into `(owner, permission)` (`None` for keys of
/// another shape, which the core query skips as well).
fn decode_perm_key(key: &[u8]) -> Option<PermKey> {
    let bytes: &[u8; 16] = key.try_into().ok()?;
    let mut owner = [0u8; 8];
    let mut name = [0u8; 8];
    owner.copy_from_slice(&bytes[..8]);
    name.copy_from_slice(&bytes[8..]);
    Some((
        Name::from_raw(u64::from_be_bytes(owner)),
        Name::from_raw(u64::from_be_bytes(name)),
    ))
}

/// Decodes the authority of a `permission_object` row (`parent, owner, name, last_updated,
/// last_used, auth`), the layout `antelope_chain::put_chain_permission` writes.
fn decode_perm_authority(raw: &[u8]) -> Result<Authority, String> {
    let mut r = FcReader::new(raw);
    let err = |e: antelope_primitives::CodecError| format!("permission_object row: {e}");
    let _parent = u64::fc_decode(&mut r).map_err(err)?;
    let _owner = u64::fc_decode(&mut r).map_err(err)?;
    let _name = u64::fc_decode(&mut r).map_err(err)?;
    let _last_updated = i64::fc_decode(&mut r).map_err(err)?;
    let _last_used = i64::fc_decode(&mut r).map_err(err)?;
    Authority::fc_decode(&mut r).map_err(err)
}

/// Permission changes of one write set. Undecodable rows become deletions (with a warning) so
/// the index never serves a stale authority for them.
fn permission_changes(write_set: &BlockWriteSet) -> Vec<PermChange> {
    let mut out = Vec::new();
    for m in &write_set.mutations {
        match m {
            TableMutation::Upsert {
                table: ChainbaseTable::Permission,
                key,
                value,
            } => {
                let Some(pk) = decode_perm_key(key) else {
                    continue;
                };
                match decode_perm_authority(value) {
                    Ok(auth) => out.push(PermChange::Upsert(pk, PermEntry::from_authority(auth))),
                    Err(err) => {
                        tracing::warn!(
                            block_num = write_set.block_num,
                            account = %pk.0,
                            permission = %pk.1,
                            "account query index: dropping undecodable permission row ({err})"
                        );
                        out.push(PermChange::Delete(pk));
                    }
                }
            }
            TableMutation::Delete {
                table: ChainbaseTable::Permission,
                key,
            } => {
                if let Some(pk) = decode_perm_key(key) {
                    out.push(PermChange::Delete(pk));
                }
            }
            _ => {}
        }
    }
    out
}

/// Write sets received while the index is seeding.
#[derive(Debug, Default)]
struct PendingWriteSets {
    /// Smallest seed watermark for which the buffered blocks are complete: every block above
    /// it was delivered here.
    required_watermark: u32,
    /// Last block delivered while seeding.
    last: Option<u32>,
    /// Non-empty permission changes, in block order.
    changes: Vec<(u32, Vec<PermChange>)>,
    /// Permission changes in `changes`.
    buffered: usize,
}

impl PendingWriteSets {
    /// Drops the buffered changes once they exceed `cap`; a seed read at or above `block` (the
    /// last delivered one) then needs none of them. Returns `true` when it dropped them.
    fn enforce_cap(&mut self, block: u32, cap: usize) -> bool {
        if self.buffered <= cap {
            return false;
        }
        tracing::info!(
            block,
            dropped_changes = self.buffered,
            "account query index: seeding buffer full; the seed must cover it instead"
        );
        self.changes = Vec::new();
        self.buffered = 0;
        self.required_watermark = self.required_watermark.max(block);
        true
    }
}

#[derive(Debug)]
enum IndexStatus {
    Seeding(PendingWriteSets),
    Ready,
}

#[derive(Debug)]
struct IndexInner {
    status: IndexStatus,
    data: IndexData,
    /// Every finalized block `<=` this is reflected in `data` (meaningful when ready).
    applied_through: u32,
}

/// The endpoint cannot be served right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountQueryUnavailable;

impl std::fmt::Display for AccountQueryUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("account query index building; retry later")
    }
}

impl std::error::Error for AccountQueryUnavailable {}

/// Counters and gauges exported on Prometheus `/metrics`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AccountQueryIndexStats {
    /// `true` once a seed completed and the index serves queries.
    pub ready: bool,
    /// Permissions indexed.
    pub permissions: u64,
    /// Authorizer links indexed.
    pub entries: u64,
    /// Last finalized block reflected in the index.
    pub block: u64,
    /// Seeds completed (the first one plus reseeds after a missed block).
    pub seeds_completed: u64,
    /// Queries answered from the index.
    pub queries_ok: u64,
    /// Queries refused with 503 because the index was seeding.
    pub queries_unavailable: u64,
    /// Permission changes buffered while the index seeds.
    pub pending_changes: u64,
    /// Times the seeding buffer exceeded [`MAX_PENDING_PERMISSION_CHANGES`] and was dropped.
    pub pending_overflows: u64,
    /// Reversible blocks whose write sets the controller holds for the index (until LIB passes
    /// them), as last reported by the chain writer.
    pub hook_buffered_blocks: u64,
    /// Times the chain writer dropped those reversible write sets during a finality stall
    /// (each one makes the index answer 503 until LIB reaches the head block of the drop and a
    /// reseed completes).
    pub hook_buffer_drops: u64,
    /// Seeds discarded because their watermark was older than a block the index missed or
    /// dropped (retried once the finalized state reaches it).
    pub stale_seeds: u64,
}

#[derive(Debug, Default)]
struct IndexCounters {
    permissions: AtomicU64,
    entries: AtomicU64,
    block: AtomicU64,
    seeds_completed: AtomicU64,
    queries_ok: AtomicU64,
    queries_unavailable: AtomicU64,
    pending_changes: AtomicU64,
    pending_overflows: AtomicU64,
    hook_buffered_blocks: AtomicU64,
    hook_buffer_drops: AtomicU64,
    stale_seeds: AtomicU64,
    ready: AtomicBool,
}

/// Outcome of [`AccountQueryIndex::install_seed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedInstall {
    /// The index is ready and reflects every finalized block through `block`.
    Installed {
        /// Last finalized block reflected.
        block: u32,
    },
    /// The seed watermark is older than a block the index missed; seed again once the
    /// finalized state reaches `required`.
    WatermarkTooOld {
        /// Watermark of the discarded seed.
        watermark: u32,
        /// Smallest acceptable watermark.
        required: u32,
    },
    /// The index was already ready; the seed was discarded.
    AlreadyReady,
}

/// Shared authorizer index (see the module documentation).
#[derive(Debug)]
pub struct AccountQueryIndex {
    inner: RwLock<IndexInner>,
    reseed_requested: Mutex<bool>,
    reseed_cv: Condvar,
    cancel: AtomicBool,
    counters: IndexCounters,
    /// Cap on buffered permission changes while seeding.
    pending_cap: usize,
    /// Index data dropped by the chain writer after a missed block, freed by the seeder so the
    /// writer never pays for deallocating a large index.
    retired: Mutex<Vec<IndexData>>,
}

impl Default for AccountQueryIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl AccountQueryIndex {
    /// Creates an empty index that is seeding and has a seed request pending.
    #[must_use]
    pub fn new() -> Self {
        Self::with_pending_cap(MAX_PENDING_PERMISSION_CHANGES)
    }

    /// Like [`Self::new`] with a custom cap on permission changes buffered while seeding.
    #[must_use]
    pub fn with_pending_cap(pending_cap: usize) -> Self {
        Self {
            inner: RwLock::new(IndexInner {
                status: IndexStatus::Seeding(PendingWriteSets::default()),
                data: IndexData::default(),
                applied_through: 0,
            }),
            reseed_requested: Mutex::new(true),
            reseed_cv: Condvar::new(),
            cancel: AtomicBool::new(false),
            counters: IndexCounters::default(),
            pending_cap: pending_cap.max(1),
            retired: Mutex::new(Vec::new()),
        }
    }

    /// Records how many reversible write sets the controller currently holds for the index
    /// (chain writer, after each block).
    pub fn record_hook_buffer(&self, blocks: usize) {
        self.counters
            .hook_buffered_blocks
            .store(blocks as u64, Ordering::Relaxed);
    }

    /// Records that the chain writer dropped the reversible write sets held for the index.
    pub fn record_hook_buffer_dropped(&self) {
        self.counters
            .hook_buffer_drops
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Smallest finalized watermark a seed must be read at, or `None` when ready.
    fn required_watermark(&self) -> Option<u32> {
        let inner = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        match &inner.status {
            IndexStatus::Seeding(pending) => Some(pending.required_watermark),
            IndexStatus::Ready => None,
        }
    }

    /// Frees index data retired by the chain writer (on the calling thread).
    fn free_retired(&self) {
        let retired =
            std::mem::take(&mut *self.retired.lock().unwrap_or_else(PoisonError::into_inner));
        drop(retired);
    }

    /// `true` once a seed completed and the index serves queries.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.counters.ready.load(Ordering::Acquire)
    }

    /// Stops the seeder thread (node shutdown).
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Release);
        let _guard = self
            .reseed_requested
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.reseed_cv.notify_all();
    }

    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }

    /// Current counters and gauges.
    #[must_use]
    pub fn stats(&self) -> AccountQueryIndexStats {
        let c = &self.counters;
        AccountQueryIndexStats {
            ready: c.ready.load(Ordering::Acquire),
            permissions: c.permissions.load(Ordering::Relaxed),
            entries: c.entries.load(Ordering::Relaxed),
            block: c.block.load(Ordering::Relaxed),
            seeds_completed: c.seeds_completed.load(Ordering::Relaxed),
            queries_ok: c.queries_ok.load(Ordering::Relaxed),
            queries_unavailable: c.queries_unavailable.load(Ordering::Relaxed),
            pending_changes: c.pending_changes.load(Ordering::Relaxed),
            pending_overflows: c.pending_overflows.load(Ordering::Relaxed),
            hook_buffered_blocks: c.hook_buffered_blocks.load(Ordering::Relaxed),
            hook_buffer_drops: c.hook_buffer_drops.load(Ordering::Relaxed),
            stale_seeds: c.stale_seeds.load(Ordering::Relaxed),
        }
    }

    fn publish_gauges(&self, inner: &IndexInner) {
        let c = &self.counters;
        c.permissions
            .store(inner.data.perms.len() as u64, Ordering::Relaxed);
        c.entries
            .store(inner.data.entries as u64, Ordering::Relaxed);
        c.block
            .store(u64::from(inner.applied_through), Ordering::Relaxed);
        let pending = match &inner.status {
            IndexStatus::Seeding(pending) => pending.buffered as u64,
            IndexStatus::Ready => 0,
        };
        c.pending_changes.store(pending, Ordering::Relaxed);
        c.ready.store(
            matches!(inner.status, IndexStatus::Ready),
            Ordering::Release,
        );
    }

    fn request_reseed(&self) {
        let mut requested = self
            .reseed_requested
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *requested = true;
        self.reseed_cv.notify_all();
    }

    /// Blocks until a seed is requested (`true`) or the index is cancelled (`false`). With
    /// `backoff`, waits at least that long first, so a failed seed is not retried in a loop.
    fn wait_for_seed_request(&self, backoff: Option<Duration>) -> bool {
        let mut requested = self
            .reseed_requested
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(backoff) = backoff {
            let until = Instant::now() + backoff;
            loop {
                if self.cancelled() {
                    return false;
                }
                let now = Instant::now();
                if now >= until {
                    break;
                }
                requested = self
                    .reseed_cv
                    .wait_timeout(requested, until - now)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
        }
        while !*requested && !self.cancelled() {
            requested = self
                .reseed_cv
                .wait(requested)
                .unwrap_or_else(PoisonError::into_inner);
        }
        if self.cancelled() {
            return false;
        }
        *requested = false;
        true
    }

    /// Applies one finalized write set delivered by the controller's commitment hook.
    ///
    /// Blocks at or below the last applied one are duplicates and ignored. A block past the
    /// next expected one means a write set was missed: the index drops its data, answers 503
    /// and asks the seeder for a new seed.
    pub fn on_irreversible_write_set(&self, write_set: &BlockWriteSet) {
        let block = write_set.block_num;
        let changes = permission_changes(write_set);
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let inner = &mut *guard;
        let retired = match &mut inner.status {
            IndexStatus::Seeding(pending) => {
                match pending.last {
                    Some(last) if block <= last => return,
                    Some(last) if block > last.saturating_add(1) => {
                        pending.required_watermark =
                            pending.required_watermark.max(block.saturating_sub(1));
                    }
                    Some(_) => {}
                    None => pending.required_watermark = block.saturating_sub(1),
                }
                pending.last = Some(block);
                if !changes.is_empty() {
                    pending.buffered += changes.len();
                    pending.changes.push((block, changes));
                }
                // Every block above `block` is still delivered here, so a seed read at or
                // above `block` needs none of the dropped changes.
                if pending.enforce_cap(block, self.pending_cap) {
                    self.counters
                        .pending_overflows
                        .fetch_add(1, Ordering::Relaxed);
                }
                self.publish_gauges(inner);
                None
            }
            IndexStatus::Ready => {
                if block <= inner.applied_through {
                    return;
                }
                if block == inner.applied_through.saturating_add(1) {
                    for change in changes {
                        inner.data.apply(change);
                    }
                    inner.applied_through = block;
                    self.publish_gauges(inner);
                    return;
                }
                tracing::warn!(
                    expected_block = inner.applied_through.saturating_add(1),
                    received_block = block,
                    "account query index: missed a finalized write set; reseeding (get_accounts_by_authorizers answers 503 meanwhile)"
                );
                let buffered = changes.len();
                let mut pending = PendingWriteSets {
                    required_watermark: block.saturating_sub(1),
                    last: Some(block),
                    changes: Vec::new(),
                    buffered,
                };
                if !changes.is_empty() {
                    pending.changes.push((block, changes));
                }
                if pending.enforce_cap(block, self.pending_cap) {
                    self.counters
                        .pending_overflows
                        .fetch_add(1, Ordering::Relaxed);
                }
                inner.status = IndexStatus::Seeding(pending);
                let old = std::mem::take(&mut inner.data);
                self.publish_gauges(inner);
                Some(old)
            }
        };
        drop(guard);
        if let Some(old) = retired {
            // Freed by the seeder, which this request wakes, never on the chain writer.
            self.retired
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(old);
            self.request_reseed();
        }
    }

    /// The chain writer dropped the reversible write sets it held for the index (a finality
    /// stall), so the controller will never deliver blocks `<= head_block_num` that are not
    /// final yet. Fails closed: a ready index retires its data and answers 503 until a seed read
    /// at or above `head_block_num` installs; a seeding index raises the watermark its seed must
    /// reach. Deliveries resume contiguously at `head_block_num + 1`.
    pub fn invalidate_through(&self, head_block_num: u32) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let inner = &mut *guard;
        let retired = match &mut inner.status {
            IndexStatus::Ready => {
                inner.status = IndexStatus::Seeding(PendingWriteSets {
                    required_watermark: head_block_num,
                    last: Some(head_block_num),
                    changes: Vec::new(),
                    buffered: 0,
                });
                Some(std::mem::take(&mut inner.data))
            }
            IndexStatus::Seeding(pending) => {
                pending.required_watermark = pending.required_watermark.max(head_block_num);
                pending.last = Some(
                    pending
                        .last
                        .map_or(head_block_num, |l| l.max(head_block_num)),
                );
                pending.changes = Vec::new();
                pending.buffered = 0;
                None
            }
        };
        self.publish_gauges(inner);
        drop(guard);
        if let Some(old) = retired {
            tracing::info!(
                required_block = head_block_num,
                "account query index: unfinalized write sets dropped; get_accounts_by_authorizers answers 503 until LIB reaches the required block and a reseed completes"
            );
            // Freed by the seeder, never on the chain writer.
            self.retired
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(old);
            self.request_reseed();
        }
    }

    /// Installs a seed read at finalized watermark `watermark`, replaying the write sets
    /// buffered while seeding (blocks `> watermark`).
    ///
    /// Large buffers are replayed in rounds outside the index lock (each round takes what was
    /// buffered so far); only the last, small round runs under the write lock together with the
    /// install, so the chain writer's hook never waits for a long replay.
    fn install_seed(&self, watermark: u32, mut data: IndexData) -> SeedInstall {
        loop {
            let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
            let inner = &mut *guard;
            let IndexStatus::Seeding(pending) = &mut inner.status else {
                return SeedInstall::AlreadyReady;
            };
            if watermark < pending.required_watermark {
                self.counters.stale_seeds.fetch_add(1, Ordering::Relaxed);
                return SeedInstall::WatermarkTooOld {
                    watermark,
                    required: pending.required_watermark,
                };
            }
            if pending.buffered > INSTALL_REPLAY_LOCKED_CHANGES {
                // Keep `last` and `required_watermark`: later deliveries stay contiguous and an
                // overflow meanwhile still invalidates this seed.
                let changes = std::mem::take(&mut pending.changes);
                pending.buffered = 0;
                self.publish_gauges(inner);
                drop(guard);
                replay_changes(&mut data, watermark, changes);
                continue;
            }
            let pending = std::mem::take(pending);
            replay_changes(&mut data, watermark, pending.changes);
            inner.applied_through = pending.last.map_or(watermark, |last| last.max(watermark));
            inner.data = data;
            inner.status = IndexStatus::Ready;
            self.publish_gauges(inner);
            self.counters
                .seeds_completed
                .fetch_add(1, Ordering::Relaxed);
            return SeedInstall::Installed {
                block: inner.applied_through,
            };
        }
    }

    /// Seeds the index once from `backend` and installs the result.
    ///
    /// # Errors
    ///
    /// Backend read failures, or cancellation.
    pub fn seed_once(&self, backend: &dyn FinalizedBackend) -> Result<SeedInstall, StateError> {
        self.free_retired();
        let started = Instant::now();
        let (watermark, data) = scan_permissions(backend, &self.cancel)?;
        let permissions = data.perms.len();
        let entries = data.entries;
        let approx_bytes = data.approx_bytes();
        let outcome = self.install_seed(watermark, data);
        match outcome {
            SeedInstall::Installed { block } => tracing::info!(
                watermark,
                block,
                permissions,
                entries,
                approx_mib = approx_bytes / (1024 * 1024),
                elapsed_ms = started.elapsed().as_millis() as u64,
                "account query index ready: get_accounts_by_authorizers answers from finalized state"
            ),
            SeedInstall::WatermarkTooOld {
                watermark,
                required,
            } => tracing::info!(
                watermark,
                required,
                "account query index: finalized state is behind a missed block; seeding again"
            ),
            SeedInstall::AlreadyReady => {}
        }
        Ok(outcome)
    }

    /// One seeder step: seeds unless the index is already ready or the finalized state has
    /// not reached the required watermark yet (checked cheaply before any scan).
    ///
    /// Returns `true` when done (ready), `false` when the seed must be retried later.
    fn seed_when_due(&self, backend: &dyn FinalizedBackend) -> Result<bool, StateError> {
        self.free_retired();
        let Some(required) = self.required_watermark() else {
            return Ok(true);
        };
        let finalized = backend.read_watermark()?.lib_block_num;
        if finalized < required {
            tracing::debug!(
                finalized,
                required,
                "account query index: waiting for finalized state to reach the required watermark"
            );
            return Ok(false);
        }
        tracing::info!("account query index: seeding from finalized state");
        Ok(!matches!(
            self.seed_once(backend)?,
            SeedInstall::WatermarkTooOld { .. }
        ))
    }

    /// Runs the seeder loop on the current thread until [`Self::cancel`].
    ///
    /// A seed whose watermark is too old is retried after `retry_backoff`; a failing seed backs
    /// off exponentially from `retry_backoff` up to [`MAX_RESEED_BACKOFF`].
    pub fn run_seeder(&self, backend: &dyn FinalizedBackend, retry_backoff: Duration) {
        let mut backoff = None;
        let mut failures: u32 = 0;
        while self.wait_for_seed_request(backoff.take()) {
            match self.seed_when_due(backend) {
                Ok(true) => failures = 0,
                Ok(false) => {
                    failures = 0;
                    self.request_reseed();
                    backoff = Some(retry_backoff);
                }
                Err(_) if self.cancelled() => return,
                Err(err) => {
                    let wait = retry_backoff
                        .saturating_mul(1u32 << failures.min(16))
                        .min(MAX_RESEED_BACKOFF.max(retry_backoff));
                    failures = failures.saturating_add(1);
                    tracing::warn!(
                        failures,
                        "account query index: seed failed ({err}); retrying in {} ms",
                        wait.as_millis()
                    );
                    self.request_reseed();
                    backoff = Some(wait);
                }
            }
        }
        self.free_retired();
    }

    /// Spawns the seeder thread. Dropping the returned handle cancels the seeder;
    /// [`AccountQuerySeeder::join`] also waits for it to exit.
    ///
    /// # Errors
    ///
    /// The OS refused to start the thread.
    pub fn spawn_seeder(
        self: &Arc<Self>,
        backend: Arc<dyn FinalizedBackend>,
        retry_backoff: Duration,
    ) -> std::io::Result<AccountQuerySeeder> {
        let index = Arc::clone(self);
        let thread = std::thread::Builder::new()
            .name("antelope-account-query-seed".into())
            .spawn(move || {
                let run = std::panic::AssertUnwindSafe(|| {
                    index.run_seeder(backend.as_ref(), retry_backoff);
                });
                if let Err(payload) = std::panic::catch_unwind(run) {
                    let msg = payload
                        .downcast_ref::<&str>()
                        .map(|s| (*s).to_owned())
                        .or_else(|| payload.downcast_ref::<String>().cloned())
                        .unwrap_or_else(|| "non-string panic payload".to_owned());
                    tracing::error!(
                        "account query index seeder panicked ({msg}); get_accounts_by_authorizers answers 503 until the node restarts"
                    );
                }
            })?;
        Ok(AccountQuerySeeder {
            index: Arc::clone(self),
            thread: Some(thread),
        })
    }

    /// Answers `get_accounts_by_authorizers` from the index with the same matching, ordering,
    /// `limit` and `lower_bound` / `more` cursor semantics as
    /// [`antelope_chain::get_accounts_by_authorizers`].
    ///
    /// # Errors
    ///
    /// [`AccountQueryUnavailable`] while the index is seeding.
    pub fn query(
        &self,
        req: &AccountsByAuthorizersRequest,
    ) -> Result<AccountsByAuthorizersResult, AccountQueryUnavailable> {
        let inner = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        if !matches!(inner.status, IndexStatus::Ready) {
            self.counters
                .queries_unavailable
                .fetch_add(1, Ordering::Relaxed);
            return Err(AccountQueryUnavailable);
        }
        let res = query_data(&inner.data, req);
        drop(inner);
        self.counters.queries_ok.fetch_add(1, Ordering::Relaxed);
        Ok(res)
    }
}

/// Applies buffered permission changes of blocks above the seed `watermark` to `data`.
fn replay_changes(data: &mut IndexData, watermark: u32, changes: Vec<(u32, Vec<PermChange>)>) {
    for (block, changes) in changes {
        if block > watermark {
            for change in changes {
                data.apply(change);
            }
        }
    }
}

/// The seeder thread of an [`AccountQueryIndex`]. Dropping it cancels the seeder without
/// waiting; [`Self::join`] cancels and waits, so the seeder no longer holds the backend (or a
/// pinned read snapshot) once it returns.
#[derive(Debug)]
pub struct AccountQuerySeeder {
    index: Arc<AccountQueryIndex>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl AccountQuerySeeder {
    /// Cancels the seeder and waits for its thread to exit.
    pub fn join(mut self) {
        self.index.cancel();
        if let Some(thread) = self.thread.take() {
            // Panics are caught and logged inside the thread.
            let _ = thread.join();
        }
    }
}

impl Drop for AccountQuerySeeder {
    fn drop(&mut self) {
        self.index.cancel();
    }
}

/// Reads every `StorageSlot::Permission` row at one finalized watermark.
fn scan_permissions(
    backend: &dyn FinalizedBackend,
    cancel: &AtomicBool,
) -> Result<(u32, IndexData), StateError> {
    // Pins one MVCC snapshot on this thread (MDBX, Redb) so every page sees the same state.
    let _scope = backend.begin_read_scope()?;
    for _ in 0..SEED_PAGED_ATTEMPTS {
        if let Some(seeded) = scan_permissions_paged(backend, cancel)? {
            return Ok(seeded);
        }
    }
    // Backends without a pinned scope (`MemBackend`) whose watermark kept moving: one page
    // under a single read lock is atomic.
    let page = backend.scan_prefix_at_watermark_bounded(
        StorageSlot::Permission,
        &[],
        None,
        usize::MAX,
        0,
    )?;
    let mut data = IndexData::default();
    let mut undecodable = 0u64;
    for (k, v) in &page.rows {
        index_row(&mut data, k, v, &mut undecodable);
    }
    warn_undecodable(undecodable);
    Ok((page.watermark.lib_block_num, data))
}

/// Paged scan; `None` when the watermark moved between pages.
fn scan_permissions_paged(
    backend: &dyn FinalizedBackend,
    cancel: &AtomicBool,
) -> Result<Option<(u32, IndexData)>, StateError> {
    let mut data = IndexData::default();
    let mut undecodable = 0u64;
    let mut after: Option<Vec<u8>> = None;
    let mut watermark = None;
    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(StateError::Backend(
                "account query index seed cancelled".into(),
            ));
        }
        let page = backend.scan_prefix_at_watermark_bounded(
            StorageSlot::Permission,
            &[],
            after.as_deref(),
            SEED_PAGE_ROWS,
            0,
        )?;
        match watermark {
            None => watermark = Some(page.watermark),
            Some(w) if w != page.watermark => return Ok(None),
            Some(_) => {}
        }
        for (k, v) in &page.rows {
            index_row(&mut data, k, v, &mut undecodable);
        }
        if !page.has_more {
            break;
        }
        after = page.next_cursor;
        if after.is_none() {
            break;
        }
    }
    warn_undecodable(undecodable);
    Ok(Some((watermark.unwrap_or_default().lib_block_num, data)))
}

fn index_row(data: &mut IndexData, key: &[u8], value: &[u8], undecodable: &mut u64) {
    let Some(pk) = decode_perm_key(key) else {
        return;
    };
    match decode_perm_authority(value) {
        Ok(auth) => data.upsert(pk, PermEntry::from_authority(auth)),
        Err(_) => *undecodable += 1,
    }
}

fn warn_undecodable(count: u64) {
    if count > 0 {
        tracing::warn!(
            rows = count,
            "account query index: skipped undecodable permission rows while seeding"
        );
    }
}

/// One source of candidate permissions for the k-way merge.
struct Source<'a> {
    iter: std::collections::btree_set::Range<'a, PermKey>,
}

fn query_data(data: &IndexData, req: &AccountsByAuthorizersRequest) -> AccountsByAuthorizersResult {
    if req.accounts.is_empty() && req.keys.is_empty() {
        return AccountsByAuthorizersResult::default();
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
            Some(perm) if !perm.is_empty() => {
                exact_accounts.insert(PermissionLevel {
                    actor: filter.actor,
                    permission: perm,
                });
            }
            _ => {
                wildcard_actors.insert(filter.actor);
            }
        }
    }
    let key_set: BTreeSet<&WirePublicKey> = req.keys.iter().collect();

    let start: PermKey = req
        .lower_bound
        .as_ref()
        .map_or((Name::EMPTY, Name::EMPTY), |c| {
            (c.account_name, c.permission_name)
        });

    // Every authorizer set that can contain a match, read from `start` on.
    let mut sources: Vec<Source<'_>> = Vec::new();
    for actor in &wildcard_actors {
        let lo = AuthorizerKind::Account(PermissionLevel {
            actor: *actor,
            permission: Name::from_raw(0),
        });
        let hi = AuthorizerKind::Account(PermissionLevel {
            actor: *actor,
            permission: Name::from_raw(u64::MAX),
        });
        for (_, set) in data.by_authorizer.range(lo..=hi) {
            sources.push(Source {
                iter: set.range(start..),
            });
        }
    }
    for pl in &exact_accounts {
        if wildcard_actors.contains(&pl.actor) {
            continue;
        }
        if let Some(set) = data.by_authorizer.get(&AuthorizerKind::Account(*pl)) {
            sources.push(Source {
                iter: set.range(start..),
            });
        }
    }
    for key in &key_set {
        if let Some(set) = data.by_authorizer.get(&AuthorizerKind::Key((*key).clone())) {
            sources.push(Source {
                iter: set.range(start..),
            });
        }
    }

    // Min-heap over the head of every source.
    let mut heap: BinaryHeap<std::cmp::Reverse<(PermKey, usize)>> = BinaryHeap::new();
    for (idx, src) in sources.iter_mut().enumerate() {
        if let Some(pk) = src.iter.next() {
            heap.push(std::cmp::Reverse((*pk, idx)));
        }
    }

    let mut accounts = Vec::new();
    let mut more = None;
    let mut last: Option<PermKey> = None;
    'merge: while let Some(std::cmp::Reverse((pk, idx))) = heap.pop() {
        if let Some(next) = sources[idx].iter.next() {
            heap.push(std::cmp::Reverse((*next, idx)));
        }
        if last == Some(pk) {
            continue;
        }
        last = Some(pk);
        let Some(entry) = data.perms.get(&pk) else {
            continue;
        };
        let (owner, perm) = pk;

        let mut matched: BTreeMap<&AuthorizerKind, u16> = BTreeMap::new();
        for (auth, weight) in entry.auths.iter() {
            let hit = match auth {
                AuthorizerKind::Account(pl) => {
                    wildcard_actors.contains(&pl.actor) || exact_accounts.contains(pl)
                }
                AuthorizerKind::Key(k) => key_set.contains(&k),
            };
            if hit {
                matched.entry(auth).or_insert(*weight);
            }
        }

        for (authorizer, weight) in matched {
            if let Some(cursor) = &req.lower_bound
                && (owner, perm) == (cursor.account_name, cursor.permission_name)
                && let Some(cur_auth) = &cursor.authorizer
                && authorizer < cur_auth
            {
                continue;
            }
            if accounts.len() == limit {
                more = Some(AccountsByAuthorizersCursor {
                    account_name: owner,
                    permission_name: perm,
                    authorizer: Some(authorizer.clone()),
                });
                break 'merge;
            }
            accounts.push(AuthorizedAccountEntry {
                account_name: owner,
                permission_name: perm,
                authorizer: authorizer.clone(),
                weight,
                threshold: entry.threshold,
            });
        }
    }
    AccountsByAuthorizersResult { accounts, more }
}

/// Composes the node's optional state commitment hook with the authorizer index updater (the
/// controller has one hook slot).
///
/// The inner hook runs first and its digest is returned unchanged. When it fails the index is
/// not updated, since the controller keeps the write set and delivers it again. The index
/// update itself never fails the hook: a block apply must not depend on the query index.
pub struct FanoutCommitmentHook {
    inner: Option<Box<dyn StateCommitmentHook>>,
    index: Option<Arc<AccountQueryIndex>>,
}

impl FanoutCommitmentHook {
    /// Builds the hook; `None` when neither part is enabled (install no hook then).
    #[must_use]
    pub fn new(
        inner: Option<Box<dyn StateCommitmentHook>>,
        index: Option<Arc<AccountQueryIndex>>,
    ) -> Option<Self> {
        (inner.is_some() || index.is_some()).then_some(Self { inner, index })
    }
}

impl StateCommitmentHook for FanoutCommitmentHook {
    fn on_irreversible_write_set(
        &mut self,
        write_set: &BlockWriteSet,
    ) -> Result<Option<Checksum256>, StateError> {
        let digest = match self.inner.as_mut() {
            Some(inner) => inner.on_irreversible_write_set(write_set)?,
            None => None,
        };
        if let Some(index) = &self.index {
            index.on_irreversible_write_set(write_set);
        }
        Ok(digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_chain::{
        AuthorizerAccountFilter, PermissionLevelWeight, get_accounts_by_authorizers,
    };
    use antelope_primitives::{FcEncode, FcWriter, KeyWeight};
    use antelope_state::{
        ChainState, FinalizedCheckpoint, META_CHECKPOINT_KEY, MemBackend, ReversibleLimits,
        StorageWriteOp, encode_permission_key,
    };
    use std::str::FromStr;

    fn n(s: &str) -> Name {
        Name::from_str(s).expect("valid name")
    }

    fn key(i: u32) -> WirePublicKey {
        let mut bytes = [0u8; 33];
        bytes[0] = 0x02;
        bytes[1..5].copy_from_slice(&i.to_be_bytes());
        bytes[32] = 0x5a;
        WirePublicKey::K1(bytes)
    }

    fn name_for(i: u32) -> Name {
        // 12-character names from `a`..`z` digits, unique per `i`.
        const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
        let mut s = String::from("acct");
        let mut v = i;
        for _ in 0..8 {
            s.push(ALPHA[(v % 26) as usize] as char);
            v /= 26;
        }
        n(&s)
    }

    fn encode_row(owner: Name, perm: Name, auth: &Authority) -> Vec<u8> {
        let mut w = FcWriter::new();
        0u64.fc_encode(&mut w).unwrap();
        owner.as_u64().fc_encode(&mut w).unwrap();
        perm.as_u64().fc_encode(&mut w).unwrap();
        0i64.fc_encode(&mut w).unwrap();
        0i64.fc_encode(&mut w).unwrap();
        auth.fc_encode(&mut w).unwrap();
        w.into_bytes()
    }

    fn auth(
        threshold: u32,
        keys: &[(WirePublicKey, u16)],
        accounts: &[(Name, Name, u16)],
    ) -> Authority {
        let mut keys: Vec<KeyWeight> = keys
            .iter()
            .map(|(k, w)| KeyWeight {
                key: k.clone(),
                weight: *w,
            })
            .collect();
        keys.sort_by(|a, b| a.key.cmp(&b.key));
        let mut accounts: Vec<PermissionLevelWeight> = accounts
            .iter()
            .map(|(a, p, w)| PermissionLevelWeight {
                permission: PermissionLevel {
                    actor: *a,
                    permission: *p,
                },
                weight: *w,
            })
            .collect();
        accounts.sort();
        Authority {
            threshold,
            keys,
            accounts,
            waits: Vec::new(),
        }
    }

    fn checkpoint_op(block: u32) -> StorageWriteOp {
        StorageWriteOp::Put {
            slot: StorageSlot::SnapshotMeta,
            key: META_CHECKPOINT_KEY.to_vec(),
            value: FinalizedCheckpoint {
                block_num: block,
                block_id: [block as u8; 32],
            }
            .encode()
            .to_vec(),
        }
    }

    fn put_op(owner: Name, perm: Name, a: &Authority) -> StorageWriteOp {
        StorageWriteOp::Put {
            slot: StorageSlot::Permission,
            key: encode_permission_key(owner.as_u64(), perm.as_u64()).to_vec(),
            value: encode_row(owner, perm, a),
        }
    }

    /// Commits `ops` as finalized block `block` to the backend and returns the matching write
    /// set (what the controller hands to the commitment hook).
    fn commit_block(backend: &MemBackend, block: u32, ops: Vec<StorageWriteOp>) -> BlockWriteSet {
        let ws = write_set(block, &ops);
        let mut all = ops;
        all.push(checkpoint_op(block));
        backend.apply_batch(&all, None).expect("apply batch");
        ws
    }

    /// The write set of finalized block `block` made of `ops` (not committed anywhere).
    fn write_set(block: u32, ops: &[StorageWriteOp]) -> BlockWriteSet {
        let mut mutations = Vec::new();
        for op in ops {
            match op {
                StorageWriteOp::Put {
                    slot: StorageSlot::Permission,
                    key,
                    value,
                } => mutations.push(TableMutation::Upsert {
                    table: ChainbaseTable::Permission,
                    key: key.clone(),
                    value: value.clone(),
                }),
                StorageWriteOp::Delete {
                    slot: StorageSlot::Permission,
                    key,
                } => mutations.push(TableMutation::Delete {
                    table: ChainbaseTable::Permission,
                    key: key.clone(),
                }),
                _ => {}
            }
        }
        BlockWriteSet {
            block_num: block,
            block_id: Checksum256::from_bytes([block as u8; 32]),
            mutations,
        }
    }

    fn request(
        accounts: &[(Name, Option<Name>)],
        keys: &[WirePublicKey],
        limit: u32,
        lower_bound: Option<AccountsByAuthorizersCursor>,
    ) -> AccountsByAuthorizersRequest {
        AccountsByAuthorizersRequest {
            accounts: accounts
                .iter()
                .map(|(actor, permission)| AuthorizerAccountFilter {
                    actor: *actor,
                    permission: *permission,
                })
                .collect(),
            keys: keys.to_vec(),
            limit,
            lower_bound,
        }
    }

    /// Pages through both implementations and compares every page exactly.
    fn assert_same_as_core(
        state: &ChainState<Arc<MemBackend>>,
        index: &AccountQueryIndex,
        req: &AccountsByAuthorizersRequest,
    ) -> usize {
        let mut req = req.clone();
        let mut total = 0;
        loop {
            let core = get_accounts_by_authorizers(state, &req).expect("core query");
            let ours = index.query(&req).expect("index ready");
            assert_eq!(ours, core, "index and core scan differ for {req:?}");
            total += ours.accounts.len();
            match ours.more {
                Some(cursor) => req.lower_bound = Some(cursor),
                None => return total,
            }
        }
    }

    const PERMISSIONS: u32 = 50_000;

    fn seeded_fixture() -> (Arc<MemBackend>, Vec<(Name, Name, Authority)>) {
        let backend = Arc::new(MemBackend::new());
        let hub = n("hub.shared");
        let mut rows = Vec::new();
        for i in 0..PERMISSIONS {
            let owner = name_for(i / 2);
            let perm = if i % 2 == 0 { n("owner") } else { n("active") };
            // Every account shares a hub key on one permission in 7, and delegates to
            // `hub.shared@active` on one in 11; everything else has its own key.
            let mut keys = vec![(key(i + 100), 1)];
            if i % 7 == 0 {
                keys.push((key(1), 1));
            }
            let mut accounts = Vec::new();
            if i % 11 == 0 {
                accounts.push((hub, n("active"), 2));
            }
            if i % 13 == 0 {
                accounts.push((hub, n("owner"), 3));
            }
            rows.push((owner, perm, auth(1, &keys, &accounts)));
        }
        let mut ops: Vec<StorageWriteOp> = rows.iter().map(|(o, p, a)| put_op(*o, *p, a)).collect();
        ops.push(checkpoint_op(100));
        backend.apply_batch(&ops, None).expect("seed rows");
        (backend, rows)
    }

    #[test]
    fn prr044_seeded_index_matches_core_scan_after_updateauth_deleteauth_and_newaccount() {
        let (backend, rows) = seeded_fixture();
        let index = AccountQueryIndex::new();
        assert_eq!(
            index.seed_once(backend.as_ref()).expect("seed"),
            SeedInstall::Installed { block: 100 }
        );
        assert_eq!(index.stats().permissions, u64::from(PERMISSIONS));

        // Block 101: updateauth swaps a key, deleteauth removes a permission, and a new
        // account is created that delegates to the hub.
        let (o1, p1, _) = rows[14].clone();
        let (o2, p2, _) = rows[21].clone();
        let new_acct = n("newacct.a");
        let ws = commit_block(
            &backend,
            101,
            vec![
                put_op(
                    o1,
                    p1,
                    &auth(
                        2,
                        &[(key(999_999), 2)],
                        &[(n("hub.shared"), n("active"), 2)],
                    ),
                ),
                StorageWriteOp::Delete {
                    slot: StorageSlot::Permission,
                    key: encode_permission_key(o2.as_u64(), p2.as_u64()).to_vec(),
                },
                put_op(new_acct, n("owner"), &auth(1, &[(key(1), 1)], &[])),
                put_op(
                    new_acct,
                    n("active"),
                    &auth(1, &[], &[(n("hub.shared"), n("owner"), 1)]),
                ),
            ],
        );
        index.on_irreversible_write_set(&ws);
        assert_eq!(index.stats().block, 101);

        let state = ChainState::with_backend(Arc::clone(&backend), ReversibleLimits::default());
        let hub = n("hub.shared");
        let total = assert_same_as_core(&state, &index, &request(&[(hub, None)], &[], 1_000, None));
        assert!(total > 5_000, "hub delegations: {total}");
        assert_same_as_core(
            &state,
            &index,
            &request(&[(hub, Some(n("owner")))], &[], 0, None),
        );
        assert_same_as_core(&state, &index, &request(&[], &[key(1)], 997, None));
        assert_same_as_core(
            &state,
            &index,
            &request(
                &[(hub, Some(n("active")))],
                &[key(1), key(999_999), key(21 + 100)],
                3,
                None,
            ),
        );
        // Cursor inside one permission with two matching authorizers.
        assert_same_as_core(
            &state,
            &index,
            &request(
                &[(hub, None)],
                &[key(1)],
                1,
                Some(AccountsByAuthorizersCursor::from_str(&new_acct.to_string()).unwrap()),
            ),
        );
        // The deleted permission's own key no longer matches; the swapped one does.
        assert!(
            index
                .query(&request(&[], &[key(21 + 100)], 10, None))
                .unwrap()
                .accounts
                .is_empty()
        );
        assert_eq!(
            index
                .query(&request(&[], &[key(999_999)], 10, None))
                .unwrap()
                .accounts
                .len(),
            1
        );
        assert!(
            index
                .query(&request(&[], &[key(14 + 100)], 10, None))
                .unwrap()
                .accounts
                .is_empty()
        );
    }

    #[test]
    fn prr044_write_sets_at_or_below_the_seed_watermark_are_not_applied_twice() {
        let backend = Arc::new(MemBackend::new());
        let alice = n("alice");
        backend
            .apply_batch(&[checkpoint_op(10)], None)
            .expect("checkpoint");
        let index = AccountQueryIndex::new();
        // Blocks 11 and 12 finalize while the index is seeding: block 11 adds a key that block
        // 12 replaces; both are committed before the seed reads the backend.
        let ws11 = commit_block(
            &backend,
            11,
            vec![put_op(alice, n("active"), &auth(1, &[(key(7), 1)], &[]))],
        );
        index.on_irreversible_write_set(&ws11);
        let ws12 = commit_block(
            &backend,
            12,
            vec![put_op(alice, n("active"), &auth(1, &[(key(8), 1)], &[]))],
        );
        index.on_irreversible_write_set(&ws12);
        // Block 13 is finalized but not yet committed to the backend (deferred LIB commit).
        let ws13 = BlockWriteSet {
            block_num: 13,
            block_id: Checksum256::from_bytes([13; 32]),
            mutations: vec![TableMutation::Upsert {
                table: ChainbaseTable::Permission,
                key: encode_permission_key(alice.as_u64(), n("owner").as_u64()).to_vec(),
                value: encode_row(alice, n("owner"), &auth(1, &[(key(9), 1)], &[])),
            }],
        };
        index.on_irreversible_write_set(&ws13);
        assert!(index.query(&request(&[], &[key(8)], 10, None)).is_err());

        assert_eq!(
            index.seed_once(backend.as_ref()).expect("seed"),
            SeedInstall::Installed { block: 13 }
        );
        // Replaying block 11 after the seed would resurrect key 7 on `alice@active`.
        assert!(
            index
                .query(&request(&[], &[key(7)], 10, None))
                .unwrap()
                .accounts
                .is_empty()
        );
        assert_eq!(
            index
                .query(&request(&[], &[key(8)], 10, None))
                .unwrap()
                .accounts
                .len(),
            1
        );
        assert_eq!(
            index
                .query(&request(&[], &[key(9)], 10, None))
                .unwrap()
                .accounts
                .len(),
            1
        );
        assert_eq!(index.stats().entries, 2);

        // Redelivery of finalized blocks (a retried hook) is ignored.
        index.on_irreversible_write_set(&ws11);
        index.on_irreversible_write_set(&ws13);
        assert!(
            index
                .query(&request(&[], &[key(7)], 10, None))
                .unwrap()
                .accounts
                .is_empty()
        );
        assert_eq!(index.stats().entries, 2);
        assert_eq!(index.stats().block, 13);
    }

    #[test]
    fn prr044_missed_write_set_answers_503_until_a_new_seed_covers_it() {
        let backend = Arc::new(MemBackend::new());
        backend
            .apply_batch(&[checkpoint_op(5)], None)
            .expect("ckpt");
        let index = AccountQueryIndex::new();
        assert_eq!(
            index.seed_once(backend.as_ref()).unwrap(),
            SeedInstall::Installed { block: 5 }
        );
        assert!(index.query(&request(&[], &[key(1)], 1, None)).is_ok());

        // Block 6 is never delivered; block 7 arrives.
        commit_block(
            &backend,
            6,
            vec![put_op(n("bob"), n("active"), &auth(1, &[(key(1), 1)], &[]))],
        );
        let ws7 = BlockWriteSet {
            block_num: 7,
            block_id: Checksum256::from_bytes([7; 32]),
            mutations: Vec::new(),
        };
        index.on_irreversible_write_set(&ws7);
        assert!(!index.is_ready());
        // The dropped index is handed to the seeder to free, not freed on the chain writer.
        assert_eq!(index.retired.lock().unwrap().len(), 1);
        assert_eq!(
            index.query(&request(&[], &[key(1)], 1, None)),
            Err(AccountQueryUnavailable)
        );

        // A seed at watermark 6 covers block 6 and replays nothing past it.
        assert_eq!(
            index.seed_once(backend.as_ref()).unwrap(),
            SeedInstall::Installed { block: 7 }
        );
        assert!(index.retired.lock().unwrap().is_empty());
        assert_eq!(
            index
                .query(&request(&[], &[key(1)], 1, None))
                .unwrap()
                .accounts
                .len(),
            1
        );
        let stats = index.stats();
        assert_eq!(stats.seeds_completed, 2);
        assert_eq!(stats.queries_unavailable, 1);
    }

    #[test]
    fn prr044_seed_older_than_a_missed_block_is_rejected() {
        let backend = Arc::new(MemBackend::new());
        backend
            .apply_batch(&[checkpoint_op(5)], None)
            .expect("ckpt");
        let index = AccountQueryIndex::new();
        // The first delivered block is 9, so blocks 6..=8 must come from the seed.
        index.on_irreversible_write_set(&BlockWriteSet {
            block_num: 9,
            block_id: Checksum256::from_bytes([9; 32]),
            mutations: Vec::new(),
        });
        assert_eq!(
            index.seed_once(backend.as_ref()).unwrap(),
            SeedInstall::WatermarkTooOld {
                watermark: 5,
                required: 8
            }
        );
        assert!(!index.is_ready());
        backend
            .apply_batch(&[checkpoint_op(8)], None)
            .expect("ckpt");
        assert_eq!(
            index.seed_once(backend.as_ref()).unwrap(),
            SeedInstall::Installed { block: 9 }
        );
    }

    #[test]
    fn prr044_seeder_thread_seeds_and_stops_on_cancel() {
        let backend = Arc::new(MemBackend::new());
        backend
            .apply_batch(
                &[
                    put_op(n("carol"), n("active"), &auth(1, &[(key(3), 1)], &[])),
                    checkpoint_op(3),
                ],
                None,
            )
            .expect("rows");
        let index = Arc::new(AccountQueryIndex::new());
        let seeder = index
            .spawn_seeder(
                backend as Arc<dyn FinalizedBackend>,
                Duration::from_millis(5),
            )
            .expect("spawn");
        let deadline = Instant::now() + Duration::from_secs(30);
        while !index.is_ready() {
            assert!(Instant::now() < deadline, "seeder did not finish");
            std::thread::yield_now();
        }
        assert_eq!(
            index
                .query(&request(&[], &[key(3)], 1, None))
                .unwrap()
                .accounts
                .len(),
            1
        );
        // `join` cancels and returns once the thread has exited.
        seeder.join();
        assert!(index.cancelled());
    }

    #[test]
    fn prr044_seeding_buffer_is_bounded_and_the_seed_must_cover_a_dropped_buffer() {
        const CAP: usize = 10;
        let backend = Arc::new(MemBackend::new());
        backend
            .apply_batch(&[checkpoint_op(10)], None)
            .expect("checkpoint");
        let index = AccountQueryIndex::with_pending_cap(CAP);
        // Three permission changes per block (a startup replay running ahead of the seeder).
        let ops = |block: u32| -> Vec<StorageWriteOp> {
            (0..3)
                .map(|i| {
                    put_op(
                        name_for(block * 10 + i),
                        n("active"),
                        &auth(
                            1,
                            &[(key(block * 10 + i), 1)],
                            &[(n("hub"), n("active"), 1)],
                        ),
                    )
                })
                .collect()
        };
        let mut max_pending = 0;
        for block in 11..=16 {
            index.on_irreversible_write_set(&write_set(block, &ops(block)));
            max_pending = max_pending.max(index.stats().pending_changes);
        }
        // Blocks 11..=14 overflowed the buffer at block 14 (12 > 10); 15 and 16 stay buffered.
        assert!(max_pending <= CAP as u64, "{max_pending}");
        let stats = index.stats();
        assert_eq!(stats.pending_overflows, 1);
        assert_eq!(stats.pending_changes, 6);

        // The finalized state reached only block 13: it cannot replace the dropped buffer.
        for block in 11..=13 {
            commit_block(&backend, block, ops(block));
        }
        assert_eq!(
            index.seed_once(backend.as_ref()).unwrap(),
            SeedInstall::WatermarkTooOld {
                watermark: 13,
                required: 14
            }
        );
        assert!(!index.seed_when_due(backend.as_ref()).unwrap());

        // At block 15 it does; block 16 is replayed from the buffer.
        for block in 14..=15 {
            commit_block(&backend, block, ops(block));
        }
        assert_eq!(
            index.seed_once(backend.as_ref()).unwrap(),
            SeedInstall::Installed { block: 16 }
        );
        assert_eq!(index.stats().pending_changes, 0);
        commit_block(&backend, 16, ops(16));
        let state = ChainState::with_backend(Arc::clone(&backend), ReversibleLimits::default());
        let total =
            assert_same_as_core(&state, &index, &request(&[(n("hub"), None)], &[], 4, None));
        assert_eq!(total, 18);
        // A ready index does not scan again.
        assert!(index.seed_when_due(backend.as_ref()).unwrap());
        assert_eq!(index.stats().seeds_completed, 1);
    }

    #[test]
    fn prr044_hook_buffer_cap_has_a_floor_above_finality_lag() {
        assert_eq!(
            account_query_hook_buffer_cap(1),
            MIN_ACCOUNT_QUERY_HOOK_BUFFER_BLOCKS as usize
        );
        assert_eq!(
            account_query_hook_buffer_cap(8),
            MIN_ACCOUNT_QUERY_HOOK_BUFFER_BLOCKS as usize
        );
        assert_eq!(
            account_query_hook_buffer_cap(0),
            antelope_state::DEFAULT_MAX_REVERSIBLE_BLOCKS as usize
        );
        assert_eq!(account_query_hook_buffer_cap(5_000), 5_000);
    }

    /// The chain writer dropped the unfinalized write sets through head #20 while the index
    /// was ready at #10. Before the fix the index stayed ready at #10 and, since the
    /// controller never delivers the dropped blocks, never noticed: it served stale data
    /// forever. Now it answers 503 until a seed read at or above #20 installs.
    #[test]
    fn prr044_dropped_hook_buffer_fails_closed_until_a_seed_covers_the_dropped_head() {
        let backend = Arc::new(MemBackend::new());
        backend
            .apply_batch(&[checkpoint_op(10)], None)
            .expect("ckpt");
        let index = AccountQueryIndex::new();
        assert_eq!(
            index.seed_once(backend.as_ref()).unwrap(),
            SeedInstall::Installed { block: 10 }
        );

        index.invalidate_through(20);
        assert!(!index.is_ready());
        assert_eq!(index.retired.lock().unwrap().len(), 1);
        assert_eq!(
            index.query(&request(&[], &[key(1)], 1, None)),
            Err(AccountQueryUnavailable)
        );

        // LIB moves to #15 with no delivery (the write sets were dropped); a seed there is
        // still older than the dropped head.
        let op15 = put_op(n("dave"), n("active"), &auth(1, &[(key(1), 1)], &[]));
        commit_block(&backend, 15, vec![op15]);
        assert!(!index.seed_when_due(backend.as_ref()).unwrap());
        backend
            .apply_batch(&[checkpoint_op(19)], None)
            .expect("ckpt");
        assert_eq!(
            index.seed_once(backend.as_ref()).unwrap(),
            SeedInstall::WatermarkTooOld {
                watermark: 19,
                required: 20
            }
        );
        assert_eq!(index.stats().stale_seeds, 1);

        // Deliveries resume contiguously after the dropped head.
        let op21 = put_op(n("erin"), n("active"), &auth(1, &[(key(1), 1)], &[]));
        index.on_irreversible_write_set(&write_set(21, std::slice::from_ref(&op21)));
        backend
            .apply_batch(&[checkpoint_op(20)], None)
            .expect("ckpt");
        assert_eq!(
            index.seed_once(backend.as_ref()).unwrap(),
            SeedInstall::Installed { block: 21 }
        );
        let accounts: Vec<Name> = index
            .query(&request(&[], &[key(1)], 10, None))
            .unwrap()
            .accounts
            .iter()
            .map(|e| e.account_name)
            .collect();
        assert_eq!(accounts, vec![n("dave"), n("erin")]);
        // The next delivery after the reseed is contiguous: no further reseed.
        index.on_irreversible_write_set(&write_set(22, &[]));
        assert!(index.is_ready());
        assert_eq!(index.stats().block, 22);
        assert_eq!(index.stats().seeds_completed, 2);
    }

    #[test]
    fn prr044_dropped_hook_buffer_while_seeding_raises_the_required_watermark() {
        let backend = Arc::new(MemBackend::new());
        backend
            .apply_batch(&[checkpoint_op(10)], None)
            .expect("ckpt");
        let index = AccountQueryIndex::new();
        let op = put_op(n("frank"), n("active"), &auth(1, &[(key(2), 1)], &[]));
        index.on_irreversible_write_set(&write_set(11, std::slice::from_ref(&op)));
        assert_eq!(index.stats().pending_changes, 1);
        index.invalidate_through(30);
        assert_eq!(index.stats().pending_changes, 0);
        assert!(index.retired.lock().unwrap().is_empty());
        commit_block(&backend, 11, vec![op]);
        assert_eq!(
            index.seed_once(backend.as_ref()).unwrap(),
            SeedInstall::WatermarkTooOld {
                watermark: 11,
                required: 30
            }
        );
        backend
            .apply_batch(&[checkpoint_op(30)], None)
            .expect("ckpt");
        assert_eq!(
            index.seed_once(backend.as_ref()).unwrap(),
            SeedInstall::Installed { block: 30 }
        );
        assert_eq!(
            index
                .query(&request(&[], &[key(2)], 10, None))
                .unwrap()
                .accounts
                .len(),
            1
        );
    }

    /// A gap detected while ready starts a seeding buffer with the gap block's changes; that
    /// buffer obeys the cap like any other.
    #[test]
    fn prr044_gap_block_changes_obey_the_seeding_buffer_cap() {
        let backend = Arc::new(MemBackend::new());
        backend
            .apply_batch(&[checkpoint_op(5)], None)
            .expect("ckpt");
        let index = AccountQueryIndex::with_pending_cap(2);
        index.seed_once(backend.as_ref()).unwrap();
        let ops: Vec<StorageWriteOp> = (0..3)
            .map(|i| put_op(name_for(i), n("active"), &auth(1, &[(key(i), 1)], &[])))
            .collect();
        index.on_irreversible_write_set(&write_set(8, &ops));
        let stats = index.stats();
        assert!(!stats.ready);
        assert_eq!(stats.pending_changes, 0);
        assert_eq!(stats.pending_overflows, 1);
        // The dropped changes of #8 must come from the seed.
        commit_block(&backend, 7, Vec::new());
        assert_eq!(
            index.seed_once(backend.as_ref()).unwrap(),
            SeedInstall::WatermarkTooOld {
                watermark: 7,
                required: 8
            }
        );
    }

    /// A seed whose buffer exceeds the locked replay budget replays it in rounds and still
    /// matches the core scan.
    #[test]
    fn prr044_large_seeding_buffer_replays_in_rounds() {
        let backend = Arc::new(MemBackend::new());
        backend
            .apply_batch(&[checkpoint_op(10)], None)
            .expect("ckpt");
        let index = AccountQueryIndex::new();
        let per_block = 1_000u32;
        let blocks = 11..=16u32;
        let ops = |block: u32| -> Vec<StorageWriteOp> {
            (0..per_block)
                .map(|i| {
                    let id = block * per_block + i;
                    put_op(
                        name_for(id),
                        n("active"),
                        &auth(1, &[(key(id), 1)], &[(n("hub"), n("active"), 1)]),
                    )
                })
                .collect()
        };
        for block in blocks.clone() {
            index.on_irreversible_write_set(&write_set(block, &ops(block)));
        }
        let buffered = index.stats().pending_changes;
        assert!(
            buffered as usize > INSTALL_REPLAY_LOCKED_CHANGES,
            "{buffered}"
        );
        assert_eq!(
            index.seed_once(backend.as_ref()).unwrap(),
            SeedInstall::Installed { block: 16 }
        );
        for block in blocks {
            commit_block(&backend, block, ops(block));
        }
        let state = ChainState::with_backend(Arc::clone(&backend), ReversibleLimits::default());
        let total = assert_same_as_core(
            &state,
            &index,
            &request(&[(n("hub"), None)], &[], 1_000, None),
        );
        assert_eq!(total, 6 * per_block as usize);
    }

    struct RecordingHook(Arc<Mutex<Vec<u32>>>);

    impl StateCommitmentHook for RecordingHook {
        fn on_irreversible_write_set(
            &mut self,
            ws: &BlockWriteSet,
        ) -> Result<Option<Checksum256>, StateError> {
            self.0.lock().unwrap().push(ws.block_num);
            if ws.block_num == 3 {
                return Err(StateError::Backend("inner failed".into()));
            }
            Ok(Some(Checksum256::from_bytes([ws.block_num as u8; 32])))
        }
    }

    #[test]
    fn prr044_fanout_hook_keeps_inner_digest_and_skips_index_on_inner_failure() {
        assert!(FanoutCommitmentHook::new(None, None).is_none());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let index = Arc::new(AccountQueryIndex::new());
        let backend = MemBackend::new();
        backend.apply_batch(&[checkpoint_op(1)], None).unwrap();
        index.seed_once(&backend).unwrap();
        let mut hook = FanoutCommitmentHook::new(
            Some(Box::new(RecordingHook(Arc::clone(&seen)))),
            Some(Arc::clone(&index)),
        )
        .expect("hook");
        let ws = |b: u32| BlockWriteSet {
            block_num: b,
            block_id: Checksum256::from_bytes([b as u8; 32]),
            mutations: Vec::new(),
        };
        assert_eq!(
            hook.on_irreversible_write_set(&ws(2)).unwrap(),
            Some(Checksum256::from_bytes([2; 32]))
        );
        assert_eq!(index.stats().block, 2);
        assert!(hook.on_irreversible_write_set(&ws(3)).is_err());
        assert_eq!(index.stats().block, 2, "index must wait for the redelivery");

        let mut index_only = FanoutCommitmentHook::new(None, Some(Arc::clone(&index))).unwrap();
        assert_eq!(index_only.on_irreversible_write_set(&ws(3)).unwrap(), None);
        assert_eq!(index.stats().block, 3);
        assert_eq!(*seen.lock().unwrap(), vec![2, 3]);
    }
}

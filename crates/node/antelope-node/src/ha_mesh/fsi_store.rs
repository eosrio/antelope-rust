//! Synchronous quorum-ACK / async Savanna `safety.dat` (`SB-04`) replication wrapper for
//! `[ha_mesh]`.
//!
//! Plugs directly into [`crate::producer::FinalizerVoterPool`] as a [`SafetyStore`]:
//! - Before every BLS12-381 vote:
//!   1. Verifies [`HaSigningGate::is_signing_allowed_now()`] (fails closed if fenced/standby).
//!   2. Atomically `fsync`s the updated watermark to the local [`FileSafetyStore`].
//!   3. Exports CRC-32-verified `safety.dat` bytes and dispatches them over `[ha_mesh]`.
//!   4. In [`FsiSyncMode::Quorum`], blocks strictly until `quorum - 1` remote peers confirm
//!      durable `fsync` within `fsi_sync_timeout_ms` — if quorum ACK fails or times out,
//!      returns `Err(SafetyStoreError::Io(...))` so [`antelope_finality::SavannaFinalityEngine`]
//!      aborts strictly *before* signing or broadcasting the BLS vote!
//!   5. In [`FsiSyncMode::Async`], fires non-blocking replication and returns immediately.
//! - Inbound `safety.dat` bytes from an active leader (or witness on election) monotonically
//!   merge into the exact same [`FileSafetyStore`] via [`FileSafetyStore::merge_monotonic_from_bytes`].
//! - Every successful write refreshes an in-memory snapshot of the exported `safety.dat` bytes
//!   inside the same critical section, so the `[ha_mesh]` quorum loop reads the latest bytes
//!   ([`HaSafetyStore::snapshot_bytes`]) without ever waiting on the store lock that the
//!   local finalizer worker holds across its local `fsync` (PRR-067).
//! - While the local finalizer worker holds a [`HaSafetyStore::fast_forward_scope`] (standby /
//!   fenced FSI fast-forward from a verified strong QC, which never signs),
//!   `persist_before_vote` on that thread bypasses the gate and replication and monotonically
//!   merges the record instead (PRR-069).
//!
//! Zero `unsafe` code throughout.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

use antelope_crypto::BlsPublicKey;
use antelope_finality::{
    FileSafetyStore, FinalizerSafetyInfo, SafetyStore, SafetyStoreError, decode_safety_file_v2,
    encode_safety_file_v1,
};
use antelope_primitives::BlockSlot;

use super::{FsiSyncMode, HaChainTiming, HaSigningGate};

/// Vote refusal of a closed `[ha_mesh]` signing gate (fenced or standby).
pub(crate) const FSI_GATE_REFUSED_MSG: &str =
    "ha_mesh signing gate is fenced/standby; refusing finalizer vote";
/// Quorum replication refusal because the `[ha_mesh]` replication service has stopped.
pub(crate) const FSI_REPLICATION_STOPPED_MSG: &str =
    "ha_mesh FSI replication service stopped; refusing vote (SB-04 fail-closed)";
/// Prefix of every other quorum `safety.dat` replication failure (rejected, timed out,
/// disconnected).
pub(crate) const FSI_QUORUM_REPLICATION_PREFIX: &str = "ha_mesh quorum safety.dat";

/// Replication request sent synchronously from the consensus writer thread to [`super::HaMeshService`].
#[derive(Debug)]
pub struct FsiReplicateCommand {
    /// Active lease epoch under which this vote watermark was generated.
    pub epoch: u64,
    /// Full CRC-32-verified `safety.dat` binary payload.
    pub safety_bytes: Vec<u8>,
    /// Optional oneshot channel used in [`FsiSyncMode::Quorum`] to await quorum peer `fsync` ACKs.
    pub ack_tx: Option<std::sync::mpsc::SyncSender<Result<u64, String>>>,
}

/// Thread-safe handle allowing [`HaSafetyStore`] (on the synchronous consensus writer OS thread)
/// to push `safety.dat` updates into the async [`super::HaMeshService`].
#[derive(Clone)]
pub struct FsiReplicationDispatcher {
    tx: tokio::sync::mpsc::UnboundedSender<FsiReplicateCommand>,
    mode: FsiSyncMode,
    timeout: Duration,
}

impl std::fmt::Debug for FsiReplicationDispatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FsiReplicationDispatcher")
            .field("mode", &self.mode)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl FsiReplicationDispatcher {
    /// Constructs a dispatcher backed by `tx`.
    #[must_use]
    pub const fn new(
        tx: tokio::sync::mpsc::UnboundedSender<FsiReplicateCommand>,
        mode: FsiSyncMode,
        timeout: Duration,
    ) -> Self {
        Self { tx, mode, timeout }
    }

    /// Replicates `safety_bytes` for `epoch`, awaiting quorum ACKs when `mode == FsiSyncMode::Quorum`.
    pub fn replicate(&self, epoch: u64, safety_bytes: Vec<u8>) -> Result<(), SafetyStoreError> {
        match self.mode {
            FsiSyncMode::Async => {
                let _ = self.tx.send(FsiReplicateCommand {
                    epoch,
                    safety_bytes,
                    ack_tx: None,
                });
                Ok(())
            }
            FsiSyncMode::Quorum => {
                let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
                self.tx
                    .send(FsiReplicateCommand {
                        epoch,
                        safety_bytes,
                        ack_tx: Some(ack_tx),
                    })
                    .map_err(|_| SafetyStoreError::Io(FSI_REPLICATION_STOPPED_MSG.to_owned()))?;
                match ack_rx.recv_timeout(self.timeout) {
                    Ok(Ok(_seq)) => Ok(()),
                    Ok(Err(reason)) => Err(SafetyStoreError::Io(format!(
                        "{FSI_QUORUM_REPLICATION_PREFIX} replication failed: {reason}"
                    ))),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        Err(SafetyStoreError::Io(format!(
                            "{FSI_QUORUM_REPLICATION_PREFIX} replication timed out after {}ms; refusing vote (SB-04 fail-closed)",
                            self.timeout.as_millis()
                        )))
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        Err(SafetyStoreError::Io(format!(
                            "{FSI_QUORUM_REPLICATION_PREFIX} channel disconnected; refusing vote"
                        )))
                    }
                }
            }
        }
    }
}

/// Owner of an open [`HaSafetyStore::fast_forward_scope`]: the single thread holding it and
/// how many of its (nested) guards are alive.
#[derive(Debug, Clone, Copy)]
struct FastForwardScopeOwner {
    thread: ThreadId,
    depth: usize,
}

/// Shared state of [`HaSafetyStore::fast_forward_scope`]: the thread that currently owns the
/// ungated fast-forward scope (if any) and the number of records it merged.
#[derive(Debug, Default)]
struct FastForwardScopeState {
    owner: Mutex<Option<FastForwardScopeOwner>>,
    merges: AtomicU64,
}

/// RAII guard returned by [`HaSafetyStore::fast_forward_scope`]; closes the scope on drop.
///
/// The guard is `!Send`, so it is always dropped on the thread that opened it, and it only
/// releases the scope if that thread still owns it. A refused guard (another thread owned the
/// scope) grants and releases nothing.
#[must_use = "the ungated fast-forward scope closes as soon as the guard is dropped"]
#[derive(Debug)]
pub struct FastForwardGuard {
    state: Arc<FastForwardScopeState>,
    granted: bool,
    _not_send: std::marker::PhantomData<*const ()>,
}

impl FastForwardGuard {
    /// Whether this guard holds the ungated scope (`false` if another thread owned it).
    #[must_use]
    pub const fn is_granted(&self) -> bool {
        self.granted
    }
}

impl Drop for FastForwardGuard {
    fn drop(&mut self) {
        if !self.granted {
            return;
        }
        let mut owner = self
            .state
            .owner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let me = std::thread::current().id();
        if let Some(current) = owner.as_mut()
            && current.thread == me
        {
            current.depth = current.depth.saturating_sub(1);
            if current.depth == 0 {
                *owner = None;
            }
        }
    }
}

/// Exported bytes of a store (empty while it holds no record).
fn export_or_empty(store: &FileSafetyStore) -> Result<Vec<u8>, SafetyStoreError> {
    if store.records().is_empty() && store.pq_records().is_empty() {
        return Ok(Vec::new());
    }
    store.export_bytes()
}

/// Lock-free-for-readers cache of the latest exported `safety.dat` bytes plus the duration of
/// the last locked write.
#[derive(Debug, Default)]
struct SnapshotCache {
    bytes: Mutex<Arc<Vec<u8>>>,
    last_write_latency_us: AtomicU64,
}

impl SnapshotCache {
    fn new(store: &FileSafetyStore) -> Self {
        Self {
            bytes: Mutex::new(Arc::new(export_or_empty(store).unwrap_or_default())),
            last_write_latency_us: AtomicU64::new(0),
        }
    }

    fn set(&self, bytes: Vec<u8>) {
        *self
            .bytes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(bytes);
    }

    /// Refreshes the cache from `store` (call while holding the store lock).
    fn refresh_from(&self, store: &FileSafetyStore) {
        match export_or_empty(store) {
            Ok(bytes) => self.set(bytes),
            Err(err) => tracing::warn!(
                target: "ha_mesh",
                error = %err,
                "failed refreshing the cached safety.dat snapshot; keeping the previous one"
            ),
        }
    }

    fn record_latency(&self, started: Instant) {
        let us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.last_write_latency_us.store(us, Ordering::Relaxed);
    }
}

/// Replicated, lease-fenced [`SafetyStore`] wrapping [`FileSafetyStore`].
#[derive(Clone)]
pub struct HaSafetyStore {
    inner: Arc<Mutex<FileSafetyStore>>,
    gate: HaSigningGate,
    dispatcher: Option<FsiReplicationDispatcher>,
    fast_forward: Arc<FastForwardScopeState>,
    snapshot: Arc<SnapshotCache>,
}

impl std::fmt::Debug for HaSafetyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HaSafetyStore")
            .field("managed", &self.gate.is_managed())
            .field("has_dispatcher", &self.dispatcher.is_some())
            .finish()
    }
}

impl HaSafetyStore {
    /// Wraps a local [`FileSafetyStore`] in standalone pass-through mode (zero HA overhead).
    #[must_use]
    pub fn standalone(store: FileSafetyStore) -> Self {
        Self::build(store, HaSigningGate::standalone_always_open(), None)
    }

    fn build(
        store: FileSafetyStore,
        gate: HaSigningGate,
        dispatcher: Option<FsiReplicationDispatcher>,
    ) -> Self {
        let snapshot = Arc::new(SnapshotCache::new(&store));
        Self {
            inner: Arc::new(Mutex::new(store)),
            gate,
            dispatcher,
            fast_forward: Arc::default(),
            snapshot,
        }
    }

    fn lock_inner(&self) -> Result<MutexGuard<'_, FileSafetyStore>, SafetyStoreError> {
        self.inner
            .lock()
            .map_err(|_| SafetyStoreError::Io("HaSafetyStore lock poisoned".to_owned()))
    }

    /// Wraps a local [`FileSafetyStore`] with `[ha_mesh]` lease fencing and live FSI replication.
    #[must_use]
    pub fn managed(
        store: FileSafetyStore,
        gate: HaSigningGate,
        dispatcher: FsiReplicationDispatcher,
    ) -> Self {
        Self::build(store, gate, Some(dispatcher))
    }

    /// Wraps a local [`FileSafetyStore`] with `[ha_mesh]` lease fencing, skipping Phase 1
    /// `FsiReplicate` broadcasts because Phase 2 Threshold BLS12-381 cosigning atomically persists
    /// `proposed_fsi` on every remote cosigner's independent `safety.dat` during the 1-RTT sign RPC.
    #[must_use]
    pub fn managed_threshold(store: FileSafetyStore, gate: HaSigningGate) -> Self {
        Self::build(store, gate, None)
    }

    /// Strict independent `SB-04` persistence used by a remote Threshold BLS12-381 cosigner
    /// (Standby producer or Witness) BEFORE computing its partial signature share.
    ///
    /// Enforces `FileSafetyStore::persist_before_vote` (strict slot monotonicity + lock safety +
    /// atomic `fsync`) independently of the local `HaSigningGate` (since cosigners are not Active).
    pub fn persist_cosigner_vote_strict(
        &self,
        group_public_key: &BlsPublicKey,
        proposed_fsi: &FinalizerSafetyInfo,
    ) -> Result<(), SafetyStoreError> {
        let mut guard = self.lock_inner()?;
        let started = Instant::now();
        guard.persist_before_vote(group_public_key, proposed_fsi)?;
        self.snapshot.refresh_from(&guard);
        self.snapshot.record_latency(started);
        Ok(())
    }

    /// Validating-cosigner persist (PRR-068 Stage B): under the store lock, loads this node's
    /// own record for `group_public_key`, lets `derive` compute the next record from it (Spring
    /// `finalizer::decide_vote` on the cosigner's own state), then persists that record with the
    /// same strict `SB-04` checks as [`Self::persist_cosigner_vote_strict`]. Holding the lock
    /// across load and persist keeps a concurrent merge or fast-forward from interleaving.
    pub fn persist_cosigner_vote_derived<E>(
        &self,
        group_public_key: &BlsPublicKey,
        derive: impl FnOnce(Option<FinalizerSafetyInfo>) -> Result<FinalizerSafetyInfo, E>,
        store_err: impl FnOnce(SafetyStoreError) -> E,
    ) -> Result<FinalizerSafetyInfo, E> {
        let mut guard = match self.lock_inner() {
            Ok(guard) => guard,
            Err(err) => return Err(store_err(err)),
        };
        let started = Instant::now();
        let current = match guard.load(group_public_key) {
            Ok(current) => current,
            Err(err) => return Err(store_err(err)),
        };
        let next = derive(current)?;
        if let Err(err) = guard.persist_before_vote(group_public_key, &next) {
            return Err(store_err(err));
        }
        self.snapshot.refresh_from(&guard);
        self.snapshot.record_latency(started);
        Ok(next)
    }

    /// Exports current persisted `safety.dat` bytes (empty if no record has been persisted yet).
    ///
    /// Takes the store lock (and so waits behind an in-flight `fsync`); the `[ha_mesh]` quorum
    /// loop uses [`Self::snapshot_bytes`] instead.
    pub fn export_snapshot_bytes(&self) -> Result<Vec<u8>, SafetyStoreError> {
        let guard = self.lock_inner()?;
        export_or_empty(&guard)
    }

    /// Latest exported `safety.dat` bytes as of the last completed write (empty if none).
    ///
    /// Never waits on the store lock: the cache is refreshed inside every write's critical
    /// section, so a reader sees either the previous or the new complete snapshot.
    #[must_use]
    pub fn snapshot_bytes(&self) -> Arc<Vec<u8>> {
        Arc::clone(
            &self
                .snapshot
                .bytes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Duration in milliseconds of the last locked persist or merge.
    #[must_use]
    pub fn last_persist_latency_ms(&self) -> u64 {
        self.snapshot.last_write_latency_us.load(Ordering::Relaxed) / 1_000
    }

    /// Monotonically merges inbound CRC-32-verified `safety.dat` bytes received from a peer or
    /// witness and atomically `fsync`s to disk iff any watermark advanced.
    pub fn merge_inbound_bytes(&self, bytes: &[u8]) -> Result<bool, SafetyStoreError> {
        if bytes.is_empty() {
            return Ok(false);
        }
        let mut guard = self.lock_inner()?;
        let started = Instant::now();
        let advanced = guard.merge_monotonic_from_bytes(bytes)?;
        if advanced {
            self.snapshot.refresh_from(&guard);
        }
        self.snapshot.record_latency(started);
        Ok(advanced)
    }

    /// Holds the store lock until the returned guard drops (simulates a slow local `fsync`).
    #[cfg(test)]
    pub(crate) fn hold_lock_for_test(&self) -> MutexGuard<'_, FileSafetyStore> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Returns whether this store is backed by an active `[ha_mesh]` signing gate.
    #[must_use]
    pub const fn gate(&self) -> &HaSigningGate {
        &self.gate
    }

    /// Opens the ungated fast-forward scope for the calling thread (PRR-069).
    ///
    /// While the returned guard lives, [`SafetyStore::persist_before_vote`] called **on this
    /// thread** skips the signing gate and `[ha_mesh]` replication and monotonically merges the
    /// record into `safety.dat` instead of the strict persist. The local finalizer worker thread
    /// (the only caller of `persist_before_vote` for local keys) holds it only around a
    /// standby / fenced FSI fast-forward from a verified strong QC
    /// (`FinalizerVoterPool::maybe_update_fsi_from_block_qc`), which never signs a vote, so:
    /// - the merge never regresses the on-disk record (an already newer disk returns `Ok`);
    /// - an in-memory FSI left behind the disk is corrected by the reload on promotion, and any
    ///   later strict persist rejects a vote that would regress against the disk.
    ///
    /// Other threads (and the cosigner path, `persist_cosigner_vote_strict`) stay strictly gated.
    /// Only one thread can own the scope at a time (nested guards on that thread are counted):
    /// while it is owned, a request from any other thread is refused (logged, and the returned
    /// guard is not [granted](FastForwardGuard::is_granted)), so that thread keeps the strict,
    /// gated persist.
    pub fn fast_forward_scope(&self) -> FastForwardGuard {
        let mut owner = self
            .fast_forward
            .owner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let me = std::thread::current().id();
        let granted = match owner.as_mut() {
            None => {
                *owner = Some(FastForwardScopeOwner {
                    thread: me,
                    depth: 1,
                });
                true
            }
            Some(current) if current.thread == me => {
                current.depth = current.depth.saturating_add(1);
                true
            }
            Some(_) => {
                tracing::warn!(
                    target: "ha_mesh",
                    "refused an ungated finalizer safety fast-forward scope: another thread owns it"
                );
                false
            }
        };
        drop(owner);
        FastForwardGuard {
            state: Arc::clone(&self.fast_forward),
            granted,
            _not_send: std::marker::PhantomData,
        }
    }

    /// Number of finalizer safety records merged through the ungated fast-forward scope.
    #[must_use]
    pub fn ungated_fast_forward_merges(&self) -> u64 {
        self.fast_forward.merges.load(Ordering::Relaxed)
    }

    fn in_fast_forward_scope(&self) -> bool {
        let owner = self
            .fast_forward
            .owner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        owner.is_some_and(|o| o.thread == std::thread::current().id())
    }

    /// Ungated, unreplicated monotonic merge of one record (see [`Self::fast_forward_scope`]).
    fn merge_fast_forward_record(
        &self,
        public_key: &BlsPublicKey,
        info: &FinalizerSafetyInfo,
    ) -> Result<(), SafetyStoreError> {
        let bytes = encode_safety_file_v1(&BTreeMap::from([(*public_key, info.clone())]))?;
        let mut guard = self.lock_inner()?;
        let started = Instant::now();
        if guard.merge_monotonic_from_bytes(&bytes)? {
            self.snapshot.refresh_from(&guard);
        }
        self.snapshot.record_latency(started);
        self.fast_forward.merges.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

impl SafetyStore for HaSafetyStore {
    fn load(
        &self,
        public_key: &BlsPublicKey,
    ) -> Result<Option<FinalizerSafetyInfo>, SafetyStoreError> {
        let guard = self.lock_inner()?;
        guard.load(public_key)
    }

    fn persist_before_vote(
        &mut self,
        public_key: &BlsPublicKey,
        info: &FinalizerSafetyInfo,
    ) -> Result<(), SafetyStoreError> {
        // 0. Standby / fenced FSI fast-forward (never followed by a signature): monotonic merge
        //    only, no gate and no replication (PRR-069).
        if self.in_fast_forward_scope() {
            return self.merge_fast_forward_record(public_key, info);
        }

        // 1. Fail-closed lease gate BEFORE mutating disk or signing a BLS vote.
        if !self.gate.is_signing_allowed_now() {
            return Err(SafetyStoreError::Io(FSI_GATE_REFUSED_MSG.to_owned()));
        }

        // 2. Durable local atomic-fsync first (SB-04 local barrier).
        let (encoded, epoch) = {
            let mut guard = self.lock_inner()?;
            let started = Instant::now();
            guard.persist_before_vote(public_key, info)?;
            let bytes = guard.export_bytes()?;
            self.snapshot.set(bytes.clone());
            self.snapshot.record_latency(started);
            (bytes, self.gate.current_epoch())
        };

        // 3. Replicate across [ha_mesh] (blocking for quorum ACKs in `FsiSyncMode::Quorum`).
        if let Some(dispatcher) = &self.dispatcher {
            dispatcher.replicate(epoch, encoded)?;
        }

        Ok(())
    }
}

/// Wall-clock bounds applied to every proposed or replicated finalizer safety record before it
/// is persisted or merged (PRR-068).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsiWallBounds {
    /// Chain timing mapping slots to Unix milliseconds. Without it only the ordering checks run.
    pub timing: Option<HaChainTiming>,
    /// Local wall-clock time (Unix milliseconds).
    pub wall_now_ms: u64,
    /// Largest accepted distance of a slot start ahead of `wall_now_ms`.
    pub max_future_ms: u64,
}

/// Why a safety record failed [`check_fsi_bounds`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsiBoundsViolation {
    /// A record timestamp starts more than `max_future_ms` after the local wall clock.
    FutureSlot {
        /// Field holding the timestamp (`last_vote`, `lock`, `other_branch_latest_time`).
        field: &'static str,
        /// Offending slot.
        slot: u32,
        /// Unix milliseconds at which that slot starts.
        slot_unix_ms: u64,
        /// Local wall-clock time.
        wall_now_ms: u64,
        /// Configured bound.
        max_future_ms: u64,
    },
    /// The lock or other-branch time is newer than the record's last vote, which no honest
    /// Savanna vote decision produces.
    LockOrder {
        /// Field that is newer than `last_vote` (`lock` or `other_branch_latest_time`).
        field: &'static str,
        /// Its slot.
        slot: u32,
        /// Slot of `last_vote`.
        last_vote_slot: u32,
    },
    /// The bytes do not decode as a `safety.dat` file.
    Malformed(String),
}

impl FsiBoundsViolation {
    /// How far (ms) the offending slot lies ahead of the local wall clock, for diagnostics.
    #[must_use]
    pub const fn skew_ahead_ms(&self) -> Option<u64> {
        match self {
            Self::FutureSlot {
                slot_unix_ms,
                wall_now_ms,
                ..
            } => Some(slot_unix_ms.saturating_sub(*wall_now_ms)),
            _ => None,
        }
    }

    /// Stable reason label of a replicated-FSI merge refusal.
    #[must_use]
    pub const fn merge_reason(&self) -> super::FsiMergeRejectReason {
        match self {
            Self::FutureSlot { .. } => super::FsiMergeRejectReason::FutureSlot,
            Self::LockOrder { .. } => super::FsiMergeRejectReason::LockOrder,
            Self::Malformed(_) => super::FsiMergeRejectReason::Malformed,
        }
    }

    /// Stable reason label of a cosign refusal.
    #[must_use]
    pub const fn cosign_reason(&self) -> super::CosignRejectReason {
        match self {
            Self::FutureSlot { .. } => super::CosignRejectReason::FutureSlot,
            Self::LockOrder { .. } => super::CosignRejectReason::LockOrder,
            Self::Malformed(_) => super::CosignRejectReason::Binding,
        }
    }
}

impl std::fmt::Display for FsiBoundsViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FutureSlot {
                field,
                slot,
                slot_unix_ms,
                wall_now_ms,
                max_future_ms,
            } => write!(
                f,
                "{field} slot {slot} starts at {slot_unix_ms} ms, {} ms ahead of local wall clock {wall_now_ms} ms (max_future_vote_ms {max_future_ms})",
                slot_unix_ms.saturating_sub(*wall_now_ms)
            ),
            Self::LockOrder {
                field,
                slot,
                last_vote_slot,
            } => write!(
                f,
                "{field} slot {slot} is newer than last_vote slot {last_vote_slot}"
            ),
            Self::Malformed(err) => write!(f, "malformed safety.dat bytes: {err}"),
        }
    }
}

/// Checks one finalizer safety record against the wall clock and the ordering every honest
/// Savanna vote decision keeps (`lock` and `other_branch_latest_time` never newer than
/// `last_vote`).
///
/// A record far in the future would permanently block the key from voting (one record at slot
/// `u32::MAX - 1` bricks `safety.dat`), and a future slot lets a leader obtain a second vote for
/// a conflicting block at a real slot.
pub fn check_fsi_bounds(
    fsi: &FinalizerSafetyInfo,
    bounds: &FsiWallBounds,
) -> Result<(), FsiBoundsViolation> {
    let mut stamps: Vec<(&'static str, BlockSlot)> = Vec::with_capacity(3);
    if let Some(last_vote) = &fsi.last_vote {
        stamps.push(("last_vote", last_vote.timestamp));
    }
    if let Some(lock) = &fsi.lock {
        stamps.push(("lock", lock.timestamp));
    }
    if fsi.other_branch_latest_time != BlockSlot::ZERO {
        stamps.push(("other_branch_latest_time", fsi.other_branch_latest_time));
    }
    if let Some(timing) = &bounds.timing {
        let limit = bounds.wall_now_ms.saturating_add(bounds.max_future_ms);
        for (field, slot) in &stamps {
            let slot_unix_ms = timing.slot_unix_ms(*slot);
            if slot_unix_ms > limit {
                return Err(FsiBoundsViolation::FutureSlot {
                    field,
                    slot: slot.as_u32(),
                    slot_unix_ms,
                    wall_now_ms: bounds.wall_now_ms,
                    max_future_ms: bounds.max_future_ms,
                });
            }
        }
    }
    if let Some(last_vote) = &fsi.last_vote {
        for (field, slot) in stamps.iter().skip(1) {
            if *slot > last_vote.timestamp {
                return Err(FsiBoundsViolation::LockOrder {
                    field,
                    slot: slot.as_u32(),
                    last_vote_slot: last_vote.timestamp.as_u32(),
                });
            }
        }
    }
    Ok(())
}

/// Decodes replicated `safety.dat` bytes and checks every BLS and PQ record with
/// [`check_fsi_bounds`]. One bad record rejects the whole frame. Empty bytes are accepted.
pub fn validate_inbound_safety_bytes(
    bytes: &[u8],
    bounds: &FsiWallBounds,
) -> Result<(), FsiBoundsViolation> {
    if bytes.is_empty() {
        return Ok(());
    }
    let decoded =
        decode_safety_file_v2(bytes).map_err(|e| FsiBoundsViolation::Malformed(e.to_string()))?;
    for fsi in decoded.bls_records.values() {
        check_fsi_bounds(fsi, bounds)?;
    }
    for rec in decoded.pq_records.values() {
        check_fsi_bounds(&rec.safety, bounds)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_crypto::bls_public_key_from_secret;
    use antelope_finality::BlockRef;
    use antelope_primitives::{BlockSlot, Checksum256};

    fn sample_pk() -> BlsPublicKey {
        let mut sk = [0u8; 32];
        sk[0] = 7;
        bls_public_key_from_secret(&sk).unwrap()
    }

    fn sample_fsi(slot: u32) -> FinalizerSafetyInfo {
        let mut id = [0u8; 32];
        id[0..4].copy_from_slice(&slot.to_be_bytes());
        let br = BlockRef::new(
            Checksum256::from_bytes(id),
            BlockSlot::new(slot),
            Checksum256::ZERO,
            1,
            0,
        );
        FinalizerSafetyInfo {
            last_vote: Some(br.clone()),
            lock: Some(br),
            other_branch_latest_time: BlockSlot::ZERO,
        }
    }

    #[test]
    fn inbound_safety_bytes_bounds_cover_bls_and_pq_records() {
        use antelope_finality::{
            PqFinalizerKeyId, PqLeafState, PqSafetyRecord, encode_safety_file_v2,
        };
        let timing = HaChainTiming {
            block_timestamp_epoch_ms: 946_684_800_000,
            block_interval_ms: 500,
        };
        let now_slot = 1_000_000;
        let bounds = FsiWallBounds {
            timing: Some(timing),
            wall_now_ms: timing.slot_unix_ms(BlockSlot::new(now_slot)),
            max_future_ms: 5_000,
        };
        let bls = |slot| BTreeMap::from([(sample_pk(), sample_fsi(slot))]);
        let pq = |slot| {
            BTreeMap::from([(
                PqFinalizerKeyId::from_bytes([3u8; 32]),
                PqSafetyRecord {
                    safety: sample_fsi(slot),
                    leaf_state: PqLeafState::default(),
                },
            )])
        };

        assert_eq!(validate_inbound_safety_bytes(&[], &bounds), Ok(()));
        let ok = encode_safety_file_v2(&bls(now_slot), &pq(now_slot + 10)).unwrap();
        assert_eq!(validate_inbound_safety_bytes(&ok, &bounds), Ok(()));

        // 10 slots (5 s) ahead is the edge; 11 slots is beyond it.
        let edge = encode_safety_file_v1(&bls(now_slot + 10)).unwrap();
        assert_eq!(validate_inbound_safety_bytes(&edge, &bounds), Ok(()));
        let ahead = encode_safety_file_v1(&bls(now_slot + 11)).unwrap();
        let err = validate_inbound_safety_bytes(&ahead, &bounds).unwrap_err();
        assert_eq!(err.skew_ahead_ms(), Some(5_500));
        assert_eq!(
            err.merge_reason(),
            super::super::FsiMergeRejectReason::FutureSlot
        );

        // One bad PQ record rejects the whole frame.
        let bad_pq = encode_safety_file_v2(&bls(now_slot), &pq(u32::MAX - 1)).unwrap();
        assert!(matches!(
            validate_inbound_safety_bytes(&bad_pq, &bounds),
            Err(FsiBoundsViolation::FutureSlot { .. })
        ));

        // Ordering is checked even without chain timing.
        let mut disordered = sample_fsi(now_slot);
        disordered.other_branch_latest_time = BlockSlot::new(now_slot + 1);
        let bytes = encode_safety_file_v1(&BTreeMap::from([(sample_pk(), disordered)])).unwrap();
        let untimed = FsiWallBounds {
            timing: None,
            ..bounds
        };
        assert!(matches!(
            validate_inbound_safety_bytes(&bytes, &untimed),
            Err(FsiBoundsViolation::LockOrder {
                field: "other_branch_latest_time",
                ..
            })
        ));
        // Without timing a far-future but ordered record passes (witness without timing).
        assert_eq!(validate_inbound_safety_bytes(&ahead, &untimed), Ok(()));

        let mut corrupt = ok;
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xFF;
        assert_eq!(
            validate_inbound_safety_bytes(&corrupt, &bounds)
                .unwrap_err()
                .merge_reason(),
            super::super::FsiMergeRejectReason::Malformed
        );
    }

    #[test]
    fn ha_safety_store_blocks_vote_when_fenced_or_quorum_times_out_and_merges_monotonically() {
        let tmp = tempfile::tempdir().unwrap();
        let file =
            FileSafetyStore::open_without_dir_sync_for_dev(tmp.path().join("safety.dat")).unwrap();
        // Lease time is on a manual clock so host load cannot expire the lease mid-test.
        let clock = super::super::ManualClock::new(1_000_000);
        let gate = HaSigningGate::new_managed_standby_with_clock(Arc::new(clock.clone()));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let disp =
            FsiReplicationDispatcher::new(tx, FsiSyncMode::Quorum, Duration::from_millis(40));
        let mut store = HaSafetyStore::managed(file, gate.clone(), disp);
        let pk = sample_pk();

        // 1. Standby / fenced gate MUST reject persist_before_vote.
        assert!(store.persist_before_vote(&pk, &sample_fsi(10)).is_err());

        // 2. Active gate without quorum ACK MUST time out fail-closed.
        gate.grant_lease(1, clock.now() + 5_000);
        assert!(store.persist_before_vote(&pk, &sample_fsi(10)).is_err());
        let cmd = rx.try_recv().expect("replication command queued");
        assert_eq!(cmd.epoch, 1);
        assert!(!cmd.safety_bytes.is_empty());

        // 3. Active gate WITH quorum ACK succeeds cleanly! A second dispatcher over the same
        //    channel waits long enough that a loaded host cannot turn the ACK into a timeout.
        let (tx_ok, mut rx_ok) = tokio::sync::mpsc::unbounded_channel();
        let disp_ok =
            FsiReplicationDispatcher::new(tx_ok, FsiSyncMode::Quorum, Duration::from_secs(60));
        let mut store = HaSafetyStore {
            dispatcher: Some(disp_ok),
            ..store
        };
        let handle = std::thread::spawn(move || {
            let c = rx_ok.blocking_recv().expect("cmd");
            c.ack_tx.unwrap().send(Ok(1)).unwrap();
        });
        store.persist_before_vote(&pk, &sample_fsi(20)).unwrap();
        handle.join().unwrap();
        drop(rx);

        // 4. Monotonic inbound merge advances forward to slot 30 and ignores stale slot 15!
        let file_peer =
            FileSafetyStore::open_without_dir_sync_for_dev(tmp.path().join("peer.dat")).unwrap();
        let mut peer_store = HaSafetyStore::standalone(file_peer);
        peer_store
            .persist_before_vote(&pk, &sample_fsi(30))
            .unwrap();
        let bytes_30 = peer_store.export_snapshot_bytes().unwrap();
        assert!(store.merge_inbound_bytes(&bytes_30).unwrap());
        assert_eq!(
            store
                .load(&pk)
                .unwrap()
                .unwrap()
                .last_vote
                .unwrap()
                .timestamp,
            BlockSlot::new(30)
        );
        // Stale bytes from earlier slot 10 must NOT regress slot 30!
        assert!(!store.merge_inbound_bytes(&cmd.safety_bytes).unwrap());
        assert_eq!(
            store
                .load(&pk)
                .unwrap()
                .unwrap()
                .last_vote
                .unwrap()
                .timestamp,
            BlockSlot::new(30)
        );
    }
    fn persisted_slots(store: &HaSafetyStore, pk: &BlsPublicKey) -> (u32, u32) {
        let info = store.load(pk).unwrap().expect("record persisted");
        (
            info.last_vote.unwrap().timestamp.as_u32(),
            info.lock.unwrap().timestamp.as_u32(),
        )
    }

    #[test]
    fn standby_fast_forward_scope_merges_monotonically_without_vote() {
        let tmp = tempfile::tempdir().unwrap();
        let file =
            FileSafetyStore::open_without_dir_sync_for_dev(tmp.path().join("safety.dat")).unwrap();
        let clock = super::super::ManualClock::new(1_000_000);
        let gate = HaSigningGate::new_managed_standby_with_clock(Arc::new(clock.clone()));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let disp =
            FsiReplicationDispatcher::new(tx, FsiSyncMode::Quorum, Duration::from_millis(20));
        let mut store = HaSafetyStore::managed(file, gate, disp);
        let pk = sample_pk();

        // Without the scope a standby refuses the fast-forward persist (the PRR-069 trigger),
        // with the exact message the vote-failure metric classifies as `gate`.
        match store.persist_before_vote(&pk, &sample_fsi(10)) {
            Err(SafetyStoreError::Io(msg)) => assert_eq!(msg, FSI_GATE_REFUSED_MSG),
            other => panic!("expected the gate refusal, got {other:?}"),
        }
        assert!(store.load(&pk).unwrap().is_none());

        {
            let _scope = store.fast_forward_scope();
            // 1. Closed gate: the record still advances on disk, nothing is replicated.
            store.persist_before_vote(&pk, &sample_fsi(10)).unwrap();
            assert_eq!(persisted_slots(&store, &pk), (10, 10));
            store.persist_before_vote(&pk, &sample_fsi(20)).unwrap();
            assert_eq!(persisted_slots(&store, &pk), (20, 20));
            // 2. A stale fast-forward against a newer disk is Ok and never regresses it.
            store.persist_before_vote(&pk, &sample_fsi(15)).unwrap();
            assert_eq!(persisted_slots(&store, &pk), (20, 20));
            // 3. The scope belongs to this thread only: another thread stays strictly gated.
            let mut other = store.clone();
            let other_res = std::thread::spawn(move || {
                other.persist_before_vote(&sample_pk(), &sample_fsi(30))
            })
            .join()
            .unwrap();
            assert!(other_res.is_err(), "scope must not leak to other threads");
            assert_eq!(persisted_slots(&store, &pk), (20, 20));
        }
        assert!(rx.try_recv().is_err(), "fast-forward must never replicate");
        assert_eq!(store.ungated_fast_forward_merges(), 3);

        // 4. Dropping the guard restores the fail-closed gate.
        assert!(store.persist_before_vote(&pk, &sample_fsi(40)).is_err());
        assert_eq!(persisted_slots(&store, &pk), (20, 20));
    }

    /// The scope has one owning thread: a second thread is refused while it is held, and
    /// out-of-order drops (A opens, B is refused, A drops, B drops) never leave a stale owner.
    #[test]
    fn fast_forward_scope_has_a_single_owner_thread_and_never_leaks() {
        use std::sync::mpsc;

        let tmp = tempfile::tempdir().unwrap();
        let file =
            FileSafetyStore::open_without_dir_sync_for_dev(tmp.path().join("safety.dat")).unwrap();
        let clock = super::super::ManualClock::new(1_000_000);
        let gate = HaSigningGate::new_managed_standby_with_clock(Arc::new(clock.clone()));
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let disp =
            FsiReplicationDispatcher::new(tx, FsiSyncMode::Quorum, Duration::from_millis(20));
        let store = HaSafetyStore::managed(file, gate, disp);

        // Nested guards on one thread are counted; the scope closes with the outermost one.
        {
            let outer = store.fast_forward_scope();
            let inner = store.fast_forward_scope();
            assert!(outer.is_granted() && inner.is_granted());
            drop(inner);
            assert!(store.in_fast_forward_scope());
        }
        assert!(!store.in_fast_forward_scope());

        // Thread A opens the scope, thread B is refused; A drops first, then B.
        let owner_is_none = |store: &HaSafetyStore| {
            store
                .fast_forward
                .owner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_none()
        };
        let (a_opened_tx, a_opened_rx) = mpsc::channel();
        let (a_drop_tx, a_drop_rx) = mpsc::channel::<()>();
        let (a_dropped_tx, a_dropped_rx) = mpsc::channel::<()>();
        let a_store = store.clone();
        let a = std::thread::spawn(move || {
            let guard = a_store.fast_forward_scope();
            a_opened_tx.send(guard.is_granted()).unwrap();
            a_drop_rx.recv().unwrap();
            drop(guard);
            a_dropped_tx.send(()).unwrap();
        });
        assert!(a_opened_rx.recv().unwrap(), "first opener owns the scope");

        let (b_opened_tx, b_opened_rx) = mpsc::channel();
        let (b_drop_tx, b_drop_rx) = mpsc::channel::<()>();
        let b_store = store.clone();
        let b = std::thread::spawn(move || {
            let guard = b_store.fast_forward_scope();
            b_opened_tx
                .send((guard.is_granted(), b_store.in_fast_forward_scope()))
                .unwrap();
            b_drop_rx.recv().unwrap();
            drop(guard);
        });
        let (b_granted, b_in_scope) = b_opened_rx.recv().unwrap();
        assert!(!b_granted, "a second thread must be refused");
        assert!(!b_in_scope, "a refused thread stays strictly gated");

        a_drop_tx.send(()).unwrap();
        a_dropped_rx.recv().unwrap();
        a.join().unwrap();
        assert!(owner_is_none(&store), "A's drop closes the scope");
        b_drop_tx.send(()).unwrap();
        b.join().unwrap();
        // Before the fix B's drop restored A as the owner forever.
        assert!(
            owner_is_none(&store),
            "B's drop must not resurrect A's ownership"
        );

        // The main thread can open (and close) the scope again.
        let again = store.fast_forward_scope();
        assert!(again.is_granted());
        drop(again);
        assert!(!store.in_fast_forward_scope());
    }
}

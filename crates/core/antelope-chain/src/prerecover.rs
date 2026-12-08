//! Off-thread parallel transaction ECDSA signature pre-recovery & fail-closed binding hints.
//!
//! Moves classical transaction signature recovery (`K1`, `R1`, `WebAuthn`, `EM`, `ED`) and
//! `PackedTransaction` unpacking/decompression off the single-threaded [`crate::SavannaChainController`]
//! execution lane onto a bounded `std::thread` worker pool ([`PreRecoveryPool`]) — matching
//! Spring's off-thread `transaction_metadata::recover_keys` architecture while obeying
//! `docs/ARCHITECTURE-RULES.md` §2 (zero `unsafe`, zero nested Rayon pools inside Wasmtime).
//!
//! ## Cryptographic Binding & Fail-Closed Security Model
//!
//! Both [`PreRecoveredTx`] and [`PreRecoveredBlock`] keep ALL fields strictly private and
//! deliberately omit `Serialize`, `Deserialize`, and `Default`, making them opaque and unforgeable
//! outside `antelope-chain`. Every [`PreRecoveredTx`] can ONLY be constructed via
//! [`PreRecoveredTx::recover`] (running exact `unpack_transaction` + `unpack_context_free_data` +
//! `recover_transaction_keys_for_spec` with `CanonicalCheckMode::EnforceCanonical` and
//! `allow_duplicate_keys = false`) and cryptographically binds:
//! - `chain_id: Checksum256`,
//! - `allow_em_ed_keys: bool` and the exact `ChainSpec.extensions.key_types` bitmask, and
//! - `packed_trx_sha256: Checksum256` (exact SHA-256 of canonical `fc::raw`-encoded
//!   `PackedTransaction` bytes covering `signatures`, `compression`, `packed_context_free_data`,
//!   and `packed_trx`).
//!
//! Inside [`crate::SavannaChainController`], a pre-recovered hint is accepted **only** when ALL
//! bound parameters match **100% identically**; on **any** mismatch, tampering, missing slot, or
//! non-recoverable post-quantum signature (`MLDSA`/`LMS`), execution falls back **fail-closed** to
//! synchronous unpacking and `resolve_transaction_keys_for_spec`.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};

use antelope_primitives::{
    ChainSpec, Checksum256, CodecError, FcDecode, FcSha256Writer, MAX_NUM_ARRAY_ELEMENTS,
    PackedTransaction, SignedBlock, Transaction, TransactionReceipt, TransactionReceiptTrx,
    WirePublicKey,
};

use crate::authority::recover_transaction_keys_for_spec;
use crate::controller::ChainError;
use crate::trx::compute_block_action_mroot;

/// Default maximum worker threads for [`PreRecoveryPool::with_default_workers`].
pub const DEFAULT_MAX_PRE_RECOVERY_WORKERS: usize = 8;

/// Hard upper bound on OS worker threads spawned by a single [`PreRecoveryPool`].
pub const MAX_PRE_RECOVERY_WORKERS: usize = 64;

const KEY_TYPE_K1: u8 = 1 << 0;
const KEY_TYPE_R1: u8 = 1 << 1;
const KEY_TYPE_WA: u8 = 1 << 2;
const KEY_TYPE_EM: u8 = 1 << 3;
const KEY_TYPE_ED: u8 = 1 << 4;
const KEY_TYPE_MLDSA: u8 = 1 << 5;
const KEY_TYPE_LMS: u8 = 1 << 6;

/// Captures the exact set of transaction signature key types permitted by `spec`.
#[inline]
pub(crate) fn spec_key_types_mask(spec: &ChainSpec) -> u8 {
    let mut mask = 0u8;
    if spec.supports_key_type("K1") {
        mask |= KEY_TYPE_K1;
    }
    if spec.supports_key_type("R1") {
        mask |= KEY_TYPE_R1;
    }
    if spec.supports_key_type("WA") {
        mask |= KEY_TYPE_WA;
    }
    if spec.supports_key_type("EM") {
        mask |= KEY_TYPE_EM;
    }
    if spec.supports_key_type("ED") {
        mask |= KEY_TYPE_ED;
    }
    if spec.supports_key_type("MLDSA") {
        mask |= KEY_TYPE_MLDSA;
    }
    if spec.supports_key_type("LMS") {
        mask |= KEY_TYPE_LMS;
    }
    mask
}

/// Returns `true` iff `spec_mask` enables fork wallet key extensions (`EM` or `ED`).
#[inline]
const fn mask_allows_em_ed_keys(spec_mask: u8) -> bool {
    (spec_mask & (KEY_TYPE_EM | KEY_TYPE_ED)) != 0
}

/// Computes the exact SHA-256 of canonical `fc::raw`-encoded [`PackedTransaction`] bytes
/// (`signatures`, `compression`, `packed_context_free_data`, `packed_trx`) using zero-allocation
/// streaming SHA-256 ([`FcSha256Writer`]).
///
/// Output equals `antelope_crypto::sha256(&packed.to_fc_bytes()?)` bit-for-bit while avoiding
/// intermediate heap allocations on the single-threaded block-apply hot path.
pub fn packed_transaction_sha256(packed: &PackedTransaction) -> Result<Checksum256, CodecError> {
    if packed.signatures.len() > MAX_NUM_ARRAY_ELEMENTS {
        return Err(CodecError::ArrayTooLarge {
            len: packed.signatures.len(),
        });
    }
    let sig_len =
        u32::try_from(packed.signatures.len()).map_err(|_| CodecError::ArrayTooLarge {
            len: packed.signatures.len(),
        })?;
    let mut w = FcSha256Writer::new();
    w.write_varuint32(sig_len);
    for sig in &packed.signatures {
        sig.write_to_sha256(&mut w)?;
    }
    w.write_u8(packed.compression as u8);
    w.write_bytes(&packed.packed_context_free_data)?;
    w.write_bytes(&packed.packed_trx)?;
    Ok(w.finalize())
}

/// Opaque, cryptographically-bound pre-recovered transaction state produced off-thread.
///
/// All fields are strictly private (and `Serialize`/`Deserialize`/`Default` are deliberately not
/// implemented) so callers outside `antelope-chain` cannot forge or mutate a pre-recovery result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreRecoveredTx {
    chain_id: Checksum256,
    allow_em_ed_keys: bool,
    spec_key_types_mask: u8,
    packed_trx_sha256: Checksum256,
    tx_id: Checksum256,
    unpacked_trx: Transaction,
    context_free_data: Vec<Vec<u8>>,
    recovered_keys: BTreeSet<WirePublicKey>,
}

impl PreRecoveredTx {
    /// Unpacks `packed` (handling both uncompressed and zlib-compressed transactions), computes
    /// canonical `tx_id` and `packed_trx_sha256`, and recovers all classical signing keys
    /// (`K1`, `R1`, `WA`, `EM`, `ED`) under `CanonicalCheckMode::EnforceCanonical` gated by `spec`.
    ///
    /// Returns `Err` if unpacking fails, any signature is malformed, non-canonical, duplicated,
    /// disallowed by `spec.extensions.key_types`, or a non-recoverable post-quantum signature
    /// (`MLDSA`/`LMS`, which require live state lookup during synchronous execution).
    pub fn recover(
        chain_id: Checksum256,
        spec: &ChainSpec,
        packed: &PackedTransaction,
    ) -> Result<Self, ChainError> {
        Self::recover_at_block(chain_id, spec, packed, 0)
    }

    pub(crate) fn recover_at_block(
        chain_id: Checksum256,
        spec: &ChainSpec,
        packed: &PackedTransaction,
        block_num: u32,
    ) -> Result<Self, ChainError> {
        let packed_trx_sha256 =
            packed_transaction_sha256(packed).map_err(|e| ChainError::ValidationFailed {
                block_num,
                reason: format!("failed hashing packed_transaction: {e}"),
            })?;
        let unpacked_trx =
            packed
                .unpack_transaction()
                .map_err(|e| ChainError::ValidationFailed {
                    block_num,
                    reason: format!("failed unpacking packed_transaction: {e}"),
                })?;
        let context_free_data =
            packed
                .unpack_context_free_data()
                .map_err(|e| ChainError::ValidationFailed {
                    block_num,
                    reason: format!("failed unpacking packed_context_free_data: {e}"),
                })?;
        let tx_id = unpacked_trx
            .id()
            .map_err(|e| ChainError::ValidationFailed {
                block_num,
                reason: format!("failed computing transaction id: {e}"),
            })?;
        let recovered_keys = recover_transaction_keys_for_spec(
            &unpacked_trx,
            &packed.signatures,
            &chain_id,
            &context_free_data,
            false,
            spec,
            block_num,
        )?;
        let spec_mask = spec_key_types_mask(spec);
        let allow_em_ed_keys = mask_allows_em_ed_keys(spec_mask);
        Ok(Self {
            chain_id,
            allow_em_ed_keys,
            spec_key_types_mask: spec_mask,
            packed_trx_sha256,
            tx_id,
            unpacked_trx,
            context_free_data,
            recovered_keys,
        })
    }

    /// Returns `true` iff ALL bound cryptographic fields (`chain_id`, `allow_em_ed_keys`, exact
    /// `spec` key-type flags, and canonical `packed_trx_sha256`) match `(chain_id, spec, packed)`
    /// identically.
    ///
    /// Fail-closed: returns `false` on any mismatch or encoding error.
    #[must_use]
    pub fn matches(
        &self,
        chain_id: &Checksum256,
        spec: &ChainSpec,
        packed: &PackedTransaction,
    ) -> bool {
        let spec_mask = spec_key_types_mask(spec);
        let allow_em_ed = mask_allows_em_ed_keys(spec_mask);
        if self.chain_id != *chain_id
            || self.spec_key_types_mask != spec_mask
            || self.allow_em_ed_keys != allow_em_ed
        {
            return false;
        }
        let Ok(digest) = packed_transaction_sha256(packed) else {
            return false;
        };
        self.packed_trx_sha256 == digest
    }

    #[inline]
    pub(crate) fn matches_prehashed(
        &self,
        chain_id: &Checksum256,
        spec_mask: u8,
        packed_trx_sha256: &Checksum256,
    ) -> bool {
        let allow_em_ed = mask_allows_em_ed_keys(spec_mask);
        self.chain_id == *chain_id
            && self.spec_key_types_mask == spec_mask
            && self.allow_em_ed_keys == allow_em_ed
            && self.packed_trx_sha256 == *packed_trx_sha256
    }

    /// Chain ID bound to this pre-recovered transaction.
    #[must_use]
    pub const fn chain_id(&self) -> Checksum256 {
        self.chain_id
    }

    /// Whether `EM`/`ED` wallet key extensions were enabled in the `ChainSpec` used during recovery.
    #[must_use]
    pub const fn allow_em_ed_keys(&self) -> bool {
        self.allow_em_ed_keys
    }

    /// Canonical `SHA-256(fc::raw::pack(packed_transaction))` bound to this recovery.
    #[must_use]
    pub const fn packed_trx_sha256(&self) -> Checksum256 {
        self.packed_trx_sha256
    }

    /// Canonical transaction ID (`SHA-256(fc::raw::pack(transaction))`).
    #[must_use]
    pub const fn tx_id(&self) -> Checksum256 {
        self.tx_id
    }

    /// Unpacked [`Transaction`] corresponding to `packed_trx_sha256`.
    #[must_use]
    pub const fn transaction(&self) -> &Transaction {
        &self.unpacked_trx
    }

    /// Unpacked context-free data blobs corresponding to `packed_trx_sha256`.
    #[must_use]
    pub fn context_free_data(&self) -> &[Vec<u8>] {
        &self.context_free_data
    }

    /// Canonical recovered public keys verified under `CanonicalCheckMode::EnforceCanonical`.
    #[must_use]
    pub const fn recovered_keys(&self) -> &BTreeSet<WirePublicKey> {
        &self.recovered_keys
    }
}

/// Opaque collection of per-transaction [`PreRecoveredTx`] entries for a block, indexed both by
/// transaction receipt position (`tx_index`) and by canonical `packed_trx_sha256`.
///
/// All fields are strictly private (and `Serialize`/`Deserialize`/`Default` are deliberately not
/// implemented). Missing or failed slots are represented as `None` and automatically fall back
/// fail-closed to synchronous unpacking and key resolution inside [`crate::SavannaChainController`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreRecoveredBlock {
    chain_id: Checksum256,
    allow_em_ed_keys: bool,
    spec_key_types_mask: u8,
    block_num: u32,
    block_id: Option<Checksum256>,
    is_proper_svnn: bool,
    precomputed_tx_mroot: Option<Checksum256>,
    verified_receipts: Option<Arc<Vec<TransactionReceipt>>>,
    entries: Vec<Option<PreRecoveredTx>>,
    by_digest: HashMap<Checksum256, usize>,
}

impl PreRecoveredBlock {
    /// Creates an empty [`PreRecoveredBlock`] bound to `(chain_id, spec)`.
    ///
    /// Passing an empty block hint to `apply_block_detailed_with_hints` safely falls back to
    /// synchronous recovery for every transaction.
    #[must_use]
    pub fn empty(chain_id: Checksum256, spec: &ChainSpec) -> Self {
        let spec_mask = spec_key_types_mask(spec);
        Self {
            chain_id,
            allow_em_ed_keys: mask_allows_em_ed_keys(spec_mask),
            spec_key_types_mask: spec_mask,
            block_num: 0,
            block_id: None,
            is_proper_svnn: false,
            precomputed_tx_mroot: None,
            verified_receipts: None,
            entries: Vec::new(),
            by_digest: HashMap::new(),
        }
    }

    /// Assembles a [`PreRecoveredBlock`] from already-verified [`PreRecoveredTx`] entries.
    ///
    /// Because [`PreRecoveredTx`] is opaque and unforgeable (and every lookup re-verifies
    /// `(chain_id, spec, packed_trx_sha256)` fail-closed), assembling partial or custom subsets
    /// preserves all security invariants.
    #[must_use]
    pub fn from_entries(
        chain_id: Checksum256,
        spec: &ChainSpec,
        entries: Vec<Option<PreRecoveredTx>>,
    ) -> Self {
        Self::from_parts(chain_id, spec, 0, None, false, None, None, entries)
    }

    #[allow(clippy::too_many_arguments)]
    fn from_parts(
        chain_id: Checksum256,
        spec: &ChainSpec,
        block_num: u32,
        block_id: Option<Checksum256>,
        is_proper_svnn: bool,
        precomputed_tx_mroot: Option<Checksum256>,
        verified_receipts: Option<Arc<Vec<TransactionReceipt>>>,
        entries: Vec<Option<PreRecoveredTx>>,
    ) -> Self {
        let spec_mask = spec_key_types_mask(spec);
        let allow_em_ed_keys = mask_allows_em_ed_keys(spec_mask);
        let mut by_digest = HashMap::with_capacity(entries.len());
        for (idx, entry) in entries.iter().enumerate() {
            if let Some(tx) = entry
                && tx.chain_id == chain_id
                && tx.spec_key_types_mask == spec_mask
                && tx.allow_em_ed_keys == allow_em_ed_keys
            {
                by_digest.entry(tx.packed_trx_sha256).or_insert(idx);
            }
        }
        Self {
            chain_id,
            allow_em_ed_keys,
            spec_key_types_mask: spec_mask,
            block_num,
            block_id,
            is_proper_svnn,
            precomputed_tx_mroot,
            verified_receipts,
            entries,
            by_digest,
        }
    }

    /// Returns `true` iff this opaque [`PreRecoveredBlock`] was produced from the EXACT same
    /// `block.transactions` slice AND `block.is_proper_svnn_block()` mode (exact structural
    /// equality, zero main-thread SHA-256 hashing).
    ///
    /// Fail-closed: returns `false` for `PreRecoveredBlock::empty`, `from_entries`, or ANY
    /// single-byte difference in any receipt header, signature, compression, or payload.
    pub(crate) fn matches_block_receipts(&self, block: &SignedBlock) -> bool {
        self.is_proper_svnn == block.is_proper_svnn_block()
            && self
                .verified_receipts
                .as_deref()
                .is_some_and(|vr| vr.as_slice() == block.transactions.as_slice())
    }

    /// Returns the off-thread precomputed `transaction_mroot` when available (caller MUST gate
    /// usage on [`Self::matches_block_receipts`]).
    pub(crate) const fn precomputed_transaction_mroot(&self) -> Option<Checksum256> {
        self.precomputed_tx_mroot
    }

    /// O(1) zero-hash lookup for `tx_index` when the caller has ALREADY proven
    /// `self.matches_block_receipts(block)`. Still verifies `(chain_id, spec)` fail-closed.
    pub(crate) fn lookup_block_matched(
        &self,
        tx_index: usize,
        chain_id: &Checksum256,
        spec: &ChainSpec,
    ) -> Option<&PreRecoveredTx> {
        let spec_mask = spec_key_types_mask(spec);
        let allow_em_ed = mask_allows_em_ed_keys(spec_mask);
        if self.chain_id != *chain_id
            || self.spec_key_types_mask != spec_mask
            || self.allow_em_ed_keys != allow_em_ed
        {
            return None;
        }
        self.entries.get(tx_index)?.as_ref().filter(|entry| {
            entry.chain_id == *chain_id
                && entry.spec_key_types_mask == spec_mask
                && entry.allow_em_ed_keys == allow_em_ed
        })
    }

    /// Looks up a cryptographically verified [`PreRecoveredTx`] for `(tx_index, packed)`, checking
    /// `tx_index` first in `O(1)` time and falling back to canonical `packed_trx_sha256` lookup.
    ///
    /// Fail-closed: returns `None` if `chain_id`, `spec` key-type flags (including
    /// `allow_em_ed_keys`), or `packed_trx_sha256` do not match 100% identically.
    pub(crate) fn lookup_verified(
        &self,
        tx_index: usize,
        chain_id: &Checksum256,
        spec: &ChainSpec,
        packed: &PackedTransaction,
    ) -> Option<&PreRecoveredTx> {
        let spec_mask = spec_key_types_mask(spec);
        let allow_em_ed = mask_allows_em_ed_keys(spec_mask);
        if self.chain_id != *chain_id
            || self.spec_key_types_mask != spec_mask
            || self.allow_em_ed_keys != allow_em_ed
        {
            return None;
        }
        let digest = packed_transaction_sha256(packed).ok()?;
        if let Some(Some(entry)) = self.entries.get(tx_index)
            && entry.matches_prehashed(chain_id, spec_mask, &digest)
        {
            return Some(entry);
        }
        if let Some(&idx) = self.by_digest.get(&digest)
            && let Some(Some(entry)) = self.entries.get(idx)
            && entry.matches_prehashed(chain_id, spec_mask, &digest)
        {
            return Some(entry);
        }
        None
    }

    /// Chain ID bound to this pre-recovered block.
    #[must_use]
    pub const fn chain_id(&self) -> Checksum256 {
        self.chain_id
    }

    /// Whether `EM`/`ED` wallet key extensions were enabled in the `ChainSpec` used during recovery.
    #[must_use]
    pub const fn allow_em_ed_keys(&self) -> bool {
        self.allow_em_ed_keys
    }

    /// Block height decoded from `raw_signed_block` (`0` when constructed via [`Self::empty`] or
    /// [`Self::from_entries`]).
    #[must_use]
    pub const fn block_num(&self) -> u32 {
        self.block_num
    }

    /// Block ID decoded from `raw_signed_block`, if available.
    #[must_use]
    pub const fn block_id(&self) -> Option<Checksum256> {
        self.block_id
    }

    /// Total number of transaction receipt slots tracked in this block.
    #[must_use]
    pub fn total_transactions(&self) -> usize {
        self.entries.len()
    }

    /// Number of transaction slots that successfully pre-recovered.
    #[must_use]
    pub fn recovered_count(&self) -> usize {
        self.entries.iter().filter(|e| e.is_some()).count()
    }

    /// Returns `true` iff no pre-recovered transactions are present.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.recovered_count() == 0
    }

    /// Returns the pre-recovered transaction at receipt index `tx_index`, if present.
    #[must_use]
    pub fn get(&self, tx_index: usize) -> Option<&PreRecoveredTx> {
        self.entries.get(tx_index).and_then(Option::as_ref)
    }

    /// Returns the pre-recovered transaction matching `packed_trx_sha256`, if present.
    #[must_use]
    pub fn get_by_digest(&self, packed_trx_sha256: &Checksum256) -> Option<&PreRecoveredTx> {
        self.by_digest
            .get(packed_trx_sha256)
            .and_then(|&idx| self.entries.get(idx))
            .and_then(Option::as_ref)
    }

    /// Iterates over all `(tx_index, &PreRecoveredTx)` entries that succeeded.
    pub fn iter_recovered(&self) -> impl Iterator<Item = (usize, &PreRecoveredTx)> {
        self.entries
            .iter()
            .enumerate()
            .filter_map(|(idx, opt)| opt.as_ref().map(|tx| (idx, tx)))
    }
}

type PoolJob = Box<dyn FnOnce() + Send + 'static>;

struct PoolQueue {
    jobs: VecDeque<PoolJob>,
    shutdown: bool,
}

struct PoolShared {
    queue: Mutex<PoolQueue>,
    cv: Condvar,
}

struct BatchState<I, O> {
    items: Arc<Vec<I>>,
    next_idx: AtomicUsize,
    results: Mutex<Vec<Option<O>>>,
    remaining_bg: AtomicUsize,
    done_lock: Mutex<()>,
    done_cv: Condvar,
}

struct BatchFinishGuard<I, O> {
    batch: Arc<BatchState<I, O>>,
}

impl<I, O> Drop for BatchFinishGuard<I, O> {
    fn drop(&mut self) {
        if self.batch.remaining_bg.fetch_sub(1, Ordering::AcqRel) == 1 {
            let _guard = self
                .batch
                .done_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            self.batch.done_cv.notify_all();
        }
    }
}

/// Lightweight, bounded `std::thread` worker pool for off-thread parallel transaction ECDSA
/// signature pre-recovery.
///
/// Spawns persistent named OS worker threads once (bounded to `1..=64`, defaulting to
/// `available_parallelism().min(8)`), uses lock-free dynamic index claiming so variable-signature
/// transactions balance evenly across cores, never uses `unsafe` or Rayon, and joins all worker
/// threads cleanly on [`Drop`].
pub struct PreRecoveryPool {
    shared: Arc<PoolShared>,
    workers: Vec<JoinHandle<()>>,
    worker_count: usize,
}

impl core::fmt::Debug for PreRecoveryPool {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreRecoveryPool")
            .field("worker_count", &self.worker_count)
            .field("background_threads", &self.workers.len())
            .finish()
    }
}

impl Default for PreRecoveryPool {
    fn default() -> Self {
        Self::with_default_workers()
    }
}

impl PreRecoveryPool {
    /// Returns the default bounded worker count: `available_parallelism().min(8)` (at least `1`).
    #[must_use]
    pub fn default_worker_count() -> usize {
        thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(4)
            .clamp(1, DEFAULT_MAX_PRE_RECOVERY_WORKERS)
    }

    /// Creates a [`PreRecoveryPool`] with [`Self::default_worker_count`] workers.
    #[must_use]
    pub fn with_default_workers() -> Self {
        Self::new(Self::default_worker_count())
    }

    /// Creates a bounded [`PreRecoveryPool`] with `worker_count` logical workers (clamped to
    /// `1..=64`). The caller thread participates as worker 0, so `worker_count - 1` persistent
    /// background threads are spawned.
    #[must_use]
    pub fn new(worker_count: usize) -> Self {
        let clamped = worker_count.clamp(1, MAX_PRE_RECOVERY_WORKERS);
        let shared = Arc::new(PoolShared {
            queue: Mutex::new(PoolQueue {
                jobs: VecDeque::new(),
                shutdown: false,
            }),
            cv: Condvar::new(),
        });

        let bg_target = clamped.saturating_sub(1);
        let mut workers = Vec::with_capacity(bg_target);
        for idx in 0..bg_target {
            let shared_clone = Arc::clone(&shared);
            let spawn_res = thread::Builder::new()
                .name(format!("antelope-tx-prerecover-{idx}"))
                .spawn(move || worker_loop(&shared_clone));
            if let Ok(handle) = spawn_res {
                workers.push(handle);
            }
        }
        let actual_workers = workers.len() + 1;
        Self {
            shared,
            workers,
            worker_count: actual_workers,
        }
    }

    /// Returns the active bounded worker parallelism (caller thread + background threads).
    #[must_use]
    pub const fn worker_count(&self) -> usize {
        self.worker_count
    }

    /// Decodes a raw `fc::raw`-encoded `SignedBlock` and pre-recovers all classical input
    /// transactions (`TransactionReceiptTrx::Packed`) in parallel across the worker pool.
    ///
    /// Deferred/scheduled transaction IDs (`TransactionReceiptTrx::Id`) and any individual
    /// transactions that fail classical pre-recovery (e.g., invalid/non-canonical signatures or
    /// non-recoverable post-quantum signatures requiring live state lookup) are recorded as `None`
    /// slots so [`crate::SavannaChainController::apply_block_detailed_with_hints`] handles them
    /// fail-closed on the synchronous execution path.
    pub fn pre_recover_block_raw(
        &self,
        chain_id: Checksum256,
        spec: &ChainSpec,
        raw_signed_block: &[u8],
    ) -> Result<PreRecoveredBlock, ChainError> {
        let block = SignedBlock::from_fc_bytes(raw_signed_block).map_err(|e| {
            ChainError::ValidationFailed {
                block_num: 0,
                reason: format!("failed decoding SignedBlock for pre-recovery: {e}"),
            }
        })?;
        let block_num = block.block_num();
        let block_id = block.signed_header.header.block_id().ok();
        let is_proper_svnn = block.is_proper_svnn_block();
        let (entries, precomputed_tx_mroot, verified_receipts) = self.recover_receipts_with_mroot(
            chain_id,
            spec,
            block_num,
            is_proper_svnn,
            block.transactions,
        );
        Ok(PreRecoveredBlock::from_parts(
            chain_id,
            spec,
            block_num,
            block_id,
            is_proper_svnn,
            precomputed_tx_mroot,
            Some(verified_receipts),
            entries,
        ))
    }

    /// Pre-recovers all classical input transactions in an already-decoded [`SignedBlock`] in
    /// parallel across the worker pool.
    #[must_use]
    pub fn pre_recover_signed_block(
        &self,
        chain_id: Checksum256,
        spec: &ChainSpec,
        block: &SignedBlock,
    ) -> PreRecoveredBlock {
        let block_num = block.block_num();
        let block_id = block.signed_header.header.block_id().ok();
        let is_proper_svnn = block.is_proper_svnn_block();
        let (entries, precomputed_tx_mroot, verified_receipts) = self.recover_receipts_with_mroot(
            chain_id,
            spec,
            block_num,
            is_proper_svnn,
            block.transactions.clone(),
        );
        PreRecoveredBlock::from_parts(
            chain_id,
            spec,
            block_num,
            block_id,
            is_proper_svnn,
            precomputed_tx_mroot,
            Some(verified_receipts),
            entries,
        )
    }

    /// Pre-recovers a slice of [`PackedTransaction`]s in parallel, preserving exact input order.
    #[must_use]
    pub fn pre_recover_transactions(
        &self,
        chain_id: Checksum256,
        spec: &ChainSpec,
        txs: &[PackedTransaction],
    ) -> Vec<Result<PreRecoveredTx, ChainError>> {
        if txs.is_empty() {
            return Vec::new();
        }
        if txs.len() == 1 || self.workers.is_empty() {
            return txs
                .iter()
                .map(|pt| PreRecoveredTx::recover(chain_id, spec, pt))
                .collect();
        }
        self.pre_recover_transactions_owned(chain_id, spec, txs.to_vec())
    }

    /// Pre-recovers an owned `Vec<PackedTransaction>` in parallel without cloning transactions,
    /// preserving exact input order.
    #[must_use]
    pub fn pre_recover_transactions_owned(
        &self,
        chain_id: Checksum256,
        spec: &ChainSpec,
        txs: Vec<PackedTransaction>,
    ) -> Vec<Result<PreRecoveredTx, ChainError>> {
        if txs.is_empty() {
            return Vec::new();
        }
        if txs.len() == 1 || self.workers.is_empty() {
            return txs
                .iter()
                .map(|pt| PreRecoveredTx::recover(chain_id, spec, pt))
                .collect();
        }
        let spec_arc = Arc::new(spec.clone());
        self.run_parallel(Arc::new(txs), move |pt| {
            PreRecoveredTx::recover(chain_id, &spec_arc, pt)
        })
    }

    fn recover_receipts_with_mroot(
        &self,
        chain_id: Checksum256,
        spec: &ChainSpec,
        block_num: u32,
        is_proper_svnn: bool,
        receipts: Vec<TransactionReceipt>,
    ) -> (
        Vec<Option<PreRecoveredTx>>,
        Option<Checksum256>,
        Arc<Vec<TransactionReceipt>>,
    ) {
        let receipts_arc = Arc::new(receipts);
        if receipts_arc.is_empty() {
            return (Vec::new(), Some(Checksum256::ZERO), receipts_arc);
        }
        if receipts_arc.len() == 1 || self.workers.is_empty() {
            let mut entries = Vec::with_capacity(receipts_arc.len());
            let mut digests = Vec::with_capacity(receipts_arc.len());
            let mut all_digests_ok = true;
            for receipt in receipts_arc.iter() {
                let entry = match &receipt.trx {
                    TransactionReceiptTrx::Packed(pt) => {
                        PreRecoveredTx::recover_at_block(chain_id, spec, pt, block_num).ok()
                    }
                    TransactionReceiptTrx::Id(_) => None,
                };
                entries.push(entry);
                match receipt.digest() {
                    Ok(d) => digests.push(d),
                    Err(_) => all_digests_ok = false,
                }
            }
            let mroot = if all_digests_ok {
                match digests.as_slice() {
                    [] => Some(Checksum256::ZERO),
                    [only] => Some(*only),
                    many => Some(compute_block_action_mroot(many, is_proper_svnn)),
                }
            } else {
                None
            };
            return (entries, mroot, receipts_arc);
        }
        let spec_arc = Arc::new(spec.clone());
        let paired = self.run_parallel(Arc::clone(&receipts_arc), move |receipt| {
            let entry = match &receipt.trx {
                TransactionReceiptTrx::Packed(pt) => {
                    PreRecoveredTx::recover_at_block(chain_id, &spec_arc, pt, block_num).ok()
                }
                TransactionReceiptTrx::Id(_) => None,
            };
            let digest = receipt.digest().ok();
            (entry, digest)
        });
        let mut entries = Vec::with_capacity(paired.len());
        let mut digests = Vec::with_capacity(paired.len());
        let mut all_digests_ok = true;
        for (entry, digest_opt) in paired {
            entries.push(entry);
            match digest_opt {
                Some(d) => digests.push(d),
                None => all_digests_ok = false,
            }
        }
        let mroot = if all_digests_ok {
            match digests.as_slice() {
                [] => Some(Checksum256::ZERO),
                [only] => Some(*only),
                many => Some(compute_block_action_mroot(many, is_proper_svnn)),
            }
        } else {
            None
        };
        (entries, mroot, receipts_arc)
    }

    fn run_parallel<I, O, F>(&self, items: Arc<Vec<I>>, work_fn: F) -> Vec<O>
    where
        I: Send + Sync + 'static,
        O: Send + 'static,
        F: Fn(&I) -> O + Send + Sync + 'static,
    {
        let total = items.len();
        let bg_tasks = total.saturating_sub(1).min(self.workers.len());
        if bg_tasks == 0 {
            return items.iter().map(work_fn).collect();
        }

        let mut initial_slots = Vec::with_capacity(total);
        initial_slots.resize_with(total, || None);

        let batch = Arc::new(BatchState {
            items,
            next_idx: AtomicUsize::new(0),
            results: Mutex::new(initial_slots),
            remaining_bg: AtomicUsize::new(bg_tasks),
            done_lock: Mutex::new(()),
            done_cv: Condvar::new(),
        });
        let func = Arc::new(work_fn);

        // Enqueue `bg_tasks` work-stealing closures onto the bounded persistent worker pool.
        {
            let mut q = self.shared.queue.lock().unwrap_or_else(|e| e.into_inner());
            for _ in 0..bg_tasks {
                let batch_clone = Arc::clone(&batch);
                let func_clone = Arc::clone(&func);
                q.jobs.push_back(Box::new(move || {
                    let _guard = BatchFinishGuard {
                        batch: Arc::clone(&batch_clone),
                    };
                    drain_batch(&batch_clone, &*func_clone);
                }));
            }
            if bg_tasks == 1 {
                self.shared.cv.notify_one();
            } else {
                self.shared.cv.notify_all();
            }
        }

        // Caller thread participates as worker 0 for zero wasted core time.
        drain_batch(&batch, &*func);

        // Wait until every background task finishes (predicate checked under `done_lock`).
        {
            let mut done = batch.done_lock.lock().unwrap_or_else(|e| e.into_inner());
            while batch.remaining_bg.load(Ordering::Acquire) > 0 {
                done = batch.done_cv.wait(done).unwrap_or_else(|e| e.into_inner());
            }
        }

        let mut slots_guard = batch.results.lock().unwrap_or_else(|e| e.into_inner());
        let slots = std::mem::take(&mut *slots_guard);
        slots
            .into_iter()
            .map(|opt| opt.expect("every batch slot populated before completion"))
            .collect()
    }
}

fn drain_batch<I, O, F>(batch: &BatchState<I, O>, work_fn: &F)
where
    F: Fn(&I) -> O,
{
    let total = batch.items.len();
    let mut local_out: Vec<(usize, O)> = Vec::new();
    loop {
        let idx = batch.next_idx.fetch_add(1, Ordering::Relaxed);
        if idx >= total {
            break;
        }
        let out = work_fn(&batch.items[idx]);
        local_out.push((idx, out));
    }
    if !local_out.is_empty() {
        let mut slots = batch.results.lock().unwrap_or_else(|e| e.into_inner());
        for (idx, out) in local_out {
            slots[idx] = Some(out);
        }
    }
}

fn worker_loop(shared: &PoolShared) {
    loop {
        let job = {
            let mut q = shared.queue.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if let Some(job) = q.jobs.pop_front() {
                    break Some(job);
                }
                if q.shutdown {
                    break None;
                }
                q = shared.cv.wait(q).unwrap_or_else(|e| e.into_inner());
            }
        };
        match job {
            Some(run) => run(),
            None => break,
        }
    }
}

impl Drop for PreRecoveryPool {
    fn drop(&mut self) {
        {
            let mut q = self.shared.queue.lock().unwrap_or_else(|e| e.into_inner());
            q.shutdown = true;
            self.shared.cv.notify_all();
        }
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use antelope_crypto::{PrivateKey, sha256};
    use antelope_primitives::{
        Action, CompressionType, FcEncode, ForkExtensions, IdentitySpec, Name, NetworkSpec,
        PermissionLevel, SignedTransaction, TimingSpec, TransactionHeader, VarUint32,
        WireSignature,
    };

    use super::*;

    fn test_spec(chain_id: Checksum256, key_types: Vec<String>) -> ChainSpec {
        ChainSpec {
            network: NetworkSpec {
                name: "prerecover-unit".into(),
                chain_id,
            },
            timing: TimingSpec::ANTELOPE_500MS,
            identity: IdentitySpec {
                system_account: Name::from_str("eosio").expect("eosio"),
                system_account_prefix: "eosio.".into(),
                default_key_prefix: "EOS".into(),
            },
            extensions: ForkExtensions {
                key_types,
                custom_intrinsics: Vec::new(),
                custom_features: Vec::new(),
            },
        }
    }

    fn make_signed_tx(
        chain_id: &Checksum256,
        sk: &PrivateKey,
        seq: u64,
        compression: CompressionType,
        cfd: Vec<Vec<u8>>,
    ) -> PackedTransaction {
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
                account: Name::from_str("eosio").expect("eosio"),
                name: Name::from_str("noop").expect("noop"),
                authorization: vec![PermissionLevel {
                    actor: Name::from_str("alice").expect("alice"),
                    permission: Name::from_str("active").expect("active"),
                }],
                data: seq.to_le_bytes().to_vec(),
            }],
            transaction_extensions: Vec::new(),
        };
        let digest = trx.sig_digest(chain_id, &cfd).expect("sig_digest");
        let sig = sk.sign_digest(&digest).expect("sign");
        PackedTransaction::from_signed_transaction(
            &SignedTransaction {
                transaction: trx,
                signatures: vec![sig],
                context_free_data: cfd,
            },
            compression,
        )
        .expect("pack")
    }

    #[test]
    fn types_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<PreRecoveredTx>();
        assert_send_sync::<PreRecoveredBlock>();
        assert_send_sync::<PreRecoveryPool>();
    }

    #[test]
    fn streaming_packed_transaction_sha256_matches_fc_encode_bytes_bit_for_bit() {
        let chain_id = Checksum256([0x42u8; 32]);
        let sk = PrivateKey::K1([0x17u8; 32]);
        for compression in [CompressionType::None, CompressionType::Zlib] {
            for cfd in [vec![], vec![b"cfd-one".to_vec(), b"cfd-two".to_vec()]] {
                let packed = make_signed_tx(&chain_id, &sk, 7, compression, cfd);
                let streaming = packed_transaction_sha256(&packed).expect("streaming sha256");
                let reference = sha256(&packed.to_fc_bytes().expect("fc_encode"));
                assert_eq!(streaming, reference);
            }
        }
    }

    #[test]
    fn prerecover_pool_parallel_matches_single_threaded_and_bounds_workers() {
        let chain_id = Checksum256([0x99u8; 32]);
        let spec = test_spec(chain_id, vec![]);
        let sk = PrivateKey::K1([0x23u8; 32]);

        let txs: Vec<PackedTransaction> = (0..24u64)
            .map(|i| {
                let comp = if i % 2 == 0 {
                    CompressionType::None
                } else {
                    CompressionType::Zlib
                };
                make_signed_tx(&chain_id, &sk, i, comp, vec![])
            })
            .collect();

        let pool = PreRecoveryPool::new(4);
        assert_eq!(pool.worker_count(), 4);
        let par = pool.pre_recover_transactions(chain_id, &spec, &txs);
        assert_eq!(par.len(), txs.len());
        for (i, res) in par.into_iter().enumerate() {
            let pre = res.expect("pre-recover ok");
            let single = PreRecoveredTx::recover(chain_id, &spec, &txs[i]).expect("single ok");
            assert_eq!(pre, single);
            assert!(pre.matches(&chain_id, &spec, &txs[i]));
        }

        // Clamping checks.
        let min_pool = PreRecoveryPool::new(0);
        assert_eq!(min_pool.worker_count(), 1);
        let default_n = PreRecoveryPool::default_worker_count();
        assert!((1..=DEFAULT_MAX_PRE_RECOVERY_WORKERS).contains(&default_n));
    }

    #[test]
    fn matches_rejects_chain_id_spec_and_payload_mismatches() {
        let chain_id = Checksum256([0x11u8; 32]);
        let other_chain_id = Checksum256([0x22u8; 32]);
        let spec_default = test_spec(chain_id, vec![]);
        let spec_em_ed = test_spec(
            chain_id,
            vec![
                "K1".into(),
                "R1".into(),
                "WA".into(),
                "EM".into(),
                "ED".into(),
            ],
        );
        let sk = PrivateKey::K1([0x31u8; 32]);
        let packed = make_signed_tx(&chain_id, &sk, 1, CompressionType::None, vec![]);
        let pre = PreRecoveredTx::recover(chain_id, &spec_default, &packed).expect("recover");

        assert!(pre.matches(&chain_id, &spec_default, &packed));
        assert!(!pre.matches(&other_chain_id, &spec_default, &packed));
        assert!(!pre.matches(&chain_id, &spec_em_ed, &packed));

        let mut tampered_sig = packed.clone();
        if let WireSignature::K1(ref mut bytes) = tampered_sig.signatures[0] {
            bytes[10] ^= 0x01;
        }
        assert!(!pre.matches(&chain_id, &spec_default, &tampered_sig));

        let mut tampered_payload = packed.clone();
        *tampered_payload.packed_trx.last_mut().expect("non-empty") ^= 0x01;
        assert!(!pre.matches(&chain_id, &spec_default, &tampered_payload));
    }

    #[test]
    fn block_receipt_matching_and_precomputed_tx_mroot_are_exact_and_fail_closed() {
        use antelope_primitives::{
            BlockHeader, SignedBlockHeader, TransactionReceiptHeader, TransactionStatus,
        };

        let chain_id = Checksum256([0x44u8; 32]);
        let other_chain_id = Checksum256([0x55u8; 32]);
        let spec = test_spec(chain_id, vec![]);
        let sk = PrivateKey::K1([0x41u8; 32]);
        let receipts: Vec<TransactionReceipt> = (0..6u64)
            .map(|i| TransactionReceipt {
                header: TransactionReceiptHeader {
                    status: TransactionStatus::Executed,
                    cpu_usage_us: 100 + i as u32,
                    net_usage_words: VarUint32(16),
                },
                trx: TransactionReceiptTrx::Packed(Box::new(make_signed_tx(
                    &chain_id,
                    &sk,
                    i,
                    CompressionType::None,
                    vec![],
                ))),
            })
            .collect();

        let mut block = SignedBlock {
            signed_header: SignedBlockHeader {
                header: BlockHeader::default(),
                producer_signature: WireSignature::K1([0u8; 65]),
            },
            transactions: receipts,
            block_extensions: Vec::new(),
        };
        let expected_mroot = block.compute_transaction_mroot().expect("mroot");
        block.signed_header.header.transaction_mroot = expected_mroot;

        let pool = PreRecoveryPool::new(4);
        let pre = pool.pre_recover_signed_block(chain_id, &spec, &block);
        assert!(pre.matches_block_receipts(&block));
        assert_eq!(pre.precomputed_transaction_mroot(), Some(expected_mroot));
        assert!(pre.lookup_block_matched(0, &chain_id, &spec).is_some());
        assert!(
            pre.lookup_block_matched(0, &other_chain_id, &spec)
                .is_none()
        );

        // Empty / from_entries never match block receipts (fail-closed).
        assert!(!PreRecoveredBlock::empty(chain_id, &spec).matches_block_receipts(&block));

        // Tampering ANY receipt header field fails closed.
        let mut tampered_header = block.clone();
        tampered_header.transactions[2].header.cpu_usage_us += 1;
        assert!(!pre.matches_block_receipts(&tampered_header));

        // Tampering ANY packed transaction byte fails closed.
        let mut tampered_tx = block.clone();
        if let TransactionReceiptTrx::Packed(ref mut pt) = tampered_tx.transactions[1].trx {
            *pt.packed_trx.last_mut().expect("non-empty") ^= 0x80;
        }
        assert!(!pre.matches_block_receipts(&tampered_tx));

        // Truncating or reordering receipts fails closed.
        let mut reordered = block.clone();
        reordered.transactions.swap(0, 1);
        assert!(!pre.matches_block_receipts(&reordered));
    }
}

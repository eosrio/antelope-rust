//! Off-thread parallel transaction ECDSA signature pre-recovery & fail-closed binding hints.
//!
//! Moves classical transaction signature recovery (`K1`, `R1`, `WebAuthn`, `EM`, `ED`, `TR`) and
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
//! - `allow_wallet_keys: bool` (`EM`/`ED`/`TR`) and the exact `ChainSpec.extensions.key_types` bitmask, and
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

use antelope_finality::{
    NextHeaderBuildInput, PqFinalityState, QcClaim, ResolvedFinalizerPolicies,
    SavannaBlockHeaderState, VerifiedPqQcProof, VerifiedQcProof, verify_pq_qc_returning_proof,
    verify_qc_returning_proof,
};
use antelope_primitives::{
    BlockExtension, ChainSpec, Checksum256, CodecError, FcDecode, FcSha256Writer, HeaderExtension,
    MAX_NUM_ARRAY_ELEMENTS, PackedTransaction, PqQc, Qc, SignedBlock, TimingSpec, Transaction,
    TransactionReceipt, TransactionReceiptTrx, WirePublicKey,
};

use crate::authority::{
    PermissionLookup, collect_candidate_pq_keys, recover_transaction_keys_for_spec,
    resolve_transaction_keys_for_spec_with_pq_bindings,
};
use crate::controller::ChainError;
use crate::trx::compute_block_action_mroot;

/// Default maximum worker threads for [`PreRecoveryPool::with_default_workers`].
pub const DEFAULT_MAX_PRE_RECOVERY_WORKERS: usize = 8;

/// Hard upper bound on OS worker threads spawned by a single [`PreRecoveryPool`].
pub const MAX_PRE_RECOVERY_WORKERS: usize = 64;

const KEY_TYPE_K1: u16 = 1 << 0;
const KEY_TYPE_R1: u16 = 1 << 1;
const KEY_TYPE_WA: u16 = 1 << 2;
const KEY_TYPE_EM: u16 = 1 << 3;
const KEY_TYPE_ED: u16 = 1 << 4;
const KEY_TYPE_MLDSA: u16 = 1 << 5;
const KEY_TYPE_LMS: u16 = 1 << 6;
const KEY_TYPE_MLDSA65: u16 = 1 << 7;
const KEY_TYPE_FNDSA512: u16 = 1 << 8;
const KEY_TYPE_FNDSA1024: u16 = 1 << 9;
const KEY_TYPE_TR: u16 = 1 << 10;

/// Captures the exact set of transaction signature key types permitted by `spec`.
#[inline]
pub(crate) fn spec_key_types_mask(spec: &ChainSpec) -> u16 {
    let mut mask = 0u16;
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
    if spec.supports_key_type("MLDSA65") {
        mask |= KEY_TYPE_MLDSA65;
    }
    if spec.supports_key_type("FNDSA512") {
        mask |= KEY_TYPE_FNDSA512;
    }
    if spec.supports_key_type("FNDSA1024") {
        mask |= KEY_TYPE_FNDSA1024;
    }
    if spec.supports_key_type("TR") {
        mask |= KEY_TYPE_TR;
    }
    mask
}

/// Returns `true` iff `spec_mask` enables fork wallet key extensions (`EM`, `ED`, or `TR`).
#[inline]
const fn mask_allows_wallet_keys(spec_mask: u16) -> bool {
    (spec_mask & (KEY_TYPE_EM | KEY_TYPE_ED | KEY_TYPE_TR)) != 0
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
    allow_wallet_keys: bool,
    spec_key_types_mask: u16,
    packed_trx_sha256: Checksum256,
    tx_id: Checksum256,
    unpacked_trx: Transaction,
    context_free_data: Vec<Vec<u8>>,
    recovered_keys: BTreeSet<WirePublicKey>,
    verified_pq_keys: Vec<([u8; 32], WirePublicKey)>,
    pq_authority_depth: u16,
}

impl PreRecoveredTx {
    /// Unpacks `packed` (handling both uncompressed and zlib-compressed transactions), computes
    /// canonical `tx_id` and `packed_trx_sha256`, and recovers all classical signing keys
    /// (`K1`, `R1`, `WA`, `EM`, `ED`, `TR`) under `CanonicalCheckMode::EnforceCanonical` gated by `spec`.
    ///
    /// Returns `Err` if unpacking fails, any signature is malformed, non-canonical, duplicated,
    /// disallowed by `spec.extensions.key_types`, or a non-recoverable post-quantum signature
    /// (`MLDSA`/`MLDSA65`/`FNDSA512`/`FNDSA1024`/`LMS`, which require [`Self::recover_with_pq_lookup`]).
    pub fn recover(
        chain_id: Checksum256,
        spec: &ChainSpec,
        packed: &PackedTransaction,
    ) -> Result<Self, ChainError> {
        Self::recover_at_block(chain_id, spec, packed, 0)
    }

    /// Unpacks `packed` and verifies BOTH classical recoverable signatures AND non-recoverable
    /// post-quantum signatures (`ML-DSA-87`, `ML-DSA-65`, `FN-DSA-512`, `FN-DSA-1024`, `LMS`)
    /// off-thread against a read-only `lookup` authority snapshot.
    ///
    /// Every verified PQ `(key_hint, WirePublicKey)` binding and `max_authority_depth` are stored
    /// privately inside the returned [`PreRecoveredTx`]. Inside [`crate::SavannaChainController`],
    /// [`Self::pq_bindings_still_valid`] checks live authority state at apply time and falls back
    /// **fail-closed** to synchronous verification if an earlier transaction in the same block
    /// mutated any referenced authority (e.g., via `eosio::updateauth`).
    pub fn recover_with_pq_lookup(
        chain_id: Checksum256,
        spec: &ChainSpec,
        packed: &PackedTransaction,
        lookup: &dyn PermissionLookup,
        max_authority_depth: u16,
    ) -> Result<Self, ChainError> {
        Self::recover_with_pq_lookup_at_block(
            chain_id,
            spec,
            packed,
            lookup,
            max_authority_depth,
            0,
        )
    }

    pub(crate) fn recover_with_pq_lookup_at_block(
        chain_id: Checksum256,
        spec: &ChainSpec,
        packed: &PackedTransaction,
        lookup: &dyn PermissionLookup,
        max_authority_depth: u16,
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
        let (recovered_keys, verified_pq_keys) =
            resolve_transaction_keys_for_spec_with_pq_bindings(
                lookup,
                &unpacked_trx,
                &packed.signatures,
                &chain_id,
                &context_free_data,
                false,
                max_authority_depth,
                spec,
                block_num,
            )?;
        let spec_mask = spec_key_types_mask(spec);
        let allow_wallet_keys = mask_allows_wallet_keys(spec_mask);
        Ok(Self {
            chain_id,
            allow_wallet_keys,
            spec_key_types_mask: spec_mask,
            packed_trx_sha256,
            tx_id,
            unpacked_trx,
            context_free_data,
            recovered_keys,
            verified_pq_keys,
            pq_authority_depth: max_authority_depth,
        })
    }

    /// Variant of [`Self::recover`] that tags any returned [`ChainError::ValidationFailed`] with
    /// `block_num` (e.g. the pending block height) so pre-execution and execution error payloads
    /// match identically.
    pub fn recover_at_block(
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
        let allow_wallet_keys = mask_allows_wallet_keys(spec_mask);
        Ok(Self {
            chain_id,
            allow_wallet_keys,
            spec_key_types_mask: spec_mask,
            packed_trx_sha256,
            tx_id,
            unpacked_trx,
            context_free_data,
            recovered_keys,
            verified_pq_keys: Vec::new(),
            pq_authority_depth: 0,
        })
    }

    /// Returns `true` iff this pre-recovered transaction includes any state-bound PQ signature
    /// verifications.
    #[must_use]
    pub fn has_pq_bindings(&self) -> bool {
        !self.verified_pq_keys.is_empty()
    }

    /// Verifies fail-closed that EVERY off-thread PQ `(key_hint -> WirePublicKey)` binding is
    /// still present identically in the live `lookup` authority graph at `max_authority_depth`.
    ///
    /// For classical-only transactions (`verified_pq_keys.is_empty()`), returns `true` in O(1)
    /// without touching `lookup`.
    #[must_use]
    pub fn pq_bindings_still_valid(
        &self,
        lookup: &dyn PermissionLookup,
        max_authority_depth: u16,
    ) -> bool {
        if self.verified_pq_keys.is_empty() {
            return true;
        }
        if self.pq_authority_depth != max_authority_depth {
            return false;
        }
        let live_candidates =
            collect_candidate_pq_keys(lookup, &self.unpacked_trx.actions, max_authority_depth);
        self.verified_pq_keys
            .iter()
            .all(|(hint, expected_pk)| live_candidates.get(hint) == Some(expected_pk))
    }

    /// Returns `true` iff ALL bound cryptographic fields (`chain_id`, `allow_wallet_keys`, exact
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
        let allow_wallet_keys = mask_allows_wallet_keys(spec_mask);
        if self.chain_id != *chain_id
            || self.spec_key_types_mask != spec_mask
            || self.allow_wallet_keys != allow_wallet_keys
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
        spec_mask: u16,
        packed_trx_sha256: &Checksum256,
    ) -> bool {
        let allow_wallet_keys = mask_allows_wallet_keys(spec_mask);
        self.chain_id == *chain_id
            && self.spec_key_types_mask == spec_mask
            && self.allow_wallet_keys == allow_wallet_keys
            && self.packed_trx_sha256 == *packed_trx_sha256
    }

    /// Chain ID bound to this pre-recovered transaction.
    #[must_use]
    pub const fn chain_id(&self) -> Checksum256 {
        self.chain_id
    }

    /// Whether wallet key extensions (`EM`/`ED`/`TR`) were enabled in the `ChainSpec` used during
    /// recovery.
    #[must_use]
    pub const fn allow_wallet_keys(&self) -> bool {
        self.allow_wallet_keys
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
    allow_wallet_keys: bool,
    spec_key_types_mask: u16,
    block_num: u32,
    block_id: Option<Checksum256>,
    is_proper_svnn: bool,
    precomputed_tx_mroot: Option<Checksum256>,
    verified_receipts: Option<Arc<Vec<TransactionReceipt>>>,
    verified_qc: Option<VerifiedQcProof>,
    verified_pq_qc: Option<VerifiedPqQcProof>,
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
            allow_wallet_keys: mask_allows_wallet_keys(spec_mask),
            spec_key_types_mask: spec_mask,
            block_num: 0,
            block_id: None,
            is_proper_svnn: false,
            precomputed_tx_mroot: None,
            verified_receipts: None,
            verified_qc: None,
            verified_pq_qc: None,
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
        Self::from_parts(chain_id, spec, 0, None, false, None, None, None, entries)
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
        verified_qc: Option<VerifiedQcProof>,
        entries: Vec<Option<PreRecoveredTx>>,
    ) -> Self {
        Self::from_parts_with_pq(
            chain_id,
            spec,
            block_num,
            block_id,
            is_proper_svnn,
            precomputed_tx_mroot,
            verified_receipts,
            verified_qc,
            None,
            entries,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_parts_with_pq(
        chain_id: Checksum256,
        spec: &ChainSpec,
        block_num: u32,
        block_id: Option<Checksum256>,
        is_proper_svnn: bool,
        precomputed_tx_mroot: Option<Checksum256>,
        verified_receipts: Option<Arc<Vec<TransactionReceipt>>>,
        verified_qc: Option<VerifiedQcProof>,
        verified_pq_qc: Option<VerifiedPqQcProof>,
        entries: Vec<Option<PreRecoveredTx>>,
    ) -> Self {
        let spec_mask = spec_key_types_mask(spec);
        let allow_wallet_keys = mask_allows_wallet_keys(spec_mask);
        let mut by_digest = HashMap::with_capacity(entries.len());
        for (idx, entry) in entries.iter().enumerate() {
            if let Some(tx) = entry
                && tx.chain_id == chain_id
                && tx.spec_key_types_mask == spec_mask
                && tx.allow_wallet_keys == allow_wallet_keys
            {
                by_digest.entry(tx.packed_trx_sha256).or_insert(idx);
            }
        }
        Self {
            chain_id,
            allow_wallet_keys,
            spec_key_types_mask: spec_mask,
            block_num,
            block_id,
            is_proper_svnn,
            precomputed_tx_mroot,
            verified_receipts,
            verified_qc,
            verified_pq_qc,
            entries,
            by_digest,
        }
    }

    /// Returns the cryptographically-bound off-thread Savanna BLS12-381 [`VerifiedQcProof`]
    /// verified for this block, if present.
    ///
    /// Inside [`crate::SavannaChainController`], `antelope_finality::verify_qc_with_proof`
    /// re-checks all 5 consensus inputs (`block_num`, `active_policy_hash`, `pending_policy_hash`,
    /// `finality_digest`, `qc_digest`) and falls back fail-closed to synchronous pairing on any
    /// mismatch.
    #[must_use]
    pub const fn verified_qc(&self) -> Option<&VerifiedQcProof> {
        self.verified_qc.as_ref()
    }

    /// Returns the cryptographically-bound off-thread Savanna post-quantum [`VerifiedPqQcProof`]
    /// verified for this block, if present.
    #[must_use]
    pub const fn verified_pq_qc(&self) -> Option<&VerifiedPqQcProof> {
        self.verified_pq_qc.as_ref()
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
        let allow_wallet_keys = mask_allows_wallet_keys(spec_mask);
        if self.chain_id != *chain_id
            || self.spec_key_types_mask != spec_mask
            || self.allow_wallet_keys != allow_wallet_keys
        {
            return None;
        }
        self.entries.get(tx_index)?.as_ref().filter(|entry| {
            entry.chain_id == *chain_id
                && entry.spec_key_types_mask == spec_mask
                && entry.allow_wallet_keys == allow_wallet_keys
        })
    }

    /// Looks up a cryptographically verified [`PreRecoveredTx`] for `(tx_index, packed)`, checking
    /// `tx_index` first in `O(1)` time and falling back to canonical `packed_trx_sha256` lookup.
    ///
    /// Fail-closed: returns `None` if `chain_id`, `spec` key-type flags (including
    /// `allow_wallet_keys`), or `packed_trx_sha256` do not match 100% identically.
    pub(crate) fn lookup_verified(
        &self,
        tx_index: usize,
        chain_id: &Checksum256,
        spec: &ChainSpec,
        packed: &PackedTransaction,
    ) -> Option<&PreRecoveredTx> {
        let spec_mask = spec_key_types_mask(spec);
        let allow_wallet_keys = mask_allows_wallet_keys(spec_mask);
        if self.chain_id != *chain_id
            || self.spec_key_types_mask != spec_mask
            || self.allow_wallet_keys != allow_wallet_keys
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

    /// Whether wallet key extensions (`EM`/`ED`/`TR`) were enabled in the `ChainSpec` used during
    /// recovery.
    #[must_use]
    pub const fn allow_wallet_keys(&self) -> bool {
        self.allow_wallet_keys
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
        self.pre_recover_block_raw_with_header(chain_id, spec, raw_signed_block, None)
    }

    /// Decodes a raw `fc::raw`-encoded `SignedBlock`, pre-recovers all classical input
    /// transactions in parallel, and (when `parent_header_state` matches `block.previous` and the
    /// block carries a Savanna QC extension) concurrently verifies the BLS12-381 QC off-thread
    /// into a fail-closed [`VerifiedQcProof`].
    pub fn pre_recover_block_raw_with_header(
        &self,
        chain_id: Checksum256,
        spec: &ChainSpec,
        raw_signed_block: &[u8],
        parent_header_state: Option<&SavannaBlockHeaderState>,
    ) -> Result<PreRecoveredBlock, ChainError> {
        let block = SignedBlock::from_fc_bytes(raw_signed_block).map_err(|e| {
            ChainError::ValidationFailed {
                block_num: 0,
                reason: format!("failed decoding SignedBlock for pre-recovery: {e}"),
            }
        })?;
        Ok(self.pre_recover_signed_block_owned_with_header(
            chain_id,
            spec,
            block,
            parent_header_state,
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
        self.pre_recover_signed_block_with_header(chain_id, spec, block, None)
    }

    /// Pre-recovers all classical input transactions in an already-decoded [`SignedBlock`] and
    /// (when `parent_header_state` matches `block.previous` and the block carries a Savanna QC
    /// extension) concurrently verifies the BLS12-381 QC off-thread into a fail-closed
    /// [`VerifiedQcProof`].
    ///
    /// For empty blocks carrying a QC, BLS12-381 pairing verification still runs off the consensus
    /// writer thread; for loaded blocks with multiple workers, QC pairing runs in parallel on a
    /// pool worker alongside transaction ECDSA recovery and `transaction_mroot` computation.
    #[must_use]
    pub fn pre_recover_signed_block_with_header(
        &self,
        chain_id: Checksum256,
        spec: &ChainSpec,
        block: &SignedBlock,
        parent_header_state: Option<&SavannaBlockHeaderState>,
    ) -> PreRecoveredBlock {
        let block_num = block.block_num();
        let block_id = block.signed_header.header.block_id().ok();
        let is_proper_svnn = block.is_proper_svnn_block();
        let qc_job = parent_header_state.and_then(|parent| resolve_block_qc_job(block, parent));
        self.pre_recover_parts(
            chain_id,
            spec,
            block_num,
            block_id,
            is_proper_svnn,
            block.transactions.clone(),
            qc_job,
        )
    }

    /// Batch-pre-recovers a contiguous sequence of [`SignedBlock`]s starting atop
    /// `parent_header_state`, speculatively advancing a non-authoritative header cursor (~5 us per
    /// block) so EVERY block's Savanna BLS12-381 QC and transaction ECDSA recoveries execute in
    /// parallel across the worker pool (including streaks of empty blocks!).
    ///
    /// Any fork mismatch, malformed header, or invalid QC degrades gracefully to `verified_qc: None`
    /// so synchronous validation in [`crate::SavannaChainController`] remains 100% fail-closed.
    #[must_use]
    pub fn pre_recover_signed_blocks_with_header(
        &self,
        chain_id: Checksum256,
        spec: &ChainSpec,
        blocks: &[SignedBlock],
        parent_header_state: &SavannaBlockHeaderState,
    ) -> Vec<PreRecoveredBlock> {
        if blocks.is_empty() {
            return Vec::new();
        }
        if blocks.len() == 1 {
            return vec![self.pre_recover_signed_block_with_header(
                chain_id,
                spec,
                &blocks[0],
                Some(parent_header_state),
            )];
        }

        // Fast sequential speculative header walk (~5 us/block) resolves exact `(Qc, Policies)`
        // for every contiguous block before fanning out heavy BLS12-381 + ECDSA work in parallel.
        let mut cursor = Some(parent_header_state.clone());
        let mut qc_jobs: Vec<Option<(Qc, ResolvedFinalizerPolicies)>> =
            Vec::with_capacity(blocks.len());
        for block in blocks {
            let job = cursor
                .as_ref()
                .and_then(|parent| resolve_block_qc_job(block, parent));
            qc_jobs.push(job);
            cursor = cursor
                .and_then(|parent| speculative_advance_header_state(&parent, block, &spec.timing));
        }

        let max_txs = blocks
            .iter()
            .map(|b| b.transactions.len())
            .max()
            .unwrap_or(0);
        let use_block_level_parallel =
            !self.workers.is_empty() && (blocks.len() >= self.worker_count || max_txs <= 2);

        if use_block_level_parallel {
            struct BlockRecoveryWorkItem {
                block_num: u32,
                block_id: Option<Checksum256>,
                is_proper_svnn: bool,
                receipts: Vec<TransactionReceipt>,
                qc_job: Option<(Qc, ResolvedFinalizerPolicies)>,
            }
            let items: Vec<BlockRecoveryWorkItem> = blocks
                .iter()
                .zip(qc_jobs)
                .map(|(block, qc_job)| BlockRecoveryWorkItem {
                    block_num: block.block_num(),
                    block_id: block.signed_header.header.block_id().ok(),
                    is_proper_svnn: block.is_proper_svnn_block(),
                    receipts: block.transactions.clone(),
                    qc_job,
                })
                .collect();
            let spec_arc = Arc::new(spec.clone());
            return self.run_parallel(Arc::new(items), move |item| {
                let verified_qc = item
                    .qc_job
                    .as_ref()
                    .and_then(|(qc, policies)| verify_qc_returning_proof(qc, policies).ok());
                let (entries, precomputed_tx_mroot, verified_receipts) =
                    recover_receipts_sequential(
                        chain_id,
                        &spec_arc,
                        item.block_num,
                        item.is_proper_svnn,
                        Arc::new(item.receipts.clone()),
                    );
                PreRecoveredBlock::from_parts(
                    chain_id,
                    &spec_arc,
                    item.block_num,
                    item.block_id,
                    item.is_proper_svnn,
                    precomputed_tx_mroot,
                    Some(verified_receipts),
                    verified_qc,
                    entries,
                )
            });
        }

        // Small batch of loaded blocks (`1 < blocks.len() < worker_count`): dispatch all QC pairing
        // jobs concurrently on background workers while overlapping tx recovery across blocks.
        let mut qc_rxs: Vec<Option<std::sync::mpsc::Receiver<Option<VerifiedQcProof>>>> =
            Vec::with_capacity(blocks.len());
        let mut sync_qcs: Vec<Option<VerifiedQcProof>> = vec![None; blocks.len()];
        if !self.workers.is_empty() {
            let mut dispatched = 0usize;
            {
                let mut q = self.shared.queue.lock().unwrap_or_else(|e| e.into_inner());
                for qc_job in qc_jobs {
                    if let Some((qc, policies)) = qc_job {
                        let (tx, rx) = std::sync::mpsc::sync_channel(1);
                        q.jobs.push_back(Box::new(move || {
                            let proof = verify_qc_returning_proof(&qc, &policies).ok();
                            let _ = tx.send(proof);
                        }));
                        qc_rxs.push(Some(rx));
                        dispatched += 1;
                    } else {
                        qc_rxs.push(None);
                    }
                }
                if dispatched == 1 {
                    self.shared.cv.notify_one();
                } else if dispatched > 1 {
                    self.shared.cv.notify_all();
                }
            }
        } else {
            for (slot, qc_job) in sync_qcs.iter_mut().zip(qc_jobs) {
                *slot = qc_job
                    .and_then(|(qc, policies)| verify_qc_returning_proof(&qc, &policies).ok());
            }
            qc_rxs.resize_with(blocks.len(), || None);
        }

        let mut out = Vec::with_capacity(blocks.len());
        for (idx, block) in blocks.iter().enumerate() {
            let block_num = block.block_num();
            let block_id = block.signed_header.header.block_id().ok();
            let is_proper_svnn = block.is_proper_svnn_block();
            let (entries, precomputed_tx_mroot, verified_receipts) = self
                .recover_receipts_with_mroot(
                    chain_id,
                    spec,
                    block_num,
                    is_proper_svnn,
                    block.transactions.clone(),
                );
            let verified_qc = match qc_rxs[idx].take() {
                Some(rx) => rx.recv().ok().flatten(),
                None => sync_qcs[idx].take(),
            };
            out.push(PreRecoveredBlock::from_parts(
                chain_id,
                spec,
                block_num,
                block_id,
                is_proper_svnn,
                precomputed_tx_mroot,
                Some(verified_receipts),
                verified_qc,
                entries,
            ));
        }
        out
    }

    fn pre_recover_signed_block_owned_with_header(
        &self,
        chain_id: Checksum256,
        spec: &ChainSpec,
        block: SignedBlock,
        parent_header_state: Option<&SavannaBlockHeaderState>,
    ) -> PreRecoveredBlock {
        let block_num = block.block_num();
        let block_id = block.signed_header.header.block_id().ok();
        let is_proper_svnn = block.is_proper_svnn_block();
        let qc_job = parent_header_state.and_then(|parent| resolve_block_qc_job(&block, parent));
        self.pre_recover_parts(
            chain_id,
            spec,
            block_num,
            block_id,
            is_proper_svnn,
            block.transactions,
            qc_job,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn pre_recover_parts(
        &self,
        chain_id: Checksum256,
        spec: &ChainSpec,
        block_num: u32,
        block_id: Option<Checksum256>,
        is_proper_svnn: bool,
        receipts: Vec<TransactionReceipt>,
        qc_job: Option<(Qc, ResolvedFinalizerPolicies)>,
    ) -> PreRecoveredBlock {
        let overlap_qc = qc_job.is_some() && !receipts.is_empty() && !self.workers.is_empty();
        let mut qc_rx: Option<std::sync::mpsc::Receiver<Option<VerifiedQcProof>>> = None;
        let mut verified_qc: Option<VerifiedQcProof> = None;

        if let Some((qc, policies)) = qc_job {
            if overlap_qc {
                let (tx, rx) = std::sync::mpsc::sync_channel(1);
                {
                    let mut q = self.shared.queue.lock().unwrap_or_else(|e| e.into_inner());
                    q.jobs.push_back(Box::new(move || {
                        let proof = verify_qc_returning_proof(&qc, &policies).ok();
                        let _ = tx.send(proof);
                    }));
                    self.shared.cv.notify_one();
                }
                qc_rx = Some(rx);
            } else {
                verified_qc = verify_qc_returning_proof(&qc, &policies).ok();
            }
        }

        let (entries, precomputed_tx_mroot, verified_receipts) =
            self.recover_receipts_with_mroot(chain_id, spec, block_num, is_proper_svnn, receipts);

        if let Some(rx) = qc_rx {
            verified_qc = rx.recv().ok().flatten();
        }

        PreRecoveredBlock::from_parts(
            chain_id,
            spec,
            block_num,
            block_id,
            is_proper_svnn,
            precomputed_tx_mroot,
            Some(verified_receipts),
            verified_qc,
            entries,
        )
    }

    /// Pre-verifies a slice of [`PackedTransaction`]s (supporting BOTH classical recoverable and
    /// post-quantum `ML-DSA-87`/`ML-DSA-65`/`FN-DSA-512`/`FN-DSA-1024`/`LMS` signatures) in
    /// parallel using bounded `std::thread::scope` against a shared read-only `lookup` snapshot.
    #[must_use]
    pub fn pre_verify_transactions_with_pq<L: PermissionLookup + Sync>(
        &self,
        chain_id: Checksum256,
        spec: &ChainSpec,
        txs: &[PackedTransaction],
        lookup: &L,
        max_authority_depth: u16,
    ) -> Vec<Result<PreRecoveredTx, ChainError>> {
        if txs.is_empty() {
            return Vec::new();
        }
        let workers = self.worker_count.min(txs.len()).max(1);
        if workers <= 1 || txs.len() == 1 {
            return txs
                .iter()
                .map(|p| {
                    PreRecoveredTx::recover_with_pq_lookup(
                        chain_id,
                        spec,
                        p,
                        lookup,
                        max_authority_depth,
                    )
                })
                .collect();
        }
        let next = AtomicUsize::new(0);
        let results: Mutex<Vec<Option<Result<PreRecoveredTx, ChainError>>>> =
            Mutex::new((0..txs.len()).map(|_| None).collect());
        thread::scope(|scope| {
            for _ in 0..workers.saturating_sub(1) {
                let next_ref = &next;
                let res_ref = &results;
                scope.spawn(move || {
                    loop {
                        let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                        if idx >= txs.len() {
                            break;
                        }
                        let r = PreRecoveredTx::recover_with_pq_lookup(
                            chain_id,
                            spec,
                            &txs[idx],
                            lookup,
                            max_authority_depth,
                        );
                        res_ref.lock().unwrap_or_else(|e| e.into_inner())[idx] = Some(r);
                    }
                });
            }
            loop {
                let idx = next.fetch_add(1, Ordering::Relaxed);
                if idx >= txs.len() {
                    break;
                }
                let r = PreRecoveredTx::recover_with_pq_lookup(
                    chain_id,
                    spec,
                    &txs[idx],
                    lookup,
                    max_authority_depth,
                );
                results.lock().unwrap_or_else(|e| e.into_inner())[idx] = Some(r);
            }
        });
        results
            .into_inner()
            .unwrap_or_else(|e| e.into_inner())
            .into_iter()
            .map(|opt| opt.expect("every tx slot populated"))
            .collect()
    }

    /// Pre-verifies all input transactions (classical AND post-quantum) in `block` in parallel
    /// across `self.worker_count` scoped threads against a read-only `lookup` snapshot, and
    /// optionally verifies any attached `BlockExtension::PqQuorumCertificate` (ID 4) against
    /// `parent_pq_finality` into an opaque [`VerifiedPqQcProof`].
    #[must_use]
    pub fn pre_verify_signed_block_with_pq<L: PermissionLookup + Sync>(
        &self,
        chain_id: Checksum256,
        spec: &ChainSpec,
        block: &SignedBlock,
        lookup: &L,
        max_authority_depth: u16,
        parent_pq_finality: Option<&PqFinalityState>,
    ) -> PreRecoveredBlock {
        let block_num = block.block_num();
        let block_id = block.signed_header.header.block_id().ok();
        let is_proper_svnn = block.is_proper_svnn_block();
        let receipts = Arc::new(block.transactions.clone());
        let tx_count = receipts.len();

        let verified_pq_qc = parent_pq_finality.and_then(|pq_state| {
            let pq_qc: PqQc = block.block_extensions.iter().find_map(|ext| {
                if let Ok(BlockExtension::PqQuorumCertificate(boxed)) =
                    BlockExtension::from_extension(ext)
                {
                    Some(boxed.qc)
                } else {
                    None
                }
            })?;
            let resolved = pq_state.policies_for_block(pq_qc.block_num).ok()?;
            let effective_pending = if pq_qc.pending_policy_sig.is_some() {
                resolved.pending_policy.as_deref()
            } else {
                None
            };
            verify_pq_qc_returning_proof(
                &pq_qc,
                &resolved.active_policy,
                effective_pending,
                &resolved.finality_digest,
            )
            .ok()
        });

        let mut entries: Vec<Option<PreRecoveredTx>> = vec![None; tx_count];
        let mut precomputed_tx_mroot: Option<Checksum256> = None;
        if tx_count > 0 {
            let workers = self.worker_count.min(tx_count).max(1);
            let next = AtomicUsize::new(0);
            let out_slots: Mutex<Vec<Option<PreRecoveredTx>>> = Mutex::new(vec![None; tx_count]);
            let receipt_digests: Mutex<Vec<Option<Checksum256>>> = Mutex::new(vec![None; tx_count]);
            thread::scope(|scope| {
                for _ in 0..workers.saturating_sub(1) {
                    let next_ref = &next;
                    let slots_ref = &out_slots;
                    let digests_ref = &receipt_digests;
                    let receipts_ref = &receipts;
                    scope.spawn(move || {
                        loop {
                            let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                            if idx >= tx_count {
                                break;
                            }
                            let receipt = &receipts_ref[idx];
                            let d = receipt.digest().ok();
                            let pre = match &receipt.trx {
                                TransactionReceiptTrx::Packed(packed) => {
                                    PreRecoveredTx::recover_with_pq_lookup_at_block(
                                        chain_id,
                                        spec,
                                        packed,
                                        lookup,
                                        max_authority_depth,
                                        block_num,
                                    )
                                    .ok()
                                }
                                TransactionReceiptTrx::Id(_) => None,
                            };
                            if let Some(dig) = d {
                                digests_ref.lock().unwrap_or_else(|e| e.into_inner())[idx] =
                                    Some(dig);
                            }
                            slots_ref.lock().unwrap_or_else(|e| e.into_inner())[idx] = pre;
                        }
                    });
                }
                loop {
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    if idx >= tx_count {
                        break;
                    }
                    let receipt = &receipts[idx];
                    let d = receipt.digest().ok();
                    let pre = match &receipt.trx {
                        TransactionReceiptTrx::Packed(packed) => {
                            PreRecoveredTx::recover_with_pq_lookup_at_block(
                                chain_id,
                                spec,
                                packed,
                                lookup,
                                max_authority_depth,
                                block_num,
                            )
                            .ok()
                        }
                        TransactionReceiptTrx::Id(_) => None,
                    };
                    if let Some(dig) = d {
                        receipt_digests.lock().unwrap_or_else(|e| e.into_inner())[idx] = Some(dig);
                    }
                    out_slots.lock().unwrap_or_else(|e| e.into_inner())[idx] = pre;
                }
            });
            entries = out_slots.into_inner().unwrap_or_else(|e| e.into_inner());
            let digs = receipt_digests
                .into_inner()
                .unwrap_or_else(|e| e.into_inner());
            if digs.iter().all(Option::is_some) {
                let all_digs: Vec<Checksum256> = digs.into_iter().flatten().collect();
                precomputed_tx_mroot = match all_digs.as_slice() {
                    [] => Some(Checksum256::ZERO),
                    [only] => Some(*only),
                    many => Some(compute_block_action_mroot(many, is_proper_svnn)),
                };
            }
        } else {
            precomputed_tx_mroot = Some(Checksum256::ZERO);
        }

        PreRecoveredBlock::from_parts_with_pq(
            chain_id,
            spec,
            block_num,
            block_id,
            is_proper_svnn,
            precomputed_tx_mroot,
            Some(receipts),
            None,
            verified_pq_qc,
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
            return recover_receipts_sequential(
                chain_id,
                spec,
                block_num,
                is_proper_svnn,
                receipts_arc,
            );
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

fn extract_block_qc(block: &SignedBlock) -> Option<Qc> {
    for ext in &block.block_extensions {
        if let Ok(BlockExtension::QuorumCertificate(qc_ext)) = BlockExtension::from_extension(ext) {
            return Some(qc_ext.qc);
        }
    }
    None
}

fn resolve_block_qc_job(
    block: &SignedBlock,
    parent_header_state: &SavannaBlockHeaderState,
) -> Option<(Qc, ResolvedFinalizerPolicies)> {
    if block.signed_header.header.previous != parent_header_state.block_id() {
        return None;
    }
    let qc = extract_block_qc(block)?;
    let policies = parent_header_state
        .get_finalizer_policies(qc.block_num)
        .ok()?;
    Some((qc, policies))
}

/// Speculatively advances a Savanna [`SavannaBlockHeaderState`] across `block` without verifying
/// BLS12-381 quorum certificates or producer ECDSA signatures (~5 us/block).
///
/// Strictly non-authoritative: used solely to pipeline off-thread [`VerifiedQcProof`]
/// pre-verification across multi-block P2P/sync/replay windows. Every resulting
/// [`VerifiedQcProof`] is cryptographically re-checked fail-closed against all 5 authoritative
/// consensus inputs inside [`crate::SavannaChainController`].
#[must_use]
pub fn speculative_advance_header_state(
    parent: &SavannaBlockHeaderState,
    block: &SignedBlock,
    timing: &TimingSpec,
) -> Option<SavannaBlockHeaderState> {
    let header = &block.signed_header.header;
    if header.previous != parent.block_id() || header.is_legacy_block() {
        return None;
    }
    let expected_block_id = header.block_id().ok()?;
    let header_exts = header.validate_and_extract_header_extensions().ok()?;
    let mut new_protocol_feature_activations = Vec::new();
    let mut finality_ext = None;
    for ext in header_exts {
        match ext {
            HeaderExtension::ProtocolFeatureActivation(pfa) => {
                new_protocol_feature_activations.extend(pfa.protocol_features);
            }
            HeaderExtension::Finality(f_ext) => {
                finality_ext = Some(f_ext);
            }
            _ => return None,
        }
    }
    let f_ext = finality_ext?;
    let new_proposer_policy = match &f_ext.new_proposer_policy_diff {
        Some(diff) => Some(
            parent
                .last_proposed_proposer_policy()
                .apply_diff(diff)
                .ok()?,
        ),
        None => None,
    };
    let new_finalizer_policy = match &f_ext.new_finalizer_policy_diff {
        Some(diff) => Some(
            parent
                .last_proposed_finalizer_policy()
                .apply_diff(diff)
                .ok()?,
        ),
        None => None,
    };
    let input = NextHeaderBuildInput {
        timestamp: header.timestamp,
        producer: header.producer,
        transaction_mroot: header.transaction_mroot,
        qc_claim: QcClaim::from(f_ext.qc_claim),
        finality_mroot_claim: header.action_mroot,
        new_protocol_feature_activations,
        new_proposer_policy,
        new_finalizer_policy,
    };
    let applied = parent.build_next_header_state(input, timing).ok()?;
    (applied.block_id == expected_block_id).then_some(applied.state)
}

fn recover_receipts_sequential(
    chain_id: Checksum256,
    spec: &ChainSpec,
    block_num: u32,
    is_proper_svnn: bool,
    receipts_arc: Arc<Vec<TransactionReceipt>>,
) -> (
    Vec<Option<PreRecoveredTx>>,
    Option<Checksum256>,
    Arc<Vec<TransactionReceipt>>,
) {
    if receipts_arc.is_empty() {
        return (Vec::new(), Some(Checksum256::ZERO), receipts_arc);
    }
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
    (entries, mroot, receipts_arc)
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
                ..ForkExtensions::default()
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

    #[test]
    fn offthread_savanna_qc_preverification_empty_loaded_batch_and_fail_closed() {
        use core::str::FromStr;

        use antelope_crypto::{
            bls_aggregate_signatures, bls_public_key_from_secret, bls_secret_key_from_seed,
            bls_sign, sign_k1_compact,
        };
        use antelope_primitives::{
            BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, DynamicBitset,
            FinalityExtension, FinalizerAuthority, FinalizerPolicy, KeyWeight, Name,
            ProducerAuthority, ProducerAuthoritySchedule, QcSig, QuorumCertificateExtension,
            SignedBlockHeader, TransactionReceiptHeader, TransactionStatus, WireBlsSignature,
        };

        let chain_id = Checksum256([0x77u8; 32]);
        let spec = test_spec(chain_id, vec![]);
        let timing = spec.timing;

        let prod_sk_bytes = [0x27u8; 32];
        let prod_sk = PrivateKey::K1(prod_sk_bytes);
        let prod_pk = prod_sk.public_key();
        let prod_name = Name::from_str("eosio").expect("name");
        let schedule = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![ProducerAuthority {
                producer_name: prod_name,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: prod_pk,
                        weight: 1,
                    }],
                }),
            }],
        };

        let make_fin = |seed_byte: u8| {
            let sk = bls_secret_key_from_seed(&[seed_byte; 32]).expect("bls sk");
            let pk = bls_public_key_from_secret(&sk).expect("bls pk");
            (
                sk,
                FinalizerAuthority {
                    description: format!("fin-{seed_byte}"),
                    weight: 1,
                    public_key: pk.into(),
                },
            )
        };
        let (fin_sk0, fin0) = make_fin(1);
        let (fin_sk1, fin1) = make_fin(2);
        let (_fin_sk2, fin2) = make_fin(3);
        let genesis_policy = FinalizerPolicy {
            generation: 1,
            threshold: 2,
            finalizers: vec![fin0, fin1, fin2],
        };
        let fin_diff = FinalizerPolicy::default()
            .create_diff(&genesis_policy)
            .expect("genesis diff");

        let mut prev_id = [0x01u8; 32];
        prev_id[0..4].copy_from_slice(&9u32.to_be_bytes());
        let genesis_header = BlockHeader {
            timestamp: BlockSlot::new(1000),
            producer: prod_name,
            confirmed: 0,
            previous: Checksum256(prev_id),
            transaction_mroot: Checksum256::ZERO,
            action_mroot: Checksum256([0xABu8; 32]),
            schedule_version: 1,
            new_producers: None,
            header_extensions: vec![
                HeaderExtension::Finality(FinalityExtension {
                    qc_claim: antelope_primitives::QcClaim {
                        block_num: 10,
                        is_strong_qc: false,
                    },
                    new_finalizer_policy_diff: Some(fin_diff),
                    new_proposer_policy_diff: None,
                })
                .to_extension()
                .expect("ext"),
            ],
        };
        let s10 = SavannaBlockHeaderState::from_savanna_genesis(
            genesis_header,
            BTreeSet::new(),
            schedule,
        )
        .expect("s10 genesis");

        let make_strong_qc = |target: &SavannaBlockHeaderState| -> Qc {
            let mut bits = DynamicBitset::new(3);
            bits.set(0, true);
            bits.set(1, true);
            Qc {
                block_num: target.block_num(),
                active_policy_sig: QcSig {
                    strong_votes: Some(bits),
                    weak_votes: None,
                    sig: WireBlsSignature::from(
                        bls_aggregate_signatures(&[
                            bls_sign(&fin_sk0, target.strong_digest().as_bytes()).expect("s0"),
                            bls_sign(&fin_sk1, target.strong_digest().as_bytes()).expect("s1"),
                        ])
                        .expect("agg"),
                    ),
                },
                pending_policy_sig: None,
            }
        };

        let tx_sk = PrivateKey::K1([0x51u8; 32]);
        let build_signed_block = |parent: &SavannaBlockHeaderState,
                                  slot: u32,
                                  action_mroot: Checksum256,
                                  qc_claim: antelope_primitives::QcClaim,
                                  qc_opt: Option<Qc>,
                                  tx_count: usize|
         -> SignedBlock {
            let transactions: Vec<TransactionReceipt> = (0..tx_count)
                .map(|i| TransactionReceipt {
                    header: TransactionReceiptHeader {
                        status: TransactionStatus::Executed,
                        cpu_usage_us: 100 + i as u32,
                        net_usage_words: VarUint32(16),
                    },
                    trx: TransactionReceiptTrx::Packed(Box::new(make_signed_tx(
                        &chain_id,
                        &tx_sk,
                        (slot as u64) * 100 + i as u64,
                        CompressionType::None,
                        vec![],
                    ))),
                })
                .collect();
            let f_ext = FinalityExtension {
                qc_claim,
                new_finalizer_policy_diff: None,
                new_proposer_policy_diff: None,
            };
            let mut block = SignedBlock {
                signed_header: SignedBlockHeader {
                    header: BlockHeader {
                        timestamp: BlockSlot::new(slot),
                        producer: prod_name,
                        confirmed: 0,
                        previous: parent.block_id(),
                        transaction_mroot: Checksum256::ZERO,
                        action_mroot,
                        schedule_version: BlockHeader::PROPER_SVNN_SCHEDULE_VERSION,
                        new_producers: None,
                        header_extensions: vec![
                            HeaderExtension::Finality(f_ext)
                                .to_extension()
                                .expect("fext"),
                        ],
                    },
                    producer_signature: WireSignature::K1([0u8; 65]),
                },
                transactions,
                block_extensions: match qc_opt {
                    Some(qc) => vec![
                        BlockExtension::QuorumCertificate(Box::new(QuorumCertificateExtension {
                            qc,
                        }))
                        .to_extension()
                        .expect("qc ext"),
                    ],
                    None => Vec::new(),
                },
            };
            block.signed_header.header.transaction_mroot =
                block.compute_transaction_mroot().expect("mroot");
            let id = block.signed_header.header.block_id().expect("id");
            let sig = sign_k1_compact(&prod_sk_bytes, &id).expect("sign block");
            block.signed_header.producer_signature = WireSignature::K1(sig);
            block
        };

        // Block 11: empty block, repeats genesis claim (no QC).
        let blk11 = build_signed_block(
            &s10,
            1001,
            Checksum256::ZERO,
            antelope_primitives::QcClaim {
                block_num: 10,
                is_strong_qc: false,
            },
            None,
            0,
        );
        let s11 = s10
            .apply_block_header(&blk11.signed_header, &blk11.block_extensions, &timing)
            .expect("apply 11")
            .state;

        // Block 12: EMPTY block carrying Strong QC over block 11.
        let qc11 = make_strong_qc(&s11);
        let blk12 = build_signed_block(
            &s11,
            1002,
            Checksum256([0x12u8; 32]),
            antelope_primitives::QcClaim {
                block_num: 11,
                is_strong_qc: true,
            },
            Some(qc11.clone()),
            0,
        );
        let s12 = s11
            .apply_block_header(&blk12.signed_header, &blk12.block_extensions, &timing)
            .expect("apply 12")
            .state;

        // Block 13: LOADED block (4 txs) carrying Strong QC over block 12.
        let qc12 = make_strong_qc(&s12);
        let blk13 = build_signed_block(
            &s12,
            1003,
            Checksum256([0x13u8; 32]),
            antelope_primitives::QcClaim {
                block_num: 12,
                is_strong_qc: true,
            },
            Some(qc12),
            4,
        );
        let s13 = s12
            .apply_block_header(&blk13.signed_header, &blk13.block_extensions, &timing)
            .expect("apply 13")
            .state;

        // Block 14: EMPTY block carrying Strong QC over block 13 (advances LIB!).
        let qc13 = make_strong_qc(&s13);
        let blk14 = build_signed_block(
            &s13,
            1004,
            Checksum256([0x14u8; 32]),
            antelope_primitives::QcClaim {
                block_num: 13,
                is_strong_qc: true,
            },
            Some(qc13),
            0,
        );
        let s14 = s13
            .apply_block_header(&blk14.signed_header, &blk14.block_extensions, &timing)
            .expect("apply 14")
            .state;

        // 1. Speculative header walk must match authoritative header state bit-for-bit.
        let spec11 = speculative_advance_header_state(&s10, &blk11, &timing).expect("spec11");
        let spec12 = speculative_advance_header_state(&spec11, &blk12, &timing).expect("spec12");
        let spec13 = speculative_advance_header_state(&spec12, &blk13, &timing).expect("spec13");
        let spec14 = speculative_advance_header_state(&spec13, &blk14, &timing).expect("spec14");
        assert_eq!(spec11.block_id(), s11.block_id());
        assert_eq!(spec12.strong_digest(), s12.strong_digest());
        assert_eq!(spec13.strong_digest(), s13.strong_digest());
        assert_eq!(spec14.strong_digest(), s14.strong_digest());
        assert_eq!(spec14.last_final_block_num(), s14.last_final_block_num());

        // 2. Single-block off-thread QC pre-verification works on BOTH empty & loaded blocks.
        let pool = PreRecoveryPool::new(4);
        let pre12 = pool.pre_recover_signed_block_with_header(chain_id, &spec, &blk12, Some(&s11));
        assert!(pre12.verified_qc().is_some());
        assert_eq!(pre12.total_transactions(), 0);
        let applied12 = s11
            .apply_block_header_with_feature_validator_and_verified_qc(
                &blk12.signed_header,
                &blk12.block_extensions,
                &timing,
                pre12.verified_qc(),
                |_, _, _| Ok(()),
            )
            .expect("apply 12 with off-thread QC proof");
        assert_eq!(applied12.block_id, s12.block_id());

        let pre13 = pool.pre_recover_signed_block_with_header(chain_id, &spec, &blk13, Some(&s12));
        assert!(pre13.verified_qc().is_some());
        assert_eq!(pre13.recovered_count(), 4);
        let applied13 = s12
            .apply_block_header_with_feature_validator_and_verified_qc(
                &blk13.signed_header,
                &blk13.block_extensions,
                &timing,
                pre13.verified_qc(),
                |_, _, _| Ok(()),
            )
            .expect("apply 13 with off-thread QC proof");
        assert_eq!(applied13.block_id, s13.block_id());

        // 3. Batch parallel pre-recovery across contiguous mixed empty/loaded blocks.
        let batch = pool.pre_recover_signed_blocks_with_header(
            chain_id,
            &spec,
            &[blk11.clone(), blk12.clone(), blk13.clone(), blk14.clone()],
            &s10,
        );
        assert_eq!(batch.len(), 4);
        assert!(batch[0].verified_qc().is_none()); // blk11 repeats genesis claim (no QC)
        assert!(batch[1].verified_qc().is_some()); // blk12 empty with QC
        assert!(batch[2].verified_qc().is_some()); // blk13 loaded with QC
        assert_eq!(batch[2].recovered_count(), 4);
        assert!(batch[3].verified_qc().is_some()); // blk14 empty with QC

        // 4. Fail-closed adversarial checks:
        //    (a) Wrong parent header state yields `None` (no bogus proof).
        let wrong_parent =
            pool.pre_recover_signed_block_with_header(chain_id, &spec, &blk13, Some(&s10));
        assert!(wrong_parent.verified_qc().is_none());

        //    (b) Tampered QC signature yields `None` off-thread AND is rejected synchronously.
        let mut tampered_blk13 = blk13.clone();
        let mut bad_qc = qc11; // valid on-curve G2 signature from a DIFFERENT block (#11)!
        bad_qc.block_num = 12;
        tampered_blk13.block_extensions = vec![
            BlockExtension::QuorumCertificate(Box::new(QuorumCertificateExtension { qc: bad_qc }))
                .to_extension()
                .expect("bad qc ext"),
        ];
        let bad_pre =
            pool.pre_recover_signed_block_with_header(chain_id, &spec, &tampered_blk13, Some(&s12));
        assert!(bad_pre.verified_qc().is_none());
        // Passing an authentic proof from block 12 against tampered block 13 MUST fail closed!
        assert!(
            s12.apply_block_header_with_feature_validator_and_verified_qc(
                &tampered_blk13.signed_header,
                &tampered_blk13.block_extensions,
                &timing,
                pre12.verified_qc(),
                |_, _, _| Ok(()),
            )
            .is_err()
        );
    }

    #[test]
    fn wallet_key_mask_covers_em_ed_and_tr() {
        let chain_id = Checksum256([0x42u8; 32]);
        let core_spec = test_spec(chain_id, vec!["K1".into(), "R1".into(), "WA".into()]);
        assert!(!mask_allows_wallet_keys(spec_key_types_mask(&core_spec)));
        assert!(!PreRecoveredBlock::empty(chain_id, &core_spec).allow_wallet_keys());

        for wallet_type in ["EM", "ED", "TR"] {
            let spec = test_spec(
                chain_id,
                vec!["K1".into(), "R1".into(), "WA".into(), wallet_type.into()],
            );
            let mask = spec_key_types_mask(&spec);
            assert!(
                mask_allows_wallet_keys(mask),
                "{wallet_type} must enable wallet key flag"
            );
            assert!(PreRecoveredBlock::empty(chain_id, &spec).allow_wallet_keys());
        }
    }
}

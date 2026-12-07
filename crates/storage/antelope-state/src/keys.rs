//! Consensus secondary-index key ordering helpers and canonical B+tree key encoders
//! matching Spring chainbase (`e6a99f68b`):
//! - [`Float64Key`]: rejects NaN on store/update/lookup (`preconditions.hpp:158-163`),
//!   orders using IEEE-754 `<` (`-0.0 == +0.0`, tie-breaking by `primary_key`) while
//!   preserving exact stored sign bits (`0x8000_0000_0000_0000` vs `0x0000_0000_0000_0000`).
//! - [`Float128Key`]: rejects all IEEE-754 binary128 NaNs, orders using exact Berkeley
//!   SoftFloat 3e `f128_lt` (`-0.0 == +0.0`, tie-breaking by `primary_key`) while
//!   preserving exact 16-byte stored IEEE-754 bits.
//! - [`Key256`]: compares as `(u128, u128)` matching `std::array<uint128_t, 2>`, with
//!   explicit SHiP per-half 16-byte reversal normalization (`serialization.hpp:263-271`).

use core::borrow::Borrow;
use core::cmp::Ordering;
use core::hash::{Hash, Hasher};
use core::ops::Deref;

use antelope_softfloat::{F128Bits, f128_lt};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error returned when constructing a consensus secondary index key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SecondaryKeyError {
    /// Antelope rejects NaN values in `db_idx_double_*`
    /// (`store`, `update`, `find_secondary`, `lowerbound`, `upperbound`).
    #[error("NaN is forbidden as a double secondary index key (bits=0x{bits:016x})")]
    NanKey {
        /// Raw IEEE-754 binary64 bit pattern.
        bits: u64,
    },
    /// Antelope rejects NaN values in `db_idx_long_double_*`
    /// (`store`, `update`, `find_secondary`, `lowerbound`, `upperbound`).
    #[error("NaN is forbidden as a long-double secondary index key")]
    NanKey128 {
        /// Raw little-endian IEEE-754 binary128 bit pattern.
        bits: [u8; 16],
    },
}

/// Consensus-ordered `index_double_object` secondary key.
///
/// Unlike Rust's `f64::total_cmp` (which strictly orders `-0.0 < +0.0`), Spring's
/// `soft_double_less` (`f64_lt`) treats `-0.0` and `+0.0` as equivalent so tuples
/// `(t_id, secondary_key, primary_key)` tie-break by `primary_key` while still
/// storing the exact raw IEEE-754 bit pattern.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Float64Key {
    bits: u64,
}

impl Float64Key {
    /// Negative zero raw bit pattern (`-0.0_f64`).
    pub const NEG_ZERO_BITS: u64 = 0x8000_0000_0000_0000;
    /// Positive zero raw bit pattern (`+0.0_f64`).
    pub const POS_ZERO_BITS: u64 = 0x0000_0000_0000_0000;

    /// Constructs a [`Float64Key`] from raw IEEE-754 bits, rejecting all NaNs.
    pub fn from_bits(bits: u64) -> Result<Self, SecondaryKeyError> {
        if f64::from_bits(bits).is_nan() {
            return Err(SecondaryKeyError::NanKey { bits });
        }
        Ok(Self { bits })
    }

    /// Constructs a [`Float64Key`] from an `f64`, rejecting all NaNs.
    pub fn new(value: f64) -> Result<Self, SecondaryKeyError> {
        Self::from_bits(value.to_bits())
    }

    /// Returns the exact stored IEEE-754 bit pattern (preserving `-0.0` vs `+0.0`).
    #[must_use]
    pub const fn to_bits(self) -> u64 {
        self.bits
    }

    /// Returns the numeric `f64` value.
    #[must_use]
    pub fn to_f64(self) -> f64 {
        f64::from_bits(self.bits)
    }

    /// Normalizes `-0.0` to `+0.0` solely for ordering comparisons while keeping
    /// `self.bits` unmodified for persistence and serialization.
    #[must_use]
    const fn canonical_order_bits(self) -> u64 {
        if self.bits == Self::NEG_ZERO_BITS {
            Self::POS_ZERO_BITS
        } else {
            self.bits
        }
    }

    /// Encodes this key into an 8-byte big-endian byte-lexicographic sortable prefix
    /// matching Spring's `f64_lt` (`-0.0 == +0.0`, negative values inverted).
    #[must_use]
    pub const fn to_sortable_bytes(self) -> [u8; 8] {
        let norm = self.canonical_order_bits();
        let sortable = if (norm & (1u64 << 63)) != 0 {
            !norm
        } else {
            norm ^ (1u64 << 63)
        };
        sortable.to_be_bytes()
    }
}

impl PartialEq for Float64Key {
    fn eq(&self, other: &Self) -> bool {
        self.canonical_order_bits() == other.canonical_order_bits()
    }
}

impl Eq for Float64Key {}

impl PartialOrd for Float64Key {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Float64Key {
    fn cmp(&self, other: &Self) -> Ordering {
        let a = f64::from_bits(self.canonical_order_bits());
        let b = f64::from_bits(other.canonical_order_bits());
        // Both values are guaranteed non-NaN and `-0.0` has been folded to `+0.0`,
        // so `total_cmp` matches IEEE-754 `<` / `f64_lt` exactly.
        a.total_cmp(&b)
    }
}

/// Consensus-ordered `index_long_double_object` secondary key (IEEE-754 binary128).
///
/// Mirrors Spring's `soft_long_double_less` (`f128_lt` from Berkeley SoftFloat 3e):
/// rejects all quiet/signaling binary128 NaNs, treats `-0.0 == +0.0` so ties break
/// strictly by `primary_key`, and preserves exact 16-byte raw IEEE-754 bit patterns.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Float128Key {
    bits: [u8; 16],
}

impl Float128Key {
    /// Negative zero raw little-endian binary128 bit pattern (`-0.0f128`).
    pub const NEG_ZERO_BYTES: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80];
    /// Positive zero raw little-endian binary128 bit pattern (`+0.0f128`).
    pub const POS_ZERO_BYTES: [u8; 16] = [0u8; 16];

    /// Constructs a [`Float128Key`] from raw little-endian IEEE-754 binary128 bytes,
    /// rejecting all quiet and signaling NaNs.
    pub fn from_bytes(bits: [u8; 16]) -> Result<Self, SecondaryKeyError> {
        let f = F128Bits::from_u128(u128::from_le_bytes(bits));
        if f.is_nan() {
            return Err(SecondaryKeyError::NanKey128 { bits });
        }
        Ok(Self { bits })
    }

    /// Constructs a [`Float128Key`] from a little-endian `u128` bit pattern.
    pub fn from_u128(bits: u128) -> Result<Self, SecondaryKeyError> {
        Self::from_bytes(bits.to_le_bytes())
    }

    /// Constructs a [`Float128Key`] from [`F128Bits`], rejecting all NaNs.
    pub fn from_f128_bits(bits: F128Bits) -> Result<Self, SecondaryKeyError> {
        Self::from_u128(bits.to_u128())
    }

    /// Returns the exact stored 16-byte little-endian IEEE-754 binary128 bit pattern
    /// (preserving `-0.0` vs `+0.0`).
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 16] {
        self.bits
    }

    /// Returns the raw `u128` representation of the stored IEEE-754 binary128 bits.
    #[must_use]
    pub const fn to_u128(self) -> u128 {
        u128::from_le_bytes(self.bits)
    }

    /// Returns the [`F128Bits`] representation.
    #[must_use]
    pub const fn to_f128_bits(self) -> F128Bits {
        F128Bits::from_u128(self.to_u128())
    }

    #[must_use]
    const fn canonical_order_u128(self) -> u128 {
        let raw = u128::from_le_bytes(self.bits);
        if raw == (1u128 << 127) { 0 } else { raw }
    }

    /// Encodes this key into a 16-byte big-endian byte-lexicographic sortable prefix
    /// matching Spring's `f128_lt` (`-0.0 == +0.0`, negative values inverted).
    #[must_use]
    pub const fn to_sortable_bytes(self) -> [u8; 16] {
        let norm = self.canonical_order_u128();
        let sortable = if (norm & (1u128 << 127)) != 0 {
            !norm
        } else {
            norm ^ (1u128 << 127)
        };
        sortable.to_be_bytes()
    }
}

impl PartialEq for Float128Key {
    fn eq(&self, other: &Self) -> bool {
        self.canonical_order_u128() == other.canonical_order_u128()
    }
}

impl Eq for Float128Key {}

impl PartialOrd for Float128Key {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Float128Key {
    fn cmp(&self, other: &Self) -> Ordering {
        let a = self.to_f128_bits();
        let b = other.to_f128_bits();
        if f128_lt(a, b) {
            Ordering::Less
        } else if f128_lt(b, a) {
            Ordering::Greater
        } else {
            Ordering::Equal
        }
    }
}

/// Consensus `key256_t` (`std::array<uint128_t, 2>`) ordered numerically as `(u128, u128)`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct Key256(pub [u128; 2]);

impl Key256 {
    /// Constructs a [`Key256`] from raw chainbase / snapshot little-endian bytes
    /// (two consecutive little-endian `u128` words).
    #[must_use]
    pub fn from_le_bytes(bytes: [u8; 32]) -> Self {
        let mut lo = [0u8; 16];
        let mut hi = [0u8; 16];
        lo.copy_from_slice(&bytes[..16]);
        hi.copy_from_slice(&bytes[16..]);
        Self([u128::from_le_bytes(lo), u128::from_le_bytes(hi)])
    }

    /// Encodes as raw chainbase / snapshot little-endian bytes (`[u128; 2]`).
    #[must_use]
    pub fn to_le_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[..16].copy_from_slice(&self.0[0].to_le_bytes());
        out[16..].copy_from_slice(&self.0[1].to_le_bytes());
        out
    }

    /// Encodes into a 32-byte big-endian byte-lexicographic sortable key matching
    /// `std::array<uint128_t, 2>` lexicographic ordering `(self.0[0], self.0[1])`.
    #[must_use]
    pub fn to_sortable_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[..16].copy_from_slice(&self.0[0].to_be_bytes());
        out[16..].copy_from_slice(&self.0[1].to_be_bytes());
        out
    }

    /// Converts to SHiP `contract_index256` wire bytes, which reverse each 16-byte
    /// half independently (`libraries/state_history/include/eosio/state_history/serialization.hpp:263-271`).
    #[must_use]
    pub fn to_ship_bytes(self) -> [u8; 32] {
        let mut out = self.to_le_bytes();
        out[..16].reverse();
        out[16..].reverse();
        out
    }

    /// Decodes from SHiP `contract_index256` wire bytes (reversing each 16-byte half back to LE).
    #[must_use]
    pub fn from_ship_bytes(mut bytes: [u8; 32]) -> Self {
        bytes[..16].reverse();
        bytes[16..].reverse();
        Self::from_le_bytes(bytes)
    }
}

// ============================================================================
// Zero-allocation inline stack key buffer (covers 100% of Antelope consensus keys)
// ============================================================================

/// Maximum byte length stored inline on the stack inside [`StackKey`] without heap
/// allocation (`64` bytes covers every Antelope chainbase table and secondary index,
/// up to `Index256BySecondary` at 64 bytes).
pub const INLINE_KEY_MAX_LEN: usize = 64;

/// Zero-heap-allocation inline key buffer (`<= 64` bytes inline) with transparent heap
/// spillover for oversized non-consensus metadata keys (`> 64` bytes).
///
/// Implements [`Borrow<[u8]>`], [`Ord`], [`Eq`], and [`Hash`] identically to `[u8]`, so
/// `BTreeMap<StackKey, _>` and `HashMap<StackKey, _>` support zero-allocation `&[u8]`
/// lookups and zero-allocation inserts/clones for all consensus table keys.
#[derive(Debug, Clone)]
pub enum StackKey {
    /// Stack-resident inline byte buffer (`len <= 64`).
    Inline {
        /// Active key length in `0..=64`.
        len: u8,
        /// Fixed 64-byte inline backing array (unused tail bytes are zeroed).
        buf: [u8; INLINE_KEY_MAX_LEN],
    },
    /// Heap fallback for rare metadata keys exceeding `64` bytes.
    Heap(Vec<u8>),
}

impl StackKey {
    /// Constructs a [`StackKey`] by copying `bytes` into an inline stack buffer when
    /// `bytes.len() <= 64` (zero heap allocation), or spilling to the heap otherwise.
    #[inline]
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Self {
        if bytes.len() <= INLINE_KEY_MAX_LEN {
            let mut buf = [0u8; INLINE_KEY_MAX_LEN];
            buf[..bytes.len()].copy_from_slice(bytes);
            Self::Inline {
                len: bytes.len() as u8,
                buf,
            }
        } else {
            Self::Heap(bytes.to_vec())
        }
    }

    /// Constructs a [`StackKey`] from an owned `Vec<u8>`, folding keys `<= 64` bytes into
    /// inline storage so subsequent clones across overlay/undo/dirty buffers do zero
    /// heap allocations.
    #[inline]
    #[must_use]
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        if bytes.len() <= INLINE_KEY_MAX_LEN {
            Self::from_slice(&bytes)
        } else {
            Self::Heap(bytes)
        }
    }

    /// Borrows the key bytes as a slice.
    #[inline]
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline { len, buf } => &buf[..usize::from(*len)],
            Self::Heap(v) => v.as_slice(),
        }
    }

    /// Converts this key into an owned `Vec<u8>`.
    #[inline]
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        match self {
            Self::Inline { len, buf } => buf[..usize::from(len)].to_vec(),
            Self::Heap(v) => v,
        }
    }

    /// Returns the byte length of this key.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::Inline { len, .. } => usize::from(*len),
            Self::Heap(v) => v.len(),
        }
    }

    /// Returns `true` if this key has zero bytes.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns `true` if this key is stored inline without heap allocation.
    #[inline]
    #[must_use]
    pub const fn is_inline(&self) -> bool {
        matches!(self, Self::Inline { .. })
    }
}

impl PartialEq for StackKey {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for StackKey {}

impl Ord for StackKey {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_slice().cmp(other.as_slice())
    }
}

impl PartialOrd for StackKey {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Hash for StackKey {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        Hash::hash(self.as_slice(), state);
    }
}

impl Borrow<[u8]> for StackKey {
    #[inline]
    fn borrow(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsRef<[u8]> for StackKey {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Deref for StackKey {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl From<&[u8]> for StackKey {
    #[inline]
    fn from(bytes: &[u8]) -> Self {
        Self::from_slice(bytes)
    }
}

impl From<Vec<u8>> for StackKey {
    #[inline]
    fn from(bytes: Vec<u8>) -> Self {
        Self::from_vec(bytes)
    }
}

impl<const N: usize> From<[u8; N]> for StackKey {
    #[inline]
    fn from(bytes: [u8; N]) -> Self {
        Self::from_slice(&bytes)
    }
}

// ============================================================================
// Canonical B+tree byte-order key encoders for all 25 tables + aux indexes
// ============================================================================

/// Fixed 1-byte key used by singleton chainbase tables (`global_property`,
/// `protocol_state`, `dynamic_global_property`, `resource_limits_state`,
/// `resource_limits_config`, `database_header`, `block_state`).
pub const SINGLETON_KEY: [u8; 1] = [0u8];

/// Encodes a `u64` account/domain name key in big-endian ascending order.
#[inline]
#[must_use]
pub const fn encode_u64_key(value: u64) -> [u8; 8] {
    value.to_be_bytes()
}

/// Decodes a big-endian 8-byte `u64` key.
#[inline]
#[must_use]
pub fn decode_u64_key(bytes: &[u8]) -> Option<u64> {
    let arr: [u8; 8] = bytes.try_into().ok()?;
    Some(u64::from_be_bytes(arr))
}

/// Encodes a `block_summary_object` slot (`block_num & 0xffff`) in big-endian order.
#[inline]
#[must_use]
pub const fn encode_block_summary_key(slot: u16) -> [u8; 2] {
    slot.to_be_bytes()
}

/// Encodes a `code_object` domain key `(code_hash, vm_type, vm_version)`.
#[inline]
#[must_use]
pub fn encode_code_key(code_hash: &[u8; 32], vm_type: u8, vm_version: u8) -> [u8; 34] {
    let mut out = [0u8; 34];
    out[..32].copy_from_slice(code_hash);
    out[32] = vm_type;
    out[33] = vm_version;
    out
}

/// Encodes a `permission_object` / `permission_usage_object` domain key `(owner, name)`.
#[inline]
#[must_use]
pub fn encode_permission_key(owner: u64, name: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&owner.to_be_bytes());
    out[8..16].copy_from_slice(&name.to_be_bytes());
    out
}

/// Encodes a `permission_link_object` domain key `(account, code, message_type)`.
#[inline]
#[must_use]
pub fn encode_permission_link_key(account: u64, code: u64, message_type: u64) -> [u8; 24] {
    let mut out = [0u8; 24];
    out[..8].copy_from_slice(&account.to_be_bytes());
    out[8..16].copy_from_slice(&code.to_be_bytes());
    out[16..24].copy_from_slice(&message_type.to_be_bytes());
    out
}

/// Encodes a `table_id_object` natural key `(code, scope, table)` in big-endian order.
#[inline]
#[must_use]
pub fn encode_table_key(code: u64, scope: u64, table: u64) -> [u8; 24] {
    let mut out = [0u8; 24];
    out[..8].copy_from_slice(&code.to_be_bytes());
    out[8..16].copy_from_slice(&scope.to_be_bytes());
    out[16..24].copy_from_slice(&table.to_be_bytes());
    out
}

/// Decodes a 24-byte `(code, scope, table)` natural key.
#[inline]
#[must_use]
pub fn decode_table_key(bytes: &[u8]) -> Option<(u64, u64, u64)> {
    if bytes.len() < 24 {
        return None;
    }
    let code = u64::from_be_bytes(bytes[0..8].try_into().ok()?);
    let scope = u64::from_be_bytes(bytes[8..16].try_into().ok()?);
    let table = u64::from_be_bytes(bytes[16..24].try_into().ok()?);
    Some((code, scope, table))
}

/// Encodes a primary contract table key `(code, scope, table, primary_key)` (`32` bytes)
/// from a pre-encoded 24-byte table prefix (zero heap allocation).
#[inline]
#[must_use]
pub fn encode_primary_row_key_with_prefix(prefix: &[u8; 24], primary_key: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..24].copy_from_slice(prefix);
    out[24..32].copy_from_slice(&primary_key.to_be_bytes());
    out
}

/// Encodes a primary contract table key `(code, scope, table, primary_key)` (`32` bytes).
#[inline]
#[must_use]
pub fn encode_primary_row_key(code: u64, scope: u64, table: u64, primary_key: u64) -> [u8; 32] {
    let prefix = encode_table_key(code, scope, table);
    encode_primary_row_key_with_prefix(&prefix, primary_key)
}

/// Decodes a 32-byte primary contract table key `(code, scope, table, primary_key)`.
#[inline]
#[must_use]
pub fn decode_primary_row_key(bytes: &[u8]) -> Option<(u64, u64, u64, u64)> {
    if bytes.len() != 32 {
        return None;
    }
    let (code, scope, table) = decode_table_key(&bytes[..24])?;
    let pk = u64::from_be_bytes(bytes[24..32].try_into().ok()?);
    Some((code, scope, table, pk))
}

/// Encodes an `index64` secondary lookup key from a pre-encoded 24-byte table prefix (`40` bytes).
#[inline]
#[must_use]
pub fn encode_idx64_secondary_key_with_prefix(
    prefix: &[u8; 24],
    secondary: u64,
    primary_key: u64,
) -> [u8; 40] {
    let mut out = [0u8; 40];
    out[..24].copy_from_slice(prefix);
    out[24..32].copy_from_slice(&secondary.to_be_bytes());
    out[32..40].copy_from_slice(&primary_key.to_be_bytes());
    out
}

/// Encodes an `index64` secondary lookup key `(code, scope, table, secondary: u64, primary_key)`.
#[inline]
#[must_use]
pub fn encode_idx64_secondary_key(
    code: u64,
    scope: u64,
    table: u64,
    secondary: u64,
    primary_key: u64,
) -> [u8; 40] {
    let prefix = encode_table_key(code, scope, table);
    encode_idx64_secondary_key_with_prefix(&prefix, secondary, primary_key)
}

/// Encodes an `index128` secondary lookup key from a pre-encoded 24-byte table prefix (`48` bytes).
#[inline]
#[must_use]
pub fn encode_idx128_secondary_key_with_prefix(
    prefix: &[u8; 24],
    secondary: u128,
    primary_key: u64,
) -> [u8; 48] {
    let mut out = [0u8; 48];
    out[..24].copy_from_slice(prefix);
    out[24..40].copy_from_slice(&secondary.to_be_bytes());
    out[40..48].copy_from_slice(&primary_key.to_be_bytes());
    out
}

/// Encodes an `index128` secondary lookup key `(code, scope, table, secondary: u128, primary_key)`.
#[inline]
#[must_use]
pub fn encode_idx128_secondary_key(
    code: u64,
    scope: u64,
    table: u64,
    secondary: u128,
    primary_key: u64,
) -> [u8; 48] {
    let prefix = encode_table_key(code, scope, table);
    encode_idx128_secondary_key_with_prefix(&prefix, secondary, primary_key)
}

/// Encodes an `index256` secondary lookup key from a pre-encoded 24-byte table prefix (`64` bytes).
#[inline]
#[must_use]
pub fn encode_idx256_secondary_key_with_prefix(
    prefix: &[u8; 24],
    secondary: Key256,
    primary_key: u64,
) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..24].copy_from_slice(prefix);
    out[24..56].copy_from_slice(&secondary.to_sortable_bytes());
    out[56..64].copy_from_slice(&primary_key.to_be_bytes());
    out
}

/// Encodes an `index256` secondary lookup key `(code, scope, table, Key256, primary_key)`.
#[inline]
#[must_use]
pub fn encode_idx256_secondary_key(
    code: u64,
    scope: u64,
    table: u64,
    secondary: Key256,
    primary_key: u64,
) -> [u8; 64] {
    let prefix = encode_table_key(code, scope, table);
    encode_idx256_secondary_key_with_prefix(&prefix, secondary, primary_key)
}

/// Encodes an `index_double` secondary lookup key from a pre-encoded 24-byte table prefix (`40` bytes).
#[inline]
#[must_use]
pub fn encode_idx_double_secondary_key_with_prefix(
    prefix: &[u8; 24],
    secondary: Float64Key,
    primary_key: u64,
) -> [u8; 40] {
    let mut out = [0u8; 40];
    out[..24].copy_from_slice(prefix);
    out[24..32].copy_from_slice(&secondary.to_sortable_bytes());
    out[32..40].copy_from_slice(&primary_key.to_be_bytes());
    out
}

/// Encodes an `index_double` secondary lookup key `(code, scope, table, Float64Key, primary_key)`.
#[inline]
#[must_use]
pub fn encode_idx_double_secondary_key(
    code: u64,
    scope: u64,
    table: u64,
    secondary: Float64Key,
    primary_key: u64,
) -> [u8; 40] {
    let prefix = encode_table_key(code, scope, table);
    encode_idx_double_secondary_key_with_prefix(&prefix, secondary, primary_key)
}

/// Encodes an `index_long_double` secondary lookup key from a pre-encoded 24-byte table prefix (`48` bytes).
#[inline]
#[must_use]
pub fn encode_idx_long_double_secondary_key_with_prefix(
    prefix: &[u8; 24],
    secondary: Float128Key,
    primary_key: u64,
) -> [u8; 48] {
    let mut out = [0u8; 48];
    out[..24].copy_from_slice(prefix);
    out[24..40].copy_from_slice(&secondary.to_sortable_bytes());
    out[40..48].copy_from_slice(&primary_key.to_be_bytes());
    out
}

/// Encodes an `index_long_double` secondary lookup key `(code, scope, table, Float128Key, primary_key)`.
#[inline]
#[must_use]
pub fn encode_idx_long_double_secondary_key(
    code: u64,
    scope: u64,
    table: u64,
    secondary: Float128Key,
    primary_key: u64,
) -> [u8; 48] {
    let prefix = encode_table_key(code, scope, table);
    encode_idx_long_double_secondary_key_with_prefix(&prefix, secondary, primary_key)
}

/// Encodes a compact 16-byte stack key `(t_id, primary_key)` in big-endian ascending order.
#[inline]
#[must_use]
pub fn encode_tid_primary_key(t_id: u64, primary_key: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&t_id.to_be_bytes());
    out[8..16].copy_from_slice(&primary_key.to_be_bytes());
    out
}

/// Encodes a compact 24-byte stack key `(t_id, secondary: u64, primary_key)`.
#[inline]
#[must_use]
pub fn encode_tid_idx64_key(t_id: u64, secondary: u64, primary_key: u64) -> [u8; 24] {
    let mut out = [0u8; 24];
    out[..8].copy_from_slice(&t_id.to_be_bytes());
    out[8..16].copy_from_slice(&secondary.to_be_bytes());
    out[16..24].copy_from_slice(&primary_key.to_be_bytes());
    out
}

/// Encodes a compact 32-byte stack key `(t_id, secondary: u128, primary_key)`.
#[inline]
#[must_use]
pub fn encode_tid_idx128_key(t_id: u64, secondary: u128, primary_key: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..8].copy_from_slice(&t_id.to_be_bytes());
    out[8..24].copy_from_slice(&secondary.to_be_bytes());
    out[24..32].copy_from_slice(&primary_key.to_be_bytes());
    out
}

/// Encodes a compact 48-byte stack key `(t_id, Key256, primary_key)`.
#[inline]
#[must_use]
pub fn encode_tid_idx256_key(t_id: u64, secondary: Key256, primary_key: u64) -> [u8; 48] {
    let mut out = [0u8; 48];
    out[..8].copy_from_slice(&t_id.to_be_bytes());
    out[8..40].copy_from_slice(&secondary.to_sortable_bytes());
    out[40..48].copy_from_slice(&primary_key.to_be_bytes());
    out
}

/// Encodes a compact 24-byte stack key `(t_id, Float64Key, primary_key)` (`-0.0 == +0.0`).
#[inline]
#[must_use]
pub fn encode_tid_idx_double_key(t_id: u64, secondary: Float64Key, primary_key: u64) -> [u8; 24] {
    let mut out = [0u8; 24];
    out[..8].copy_from_slice(&t_id.to_be_bytes());
    out[8..16].copy_from_slice(&secondary.to_sortable_bytes());
    out[16..24].copy_from_slice(&primary_key.to_be_bytes());
    out
}

/// Encodes a compact 32-byte stack key `(t_id, Float128Key, primary_key)` (`-0.0 == +0.0`).
#[inline]
#[must_use]
pub fn encode_tid_idx_long_double_key(
    t_id: u64,
    secondary: Float128Key,
    primary_key: u64,
) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..8].copy_from_slice(&t_id.to_be_bytes());
    out[8..24].copy_from_slice(&secondary.to_sortable_bytes());
    out[24..32].copy_from_slice(&primary_key.to_be_bytes());
    out
}

/// Encodes the `transaction_object` auxiliary expiration index key `(expiration: u32 BE, trx_id)`.
#[inline]
#[must_use]
pub fn encode_tx_expiration_key(expiration: u32, trx_id: &[u8; 32]) -> [u8; 36] {
    let mut out = [0u8; 36];
    out[..4].copy_from_slice(&expiration.to_be_bytes());
    out[4..36].copy_from_slice(trx_id);
    out
}

/// Encodes the `generated_transaction_object` auxiliary sender index key `(sender, sender_id)`.
#[inline]
#[must_use]
pub fn encode_gen_tx_sender_key(sender: u64, sender_id: u128) -> [u8; 24] {
    let mut out = [0u8; 24];
    out[..8].copy_from_slice(&sender.to_be_bytes());
    out[8..24].copy_from_slice(&sender_id.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use antelope_softfloat::{f64_to_f128, i64_to_f128};

    use super::*;

    #[test]
    fn float64_key_rejects_nan_and_tie_breaks_signed_zeros_by_primary_key() {
        assert!(Float64Key::new(f64::NAN).is_err());
        assert!(Float64Key::from_bits(0x7ff8_0000_0000_0001).is_err());

        let neg_zero = Float64Key::from_bits(Float64Key::NEG_ZERO_BITS).expect("-0.0 valid");
        let pos_zero = Float64Key::from_bits(Float64Key::POS_ZERO_BITS).expect("+0.0 valid");

        // Equivalent in ordering, distinct in raw IEEE-754 stored bits.
        assert_eq!(neg_zero.cmp(&pos_zero), Ordering::Equal);
        assert_eq!(neg_zero.to_sortable_bytes(), pos_zero.to_sortable_bytes());
        assert_ne!(neg_zero.to_bits(), pos_zero.to_bits());

        // Primary key 1 (+0.0) must sort BEFORE primary key 2 (-0.0) under Spring's f64_lt!
        let mut idx: BTreeMap<(Float64Key, u64), u64> = BTreeMap::new();
        idx.insert((neg_zero, 2), neg_zero.to_bits());
        idx.insert((pos_zero, 1), pos_zero.to_bits());

        let ordered: Vec<(u64, u64)> = idx.into_iter().map(|((_, pk), bits)| (pk, bits)).collect();
        assert_eq!(
            ordered,
            vec![
                (1, Float64Key::POS_ZERO_BITS),
                (2, Float64Key::NEG_ZERO_BITS),
            ]
        );
    }

    #[test]
    fn float128_key_rejects_nan_matches_f128_lt_and_tie_breaks_signed_zeros() {
        assert!(Float128Key::from_f128_bits(F128Bits::DEFAULT_NAN).is_err());
        // Signaling NaN
        assert!(
            Float128Key::from_f128_bits(F128Bits::from_lo_hi(1, 0x7FFF_0000_0000_0000)).is_err()
        );

        let neg_zero = Float128Key::from_bytes(Float128Key::NEG_ZERO_BYTES).expect("-0.0f128");
        let pos_zero = Float128Key::from_bytes(Float128Key::POS_ZERO_BYTES).expect("+0.0f128");
        assert_eq!(neg_zero.cmp(&pos_zero), Ordering::Equal);
        assert_eq!(neg_zero.to_sortable_bytes(), pos_zero.to_sortable_bytes());
        assert_ne!(neg_zero.to_bytes(), pos_zero.to_bytes());

        let samples = [
            Float128Key::from_f128_bits(F128Bits::NEG_INF).unwrap(),
            Float128Key::from_f128_bits(f64_to_f128(antelope_softfloat::F64Bits::from_bits(
                (-1.0e100_f64).to_bits(),
            )))
            .unwrap(),
            Float128Key::from_f128_bits(i64_to_f128(-42)).unwrap(),
            Float128Key::from_f128_bits(F128Bits::from_lo_hi(1, 0x8000_0000_0000_0000)).unwrap(), // -min_subnormal
            neg_zero,
            pos_zero,
            Float128Key::from_f128_bits(F128Bits::from_lo_hi(1, 0)).unwrap(), // +min_subnormal
            Float128Key::from_f128_bits(i64_to_f128(42)).unwrap(),
            Float128Key::from_f128_bits(f64_to_f128(antelope_softfloat::F64Bits::from_bits(
                1.0e100_f64.to_bits(),
            )))
            .unwrap(),
            Float128Key::from_f128_bits(F128Bits::POS_INF).unwrap(),
        ];

        for a in samples {
            for b in samples {
                assert_eq!(
                    a.to_sortable_bytes().cmp(&b.to_sortable_bytes()),
                    a.cmp(&b),
                    "sortable byte mismatch between {:?} and {:?}",
                    a.to_bytes(),
                    b.to_bytes()
                );
            }
        }
    }

    #[test]
    fn key256_ship_half_reversal_round_trip_and_sortable_order() {
        let key = Key256([0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10, 0xdead_beef]);
        let le = key.to_le_bytes();
        let ship = key.to_ship_bytes();
        assert_ne!(le, ship);
        assert_eq!(Key256::from_ship_bytes(ship), key);

        let k1 = Key256([1, u128::MAX]);
        let k2 = Key256([2, 0]);
        assert!(k1.to_sortable_bytes() < k2.to_sortable_bytes());
    }

    #[test]
    fn stack_key_inline_and_heap_agree_with_slice_borrow_in_maps() {
        use std::collections::HashMap;

        let k24 = encode_table_key(1, 2, 3);
        let k32 = encode_primary_row_key(1, 2, 3, 42);
        let k64 = encode_idx256_secondary_key(1, 2, 3, Key256([7, 9]), 42);
        let k_big = vec![0xABu8; 96];

        let sk24 = StackKey::from_slice(&k24);
        let sk32 = StackKey::from(k32);
        let sk64 = StackKey::from_vec(k64.to_vec());
        let sk_big = StackKey::from_slice(&k_big);

        assert!(sk24.is_inline());
        assert!(sk32.is_inline());
        assert!(sk64.is_inline());
        assert!(!sk_big.is_inline());
        assert_eq!(sk64.len(), 64);
        assert_eq!(sk_big.len(), 96);

        let mut btree = BTreeMap::new();
        btree.insert(sk24.clone(), 1usize);
        btree.insert(sk32.clone(), 2usize);
        btree.insert(sk64.clone(), 3usize);
        btree.insert(sk_big.clone(), 4usize);
        assert_eq!(btree.get(k24.as_slice()), Some(&1));
        assert_eq!(btree.get(k32.as_slice()), Some(&2));
        assert_eq!(btree.get(k64.as_slice()), Some(&3));
        assert_eq!(btree.get(k_big.as_slice()), Some(&4));

        let mut hmap = HashMap::new();
        hmap.insert(sk24, 10usize);
        hmap.insert(sk64, 30usize);
        hmap.insert(sk_big, 40usize);
        assert_eq!(hmap.get(k24.as_slice()), Some(&10));
        assert_eq!(hmap.get(k64.as_slice()), Some(&30));
        assert_eq!(hmap.get(k_big.as_slice()), Some(&40));

        // Compact tid stack-key helpers tie-break -0.0 == +0.0 by primary key.
        let neg_zero = Float64Key::from_bits(Float64Key::NEG_ZERO_BITS).unwrap();
        let pos_zero = Float64Key::from_bits(Float64Key::POS_ZERO_BITS).unwrap();
        assert!(
            encode_tid_idx_double_key(5, pos_zero, 1) < encode_tid_idx_double_key(5, neg_zero, 2)
        );
        assert!(encode_tid_primary_key(5, 1) < encode_tid_primary_key(5, 2));
    }
}

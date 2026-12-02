//! Consensus secondary-index key ordering helpers matching Spring chainbase:
//! - [`Float64Key`]: rejects NaN on store/update/lookup (`preconditions.hpp:158-163`),
//!   orders using IEEE-754 `<` (`-0.0 == +0.0`, tie-breaking by `primary_key`) while
//!   preserving exact stored sign bits (`0x8000_0000_0000_0000` vs `0x0000_0000_0000_0000`).
//! - [`Key256`]: compares as `(u128, u128)` matching `std::array<uint128_t, 2>`, with
//!   explicit SHiP per-half 16-byte reversal normalization (`serialization.hpp:263-271`).

use core::cmp::Ordering;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error returned when constructing a consensus secondary index key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SecondaryKeyError {
    /// Antelope rejects NaN values in `db_idx_double_*` and `db_idx_long_double_*`
    /// (`store`, `update`, `find_secondary`, `lowerbound`, `upperbound`).
    #[error("NaN is forbidden as a secondary index key (bits=0x{bits:016x})")]
    NanKey {
        /// Raw IEEE-754 bit pattern.
        bits: u64,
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn float64_key_rejects_nan_and_tie_breaks_signed_zeros_by_primary_key() {
        assert!(Float64Key::new(f64::NAN).is_err());
        assert!(Float64Key::from_bits(0x7ff8_0000_0000_0001).is_err());

        let neg_zero = Float64Key::from_bits(Float64Key::NEG_ZERO_BITS).expect("-0.0 valid");
        let pos_zero = Float64Key::from_bits(Float64Key::POS_ZERO_BITS).expect("+0.0 valid");

        // Equivalent in ordering, distinct in raw IEEE-754 stored bits.
        assert_eq!(neg_zero.cmp(&pos_zero), Ordering::Equal);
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
    fn key256_ship_half_reversal_round_trip() {
        let key = Key256([0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10, 0xdead_beef]);
        let le = key.to_le_bytes();
        let ship = key.to_ship_bytes();
        assert_ne!(le, ship);
        assert_eq!(Key256::from_ship_bytes(ship), key);
    }
}

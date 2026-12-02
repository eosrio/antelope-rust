//! Order-preserving byte encodings for Antelope primary and secondary B+tree indexes,
//! realistic 128-byte contract row records, and a deterministic zero-dep PRNG.

use antelope_state::{Float64Key, Key256};
use anyhow::{Result, bail};

/// Size in bytes of each synthetic Antelope contract row stored in `primary`.
pub const ROW_PAYLOAD_BYTES: usize = 128;

/// Encodes a `u64` primary key in ascending byte-lexicographic order.
#[inline]
#[must_use]
pub const fn encode_primary_key(pk: u64) -> [u8; 8] {
    pk.to_be_bytes()
}

/// Encodes a signed `i64` secondary key + `u64` primary tie-breaker in ascending byte order.
#[inline]
#[must_use]
pub fn encode_i64_index_key(sec: i64, pk: u64) -> [u8; 16] {
    let sortable = (sec as u64) ^ (1u64 << 63);
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&sortable.to_be_bytes());
    out[8..].copy_from_slice(&pk.to_be_bytes());
    out
}

/// Encodes an `i64` secondary key prefix (`[u8; 8]`) for range lower/upper bounds.
#[cfg(test)]
#[inline]
#[must_use]
pub const fn encode_i64_sortable(sec: i64) -> [u8; 8] {
    ((sec as u64) ^ (1u64 << 63)).to_be_bytes()
}

/// Order-preserving 8-byte encoding of [`Float64Key`] matching Spring's `f64_lt`:
///
/// - Rejects NaN (guaranteed by `Float64Key` invariant).
/// - Folds `-0.0` (`0x8000_0000_0000_0000`) to `+0.0` (`0x0000_0000_0000_0000`) in the
///   sort prefix so `-0.0` and `+0.0` compare equal and tie-break strictly by `primary_key`.
/// - Strictly negative floats flip all 64 bits (`!bits`); non-negative floats flip only the sign bit.
/// - The exact raw IEEE-754 bit pattern (distinguishing `-0.0` vs `+0.0`) is stored in the value bytes.
#[inline]
#[must_use]
pub const fn encode_float64_sortable(key: Float64Key) -> [u8; 8] {
    let raw = key.to_bits();
    let norm = if raw == Float64Key::NEG_ZERO_BITS {
        Float64Key::POS_ZERO_BITS
    } else {
        raw
    };
    let sortable = if (norm & (1u64 << 63)) != 0 {
        !norm
    } else {
        norm ^ (1u64 << 63)
    };
    sortable.to_be_bytes()
}

/// Encodes `(Float64Key, primary_key)` into a 16-byte consensus-ordered B+tree key.
#[inline]
#[must_use]
pub fn encode_double_index_key(sec: Float64Key, pk: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&encode_float64_sortable(sec));
    out[8..].copy_from_slice(&pk.to_be_bytes());
    out
}

/// Encodes the upper-bound sentinel for a `Float64Key` (`(sortable, u64::MAX)`).
#[inline]
#[must_use]
pub fn encode_double_upper_seek(sec: Float64Key) -> [u8; 16] {
    encode_double_index_key(sec, u64::MAX)
}

/// Encodes `(Key256, primary_key)` into a 40-byte consensus-ordered B+tree key (`(u128, u128, u64)`).
#[inline]
#[must_use]
pub fn encode_key256_index_key(sec: Key256, pk: u64) -> [u8; 40] {
    let mut out = [0u8; 40];
    out[..16].copy_from_slice(&sec.0[0].to_be_bytes());
    out[16..32].copy_from_slice(&sec.0[1].to_be_bytes());
    out[32..40].copy_from_slice(&pk.to_be_bytes());
    out
}

/// Realistic 128-byte Antelope contract table row containing all 3 secondary index keys
/// so updates and deletes can maintain primary + `idx_i64` + `idx_double` + `idx_256` atomically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractRow {
    pub pk: u64,
    pub payer: u64,
    pub sec_i64: i64,
    pub sec_double: Float64Key,
    pub sec_256: Key256,
    pub body: [u8; 72],
}

impl ContractRow {
    /// Serializes into a fixed 128-byte payload (`8 + 8 + 8 + 32 + 72 = 128`).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ROW_PAYLOAD_BYTES);
        out.extend_from_slice(&self.payer.to_le_bytes());
        out.extend_from_slice(&self.sec_i64.to_le_bytes());
        out.extend_from_slice(&self.sec_double.to_bits().to_le_bytes());
        out.extend_from_slice(&self.sec_256.to_le_bytes());
        out.extend_from_slice(&self.body);
        debug_assert_eq!(out.len(), ROW_PAYLOAD_BYTES);
        out
    }

    /// Deserializes a 128-byte payload back into a [`ContractRow`].
    pub fn from_bytes(pk: u64, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ROW_PAYLOAD_BYTES {
            bail!(
                "invalid ContractRow payload length: expected {ROW_PAYLOAD_BYTES}, got {}",
                bytes.len()
            );
        }
        let payer = u64::from_le_bytes(bytes[0..8].try_into().expect("8 bytes"));
        let sec_i64 = i64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes"));
        let sec_double_bits = u64::from_le_bytes(bytes[16..24].try_into().expect("8 bytes"));
        let sec_double = Float64Key::from_bits(sec_double_bits)?;
        let sec_256 = Key256::from_le_bytes(bytes[24..56].try_into().expect("32 bytes"));
        let mut body = [0u8; 72];
        body.copy_from_slice(&bytes[56..128]);
        Ok(Self {
            pk,
            payer,
            sec_i64,
            sec_double,
            sec_256,
            body,
        })
    }

    /// Deterministically generates a realistic row for primary key `pk` and revision `rev`.
    #[must_use]
    pub fn synthetic(pk: u64, rev: u64) -> Self {
        let mut rng = SplitMix64::new(pk.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ rev);
        let payer = 0x5530_ea00_0000_0000u64 ^ (rng.next_u64() & 0xffff);
        let sec_i64 = rng.next_u64() as i64;
        // Periodically inject exact -0.0 and +0.0 values to continuously stress signed-zero tie-breaking.
        let sec_double = match (pk.wrapping_add(rev)) % 32 {
            0 => Float64Key::from_bits(Float64Key::NEG_ZERO_BITS).expect("-0.0 valid"),
            1 => Float64Key::from_bits(Float64Key::POS_ZERO_BITS).expect("+0.0 valid"),
            _ => {
                let raw = ((rng.next_u64() % 2_000_000) as f64 - 1_000_000.0) * 0.00125;
                Float64Key::new(raw).expect("finite f64 valid")
            }
        };
        let lo = u128::from(rng.next_u64()) | (u128::from(rng.next_u64()) << 64);
        let hi = u128::from(rng.next_u64()) | (u128::from(rng.next_u64()) << 64);
        let sec_256 = Key256([lo, hi]);
        let mut body = [0u8; 72];
        for chunk in body.as_chunks_mut::<8>().0 {
            *chunk = rng.next_u64().to_le_bytes();
        }
        Self {
            pk,
            payer,
            sec_i64,
            sec_double,
            sec_256,
            body,
        }
    }
}

/// Fast deterministic SplitMix64 PRNG (zero external dependencies, reproducible across OSes).
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    #[inline]
    pub fn range_u64(&mut self, upper_exclusive: u64) -> u64 {
        if upper_exclusive <= 1 {
            return 0;
        }
        self.next_u64() % upper_exclusive
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn float64_byte_encoding_matches_consensus_ordering_and_signed_zero_tie_break() {
        let samples = [
            Float64Key::new(f64::NEG_INFINITY).unwrap(),
            Float64Key::new(-1.0e100).unwrap(),
            Float64Key::new(-1.5).unwrap(),
            Float64Key::from_bits(0x8000_0000_0000_0001).unwrap(), // -min_subnormal
            Float64Key::from_bits(Float64Key::NEG_ZERO_BITS).unwrap(),
            Float64Key::from_bits(Float64Key::POS_ZERO_BITS).unwrap(),
            Float64Key::from_bits(0x0000_0000_0000_0001).unwrap(), // +min_subnormal
            Float64Key::new(1.5).unwrap(),
            Float64Key::new(1.0e100).unwrap(),
            Float64Key::new(f64::INFINITY).unwrap(),
        ];

        for i in 0..samples.len() {
            for j in 0..samples.len() {
                let a = encode_float64_sortable(samples[i]);
                let b = encode_float64_sortable(samples[j]);
                assert_eq!(
                    a.cmp(&b),
                    samples[i].cmp(&samples[j]),
                    "mismatch at pair ({i}, {j})"
                );
            }
        }

        // Signed-zero tie-break by primary key: (pos_zero, pk=10) < (neg_zero, pk=20)
        let k_pos = encode_double_index_key(
            Float64Key::from_bits(Float64Key::POS_ZERO_BITS).unwrap(),
            10,
        );
        let k_neg = encode_double_index_key(
            Float64Key::from_bits(Float64Key::NEG_ZERO_BITS).unwrap(),
            20,
        );
        assert!(k_pos < k_neg);
        assert_eq!(&k_pos[..8], &k_neg[..8]);
    }

    #[test]
    fn i64_byte_encoding_is_strictly_monotonic() {
        let vals = [i64::MIN, -1_000_000, -1, 0, 1, 1_000_000, i64::MAX];
        for w in vals.windows(2) {
            assert!(encode_i64_sortable(w[0]) < encode_i64_sortable(w[1]));
        }
    }

    #[test]
    fn contract_row_round_trip() {
        let row = ContractRow::synthetic(42, 7);
        let bytes = row.to_bytes();
        assert_eq!(bytes.len(), ROW_PAYLOAD_BYTES);
        let decoded = ContractRow::from_bytes(42, &bytes).unwrap();
        assert_eq!(decoded, row);
        assert_eq!(decoded.sec_double.to_bits(), row.sec_double.to_bits());
    }
}

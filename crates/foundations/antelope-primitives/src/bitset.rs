//! Dynamic bitset matching Spring `fc::dynamic_bitset` (`boost::dynamic_bitset<uint8_t>`).
//!
//! Wire format (Spring `libraries/libfc/include/fc/io/raw.hpp:577-607`):
//! - `varuint32(num_bits)`
//! - `num_bytes = num_bits.div_ceil(8)` raw `u8` blocks, LSB-first within each byte
//!   (bit `i` is `(bytes[i / 8] >> (i % 8)) & 1`).
//! - Unused high bits in the final byte are always masked to `0`.

use serde::{Deserialize, Serialize};

use crate::codec::{CodecError, FcDecode, FcEncode, FcReader, FcWriter, MAX_NUM_ARRAY_ELEMENTS};

/// Variable-length LSB-first bitset used by Savanna `qc_sig_t` strong/weak vote bitmasks.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
pub struct DynamicBitset {
    num_bits: usize,
    bytes: Vec<u8>,
}

impl DynamicBitset {
    /// Creates an all-zero bitset with `num_bits` bits.
    #[must_use]
    pub fn new(num_bits: usize) -> Self {
        Self {
            num_bits,
            bytes: vec![0u8; num_bits.div_ceil(8)],
        }
    }

    /// Creates a bitset from raw LSB-first block bytes, enforcing exact block count
    /// and masking off any unused high bits in the trailing byte.
    pub fn from_bytes(num_bits: usize, mut bytes: Vec<u8>) -> Result<Self, CodecError> {
        let expected = num_bits.div_ceil(8);
        if bytes.len() != expected {
            return Err(CodecError::InvalidFixedLength {
                kind: "DynamicBitset",
                expected,
                actual: bytes.len(),
            });
        }
        Self::mask_trailing_bits(num_bits, &mut bytes);
        Ok(Self { num_bits, bytes })
    }

    /// Returns the number of bits in the bitset.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.num_bits
    }

    /// Returns `true` if `self.len() == 0`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.num_bits == 0
    }

    /// Returns the underlying LSB-first `uint8_t` block bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Reads bit `index`, returning `None` if `index >= self.len()`.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<bool> {
        if index >= self.num_bits {
            return None;
        }
        Some(((self.bytes[index / 8] >> (index % 8)) & 1) != 0)
    }

    /// Sets bit `index` to `value`. Returns `false` if `index >= self.len()`.
    pub fn set(&mut self, index: usize, value: bool) -> bool {
        if index >= self.num_bits {
            return false;
        }
        let mask = 1u8 << (index % 8);
        if value {
            self.bytes[index / 8] |= mask;
        } else {
            self.bytes[index / 8] &= !mask;
        }
        true
    }

    /// Counts the number of set bits (`1`s).
    #[must_use]
    pub fn count_ones(&self) -> usize {
        self.bytes.iter().map(|b| b.count_ones() as usize).sum()
    }

    /// Iterates over all bit indices currently set to `true` in ascending order.
    pub fn iter_ones(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.num_bits).filter(|&i| self.get(i) == Some(true))
    }

    fn mask_trailing_bits(num_bits: usize, bytes: &mut [u8]) {
        let rem = num_bits % 8;
        if rem != 0
            && let Some(last) = bytes.last_mut()
        {
            *last &= (1u8 << rem) - 1;
        }
    }
}

impl FcEncode for DynamicBitset {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        if self.bytes.len() > MAX_NUM_ARRAY_ELEMENTS {
            return Err(CodecError::ArrayTooLarge {
                len: self.bytes.len(),
            });
        }
        let bit_count = u32::try_from(self.num_bits)
            .map_err(|_| CodecError::ArrayTooLarge { len: self.num_bits })?;
        writer.write_varuint32(bit_count);
        writer.write_raw(&self.bytes);
        Ok(())
    }
}

impl FcDecode for DynamicBitset {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let num_bits = reader.read_varuint32()? as usize;
        let num_blocks = num_bits.div_ceil(8);
        if num_blocks > MAX_NUM_ARRAY_ELEMENTS {
            return Err(CodecError::ArrayTooLarge { len: num_blocks });
        }
        let mut bytes = reader.read_exact(num_blocks)?.to_vec();
        Self::mask_trailing_bits(num_bits, &mut bytes);
        Ok(Self { num_bits, bytes })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit_packing_matches_boost_dynamic_bitset_uint8() {
        // 21-finalizer Savanna vote bitset: 3 bytes (bits 0..20).
        let mut bs = DynamicBitset::new(21);
        assert_eq!(bs.len(), 21);
        assert_eq!(bs.as_bytes().len(), 3);
        assert!(bs.set(0, true));
        assert!(bs.set(7, true));
        assert!(bs.set(8, true));
        assert!(bs.set(20, true));
        assert!(!bs.set(21, true));
        assert_eq!(bs.as_bytes(), &[0b1000_0001, 0b0000_0001, 0b0001_0000]);
        assert_eq!(bs.count_ones(), 4);
        assert_eq!(bs.iter_ones().collect::<Vec<_>>(), vec![0, 7, 8, 20]);

        let wire = bs.to_fc_bytes().expect("encode bitset");
        assert_eq!(wire, vec![21, 0x81, 0x01, 0x10]);
        let decoded = DynamicBitset::from_fc_bytes_exact(&wire, "DynamicBitset").expect("decode");
        assert_eq!(decoded, bs);
    }

    #[test]
    fn masks_unused_high_bits_on_decode() {
        // 5 bits in 1 byte: high bits 5..7 must be cleared like `boost::dynamic_bitset::resize(5)`.
        let wire = [5u8, 0xff];
        let decoded = DynamicBitset::from_fc_bytes_exact(&wire, "DynamicBitset").expect("decode");
        assert_eq!(decoded.as_bytes(), &[0x1f]);
        assert_eq!(decoded.count_ones(), 5);
        assert_eq!(decoded.get(4), Some(true));
        assert_eq!(decoded.get(5), None);
    }

    #[test]
    fn empty_bitset_round_trip() {
        let bs = DynamicBitset::new(0);
        assert!(bs.is_empty());
        let wire = bs.to_fc_bytes().expect("encode empty");
        assert_eq!(wire, vec![0]);
        let decoded = DynamicBitset::from_fc_bytes_exact(&wire, "DynamicBitset").expect("decode");
        assert_eq!(decoded, bs);
    }
}

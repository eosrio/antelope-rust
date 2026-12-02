//! Legacy DPoS vs. Savanna Merkle root construction (`merkle_legacy.hpp` vs. `merkle.hpp`).

use antelope_primitives::Checksum256;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::keys::sha256_pair;

/// Selects between Legacy DPoS Merkle hashing and Savanna balanced `bit_floor` hashing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MerkleMode {
    /// Pre-Savanna `calculate_merkle_legacy`: duplicates odd trailing nodes and mutates
    /// bit 7 of byte 0 (`make_canonical_left` / `make_canonical_right`).
    Legacy,
    /// Savanna `calculate_merkle`: recursive `bit_floor(n - 1)` power-of-2 split with
    /// **no** bit-7 mutation (used for Savanna `action_mroot`, `validation_tree`, and
    /// `finality_leaf_node_t` commitments).
    Savanna,
}

/// Deterministic Antelope Merkle tree root calculator.
pub trait MerkleTree {
    /// Returns the Merkle construction mode implemented by this tree.
    fn mode(&self) -> MerkleMode;

    /// Computes the Merkle root of `leaves`. Empty slice returns [`Checksum256::ZERO`].
    fn root(&self, leaves: &[Checksum256]) -> Checksum256;
}

/// Savanna `calculate_merkle` implementation (`libraries/chain/include/eosio/chain/merkle.hpp`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SavannaMerkle;

impl SavannaMerkle {
    fn compute_slice(leaves: &[Checksum256]) -> Checksum256 {
        match leaves.len() {
            0 => Checksum256::ZERO,
            1 => leaves[0],
            n => {
                // Largest power of two strictly less than `n` (`std::bit_floor(n - 1)`).
                let left_len = prev_power_of_two(n - 1);
                let left = Self::compute_slice(&leaves[..left_len]);
                let right = Self::compute_slice(&leaves[left_len..]);
                sha256_pair(&left, &right)
            }
        }
    }
}

impl MerkleTree for SavannaMerkle {
    fn mode(&self) -> MerkleMode {
        MerkleMode::Savanna
    }

    fn root(&self, leaves: &[Checksum256]) -> Checksum256 {
        Self::compute_slice(leaves)
    }
}

/// Legacy DPoS `calculate_merkle_legacy` implementation
/// (`libraries/chain/include/eosio/chain/merkle_legacy.hpp`).
#[derive(Debug, Default, Clone, Copy)]
pub struct LegacyMerkle;

impl LegacyMerkle {
    const fn make_canonical_left(mut c: Checksum256) -> Checksum256 {
        c.0[0] &= 0x7f;
        c
    }

    const fn make_canonical_right(mut c: Checksum256) -> Checksum256 {
        c.0[0] |= 0x80;
        c
    }
}

impl MerkleTree for LegacyMerkle {
    fn mode(&self) -> MerkleMode {
        MerkleMode::Legacy
    }

    fn root(&self, leaves: &[Checksum256]) -> Checksum256 {
        if leaves.is_empty() {
            return Checksum256::ZERO;
        }
        let mut ids = leaves.to_vec();
        while ids.len() > 1 {
            if !ids.len().is_multiple_of(2)
                && let Some(&last) = ids.last()
            {
                ids.push(last);
            }
            let mut next = Vec::with_capacity(ids.len() / 2);
            for pair in ids.as_chunks::<2>().0 {
                let left = Self::make_canonical_left(pair[0]);
                let right = Self::make_canonical_right(pair[1]);
                next.push(sha256_pair(&left, &right));
            }
            ids = next;
        }
        ids[0]
    }
}

/// Computes the Savanna weak-vote digest `SHA-256(strong_digest || "WEAK")`
/// matching Spring `libraries/chain/include/eosio/chain/qc.hpp:28-36`.
#[must_use]
pub fn savanna_weak_digest(strong_digest: &Checksum256) -> Checksum256 {
    let mut hasher = Sha256::new();
    hasher.update(strong_digest.as_bytes());
    hasher.update(b"WEAK");
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Checksum256(out)
}

const fn prev_power_of_two(n: usize) -> usize {
    debug_assert!(n > 0);
    1usize << (usize::BITS - 1 - n.leading_zeros())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::sha256;

    #[test]
    fn empty_and_single_leaf_match_across_modes() {
        let a = sha256(b"leaf-a");
        assert_eq!(SavannaMerkle.root(&[]), Checksum256::ZERO);
        assert_eq!(LegacyMerkle.root(&[]), Checksum256::ZERO);
        assert_eq!(SavannaMerkle.root(&[a]), a);
        assert_eq!(LegacyMerkle.root(&[a]), a);
    }

    #[test]
    fn savanna_and_legacy_diverge_on_two_and_three_leaves() {
        let a = sha256(b"a");
        let b = sha256(b"b");
        let c = sha256(b"c");

        // 2 leaves: Savanna hashes raw pair; Legacy mutates bit 7 on left/right.
        let s2 = SavannaMerkle.root(&[a, b]);
        let l2 = LegacyMerkle.root(&[a, b]);
        assert_eq!(s2, sha256_pair(&a, &b));
        assert_ne!(s2, l2);

        // 3 leaves: Savanna splits (2, 1) with NO duplication of `c`.
        let s3 = SavannaMerkle.root(&[a, b, c]);
        assert_eq!(s3, sha256_pair(&sha256_pair(&a, &b), &c));
        assert_ne!(s3, LegacyMerkle.root(&[a, b, c]));
    }

    #[test]
    fn weak_digest_differs_from_strong_digest() {
        let strong = sha256(b"finality-digest");
        let weak = savanna_weak_digest(&strong);
        assert_ne!(strong, weak);
    }
}

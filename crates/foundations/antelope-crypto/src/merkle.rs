//! Legacy DPoS vs. Savanna Merkle root construction (`merkle_legacy.hpp` vs. `merkle.hpp`),
//! Savanna `bit_floor` Merkle inclusion proofs, and exact Savanna weak-vote digest helper.

use antelope_primitives::Checksum256;
use serde::{Deserialize, Serialize};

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

/// Side of a sibling hash in a [`SavannaMerkleProof`] step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MerkleSide {
    /// Sibling is hashed on the left: `sha256_pair(sibling, current)`.
    Left,
    /// Sibling is hashed on the right: `sha256_pair(current, sibling)`.
    Right,
}

/// Single step in a [`SavannaMerkleProof`] from leaf up to root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MerkleProofStep {
    /// Sibling subtree digest.
    pub sibling: Checksum256,
    /// Position of `sibling` relative to the running digest.
    pub sibling_side: MerkleSide,
}

/// Inclusion proof for a single leaf inside a Savanna `bit_floor` Merkle tree.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SavannaMerkleProof {
    /// Zero-based index of the proven leaf in the leaf array.
    pub leaf_index: usize,
    /// Total number of leaves in the committed tree (`leaf_index < leaf_count`).
    pub leaf_count: usize,
    /// Bottom-up sibling hashes from leaf up to root.
    pub steps: Vec<MerkleProofStep>,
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

    fn build_proof_steps(
        leaves: &[Checksum256],
        local_index: usize,
        steps: &mut Vec<MerkleProofStep>,
    ) {
        let n = leaves.len();
        if n <= 1 {
            return;
        }
        let left_len = prev_power_of_two(n - 1);
        if local_index < left_len {
            Self::build_proof_steps(&leaves[..left_len], local_index, steps);
            steps.push(MerkleProofStep {
                sibling: Self::compute_slice(&leaves[left_len..]),
                sibling_side: MerkleSide::Right,
            });
        } else {
            Self::build_proof_steps(&leaves[left_len..], local_index - left_len, steps);
            steps.push(MerkleProofStep {
                sibling: Self::compute_slice(&leaves[..left_len]),
                sibling_side: MerkleSide::Left,
            });
        }
    }

    fn expected_sides_bottom_up(mut n: usize, mut idx: usize, top_down: &mut Vec<MerkleSide>) {
        while n > 1 {
            let left_len = prev_power_of_two(n - 1);
            if idx < left_len {
                top_down.push(MerkleSide::Right);
                n = left_len;
            } else {
                top_down.push(MerkleSide::Left);
                idx -= left_len;
                n -= left_len;
            }
        }
        top_down.reverse();
    }

    /// Generates a [`SavannaMerkleProof`] proving `leaves[leaf_index]` belongs to `SavannaMerkle.root(leaves)`.
    ///
    /// Returns `None` if `leaves` is empty or `leaf_index >= leaves.len()`.
    #[must_use]
    pub fn generate_inclusion_proof(
        leaves: &[Checksum256],
        leaf_index: usize,
    ) -> Option<SavannaMerkleProof> {
        if leaves.is_empty() || leaf_index >= leaves.len() {
            return None;
        }
        let mut steps = Vec::new();
        Self::build_proof_steps(leaves, leaf_index, &mut steps);
        Some(SavannaMerkleProof {
            leaf_index,
            leaf_count: leaves.len(),
            steps,
        })
    }

    /// Verifies that `leaf` is included at `proof.leaf_index` in the Savanna `bit_floor`
    /// Merkle tree committed by `root`.
    ///
    /// Enforces exact structural path consistency for `(proof.leaf_count, proof.leaf_index)`
    /// as well as root digest equality.
    #[must_use]
    pub fn verify_inclusion(
        root: &Checksum256,
        leaf: &Checksum256,
        proof: &SavannaMerkleProof,
    ) -> bool {
        if proof.leaf_count == 0 || proof.leaf_index >= proof.leaf_count {
            return false;
        }
        let mut expected_sides = Vec::new();
        Self::expected_sides_bottom_up(proof.leaf_count, proof.leaf_index, &mut expected_sides);
        if proof.steps.len() != expected_sides.len() {
            return false;
        }
        let mut current = *leaf;
        for (step, expected_side) in proof.steps.iter().zip(expected_sides) {
            if step.sibling_side != expected_side {
                return false;
            }
            current = match step.sibling_side {
                MerkleSide::Left => sha256_pair(&step.sibling, &current),
                MerkleSide::Right => sha256_pair(&current, &step.sibling),
            };
        }
        current == *root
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

/// Computes the exact 36-byte Savanna weak-vote BLS message `strong_digest || b"WEAK"`,
/// matching Spring `libraries/chain/include/eosio/chain/qc.hpp:28-36` (`create_weak_digest`).
#[must_use]
pub fn savanna_weak_digest(strong_digest: &Checksum256) -> [u8; 36] {
    let mut out = [0u8; 36];
    out[0..32].copy_from_slice(strong_digest.as_bytes());
    out[32..36].copy_from_slice(b"WEAK");
    out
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
    fn savanna_merkle_inclusion_proofs_exhaustive_1_to_33() {
        assert!(SavannaMerkle::generate_inclusion_proof(&[], 0).is_none());

        for count in 1..=33usize {
            let leaves: Vec<Checksum256> = (0..count)
                .map(|i| sha256(format!("leaf-{count}-{i}").as_bytes()))
                .collect();
            let root = SavannaMerkle.root(&leaves);

            assert!(SavannaMerkle::generate_inclusion_proof(&leaves, count).is_none());

            for (idx, leaf) in leaves.iter().enumerate() {
                let proof =
                    SavannaMerkle::generate_inclusion_proof(&leaves, idx).expect("valid proof");
                assert!(
                    SavannaMerkle::verify_inclusion(&root, leaf, &proof),
                    "proof failed for count={count}, idx={idx}"
                );

                // Tampered leaf must fail.
                let mut bad_leaf = *leaf;
                bad_leaf.0[0] ^= 1;
                assert!(!SavannaMerkle::verify_inclusion(&root, &bad_leaf, &proof));

                // Tampered root must fail.
                let mut bad_root = root;
                bad_root.0[31] ^= 1;
                assert!(!SavannaMerkle::verify_inclusion(&bad_root, leaf, &proof));

                // Swapping sibling side or tampering a step must fail.
                if !proof.steps.is_empty() {
                    let mut flipped = proof.clone();
                    flipped.steps[0].sibling_side = match flipped.steps[0].sibling_side {
                        MerkleSide::Left => MerkleSide::Right,
                        MerkleSide::Right => MerkleSide::Left,
                    };
                    assert!(!SavannaMerkle::verify_inclusion(&root, leaf, &flipped));

                    let mut bad_sibling = proof.clone();
                    bad_sibling.steps[0].sibling.0[0] ^= 0x80;
                    assert!(!SavannaMerkle::verify_inclusion(&root, leaf, &bad_sibling));
                }
            }
        }
    }

    #[test]
    fn weak_digest_is_exact_36_byte_spring_concatenation() {
        let strong = sha256(b"finality-digest");
        let weak = savanna_weak_digest(&strong);
        assert_eq!(&weak[0..32], strong.as_bytes());
        assert_eq!(&weak[32..36], b"WEAK");
    }
}

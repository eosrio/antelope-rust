//! Savanna BFT quorum thresholds and finalizer policy validation.
//!
//! Mirrors Spring `libraries/chain/webassembly/privileged.cpp` (`set_finalizers`),
//! `libraries/chain/include/eosio/chain/finalizer_policy.hpp`, and `libraries/chain/qc.cpp`,
//! while fixing Spring's 32-bit `std::accumulate(..., 0)` weight-sum truncation
//! (patched in TelosZero Core v1.4.1).

use std::collections::BTreeSet;

use antelope_crypto::{BlsPublicKey, sha256};
use antelope_primitives::{
    Checksum256, CodecError, FcDecode, FcEncode, FcReader, FcWriter, FinalizerPolicyDiff,
    WireBlsPublicKey,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error returned when validating a [`FinalizerPolicy`] or computing [`QuorumThresholds`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum QuorumError {
    /// Finalizer set must contain at least one finalizer and positive total weight.
    #[error("finalizer policy must have non-zero total weight")]
    EmptyFinalizers,
    /// Protocol-level constraint (`privileged.cpp:203`): `W / 2 < threshold <= W`.
    #[error(
        "invalid threshold {threshold} for total weight {total_weight}: must satisfy W/2 < threshold <= W"
    )]
    InvalidThreshold {
        /// Sum of all finalizer weights `W`.
        total_weight: u64,
        /// Configured quorum threshold `T`.
        threshold: u64,
    },
    /// Sum of finalizer weights exceeded `u64::MAX`.
    #[error("sum of finalizer weights overflowed u64")]
    WeightOverflow,
    /// Duplicate BLS public key appeared in a single finalizer policy.
    #[error("duplicate finalizer BLS public key in policy")]
    DuplicatePublicKey,
}

/// Exact Savanna BFT quorum and fault-tolerance thresholds for a policy `(W, T)`.
///
/// For live 21-finalizer Savanna chains (Vaulta, Telos) with `W = 21` and `T = 15`:
/// - `max_weak_sum_before_weak_final = W - T = 6`
/// - `halt_weight = W - T + 1 = 7` (33.33% exact stops finality)
/// - `equivocation_weight = 2*T - W = 9` (42.86% can double-finalize conflicting forks)
/// - `invalid_finalization_weight = T = 15` (71.43% > 2/3 can finalize an invalid block)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct QuorumThresholds {
    /// Total voting weight `W` across all active finalizers.
    pub total_weight: u64,
    /// Quorum threshold `T` required for a strong or weak QC.
    pub threshold: u64,
    /// Maximum weak vote weight `W - T` before a strong QC becomes impossible (`weak_final`).
    pub max_weak_sum_before_weak_final: u64,
    /// Minimum faulty/silent/weak-voting weight (`W - T + 1`) that halts finality.
    pub halt_weight: u64,
    /// Minimum faulty weight (`2*T - W`) in the quorum intersection able to equivocate
    /// and finalize two conflicting valid forks.
    pub equivocation_weight: u64,
    /// Minimum faulty weight (`T`) required to finalize an invalid block rejected by honest nodes.
    pub invalid_finalization_weight: u64,
}

impl QuorumThresholds {
    /// Computes exact Savanna fault thresholds for `(total_weight, threshold)`,
    /// enforcing Spring's protocol constraint `total_weight / 2 < threshold <= total_weight`.
    pub fn from_weights(total_weight: u64, threshold: u64) -> Result<Self, QuorumError> {
        if total_weight == 0 {
            return Err(QuorumError::EmptyFinalizers);
        }
        if threshold > total_weight || threshold <= total_weight / 2 {
            return Err(QuorumError::InvalidThreshold {
                total_weight,
                threshold,
            });
        }

        let max_weak = total_weight - threshold;
        let halt_weight = max_weak.checked_add(1).ok_or(QuorumError::WeightOverflow)?;

        // Compute `2*T - W` in u128 so large u64 weights never overflow.
        let equiv_u128 = u128::from(threshold) * 2 - u128::from(total_weight);
        let equivocation_weight =
            u64::try_from(equiv_u128).map_err(|_| QuorumError::WeightOverflow)?;

        Ok(Self {
            total_weight,
            threshold,
            max_weak_sum_before_weak_final: max_weak,
            halt_weight,
            equivocation_weight,
            invalid_finalization_weight: threshold,
        })
    }

    /// Computes thresholds using the standard Savanna system-contract BFT supermajority
    /// `T = floor(2 * W / 3) + 1` (used by Vaulta, Telos, Alcor, and Ultra).
    pub fn standard_bft(total_weight: u64) -> Result<Self, QuorumError> {
        if total_weight == 0 {
            return Err(QuorumError::EmptyFinalizers);
        }
        let threshold_u128 = (u128::from(total_weight) * 2) / 3 + 1;
        let threshold = u64::try_from(threshold_u128).map_err(|_| QuorumError::WeightOverflow)?;
        Self::from_weights(total_weight, threshold)
    }

    /// Returns `true` if `strong_weight` alone meets the strong-QC quorum threshold.
    #[must_use]
    pub const fn meets_strong_quorum(&self, strong_weight: u64) -> bool {
        strong_weight >= self.threshold
    }

    /// Returns `true` if `strong_weight + weak_weight` (saturating) meets the weak-QC threshold.
    #[must_use]
    pub const fn meets_weak_quorum(&self, strong_weight: u64, weak_weight: u64) -> bool {
        strong_weight.saturating_add(weak_weight) >= self.threshold
    }
}

/// Single finalizer entry inside a Savanna [`FinalizerPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizerAuthority {
    /// Operator-supplied description (UTF-8, max 256 bytes in Spring).
    pub description: String,
    /// Voting weight assigned to this finalizer.
    pub weight: u64,
    /// Uncompressed 96-byte little-endian affine BLS12-381 G1 public key.
    pub public_key: BlsPublicKey,
}

impl FinalizerAuthority {
    /// Converts this authority to the wire [`antelope_primitives::FinalizerAuthority`].
    #[must_use]
    pub fn to_wire(&self) -> antelope_primitives::FinalizerAuthority {
        antelope_primitives::FinalizerAuthority {
            description: self.description.clone(),
            weight: self.weight,
            public_key: WireBlsPublicKey::from(self.public_key),
        }
    }
}

impl From<antelope_primitives::FinalizerAuthority> for FinalizerAuthority {
    fn from(wire: antelope_primitives::FinalizerAuthority) -> Self {
        Self {
            description: wire.description,
            weight: wire.weight,
            public_key: BlsPublicKey::from(wire.public_key),
        }
    }
}

impl From<FinalizerAuthority> for antelope_primitives::FinalizerAuthority {
    fn from(auth: FinalizerAuthority) -> Self {
        Self {
            description: auth.description,
            weight: auth.weight,
            public_key: WireBlsPublicKey::from(auth.public_key),
        }
    }
}

impl FcEncode for FinalizerAuthority {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.description.fc_encode(writer)?;
        self.weight.fc_encode(writer)?;
        self.public_key.fc_encode(writer)
    }
}

impl FcDecode for FinalizerAuthority {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            description: String::fc_decode(reader)?,
            weight: u64::fc_decode(reader)?,
            public_key: BlsPublicKey::fc_decode(reader)?,
        })
    }
}

/// Versioned Savanna finalizer set (`eosio::chain::finalizer_policy`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FinalizerPolicy {
    /// Monotonically incrementing generation number.
    pub generation: u32,
    /// Required cumulative weight to form a quorum certificate.
    pub threshold: u64,
    /// Ordered list of finalizer authorities in this policy generation.
    pub finalizers: Vec<FinalizerAuthority>,
}

impl FinalizerPolicy {
    /// Validates uniqueness of BLS public keys, checked 64-bit total weight, and threshold bounds.
    pub fn validate(&self) -> Result<QuorumThresholds, QuorumError> {
        if self.finalizers.is_empty() {
            return Err(QuorumError::EmptyFinalizers);
        }
        let mut seen = BTreeSet::new();
        let mut weight_sum: u64 = 0;
        for auth in &self.finalizers {
            if !seen.insert(auth.public_key) {
                return Err(QuorumError::DuplicatePublicKey);
            }
            weight_sum = weight_sum
                .checked_add(auth.weight)
                .ok_or(QuorumError::WeightOverflow)?;
        }
        QuorumThresholds::from_weights(weight_sum, self.threshold)
    }

    /// Computes total weight across all finalizers using checked 64-bit arithmetic
    /// (preventing Spring `finalizer_policy.hpp:45`'s 32-bit `std::accumulate(..., 0)` truncation).
    pub fn total_weight(&self) -> Result<u64, QuorumError> {
        let mut sum: u64 = 0;
        for auth in &self.finalizers {
            sum = sum
                .checked_add(auth.weight)
                .ok_or(QuorumError::WeightOverflow)?;
        }
        Ok(sum)
    }

    /// Computes `W - T`, the maximum weak vote weight before a strong QC becomes impossible.
    pub fn max_weak_sum_before_weak_final(&self) -> Result<u64, QuorumError> {
        Ok(self.validate()?.max_weak_sum_before_weak_final)
    }

    /// Computes `SHA-256(fc::raw::pack(self))`, matching Spring `fc::sha256::hash(finalizer_policy)`.
    pub fn digest(&self) -> Result<Checksum256, CodecError> {
        Ok(sha256(&self.to_fc_bytes()?))
    }

    /// Applies a [`FinalizerPolicyDiff`] against `self`, matching Spring `finalizer_policy::apply_diff`.
    pub fn apply_diff(&self, diff: &FinalizerPolicyDiff) -> Result<Self, CodecError> {
        let wire: antelope_primitives::FinalizerPolicy = self.clone().into();
        let next_wire = wire.apply_diff(diff)?;
        Ok(Self::from(next_wire))
    }

    /// Creates a [`FinalizerPolicyDiff`] transitioning from `self` to `target`.
    pub fn create_diff(&self, target: &Self) -> Result<FinalizerPolicyDiff, CodecError> {
        let src: antelope_primitives::FinalizerPolicy = self.clone().into();
        let dst: antelope_primitives::FinalizerPolicy = target.clone().into();
        src.create_diff(&dst)
    }
}

impl From<antelope_primitives::FinalizerPolicy> for FinalizerPolicy {
    fn from(wire: antelope_primitives::FinalizerPolicy) -> Self {
        Self {
            generation: wire.generation,
            threshold: wire.threshold,
            finalizers: wire
                .finalizers
                .into_iter()
                .map(FinalizerAuthority::from)
                .collect(),
        }
    }
}

impl From<FinalizerPolicy> for antelope_primitives::FinalizerPolicy {
    fn from(policy: FinalizerPolicy) -> Self {
        Self {
            generation: policy.generation,
            threshold: policy.threshold,
            finalizers: policy
                .finalizers
                .into_iter()
                .map(antelope_primitives::FinalizerAuthority::from)
                .collect(),
        }
    }
}

impl FcEncode for FinalizerPolicy {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.generation.fc_encode(writer)?;
        self.threshold.fc_encode(writer)?;
        self.finalizers.fc_encode(writer)
    }
}

impl FcDecode for FinalizerPolicy {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            generation: u32::fc_decode(reader)?,
            threshold: u64::fc_decode(reader)?,
            finalizers: Vec::<FinalizerAuthority>::fc_decode(reader)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vaulta_and_telos_21_15_exact_fault_thresholds() {
        let q = QuorumThresholds::from_weights(21, 15).expect("valid (21, 15)");
        assert_eq!(q.total_weight, 21);
        assert_eq!(q.threshold, 15);
        assert_eq!(q.max_weak_sum_before_weak_final, 6);
        assert_eq!(q.halt_weight, 7);
        assert_eq!(q.equivocation_weight, 9);
        assert_eq!(q.invalid_finalization_weight, 15);

        assert_eq!(QuorumThresholds::standard_bft(21), Ok(q));
        assert!(!q.meets_strong_quorum(14));
        assert!(q.meets_strong_quorum(15));
        assert!(q.meets_weak_quorum(10, 5));
        assert!(!q.meets_weak_quorum(10, 4));
    }

    #[test]
    fn smaller_live_savanna_sets_alcor_and_ultra() {
        // Alcor Testnet: W=11, T=8 -> halt=4, equivocate=5, finalize=8.
        let alcor = QuorumThresholds::standard_bft(11).expect("alcor 11");
        assert_eq!(alcor.threshold, 8);
        assert_eq!(alcor.halt_weight, 4);
        assert_eq!(alcor.equivocation_weight, 5);
        assert_eq!(alcor.invalid_finalization_weight, 8);

        // Ultra Mainnet: W=5, T=4 -> halt=2, equivocate=3, finalize=4.
        let ultra = QuorumThresholds::standard_bft(5).expect("ultra 5");
        assert_eq!(ultra.threshold, 4);
        assert_eq!(ultra.halt_weight, 2);
        assert_eq!(ultra.equivocation_weight, 3);
        assert_eq!(ultra.invalid_finalization_weight, 4);
    }

    #[test]
    fn rejects_invalid_thresholds_and_duplicates() {
        assert_eq!(
            QuorumThresholds::from_weights(0, 0),
            Err(QuorumError::EmptyFinalizers)
        );
        // W/2 is rejected (must be strictly greater than W/2).
        assert!(matches!(
            QuorumThresholds::from_weights(20, 10),
            Err(QuorumError::InvalidThreshold { .. })
        ));
        assert!(matches!(
            QuorumThresholds::from_weights(21, 10),
            Err(QuorumError::InvalidThreshold { .. })
        ));
        assert!(matches!(
            QuorumThresholds::from_weights(21, 22),
            Err(QuorumError::InvalidThreshold { .. })
        ));

        let dup_key = BlsPublicKey([0x42u8; 96]);
        let policy = FinalizerPolicy {
            generation: 1,
            threshold: 2,
            finalizers: vec![
                FinalizerAuthority {
                    description: "a".into(),
                    weight: 1,
                    public_key: dup_key,
                },
                FinalizerAuthority {
                    description: "b".into(),
                    weight: 1,
                    public_key: dup_key,
                },
            ],
        };
        assert_eq!(policy.validate(), Err(QuorumError::DuplicatePublicKey));
    }

    #[test]
    fn handles_large_64bit_weights_without_truncation() {
        // Guards against Spring finalizer_policy.hpp:45's 32-bit `0` accumulator bug.
        let w = u64::from(u32::MAX) * 3;
        let q = QuorumThresholds::standard_bft(w).expect("large u64 weights");
        assert_eq!(q.total_weight, w);
        assert_eq!(q.threshold, u64::from(u32::MAX) * 2 + 1);
        assert_eq!(q.halt_weight, u64::from(u32::MAX));
    }
}

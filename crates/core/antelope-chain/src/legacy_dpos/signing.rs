//! Spring legacy blockroot Merkle accumulation and producer signature verification.

use std::collections::BTreeSet;

use antelope_crypto::{CanonicalCheckMode, CryptoError, recover_k1, recover_r1, sha256_pair};
use antelope_primitives::{BlockSigningAuthority, Checksum256, WirePublicKey, WireSignature};
use thiserror::Error;

/// Failure during legacy blockroot accumulation or producer authority verification.
#[derive(Debug, Error)]
pub enum LegacySigningError {
    /// The number of active nodes is inconsistent with the number of appended block IDs.
    #[error("invalid legacy blockroot frontier for {0} leaves")]
    InvalidFrontier(u64),
    /// Appending would overflow the stored leaf count.
    #[error("legacy blockroot leaf count overflow")]
    LeafCountOverflow,
    /// Additional signatures require WTMSIG activation in the parent.
    #[error("additional producer signatures before WTMSIG activation")]
    WtmsigInactive,
    /// Each signature must correspond to a distinct authorized key.
    #[error("more producer signatures than authority keys")]
    TooManySignatures,
    /// This legacy verifier supports the K1 and R1 producer curves.
    #[error("unsupported legacy producer signature type")]
    UnsupportedSignature,
    /// A compact signature could not be recovered under Spring's canonicality checks.
    #[error("invalid producer signature: {0}")]
    Signature(#[from] CryptoError),
    /// Two signatures recovered to the same public key.
    #[error("duplicate producer signing key")]
    DuplicateSigner,
    /// A signature recovered to a key outside the scheduled authority.
    #[error("unexpected producer signing key")]
    UnexpectedSigner,
    /// The distinct authorized signers had insufficient combined weight.
    #[error("producer signing weight {weight} is below threshold {threshold}")]
    InsufficientWeight {
        /// Sum of matched key weights.
        weight: u32,
        /// Required weight.
        threshold: u32,
    },
}

fn canonical_pair(mut left: Checksum256, mut right: Checksum256) -> Checksum256 {
    left.0[0] &= 0x7f;
    right.0[0] |= 0x80;
    sha256_pair(&left, &right)
}

/// A partial tree stores one complete subtree per set bit, followed by its padded root.
/// Verify the frontier itself: the next append consumes these nodes, not the cached root.
pub(super) fn checked_root(
    count: u64,
    nodes: &[Checksum256],
) -> Result<Checksum256, LegacySigningError> {
    let bad = LegacySigningError::InvalidFrontier(count);
    if count == 0
        || nodes.len() != count.count_ones() as usize + usize::from(!count.is_power_of_two())
    {
        return Err(bad);
    }
    let mut level = count.trailing_zeros();
    let mut remaining = count & (count - 1);
    let mut root = nodes[0];
    let mut i = 1;
    while remaining != 0 {
        let next = remaining.trailing_zeros();
        while level < next {
            root = canonical_pair(root, root);
            level += 1;
        }
        root = canonical_pair(nodes[i], root);
        level += 1;
        remaining &= remaining - 1;
        i += 1;
    }
    if nodes.last() != Some(&root) {
        return Err(bad);
    }
    Ok(root)
}

/// Append the parent block ID to Spring's `incremental_merkle_tree_legacy` and return its new root.
/// Complete subtree roots are kept from smallest to largest, plus a padded root for a partial tree.
pub fn append_blockroot(
    node_count: &mut u64,
    active_nodes: &mut Vec<Checksum256>,
    previous_id: Checksum256,
) -> Result<Checksum256, LegacySigningError> {
    let next_count = node_count
        .checked_add(1)
        .ok_or(LegacySigningError::LeafCountOverflow)?;
    let mut index = *node_count;
    let expected = index.count_ones() as usize + usize::from(index > 0 && !index.is_power_of_two());
    if active_nodes.len() != expected {
        return Err(LegacySigningError::InvalidFrontier(index));
    }

    let mut old = active_nodes.iter();
    let mut updated = Vec::with_capacity(next_count.count_ones() as usize + 1);
    let mut top = previous_id;
    let mut partial = false;
    while index != 0 {
        if index & 1 == 0 {
            if !partial {
                updated.push(top);
            }
            top = canonical_pair(top, top);
            partial = true;
        } else {
            let left = *old
                .next()
                .ok_or(LegacySigningError::InvalidFrontier(*node_count))?;
            if partial {
                updated.push(left);
            }
            top = canonical_pair(left, top);
        }
        index >>= 1;
    }
    updated.push(top);
    *active_nodes = updated;
    *node_count = next_count;
    Ok(top)
}

/// Compute Spring `block_header_state_legacy::sig_digest`. The pending schedule hash remains
/// in this preimage after promotion, even when the pending producer list has been cleared.
#[must_use]
pub fn signing_digest(
    header_digest: &Checksum256,
    blockroot: &Checksum256,
    pending_schedule_hash: &Checksum256,
) -> Checksum256 {
    sha256_pair(
        &sha256_pair(header_digest, blockroot),
        pending_schedule_hash,
    )
}

/// Recover the primary and WTMSIG additional signatures over the legacy signing digest.
/// Every signer must be distinct, relevant, and together meet the scheduled authority's threshold.
pub fn verify_signatures(
    digest: &Checksum256,
    authority: &BlockSigningAuthority,
    producer_signature: &WireSignature,
    additional: &[WireSignature],
    wtmsig_enabled: bool,
) -> Result<(), LegacySigningError> {
    if !wtmsig_enabled && !additional.is_empty() {
        return Err(LegacySigningError::WtmsigInactive);
    }
    let BlockSigningAuthority::V0(authority) = authority;
    if additional.len() >= authority.keys.len() {
        return Err(LegacySigningError::TooManySignatures);
    }

    let mut remaining = BTreeSet::new();
    for signature in std::iter::once(producer_signature).chain(additional) {
        let key = match signature {
            WireSignature::K1(sig) => WirePublicKey::K1(recover_k1(
                digest,
                sig,
                CanonicalCheckMode::EnforceCanonical,
            )?),
            WireSignature::R1(sig) => WirePublicKey::R1(recover_r1(digest, sig)?),
            _ => return Err(LegacySigningError::UnsupportedSignature),
        };
        if !remaining.insert(key) {
            return Err(LegacySigningError::DuplicateSigner);
        }
    }

    let mut weight = 0u32;
    for entry in &authority.keys {
        if remaining.remove(&entry.key) {
            weight = weight.saturating_add(u32::from(entry.weight));
        }
    }
    if !remaining.is_empty() {
        return Err(LegacySigningError::UnexpectedSigner);
    }
    if weight < authority.threshold {
        return Err(LegacySigningError::InsufficientWeight {
            weight,
            threshold: authority.threshold,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_crypto::{PrivateKey, sha256};
    use antelope_primitives::{BlockSigningAuthorityV0, KeyWeight};

    #[test]
    fn spring_blockroot_and_signing_digest_vectors() {
        // Run Spring incremental_merkle_legacy.hpp::append on SHA-256 of single bytes 1..=13.
        let roots = [
            "4bf5122f344554c53bde2ebb8cd2b7e3d1600ad631c385a5d7cce23c7785459a",
            "42dbeeb4eb5d41bbdc93732c6a87ab3241ee03f44a0780a52ddf831f5fd88b53",
            "6f013de3db878a16ef196620f49aebdab2f94cb08d6b89fb07360d1da5d39a4f",
            "89331ca2182805ff24e3380b04e5ecea3fa13410e82433908a0414c0c1974a4c",
            "68b6a7b7e8b6597c5b9774575f382d67752b36eef884d912900dd1a5080ef96c",
            "c1011f7d86abe51ab7edeebc71395bd70e8b0beb9289c3b8619bbfc49e316457",
            "b23adc1beb6882d0d854565ae2e02ee27bfee0a10fd0032be9f83bc63830830f",
            "02a87c1ff6cd71a049f42949d325276a522b11a2acc0a769b26ba0868602d4fc",
            "9c58bd2fc2616f964841fe3a5e20baf01289e007c2078617bc262933d47403b1",
            "7c03dd9dc068a6f125a40d7dbb1c00d4747a588ec295fa46405729a8b3d2d71f",
            "71080b4366599c9bff2ccd0100b2a7115a8569d6486f39e55ed073516d61995e",
            "546c8154f2c32541a3d4b651d866ce615a57cb2296ad468ff40722a82c7a6f9f",
            "c8e64185aa4359111ac012c714d7b078663386ecce74dfbca9ee29b2d95a03d4",
        ];
        let mut count = 0;
        let mut nodes = Vec::new();
        for (leaf, expected) in (1u8..).zip(roots) {
            let root = append_blockroot(&mut count, &mut nodes, sha256(&[leaf])).unwrap();
            assert_eq!(root.to_string(), expected);
            assert_eq!(nodes.last(), Some(&root));
            assert_eq!(count, u64::from(leaf));
        }
        // SHA-256(SHA-256(header || root) || retained_schedule_hash); neither pair has Merkle masking.
        let header = sha256(b"header");
        let retained = sha256(b"last promoted schedule");
        let root = nodes.last().unwrap();
        assert_eq!(
            signing_digest(&header, root, &retained).to_string(),
            "a9b6b4f04a69ec13bd284b5d2d02c5522a0ea287b376c78d93a93bb0d819da5e"
        );
        assert_eq!(
            signing_digest(&header, root, &Checksum256::ZERO).to_string(),
            "cf094c584239af867a30dd05270a848c692d854de9582580b54ae288c4a9e8c0"
        );
    }

    #[test]
    fn invalid_frontier_and_overflow_leave_state_unchanged() {
        for (mut count, mut nodes) in [(3, vec![Checksum256::ZERO]), (u64::MAX, vec![])] {
            let original = (count, nodes.clone());
            assert!(append_blockroot(&mut count, &mut nodes, sha256(b"next")).is_err());
            assert_eq!((count, nodes), original);
        }
    }

    fn authority(threshold: u32, entries: &[(&PrivateKey, u16)]) -> BlockSigningAuthority {
        BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold,
            keys: entries
                .iter()
                .map(|(key, weight)| KeyWeight {
                    key: key.public_key(),
                    weight: *weight,
                })
                .collect(),
        })
    }

    #[test]
    fn accepts_single_k1_and_r1_only_for_the_signed_digest() {
        let digest = sha256(b"legacy signing digest");
        for key in [
            PrivateKey::from_k1_bytes([1; 32]).unwrap(),
            PrivateKey::from_r1_bytes([2; 32]).unwrap(),
        ] {
            let auth = authority(1, &[(&key, 1)]);
            let sig = key.sign_digest(&digest).unwrap();
            verify_signatures(&digest, &auth, &sig, &[], false).unwrap();
            assert!(
                verify_signatures(&sha256(b"different digest"), &auth, &sig, &[], false).is_err()
            );
        }
    }

    #[test]
    fn wtmsig_requires_activation_relevant_distinct_keys_and_enough_weight() {
        let k1 = PrivateKey::from_k1_bytes([1; 32]).unwrap();
        let r1 = PrivateKey::from_r1_bytes([2; 32]).unwrap();
        let other = PrivateKey::from_k1_bytes([3; 32]).unwrap();
        let digest = sha256(b"legacy signing digest");
        let sig = k1.sign_digest(&digest).unwrap();
        let extra = r1.sign_digest(&digest).unwrap();
        let auth = authority(3, &[(&k1, 1), (&r1, 2)]);
        let extras = std::slice::from_ref(&extra);

        verify_signatures(&digest, &auth, &sig, extras, true).unwrap();
        assert!(matches!(
            verify_signatures(&digest, &auth, &sig, extras, false),
            Err(LegacySigningError::WtmsigInactive)
        ));
        assert!(matches!(
            verify_signatures(&digest, &auth, &extra, &[], true),
            Err(LegacySigningError::InsufficientWeight {
                weight: 2,
                threshold: 3
            })
        ));
        assert!(matches!(
            verify_signatures(&digest, &auth, &sig, std::slice::from_ref(&sig), true),
            Err(LegacySigningError::DuplicateSigner)
        ));
        assert!(matches!(
            verify_signatures(
                &digest,
                &auth,
                &sig,
                &[other.sign_digest(&digest).unwrap()],
                true
            ),
            Err(LegacySigningError::UnexpectedSigner)
        ));
        assert!(matches!(
            verify_signatures(&digest, &authority(1, &[(&k1, 1)]), &sig, extras, true),
            Err(LegacySigningError::TooManySignatures)
        ));
        assert!(matches!(
            verify_signatures(&digest, &auth, &WireSignature::Em([0; 65]), &[], true),
            Err(LegacySigningError::UnsupportedSignature)
        ));
    }
}

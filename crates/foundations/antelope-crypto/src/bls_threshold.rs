//! Spring-exact Threshold BLS12-381 (`t-of-n`) Distributed Validator Technology (DVT).
//!
//! Produces standard 96-byte `PUB_BLS_` group public keys, standard 192-byte `SIG_BLS_` Proofs
//! of Possession (`eosio::regfinkey`), and standard 192-byte Savanna vote signatures **bit-for-bit
//! identical** to single-key Spring BLS12-381 (`AntelopeIO/bls12-381`), requiring **zero**
//! on-chain protocol changes or forks on Vaulta, Telos, Alcor, or WAX.
//!
//! Supported workflows:
//! - **Dealer split / upgrade (`split_bls_secret_key`):** Splits an existing on-chain `PVT_BLS_`
//!   key into `n` Feldman-verifiable shares (`t-of-n`) with zero on-chain key rotation.
//! - **Dealer generation (`generate_threshold_bls_dealer`):** Generates a fresh `t-of-n` cluster.
//! - **Dealerless 2-round Pedersen/Feldman DKG (`BlsDkgParticipant`):** Generates a `t-of-n`
//!   cluster where no single participant ever holds the master secret scalar $sk$.
//! - **Lagrange G2 combination (`bls_combine_and_verify`):** Combines any $t$ verified partial
//!   signatures into one canonical Spring `BlsSignature` and verifies it fail-closed against the
//!   group public key.
//!
//! Zero `unsafe` code throughout; all secret scalars are zeroized on drop.

use std::collections::{BTreeMap, BTreeSet};

use bls12_381::{G1Affine, G1Projective, G2Affine, G2Projective, Scalar};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::Zeroize;

use crate::bls::{
    SPRING_BLS_POP_DST, bls_public_key_from_spring_le, bls_public_key_from_str,
    bls_public_key_to_spring_le, bls_public_key_to_str, bls_secret_key_from_seed,
    bls_secret_key_from_str, bls_secret_key_to_str, bls_sign, bls_signature_from_spring_le,
    bls_signature_from_str, bls_signature_to_spring_le, bls_signature_to_str, bls_verify,
    bls_verify_pop, hash_to_g2,
};
use crate::keys::{BlsPublicKey, BlsSignature, CryptoError};

/// Maximum number of threshold shares supported (`1..=255`).
pub const MAX_THRESHOLD_SHARES: u16 = 255;

/// A single participant's Feldman-verifiable `t-of-n` BLS12-381 key share.
///
/// Secret share scalar bytes are zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct BlsKeyShare {
    /// 1-based non-zero Shamir evaluation point (`1..=total_shares`).
    pub share_index: u16,
    /// Minimum shares required to sign (`2 <= threshold <= total_shares`).
    pub threshold: u16,
    /// Total shares in the cluster (`threshold <= total_shares <= 255`).
    pub total_shares: u16,
    /// Combined standard Spring G1 group public key (`C_0 = sk * G1`, `PUB_BLS_...`).
    pub group_public_key: BlsPublicKey,
    /// Combined standard Spring G2 Proof of Possession (`sk * H_POP(group_public_key)`).
    pub group_pop: BlsSignature,
    /// Pinned public key share `PK_i = s_i * G1` for every participant `i in 1..=total_shares`.
    pub public_key_shares: Vec<(u16, BlsPublicKey)>,
    /// Feldman VSS commitments `C_k = a_k * G1` for `k in 0..threshold` (`C_0 == group_public_key`).
    pub feldman_commitments: Vec<BlsPublicKey>,
    /// Raw 32-byte little-endian Shamir secret scalar `s_i = f(share_index)` (zeroized on drop).
    secret_share: [u8; 32],
}

impl Drop for BlsKeyShare {
    fn drop(&mut self) {
        self.secret_share.zeroize();
    }
}

impl core::fmt::Debug for BlsKeyShare {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BlsKeyShare")
            .field("share_index", &self.share_index)
            .field("threshold", &self.threshold)
            .field("total_shares", &self.total_shares)
            .field(
                "group_public_key",
                &bls_public_key_to_str(&self.group_public_key),
            )
            .field("secret_share", &"<redacted>")
            .finish()
    }
}

impl BlsKeyShare {
    /// Returns the raw 32-byte little-endian secret share scalar.
    #[must_use]
    pub const fn secret_share_bytes(&self) -> &[u8; 32] {
        &self.secret_share
    }

    /// Returns this participant's public key share `PK_i = s_i * G1`.
    pub fn own_public_key_share(&self) -> Result<BlsPublicKey, CryptoError> {
        self.public_key_share(self.share_index)
    }

    /// Looks up participant `index`'s pinned public key share `PK_index`.
    pub fn public_key_share(&self, index: u16) -> Result<BlsPublicKey, CryptoError> {
        self.public_key_shares
            .iter()
            .find(|(idx, _)| *idx == index)
            .map(|(_, pk)| *pk)
            .ok_or(CryptoError::InvalidPublicKey {
                reason: "unknown threshold BLS share index",
            })
    }

    /// Verifies all structural invariants, Feldman VSS commitment consistency
    /// (`s_i * G1 == sum(i^k * C_k)`), `C_0 == group_public_key`, all participant `PK_j`, and
    /// Proof of Possession (`bls_verify_pop`).
    pub fn verify_feldman(&self) -> Result<(), CryptoError> {
        validate_threshold_params(self.threshold, self.total_shares)?;
        if self.share_index == 0 || self.share_index > self.total_shares {
            return Err(CryptoError::InvalidPublicKey {
                reason: "threshold share_index out of 1..=total_shares range",
            });
        }
        if self.feldman_commitments.len() != usize::from(self.threshold) {
            return Err(CryptoError::InvalidPublicKey {
                reason: "Feldman commitment count does not match threshold",
            });
        }
        if self.feldman_commitments[0] != self.group_public_key {
            return Err(CryptoError::InvalidPublicKey {
                reason: "Feldman C_0 commitment does not match group_public_key",
            });
        }
        if self.public_key_shares.len() != usize::from(self.total_shares) {
            return Err(CryptoError::InvalidPublicKey {
                reason: "public_key_shares count does not match total_shares",
            });
        }

        let commitments = decode_commitments(&self.feldman_commitments)?;
        let s_i = scalar_from_le_nonzero(&self.secret_share)?;
        let actual_pk_i = G1Affine::from(G1Projective::generator() * s_i);
        let expected_pk_i = evaluate_commitments_g1(&commitments, self.share_index);
        if actual_pk_i != expected_pk_i {
            return Err(CryptoError::InvalidPublicKey {
                reason: "secret share failed Feldman VSS commitment check",
            });
        }

        for &(idx, pk_wire) in &self.public_key_shares {
            if idx == 0 || idx > self.total_shares {
                return Err(CryptoError::InvalidPublicKey {
                    reason: "invalid share index in public_key_shares",
                });
            }
            let expected = evaluate_commitments_g1(&commitments, idx);
            let actual = bls_public_key_from_spring_le(pk_wire.as_bytes())?;
            if actual != expected {
                return Err(CryptoError::InvalidPublicKey {
                    reason: "participant public key share mismatches Feldman commitments",
                });
            }
        }

        // Verify group Proof of Possession unless empty (intermediate DKG before PoP combine).
        if self.group_pop.as_bytes().iter().any(|&b| b != 0)
            && !bls_verify_pop(&self.group_public_key, &self.group_pop)?
        {
            return Err(CryptoError::InvalidSignature {
                reason: "threshold group Proof of Possession failed verification",
            });
        }

        Ok(())
    }

    /// Serializes this share to a self-describing JSON document (`BlsKeyShareFile`).
    pub fn to_json_pretty(&self) -> Result<String, CryptoError> {
        let dto = BlsKeyShareFile {
            version: 1,
            share_index: self.share_index,
            threshold: self.threshold,
            total_shares: self.total_shares,
            group_public_key: bls_public_key_to_str(&self.group_public_key),
            group_pop: bls_signature_to_str(&self.group_pop),
            secret_share: bls_secret_key_to_str(&self.secret_share),
            public_key_shares: self
                .public_key_shares
                .iter()
                .map(|(idx, pk)| BlsPublicKeyShareEntry {
                    index: *idx,
                    public_key: bls_public_key_to_str(pk),
                })
                .collect(),
            feldman_commitments: self
                .feldman_commitments
                .iter()
                .map(bls_public_key_to_str)
                .collect(),
        };
        serde_json::to_string_pretty(&dto).map_err(|_| CryptoError::InvalidSignature {
            reason: "failed serializing threshold BLS share JSON",
        })
    }

    /// Parses and Feldman-verifies a JSON share file produced by [`Self::to_json_pretty`].
    pub fn from_json_str(json: &str) -> Result<Self, CryptoError> {
        let dto: BlsKeyShareFile =
            serde_json::from_str(json).map_err(|_| CryptoError::InvalidPublicKey {
                reason: "malformed threshold BLS share JSON",
            })?;
        if dto.version != 1 {
            return Err(CryptoError::InvalidPublicKey {
                reason: "unsupported threshold BLS share file version",
            });
        }
        let group_public_key = bls_public_key_from_str(&dto.group_public_key)?;
        let group_pop = bls_signature_from_str(&dto.group_pop)?;
        let secret_share = bls_secret_key_from_str(&dto.secret_share)?;
        let mut public_key_shares = Vec::with_capacity(dto.public_key_shares.len());
        for entry in dto.public_key_shares {
            public_key_shares.push((entry.index, bls_public_key_from_str(&entry.public_key)?));
        }
        let mut feldman_commitments = Vec::with_capacity(dto.feldman_commitments.len());
        for c in dto.feldman_commitments {
            feldman_commitments.push(bls_public_key_from_str(&c)?);
        }
        let share = Self {
            share_index: dto.share_index,
            threshold: dto.threshold,
            total_shares: dto.total_shares,
            group_public_key,
            group_pop,
            public_key_shares,
            feldman_commitments,
            secret_share,
        };
        share.verify_feldman()?;
        Ok(share)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BlsPublicKeyShareEntry {
    index: u16,
    public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BlsKeyShareFile {
    version: u32,
    share_index: u16,
    threshold: u16,
    total_shares: u16,
    group_public_key: String,
    group_pop: String,
    secret_share: String,
    public_key_shares: Vec<BlsPublicKeyShareEntry>,
    feldman_commitments: Vec<String>,
}

/// A partial BLS12-381 G2 signature emitted by participant `share_index`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlsPartialSignature {
    /// 1-based Shamir participant index (`1..=total_shares`).
    pub share_index: u16,
    /// Partial G2 signature `s_i * H(msg)` in canonical 192-byte Spring LE wire encoding.
    pub signature: BlsSignature,
}

/// Splits an existing Spring BLS12-381 secret key (`master_sk`, 32B LE) into `total_shares`
/// Feldman-verified Shamir shares with signing threshold `threshold`.
///
/// Allows upgrading an already-registered on-chain Savanna finalizer (`PUB_BLS_...`) to `t-of-n`
/// DVT with **zero** on-chain key rotation.
pub fn split_bls_secret_key(
    master_sk: &[u8; 32],
    threshold: u16,
    total_shares: u16,
) -> Result<Vec<BlsKeyShare>, CryptoError> {
    validate_threshold_params(threshold, total_shares)?;
    let a0 = scalar_from_le_nonzero(master_sk)?;
    let mut coeffs = Vec::with_capacity(usize::from(threshold));
    coeffs.push(a0);
    for k in 1..threshold {
        let c = random_nonzero_scalar(b"antelope-bls-thresh-poly", k)?;
        coeffs.push(c);
    }

    let commitments: Vec<BlsPublicKey> = coeffs
        .iter()
        .map(|c| {
            let pt = G1Affine::from(G1Projective::generator() * c);
            BlsPublicKey(bls_public_key_to_spring_le(&pt))
        })
        .collect();
    let group_public_key = commitments[0];

    let mut shares_raw: Vec<(u16, [u8; 32], BlsPublicKey)> =
        Vec::with_capacity(usize::from(total_shares));
    for idx in 1..=total_shares {
        let s_i = eval_poly(&coeffs, idx);
        if s_i == Scalar::zero() {
            return Err(CryptoError::InvalidPublicKey {
                reason: "degenerate zero Shamir evaluation share",
            });
        }
        let s_bytes = s_i.to_bytes();
        let pk_i_aff = G1Affine::from(G1Projective::generator() * s_i);
        let pk_i = BlsPublicKey(bls_public_key_to_spring_le(&pk_i_aff));
        shares_raw.push((idx, s_bytes, pk_i));
    }
    for c in &mut coeffs {
        *c = Scalar::zero();
    }

    let public_key_shares: Vec<(u16, BlsPublicKey)> =
        shares_raw.iter().map(|(i, _, pk)| (*i, *pk)).collect();

    // Compute Spring group Proof of Possession directly via Lagrange combination of the first `t`
    // partial PoP signatures so the exact same code path is exercised end-to-end.
    let pop_partials: Vec<BlsPartialSignature> = shares_raw
        .iter()
        .take(usize::from(threshold))
        .map(|(idx, s_bytes, _)| {
            let pt = hash_to_g2(group_public_key.as_bytes(), SPRING_BLS_POP_DST);
            let s = scalar_from_le_nonzero(s_bytes)?;
            let sig_aff = G2Affine::from(G2Projective::from(pt) * s);
            Ok(BlsPartialSignature {
                share_index: *idx,
                signature: BlsSignature(bls_signature_to_spring_le(&sig_aff)),
            })
        })
        .collect::<Result<Vec<_>, CryptoError>>()?;
    let group_pop = bls_combine_partial_signatures(&pop_partials, threshold)?;
    if !bls_verify_pop(&group_public_key, &group_pop)? {
        return Err(CryptoError::InvalidSignature {
            reason: "derived threshold group Proof of Possession failed verification",
        });
    }

    let mut out = Vec::with_capacity(usize::from(total_shares));
    for (idx, s_bytes, _) in shares_raw {
        let share = BlsKeyShare {
            share_index: idx,
            threshold,
            total_shares,
            group_public_key,
            group_pop,
            public_key_shares: public_key_shares.clone(),
            feldman_commitments: commitments.clone(),
            secret_share: s_bytes,
        };
        share.verify_feldman()?;
        out.push(share);
    }
    Ok(out)
}

/// Generates a fresh CSPRNG `t-of-n` Threshold BLS12-381 keyset via dealer split.
pub fn generate_threshold_bls_dealer(
    threshold: u16,
    total_shares: u16,
) -> Result<Vec<BlsKeyShare>, CryptoError> {
    let mut seed = random_32_os(b"antelope-bls-thresh-dealer-master", 0);
    let mut master_sk = bls_secret_key_from_seed(&seed)?;
    seed.zeroize();
    let res = split_bls_secret_key(&master_sk, threshold, total_shares);
    master_sk.zeroize();
    res
}

/// Computes participant `share.share_index`'s partial BLS12-381 signature over `message` using
/// Spring's exact `_NUL_` signing DST.
pub fn bls_partial_sign(
    share: &BlsKeyShare,
    message: &[u8],
) -> Result<BlsPartialSignature, CryptoError> {
    let sig = bls_sign(&share.secret_share, message)?;
    Ok(BlsPartialSignature {
        share_index: share.share_index,
        signature: sig,
    })
}

/// Computes participant `share.share_index`'s partial Proof of Possession over
/// `share.group_public_key` using Spring's exact `_POP_` DST.
pub fn bls_partial_sign_pop(share: &BlsKeyShare) -> Result<BlsPartialSignature, CryptoError> {
    let s = scalar_from_le_nonzero(&share.secret_share)?;
    let msg_pt = hash_to_g2(share.group_public_key.as_bytes(), SPRING_BLS_POP_DST);
    let sig_aff = G2Affine::from(G2Projective::from(msg_pt) * s);
    Ok(BlsPartialSignature {
        share_index: share.share_index,
        signature: BlsSignature(bls_signature_to_spring_le(&sig_aff)),
    })
}

/// Verifies a single participant's partial signature against its pinned `share_public_key` (`PK_i`).
pub fn bls_verify_partial_signature(
    share_public_key: &BlsPublicKey,
    message: &[u8],
    partial: &BlsPartialSignature,
) -> Result<(), CryptoError> {
    if partial.share_index == 0 {
        return Err(CryptoError::InvalidSignature {
            reason: "threshold partial signature share_index cannot be 0",
        });
    }
    if !bls_verify(share_public_key, message, &partial.signature)? {
        return Err(CryptoError::InvalidSignature {
            reason: "threshold partial BLS signature failed verification",
        });
    }
    Ok(())
}

/// Combines at least `threshold` partial BLS12-381 signatures via exact Lagrange interpolation
/// at `x = 0` in `G2Projective`, outputting a canonical 192-byte Spring `BlsSignature`.
///
/// Enforces:
/// - `partials.len() >= threshold` and `threshold >= 2`
/// - strictly non-zero, pairwise-distinct `share_index` values
/// - canonical on-curve prime-order subgroup membership (`is_torsion_free()`) for every partial G2 point
pub fn bls_combine_partial_signatures(
    partials: &[BlsPartialSignature],
    threshold: u16,
) -> Result<BlsSignature, CryptoError> {
    if threshold < 2 {
        return Err(CryptoError::InvalidSignature {
            reason: "threshold must be >= 2",
        });
    }
    if partials.len() < usize::from(threshold) {
        return Err(CryptoError::InvalidSignature {
            reason: "insufficient partial signatures to meet threshold",
        });
    }

    let subset = &partials[..usize::from(threshold)];
    let mut seen = BTreeSet::new();
    let mut points = Vec::with_capacity(subset.len());
    for p in subset {
        if p.share_index == 0 || !seen.insert(p.share_index) {
            return Err(CryptoError::InvalidSignature {
                reason: "duplicate or zero share_index in partial signature subset",
            });
        }
        let g2 = bls_signature_from_spring_le(p.signature.as_bytes())?;
        if !bool::from(g2.is_torsion_free()) {
            return Err(CryptoError::InvalidSignature {
                reason: "partial BLS G2 signature failed subgroup check",
            });
        }
        points.push((p.share_index, g2));
    }

    let indices: Vec<u16> = points.iter().map(|(idx, _)| *idx).collect();
    let mut acc = G2Projective::identity();
    for (idx, pt) in points {
        let lambda = lagrange_coeff_at_zero(idx, &indices)?;
        acc += G2Projective::from(pt) * lambda;
    }

    let combined = G2Affine::from(acc);
    Ok(BlsSignature(bls_signature_to_spring_le(&combined)))
}

/// Combines `partials` via Lagrange interpolation and fail-closed verifies the combined signature
/// against `group_public_key` and `message` under Spring's `_NUL_` DST.
pub fn bls_combine_and_verify(
    group_public_key: &BlsPublicKey,
    message: &[u8],
    partials: &[BlsPartialSignature],
    threshold: u16,
) -> Result<BlsSignature, CryptoError> {
    let combined = bls_combine_partial_signatures(partials, threshold)?;
    if !bls_verify(group_public_key, message, &combined)? {
        return Err(CryptoError::InvalidSignature {
            reason: "combined threshold BLS signature failed group public key verification",
        });
    }
    Ok(combined)
}

/// Round-1 public Feldman commitment broadcast for dealerless 2-round Pedersen/Feldman DKG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlsDkgRound1 {
    pub sender_index: u16,
    pub commitments: Vec<BlsPublicKey>,
}

/// Pairwise secret evaluation sent privately from `sender_index` to `recipient_index` in DKG Round 1.
#[derive(Clone, PartialEq, Eq)]
pub struct BlsDkgSecretShare {
    pub sender_index: u16,
    pub recipient_index: u16,
    scalar_bytes: [u8; 32],
}

impl Drop for BlsDkgSecretShare {
    fn drop(&mut self) {
        self.scalar_bytes.zeroize();
    }
}

/// Pure-Rust dealerless 2-round Feldman DKG participant so NO single node ever sees master $sk$.
pub struct BlsDkgParticipant {
    share_index: u16,
    threshold: u16,
    total_shares: u16,
    coeffs: Vec<Scalar>,
    commitments: Vec<BlsPublicKey>,
}

impl Drop for BlsDkgParticipant {
    fn drop(&mut self) {
        for c in &mut self.coeffs {
            *c = Scalar::zero();
        }
    }
}

impl BlsDkgParticipant {
    /// Initializes participant `share_index` (`1..=total_shares`) with a fresh random degree-`(t-1)`
    /// secret polynomial and computes its public Feldman commitments.
    pub fn new(share_index: u16, threshold: u16, total_shares: u16) -> Result<Self, CryptoError> {
        validate_threshold_params(threshold, total_shares)?;
        if share_index == 0 || share_index > total_shares {
            return Err(CryptoError::InvalidPublicKey {
                reason: "DKG share_index out of 1..=total_shares range",
            });
        }
        let mut coeffs = Vec::with_capacity(usize::from(threshold));
        for k in 0..threshold {
            coeffs.push(random_nonzero_scalar(
                b"antelope-bls-dkg-poly",
                share_index.wrapping_mul(257).wrapping_add(k),
            )?);
        }
        let commitments = coeffs
            .iter()
            .map(|c| {
                let pt = G1Affine::from(G1Projective::generator() * c);
                BlsPublicKey(bls_public_key_to_spring_le(&pt))
            })
            .collect();
        Ok(Self {
            share_index,
            threshold,
            total_shares,
            coeffs,
            commitments,
        })
    }

    /// Returns this participant's Round-1 public Feldman commitments to broadcast to all peers.
    #[must_use]
    pub fn round1_broadcast(&self) -> BlsDkgRound1 {
        BlsDkgRound1 {
            sender_index: self.share_index,
            commitments: self.commitments.clone(),
        }
    }

    /// Evaluates this participant's secret polynomial for `recipient_index` (`1..=total_shares`).
    pub fn secret_share_for(&self, recipient_index: u16) -> Result<BlsDkgSecretShare, CryptoError> {
        if recipient_index == 0 || recipient_index > self.total_shares {
            return Err(CryptoError::InvalidPublicKey {
                reason: "DKG recipient_index out of 1..=total_shares range",
            });
        }
        let val = eval_poly(&self.coeffs, recipient_index);
        Ok(BlsDkgSecretShare {
            sender_index: self.share_index,
            recipient_index,
            scalar_bytes: val.to_bytes(),
        })
    }

    /// Verifies every peer's Round-1 commitments and pairwise secret share, aggregates the joint
    /// group public key + commitments + share `s_i = sum_j f_j(i)`, and returns a ready
    /// [`BlsKeyShare`] (call [`bls_partial_sign_pop`] + [`bls_combine_partial_signatures`] across
    /// any `t` participants to populate `group_pop` for on-chain `regfinkey`).
    pub fn finalize(
        &self,
        round1_all: &[BlsDkgRound1],
        received_shares: &[BlsDkgSecretShare],
    ) -> Result<BlsKeyShare, CryptoError> {
        let n = usize::from(self.total_shares);
        let t = usize::from(self.threshold);
        if round1_all.len() != n || received_shares.len() != n {
            return Err(CryptoError::InvalidPublicKey {
                reason: "DKG finalize requires exactly total_shares broadcasts and shares",
            });
        }

        let mut by_sender: BTreeMap<u16, Vec<G1Affine>> = BTreeMap::new();
        for r1 in round1_all {
            if r1.sender_index == 0
                || r1.sender_index > self.total_shares
                || r1.commitments.len() != t
            {
                return Err(CryptoError::InvalidPublicKey {
                    reason: "invalid DKG Round-1 commitment packet",
                });
            }
            let decoded = decode_commitments(&r1.commitments)?;
            if by_sender.insert(r1.sender_index, decoded).is_some() {
                return Err(CryptoError::InvalidPublicKey {
                    reason: "duplicate sender_index in DKG Round-1",
                });
            }
        }

        let mut share_senders = BTreeSet::new();
        let mut s_total = Scalar::zero();
        for sh in received_shares {
            if sh.recipient_index != self.share_index {
                return Err(CryptoError::InvalidPublicKey {
                    reason: "DKG share recipient_index does not match local share_index",
                });
            }
            if !share_senders.insert(sh.sender_index) {
                return Err(CryptoError::InvalidPublicKey {
                    reason: "duplicate sender_index in DKG secret shares",
                });
            }
            let sender_commits =
                by_sender
                    .get(&sh.sender_index)
                    .ok_or(CryptoError::InvalidPublicKey {
                        reason: "DKG secret share missing matching Round-1 commitments",
                    })?;
            let s_ji = scalar_from_le_nonzero(&sh.scalar_bytes)?;
            let lhs = G1Affine::from(G1Projective::generator() * s_ji);
            let rhs = evaluate_commitments_g1(sender_commits, self.share_index);
            if lhs != rhs {
                return Err(CryptoError::InvalidPublicKey {
                    reason: "DKG pairwise share failed Feldman VSS commitment check",
                });
            }
            s_total += s_ji;
        }
        if s_total == Scalar::zero() {
            return Err(CryptoError::InvalidPublicKey {
                reason: "degenerate zero combined DKG secret share",
            });
        }

        let mut joint_commits_g1 = Vec::with_capacity(t);
        let mut joint_commits_wire = Vec::with_capacity(t);
        for k in 0..t {
            let mut sum = G1Projective::identity();
            for sender_commits in by_sender.values() {
                sum += sender_commits[k];
            }
            let aff = G1Affine::from(sum);
            joint_commits_g1.push(aff);
            joint_commits_wire.push(BlsPublicKey(bls_public_key_to_spring_le(&aff)));
        }

        let mut public_key_shares = Vec::with_capacity(n);
        for idx in 1..=self.total_shares {
            let pk_idx = evaluate_commitments_g1(&joint_commits_g1, idx);
            public_key_shares.push((idx, BlsPublicKey(bls_public_key_to_spring_le(&pk_idx))));
        }

        let share = BlsKeyShare {
            share_index: self.share_index,
            threshold: self.threshold,
            total_shares: self.total_shares,
            group_public_key: joint_commits_wire[0],
            group_pop: BlsSignature([0u8; 192]),
            public_key_shares,
            feldman_commitments: joint_commits_wire,
            secret_share: s_total.to_bytes(),
        };
        share.verify_feldman()?;
        Ok(share)
    }
}

fn validate_threshold_params(threshold: u16, total_shares: u16) -> Result<(), CryptoError> {
    if threshold < 2 || total_shares < threshold || total_shares > MAX_THRESHOLD_SHARES {
        return Err(CryptoError::InvalidPublicKey {
            reason: "threshold BLS parameters must satisfy 2 <= threshold <= total_shares <= 255",
        });
    }
    Ok(())
}

fn decode_commitments(commitments: &[BlsPublicKey]) -> Result<Vec<G1Affine>, CryptoError> {
    let mut out = Vec::with_capacity(commitments.len());
    for c in commitments {
        let pt = bls_public_key_from_spring_le(c.as_bytes())?;
        if bool::from(pt.is_identity()) || !bool::from(pt.is_torsion_free()) {
            return Err(CryptoError::InvalidPublicKey {
                reason: "invalid Feldman G1 commitment point",
            });
        }
        out.push(pt);
    }
    Ok(out)
}

fn scalar_from_le_nonzero(bytes: &[u8; 32]) -> Result<Scalar, CryptoError> {
    let s =
        Option::<Scalar>::from(Scalar::from_bytes(bytes)).ok_or(CryptoError::InvalidPublicKey {
            reason: "BLS scalar not canonical mod r",
        })?;
    if s == Scalar::zero() {
        return Err(CryptoError::InvalidPublicKey {
            reason: "BLS scalar cannot be zero",
        });
    }
    Ok(s)
}

fn eval_poly(coeffs: &[Scalar], x_u16: u16) -> Scalar {
    let x = Scalar::from(u64::from(x_u16));
    let mut acc = Scalar::zero();
    for c in coeffs.iter().rev() {
        acc = acc * x + c;
    }
    acc
}

fn evaluate_commitments_g1(commitments: &[G1Affine], x_u16: u16) -> G1Affine {
    let x = Scalar::from(u64::from(x_u16));
    let mut acc = G1Projective::identity();
    for c in commitments.iter().rev() {
        acc = acc * x + c;
    }
    G1Affine::from(acc)
}

/// Computes Lagrange interpolation coefficient $\lambda_i(0) = \prod_{j \in S, j \neq i} \frac{j}{j - i} \pmod r$.
fn lagrange_coeff_at_zero(i_u16: u16, indices: &[u16]) -> Result<Scalar, CryptoError> {
    let xi = Scalar::from(u64::from(i_u16));
    let mut num = Scalar::one();
    let mut den = Scalar::one();
    for &j_u16 in indices {
        if j_u16 == i_u16 {
            continue;
        }
        let xj = Scalar::from(u64::from(j_u16));
        num *= xj;
        den *= xj - xi;
    }
    let den_inv = Option::<Scalar>::from(den.invert()).ok_or(CryptoError::InvalidSignature {
        reason: "Lagrange denominator zero (duplicate share index)",
    })?;
    Ok(num * den_inv)
}

fn random_nonzero_scalar(domain: &[u8], counter: u16) -> Result<Scalar, CryptoError> {
    for attempt in 0u16..32 {
        let mut seed = random_32_os(domain, counter.wrapping_mul(37).wrapping_add(attempt));
        let mut sk = bls_secret_key_from_seed(&seed)?;
        seed.zeroize();
        let res = scalar_from_le_nonzero(&sk);
        sk.zeroize();
        if let Ok(s) = res {
            return Ok(s);
        }
    }
    Err(CryptoError::InvalidPublicKey {
        reason: "CSPRNG failed deriving non-zero BLS scalar",
    })
}

fn random_32_os(domain: &[u8], counter: u16) -> [u8; 32] {
    let a = EphemeralSecret::random();
    let b = EphemeralSecret::random();
    let pa = X25519PublicKey::from(&a).to_bytes();
    let pb = X25519PublicKey::from(&b).to_bytes();
    let dh = a.diffie_hellman(&X25519PublicKey::from(pb));
    let mut h = Sha256::new();
    h.update(domain);
    h.update(counter.to_le_bytes());
    h.update(pa);
    h.update(pb);
    h.update(dh.as_bytes());
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bls::bls_public_key_from_secret;

    #[test]
    fn split_existing_spring_bls_key_2_of_3_matches_single_key_bit_for_bit() {
        let master_sk = bls_secret_key_from_seed(&[0x5A; 32]).unwrap();
        let master_pk = bls_public_key_from_secret(&master_sk).unwrap();
        let msg = b"savanna-finality-digest-block-5851608";
        let expected_sig = bls_sign(&master_sk, msg).unwrap();

        let shares = split_bls_secret_key(&master_sk, 2, 3).unwrap();
        assert_eq!(shares.len(), 3);
        for sh in &shares {
            assert_eq!(sh.group_public_key, master_pk);
            assert!(bls_verify_pop(&sh.group_public_key, &sh.group_pop).unwrap());
            let roundtrip = BlsKeyShare::from_json_str(&sh.to_json_pretty().unwrap()).unwrap();
            assert_eq!(roundtrip.group_public_key, master_pk);
        }

        // Every 2-of-3 subset MUST produce the EXACT same 192-byte Spring signature as master_sk!
        let partials: Vec<BlsPartialSignature> = shares
            .iter()
            .map(|sh| {
                let p = bls_partial_sign(sh, msg).unwrap();
                bls_verify_partial_signature(&sh.own_public_key_share().unwrap(), msg, &p).unwrap();
                p
            })
            .collect();

        for (a, b) in [(0, 1), (0, 2), (1, 2)] {
            let combined = bls_combine_and_verify(
                &master_pk,
                msg,
                &[partials[a].clone(), partials[b].clone()],
                2,
            )
            .unwrap();
            assert_eq!(
                combined, expected_sig,
                "subset ({a},{b}) must match single-key Spring BLS signature bit-for-bit"
            );
        }

        // Rejects insufficient shares, duplicate share index, and wrong message!
        assert!(bls_combine_partial_signatures(&partials[..1], 2).is_err());
        assert!(
            bls_combine_partial_signatures(&[partials[0].clone(), partials[0].clone()], 2).is_err()
        );
        assert!(
            bls_combine_and_verify(
                &master_pk,
                b"other-block",
                &[partials[0].clone(), partials[1].clone()],
                2
            )
            .is_err()
        );
    }

    #[test]
    fn dealerless_dkg_2_of_3_produces_consistent_group_key_pop_and_signatures() {
        let p1 = BlsDkgParticipant::new(1, 2, 3).unwrap();
        let p2 = BlsDkgParticipant::new(2, 2, 3).unwrap();
        let p3 = BlsDkgParticipant::new(3, 2, 3).unwrap();
        let participants = [p1, p2, p3];

        let broadcasts: Vec<BlsDkgRound1> =
            participants.iter().map(|p| p.round1_broadcast()).collect();
        let mut shares = Vec::new();
        for (idx_0, p) in participants.iter().enumerate() {
            let recipient = (idx_0 + 1) as u16;
            let recv: Vec<BlsDkgSecretShare> = participants
                .iter()
                .map(|sender| sender.secret_share_for(recipient).unwrap())
                .collect();
            shares.push(p.finalize(&broadcasts, &recv).unwrap());
        }

        let group_pk = shares[0].group_public_key;
        assert_eq!(shares[1].group_public_key, group_pk);
        assert_eq!(shares[2].group_public_key, group_pk);

        // Combine distributed PoP across shares 1 and 3 and verify with Spring `bls_verify_pop`!
        let pop1 = bls_partial_sign_pop(&shares[0]).unwrap();
        let pop3 = bls_partial_sign_pop(&shares[2]).unwrap();
        let group_pop = bls_combine_partial_signatures(&[pop1, pop3], 2).unwrap();
        assert!(bls_verify_pop(&group_pk, &group_pop).unwrap());

        // All 3 2-of-3 subsets produce identical valid Spring vote signatures!
        let msg = b"savanna-dkg-vote-digest";
        let s1 = bls_partial_sign(&shares[0], msg).unwrap();
        let s2 = bls_partial_sign(&shares[1], msg).unwrap();
        let s3 = bls_partial_sign(&shares[2], msg).unwrap();
        let sig_12 = bls_combine_and_verify(&group_pk, msg, &[s1.clone(), s2.clone()], 2).unwrap();
        let sig_13 = bls_combine_and_verify(&group_pk, msg, &[s1, s3.clone()], 2).unwrap();
        let sig_23 = bls_combine_and_verify(&group_pk, msg, &[s2, s3], 2).unwrap();
        assert_eq!(sig_12, sig_13);
        assert_eq!(sig_13, sig_23);
    }
}

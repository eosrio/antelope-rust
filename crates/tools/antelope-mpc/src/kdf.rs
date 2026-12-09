//! Chain-ID-bound, caller-isolated SHA3-256 key derivation (KDF).
//!
//! Antelope adaptation of NEAR `near-mpc-crypto-types/src/kdf.rs`:
//!
//! ```text
//! tweak  = SHA3-256("antelope-mpc v0.1.0 epsilon derivation:" || chain_id_hex || ":" || caller || ":" || path)
//! app_id = SHA3-256("antelope-mpc v0.1.0 app_id derivation:"  || chain_id_hex || ":" || caller || ":" || path)
//! ```
//!
//! Binding `chain_id` (the Antelope analogue of NEAR's `genesis_hash` chain binding) prevents
//! cross-chain replay of a signing request; `caller` is an Antelope `Name` (`[a-z1-5.]{0,13}`)
//! which can never contain `:`, so prefix-extension collisions across callers are impossible.
//!
//! Child keys:
//! - `Secp256k1`: `child_pk = root_pk + (tweak_be mod n) * G`
//! - `Ed25519`:   `child_pk = root_pk + (tweak_le mod L) * B`
//! - `Bls12381` CKD: deterministic key `msk * H(root_pk || app_id)` with `H: {0,1}* -> G1`.

use antelope_primitives::{Checksum256, Name};
use bls12_381::G1Projective;
use bls12_381::hash_to_curve::{ExpandMsgXmd, HashToCurve};
use sha3::{Digest, Sha3_256};

use crate::curve::{Bls12381G2, Ed25519, MpcCurve, Secp256k1};
use crate::error::MpcError;

/// Exact epsilon (tweak) derivation prefix shared with the on-chain `mpc.signer` contract.
pub const EPSILON_DERIVATION_PREFIX: &str = "antelope-mpc v0.1.0 epsilon derivation:";

/// Domain-isolated epsilon (tweak) derivation prefix for Domain 3 (Bitcoin Taproot BIP-340
/// Schnorr / FROST on secp256k1), ensuring derived Taproot keys never reuse Domain 0 ECDSA keys.
pub const TAPROOT_EPSILON_DERIVATION_PREFIX: &str = "antelope-mpc v0.1.0 taproot derivation:";

/// Exact CKD `app_id` derivation prefix.
pub const APP_ID_DERIVATION_PREFIX: &str = "antelope-mpc v0.1.0 app_id derivation:";

/// Hash-to-G1 domain separation tag for confidential key derivation.
pub const CKD_HASH_TO_G1_DST: &[u8] = b"ANTELOPE-MPC-CKD-V1_BLS12381G1_XMD:SHA-256_SSWU_RO_";

fn derivation_preimage(prefix: &str, chain_id: &Checksum256, caller: Name, path: &str) -> Vec<u8> {
    let chain_hex = hex::encode(chain_id.as_bytes());
    let caller_str = caller.to_string();
    let mut pre =
        Vec::with_capacity(prefix.len() + chain_hex.len() + caller_str.len() + path.len() + 2);
    pre.extend_from_slice(prefix.as_bytes());
    pre.extend_from_slice(chain_hex.as_bytes());
    pre.push(b':');
    pre.extend_from_slice(caller_str.as_bytes());
    pre.push(b':');
    pre.extend_from_slice(path.as_bytes());
    pre
}

/// Raw 32-byte SHA3-256 epsilon tweak for `(chain_id, caller, path)` (Domains 0 & 1).
#[must_use]
pub fn derive_tweak(chain_id: &Checksum256, caller: Name, path: &str) -> [u8; 32] {
    Sha3_256::digest(derivation_preimage(
        EPSILON_DERIVATION_PREFIX,
        chain_id,
        caller,
        path,
    ))
    .into()
}

/// Raw 32-byte SHA3-256 domain-isolated epsilon tweak for Domain 3 (Taproot BIP-340 Schnorr).
///
/// Using a distinct prefix guarantees cryptographic domain separation between Domain 0 ECDSA and
/// Domain 3 BIP-340 Schnorr keys derived from the same shared `secp256k1` threshold root key.
#[must_use]
pub fn derive_taproot_tweak(chain_id: &Checksum256, caller: Name, path: &str) -> [u8; 32] {
    Sha3_256::digest(derivation_preimage(
        TAPROOT_EPSILON_DERIVATION_PREFIX,
        chain_id,
        caller,
        path,
    ))
    .into()
}

/// Raw 32-byte SHA3-256 CKD application identifier for `(chain_id, caller, path)`.
#[must_use]
pub fn derive_app_id(chain_id: &Checksum256, caller: Name, path: &str) -> [u8; 32] {
    Sha3_256::digest(derivation_preimage(
        APP_ID_DERIVATION_PREFIX,
        chain_id,
        caller,
        path,
    ))
    .into()
}

/// secp256k1 tweak scalar: big-endian interpretation reduced `mod n`.
#[must_use]
pub fn secp256k1_tweak_scalar(tweak: &[u8; 32]) -> k256::Scalar {
    use k256::elliptic_curve::ops::Reduce;
    let fb = k256::FieldBytes::from(*tweak);
    <k256::Scalar as Reduce<k256::FieldBytes>>::reduce(&fb)
}

/// Ed25519 tweak scalar: little-endian interpretation reduced `mod L`.
#[must_use]
pub fn ed25519_tweak_scalar(tweak: &[u8; 32]) -> curve25519_dalek::Scalar {
    curve25519_dalek::Scalar::from_bytes_mod_order(*tweak)
}

/// `child_pk = root_pk + (tweak_be mod n) * G` on secp256k1.
#[must_use]
pub fn derive_secp256k1_child_pk(
    root_pk: &k256::ProjectivePoint,
    tweak: &[u8; 32],
) -> k256::ProjectivePoint {
    *root_pk + Secp256k1::mul_base(&secp256k1_tweak_scalar(tweak))
}

/// `child_pk = root_pk + (tweak_le mod L) * B` on edwards25519.
#[must_use]
pub fn derive_ed25519_child_pk(
    root_pk: &curve25519_dalek::EdwardsPoint,
    tweak: &[u8; 32],
) -> curve25519_dalek::EdwardsPoint {
    *root_pk + Ed25519::mul_base(&ed25519_tweak_scalar(tweak))
}

/// Derives the 33-byte compressed SEC1 secp256k1 child public key from a compressed root key.
pub fn derive_secp256k1_child_pk_sec1(
    root_pk_sec1: &[u8],
    tweak: &[u8; 32],
) -> Result<[u8; 33], MpcError> {
    let root = Secp256k1::point_from_bytes(root_pk_sec1)?;
    let child = derive_secp256k1_child_pk(&root, tweak);
    let bytes = Secp256k1::point_to_bytes(&child);
    bytes
        .try_into()
        .map_err(|_| MpcError::Encoding("derived secp256k1 key is the identity".into()))
}

/// Derives the 32-byte Ed25519 child public key from a 32-byte root key.
pub fn derive_ed25519_child_pk_bytes(
    root_pk: &[u8],
    tweak: &[u8; 32],
) -> Result<[u8; 32], MpcError> {
    let root = Ed25519::point_from_bytes(root_pk)?;
    let child = derive_ed25519_child_pk(&root, tweak);
    Ok(child.compress().to_bytes())
}

/// CKD hash point `H(root_pk || app_id) ∈ G1` (IETF `hash_to_curve`, SSWU, SHA-256 XMD).
#[must_use]
pub fn ckd_hash_to_g1(root_pk: &bls12_381::G2Projective, app_id: &[u8; 32]) -> G1Projective {
    let mut msg = Bls12381G2::point_to_bytes(root_pk);
    msg.extend_from_slice(app_id);
    <G1Projective as HashToCurve<ExpandMsgXmd<sha2::Sha256>>>::hash_to_curve(
        [msg.as_slice()],
        CKD_HASH_TO_G1_DST,
    )
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::*;

    fn chain(b: u8) -> Checksum256 {
        Checksum256([b; 32])
    }

    #[test]
    fn tweak_matches_exact_preimage_and_isolates_chain_caller_path() {
        let c = chain(0xab);
        let alice = Name::from_str("alice").unwrap();
        let t = derive_tweak(&c, alice, "eth/0");
        let expected: [u8; 32] = Sha3_256::digest(
            format!(
                "antelope-mpc v0.1.0 epsilon derivation:{}:alice:eth/0",
                "ab".repeat(32)
            )
            .as_bytes(),
        )
        .into();
        assert_eq!(t, expected);
        assert_ne!(t, derive_tweak(&chain(0xac), alice, "eth/0"));
        assert_ne!(
            t,
            derive_tweak(&c, Name::from_str("alice1").unwrap(), "eth/0")
        );
        assert_ne!(t, derive_tweak(&c, alice, "eth/1"));
        assert_ne!(t, derive_app_id(&c, alice, "eth/0"));
        assert_ne!(t, derive_taproot_tweak(&c, alice, "eth/0"));
        assert_ne!(
            derive_taproot_tweak(&c, alice, "btc/0"),
            derive_tweak(&c, alice, "btc/0")
        );
    }

    #[test]
    fn child_keys_match_tweaked_secret() {
        let tweak = derive_tweak(&chain(1), Name::from_str("bob").unwrap(), "p");
        let sk = Secp256k1::random_nonzero_scalar().unwrap();
        let child = derive_secp256k1_child_pk(&Secp256k1::mul_base(&sk), &tweak);
        assert_eq!(
            child,
            Secp256k1::mul_base(&(sk + secp256k1_tweak_scalar(&tweak)))
        );
        let esk = Ed25519::random_nonzero_scalar().unwrap();
        let echild = derive_ed25519_child_pk(&Ed25519::mul_base(&esk), &tweak);
        assert_eq!(
            echild,
            Ed25519::mul_base(&(esk + ed25519_tweak_scalar(&tweak)))
        );
    }
}

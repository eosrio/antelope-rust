//! Antelope cryptographic abstractions, key/signature wire types, and
//! Legacy vs. Savanna Merkle digest trees.
//!
//! Important wire invariants mirrored from Spring `libraries/libfc`:
//! - ECDSA K1 enforces custom `is_canonical` on transaction/block signatures
//!   (`CanonicalCheckMode::EnforceCanonical`), while disabling it in WASM
//!   `recover_key`/`assert_recover_key`/`k1_recover`.
//! - ECDSA R1 unconditionally enforces low-S.
//! - WebAuthn enforces no low-S check and validates `client_json`.
//! - BLS12-381 points use Spring's **uncompressed little-endian non-Montgomery
//!   affine** representation (`G1 = 96` bytes, `G2 = 192` bytes), NOT IETF/Zcash
//!   compressed big-endian encoding.

pub mod keys;
pub mod merkle;

pub use keys::{
    BLS_PUBLIC_KEY_LEN, BLS_SIGNATURE_LEN, BlsPublicKey, BlsSignature, CanonicalCheckMode,
    CryptoBackend, CryptoError, KeyType, PublicKey, Signature, sha256, sha256_pair,
};
pub use merkle::{LegacyMerkle, MerkleMode, MerkleTree, SavannaMerkle, savanna_weak_digest};

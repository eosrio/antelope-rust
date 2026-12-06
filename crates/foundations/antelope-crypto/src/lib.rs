//! Antelope cryptographic primitives, key/signature wire types, pure-Rust
//! [`DefaultCryptoBackend`], and Legacy vs. Savanna Merkle digest trees.
//!
//! Important wire invariants mirrored from Spring `libraries/libfc` and `AntelopeIO/bls12-381`:
//! - ECDSA K1 enforces custom DER-bit `is_canonical` on transaction/block signatures
//!   (`CanonicalCheckMode::EnforceCanonical`), while disabling it in WASM
//!   `recover_key`/`assert_recover_key`/`k1_recover` (`CanonicalCheckMode::AllowNonCanonicalK1`).
//! - ECDSA R1 unconditionally enforces low-S (`s <= floor(n / 2)`).
//! - WebAuthn enforces no low-S check and validates `client_json`, `rpid`, and `auth_data`.
//! - BLS12-381 points use Spring's **uncompressed little-endian non-Montgomery affine**
//!   representation (`G1 = 96` bytes, `G2 = 192` bytes) and Spring's exact DSTs
//!   (`BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_` and
//!   `BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`).

pub mod base64url;
pub mod bls;
pub mod ecdsa;
pub mod keys;
pub mod merkle;
pub mod signer;

pub use bls::{
    BLS_PRIVATE_KEY_PREFIX, BLS_PUBLIC_KEY_PREFIX, BLS_SIGNATURE_PREFIX, SPRING_BLS_POP_DST,
    SPRING_BLS_SIG_DST, bls_aggregate_public_keys, bls_aggregate_signatures, bls_pop_prove,
    bls_public_key_from_secret, bls_public_key_from_spring_le, bls_public_key_from_str,
    bls_public_key_to_spring_le, bls_public_key_to_str, bls_secret_key_from_seed,
    bls_secret_key_from_str, bls_secret_key_to_str, bls_sign, bls_signature_from_spring_le,
    bls_signature_from_str, bls_signature_to_spring_le, bls_signature_to_str,
    bls_validate_public_key, bls_validate_signature, bls_verify, bls_verify_aggregate,
    bls_verify_aggregate_messages, bls_verify_pop, bls_verify_qc_sig,
};
pub use ecdsa::{
    ALCOR_TRANSACTION_SIGNING_PREFIX, COMPACT_PUBLIC_KEY_LEN, COMPACT_SIGNATURE_LEN,
    ED_WIRE_SIGNATURE_LEN, ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, EM_SIGNATURE_LEN,
    UNCOMPRESSED_PUBLIC_KEY_LEN, alcor_transaction_signing_text, ed25519_public_key_from_seed,
    em_message_hash, em_personal_message, is_canonical_k1, is_low_s_r1, keccak256, recover_ed,
    recover_em, recover_k1, recover_k1_uncompressed, recover_r1, recover_webauthn, sign_ed_wire,
    sign_em_compact, sign_k1_compact, sign_r1_compact, validate_ed_public_key,
    validate_em_public_key, verify_ed25519, verify_em, verify_k1, verify_r1, verify_webauthn,
};
pub use keys::{
    BLS_PUBLIC_KEY_LEN, BLS_SIGNATURE_LEN, BlsPublicKey, BlsSignature, CanonicalCheckMode,
    CryptoBackend, CryptoError, DefaultCryptoBackend, KeyType, PublicKey, Signature, sha256,
    sha256_pair,
};
pub use merkle::{
    LegacyMerkle, MerkleMode, MerkleProofStep, MerkleSide, MerkleTree, SavannaMerkle,
    SavannaMerkleProof, savanna_weak_digest,
};
pub use signer::{
    BlockSigner, LocalKeyStore, PrivateKey, SignatureProviderEntry, base58_decode, base58_encode,
    format_ecdsa_public_key, parse_ecdsa_public_key_str, parse_signature_provider,
    parse_signature_provider_lines,
};

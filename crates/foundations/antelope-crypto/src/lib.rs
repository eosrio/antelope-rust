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

pub mod alcor_strings;
pub mod base64url;
pub mod bls;
pub mod bls_threshold;
pub mod curve_ops;
pub mod ecdsa;
pub mod ed25519_batch;
pub mod fndsa;
pub mod kem;
pub mod keys;
pub mod lms;
pub mod merkle;
pub mod mesh_auth;
pub mod mldsa;
pub mod schnorr;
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
pub use bls_threshold::{
    BlsDkgParticipant, BlsDkgRound1, BlsDkgSecretShare, BlsKeyShare, BlsPartialSignature,
    MAX_THRESHOLD_SHARES, bls_combine_and_verify, bls_combine_partial_signatures, bls_partial_sign,
    bls_partial_sign_pop, bls_verify_partial_signature, generate_threshold_bls_dealer,
    split_bls_secret_key,
};
pub use ecdsa::{
    ALCOR_TRANSACTION_SIGNING_PREFIX, COMPACT_PUBLIC_KEY_LEN, COMPACT_SIGNATURE_LEN,
    ED_WIRE_SIGNATURE_LEN, ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, EM_SIGNATURE_LEN,
    PersonalSignWallet, UNCOMPRESSED_PUBLIC_KEY_LEN, alcor_transaction_signing_text,
    ed25519_public_key_from_seed, em_message_hash, em_personal_message, is_canonical_k1,
    is_low_s_r1, keccak256, recover_ed, recover_em, recover_k1, recover_k1_uncompressed,
    recover_r1, recover_tr, recover_webauthn, sign_ed_wire, sign_em_compact, sign_k1_compact,
    sign_r1_compact, sign_tr_compact, tr_message_hash, validate_ed_public_key,
    validate_em_public_key, validate_tr_public_key, verify_ed25519, verify_em, verify_k1,
    verify_r1, verify_tr, verify_webauthn,
};
pub use fndsa::{
    ANTELOPE_FNDSA512_POP_CTX, ANTELOPE_FNDSA1024_POP_CTX, FNDSA512_CHECKSUM_DOMAIN,
    FNDSA512_PRIVATE_KEY_PREFIX, FNDSA512_PUBLIC_KEY_LEN, FNDSA512_PUBLIC_KEY_PREFIX,
    FNDSA512_SECRET_KEY_LEN, FNDSA512_SIGNATURE_LEN, FNDSA512_SIGNATURE_PREFIX,
    FNDSA512_WIRE_SIGNATURE_PAYLOAD_LEN, FNDSA1024_CHECKSUM_DOMAIN, FNDSA1024_PRIVATE_KEY_PREFIX,
    FNDSA1024_PUBLIC_KEY_LEN, FNDSA1024_PUBLIC_KEY_PREFIX, FNDSA1024_SECRET_KEY_LEN,
    FNDSA1024_SIGNATURE_LEN, FNDSA1024_SIGNATURE_PREFIX, FNDSA1024_WIRE_SIGNATURE_PAYLOAD_LEN,
    FnDsa512PublicKey, FnDsa512SecretKey, FnDsa512Signature, FnDsa1024PublicKey,
    FnDsa1024SecretKey, FnDsa1024Signature, fndsa_verify_bytes, fndsa512_key_hint,
    fndsa512_public_key_from_str, fndsa512_public_key_to_str, fndsa512_secret_key_from_str,
    fndsa512_secret_key_to_str, fndsa512_sign, fndsa512_signature_from_str,
    fndsa512_signature_to_str, fndsa512_verify, fndsa512_verify_bytes, fndsa512_verify_pop,
    fndsa512_verify_with_context, fndsa512_wire_signature_from_str, fndsa512_wire_signature_to_str,
    fndsa1024_key_hint, fndsa1024_public_key_from_str, fndsa1024_public_key_to_str,
    fndsa1024_secret_key_from_str, fndsa1024_secret_key_to_str, fndsa1024_sign,
    fndsa1024_signature_from_str, fndsa1024_signature_to_str, fndsa1024_verify,
    fndsa1024_verify_bytes, fndsa1024_verify_pop, fndsa1024_verify_with_context,
    fndsa1024_wire_signature_from_str, fndsa1024_wire_signature_to_str,
};
pub use kem::{
    HybridSharedSecret, MLKEM_SHARED_SECRET_LEN, MLKEM768_CT_LEN, MLKEM768_EK_LEN,
    MLKEM1024_CT_LEN, MLKEM1024_EK_LEN, MlKem768KeyPair, MlKem1024KeyPair, MlKemSharedSecret,
    TLS_NAMED_GROUP_X25519MLKEM768, X25519_KEY_LEN, X25519_MLKEM768_CLIENT_SHARE_LEN,
    X25519_MLKEM768_SERVER_SHARE_LEN, X25519_MLKEM768_SHARED_SECRET_LEN,
    X25519_MLKEM1024_CLIENT_SHARE_LEN, X25519_MLKEM1024_SERVER_SHARE_LEN,
    X25519_MLKEM1024_SHARED_SECRET_LEN, X25519MlKem768KeyPair, X25519MlKem1024KeyPair,
    mlkem768_encapsulate, mlkem1024_encapsulate, x25519_mlkem768_encapsulate,
    x25519_mlkem1024_encapsulate,
};
pub use keys::{
    BLS_PUBLIC_KEY_LEN, BLS_SIGNATURE_LEN, BlsPublicKey, BlsSignature, CanonicalCheckMode,
    CryptoBackend, CryptoError, DefaultCryptoBackend, KeyType, PublicKey, Signature, sha256,
    sha256_pair,
};
pub use lms::{
    ANTELOPE_LMS_POP_DOMAIN, D_INTR, D_LEAF, D_MESG, D_PBLC, HSS_PUBLIC_KEY_LEN, HssPublicKey,
    HssSecretState, HssSignature, LMS_CHECKSUM_DOMAIN, LMS_HASH_LEN, LMS_ID_LEN,
    LMS_PRIVATE_KEY_PREFIX, LMS_PRIVATE_STATE_LEN, LMS_PUBLIC_KEY_LEN, LMS_PUBLIC_KEY_PREFIX,
    LMS_SEED_LEN, LMS_SIGNATURE_PREFIX, LmotsParam, LmsParamSet, LmsPublicKey, LmsSecretState,
    LmsSignature, LmsTreeParam, MAX_IN_MEMORY_TREE_HEIGHT, build_single_leaf_lms_proof, hss_verify,
    lms_public_key_from_str, lms_public_key_to_str, lms_secret_state_from_str,
    lms_secret_state_to_str, lms_signature_from_str, lms_signature_to_str, lms_verify,
    lms_verify_bytes, lms_verify_pop, lms_wire_signature_from_str, lms_wire_signature_to_str,
};
pub use merkle::{
    LegacyMerkle, MerkleMode, MerkleProofStep, MerkleSide, MerkleTree, SavannaMerkle,
    SavannaMerkleProof, savanna_weak_digest,
};
pub use mesh_auth::{
    MESH_IDENTITY_PUBLIC_LEN, MESH_IDENTITY_SECRET_LEN, MESH_PUBLIC_PREFIX, MESH_SECRET_PREFIX,
    MESH_SIGNATURE_LEN, MESH_X25519_LEN, MeshEphemeralKeyPair, MeshIdentityPublic,
    MeshIdentitySecret,
};
#[cfg(all(feature = "native-mldsa", any(test, feature = "test-hooks")))]
#[doc(hidden)]
pub use mldsa::stop_mldsa_shadow_worker_for_test;
pub use mldsa::{
    ANTELOPE_MLDSA65_POP_CTX, ANTELOPE_MLDSA87_POP_CTX, MLDSA_CHECKSUM_DOMAIN,
    MLDSA_MAX_CONTEXT_LEN, MLDSA_PRIVATE_KEY_PREFIX, MLDSA_PUBLIC_KEY_PREFIX,
    MLDSA_SIGNATURE_PREFIX, MLDSA44_PUBLIC_KEY_LEN, MLDSA44_SIGNATURE_LEN, MLDSA65_CHECKSUM_DOMAIN,
    MLDSA65_PRIVATE_KEY_PREFIX, MLDSA65_PUBLIC_KEY_LEN, MLDSA65_PUBLIC_KEY_PREFIX,
    MLDSA65_SEED_LEN, MLDSA65_SIGNATURE_LEN, MLDSA65_SIGNATURE_PREFIX,
    MLDSA65_WIRE_SIGNATURE_PAYLOAD_LEN, MLDSA87_KEY_HINT_LEN, MLDSA87_PUBLIC_KEY_LEN,
    MLDSA87_SEED_LEN, MLDSA87_SIGNATURE_LEN, MLDSA87_WIRE_SIGNATURE_PAYLOAD_LEN, MlDsa65PublicKey,
    MlDsa65SecretKey, MlDsa65Signature, MlDsaPublicKey, MlDsaSecretKey,
    MlDsaShadowDisagreementSample, MlDsaSignature, MlDsaVerifierStatus,
    flush_mldsa_shadow_disagreements_to_disk, mldsa_any_verify_bytes, mldsa_fips204_verify_bytes,
    mldsa_key_hint, mldsa_native_shadow_checked, mldsa_native_shadow_disagreements,
    mldsa_native_shadow_disconnected, mldsa_native_shadow_dropped, mldsa_public_key_from_str,
    mldsa_public_key_to_str, mldsa_secret_key_from_str, mldsa_secret_key_to_str,
    mldsa_shadow_disagreement_samples, mldsa_sign, mldsa_sign_pop, mldsa_signature_from_str,
    mldsa_signature_to_str, mldsa_verifier_status, mldsa_verify, mldsa_verify_bytes,
    mldsa_verify_pop, mldsa_verify_with_context, mldsa_wire_signature_from_str,
    mldsa_wire_signature_to_str, mldsa65_key_hint, mldsa65_public_key_from_str,
    mldsa65_public_key_to_str, mldsa65_secret_key_from_str, mldsa65_secret_key_to_str,
    mldsa65_sign, mldsa65_sign_pop, mldsa65_signature_from_str, mldsa65_signature_to_str,
    mldsa65_verify, mldsa65_verify_bytes, mldsa65_verify_pop, mldsa65_verify_with_context,
    mldsa65_wire_signature_from_str, mldsa65_wire_signature_to_str,
    set_mldsa_shadow_disagreement_file,
};
pub use schnorr::{
    BIP340_PUBLIC_KEY_LEN, BIP340_SIGNATURE_LEN, P256_COMPRESSED_PUBLIC_KEY_LEN, P256_DIGEST_LEN,
    P256_SIGNATURE_LEN, P256_UNCOMPRESSED_PUBLIC_KEY_LEN, verify_p256_ecdsa, verify_schnorr_bip340,
};
pub use signer::{
    BlockSigner, LocalKeyStore, PrivateKey, SignatureProviderEntry, base58_decode, base58_encode,
    format_any_public_key, format_ecdsa_public_key, format_public_key, format_webauthn_public_key,
    parse_any_public_key_str, parse_ecdsa_public_key_str, parse_public_key_str,
    parse_signature_provider, parse_signature_provider_lines, parse_webauthn_public_key_str,
};

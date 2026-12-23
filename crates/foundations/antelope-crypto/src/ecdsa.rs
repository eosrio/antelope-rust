//! Spring-exact ECDSA (secp256k1 K1, secp256r1 R1), WebAuthn (P-256), and Ed25519
//! signature recovery and verification.
//!
//! Mirrors Spring `libraries/libfc/src/crypto/`:
//! - `elliptic_secp256k1.cpp:143-163` + `elliptic_common.cpp:120-125` (K1)
//! - `elliptic_r1.cpp:491-522` (R1 unconditional low-S)
//! - `elliptic_webauthn.cpp:20-278` (WebAuthn JSON/base64url/rpid/auth_data + P-256 recovery without low-S)
//! - RFC 8032 strict Ed25519 verification (`ed25519-dalek` v3, fork extension `KeyType::Ed`)

use antelope_primitives::{
    Checksum256, FcDecode, FcEncode, WireWebAuthnPublicKey, WireWebAuthnSignature,
};
use ed25519_dalek::{
    Signature as EdSignature, Signer as EdSigner, SigningKey as EdSigningKey,
    VerifyingKey as EdVerifyingKey,
};
use k256::ecdsa::{
    RecoveryId as K1RecoveryId, SigningKey as K1SigningKey, VerifyingKey as K1VerifyingKey,
};
use p256::ecdsa::{
    RecoveryId as R1RecoveryId, SigningKey as R1SigningKey, VerifyingKey as R1VerifyingKey,
};
use p256::elliptic_curve::bigint::{CheckedAdd, U256};
use p256::elliptic_curve::group::Group;
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use p256::{AffinePoint, ProjectivePoint, Scalar, Sec1Point};
#[cfg(not(target_arch = "wasm32"))]
use secp256k1::ecdsa::{RecoverableSignature as LibSecpRecSig, RecoveryId as LibSecpRecId};
#[cfg(not(target_arch = "wasm32"))]
use secp256k1::{Message as LibSecpMessage, PublicKey as LibSecpPubKey, SECP256K1};
use sha2::{Digest, Sha256};
use sha3::Keccak256;

use crate::base64url;
use crate::keys::{CanonicalCheckMode, CryptoError, sha256};

/// Compressed SEC1 elliptic-curve public key byte length (K1 and R1).
pub const COMPACT_PUBLIC_KEY_LEN: usize = 33;

/// Uncompressed SEC1 elliptic-curve public key byte length (`k1_recover`).
pub const UNCOMPRESSED_PUBLIC_KEY_LEN: usize = 65;

/// Antelope compact recoverable ECDSA signature byte length (`[nV, r(32), s(32)]`).
pub const COMPACT_SIGNATURE_LEN: usize = 65;

/// Ed25519 public key byte length.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Detached Ed25519 signature byte length.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Alcor `EM` (Ethereum/MetaMask) compact signature length (`r(32) || s(32) || v(1)`).
pub const EM_SIGNATURE_LEN: usize = 65;

/// Alcor `ED` (Solana/Phantom) wire signature length (`pubkey(32) || ed25519_sig(64)`).
pub const ED_WIRE_SIGNATURE_LEN: usize = 96;

/// Exact Alcor Chain transaction signing text prefix (`alcor-chain/libraries/libfc/include/fc/crypto/signing_message.hpp`).
pub const ALCOR_TRANSACTION_SIGNING_PREFIX: &str =
    "Alcor Chain transaction\nSign only in an app you trust\n";

/// Half the secp256k1 subgroup order: `floor(n / 2)` for EIP-2 low-S enforcement on `EM` signatures.
const SECP256K1_HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

/// Half the NIST P-256 curve order: `floor(n / 2)` where
/// `n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551`.
const P256_HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

/// NIST P-256 prime field modulus `p`.
const P256_FIELD_MODULUS: U256 =
    U256::from_be_hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");

/// NIST P-256 subgroup order `n`.
const P256_CURVE_ORDER: U256 =
    U256::from_be_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");

/// Exact Spring K1 `is_canonical(compact_signature)` check (`elliptic_common.cpp:120-125`).
///
/// NOTE: Spring's K1 canonicality rule is a DER minimal-positive-integer bit check on `r` and `s`,
/// NOT merely a BIP-62 `s <= n/2` check.
#[must_use]
pub const fn is_canonical_k1(sig: &[u8; COMPACT_SIGNATURE_LEN]) -> bool {
    (sig[1] & 0x80) == 0
        && !(sig[1] == 0 && (sig[2] & 0x80) == 0)
        && (sig[33] & 0x80) == 0
        && !(sig[33] == 0 && (sig[34] & 0x80) == 0)
}

/// Returns `true` iff big-endian 32-byte scalar `s` satisfies `s <= floor(n_P256 / 2)`
/// (`elliptic_r1.cpp:506-510`).
#[must_use]
pub fn is_low_s_r1(s: &[u8; 32]) -> bool {
    *s <= P256_HALF_ORDER
}

#[cfg(not(target_arch = "wasm32"))]
fn recover_k1_secp_pubkey(
    digest: &Checksum256,
    sig: &[u8],
    mode: CanonicalCheckMode,
) -> Result<LibSecpPubKey, CryptoError> {
    if sig.len() != COMPACT_SIGNATURE_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "K1 signature",
            expected: COMPACT_SIGNATURE_LEN,
            actual: sig.len(),
        });
    }
    let mut compact = [0u8; COMPACT_SIGNATURE_LEN];
    compact.copy_from_slice(sig);

    let nv = compact[0];
    if !(27..35).contains(&nv) {
        return Err(CryptoError::InvalidSignature {
            reason: "K1 recovery byte out of range (expected 27..35)",
        });
    }
    if mode == CanonicalCheckMode::EnforceCanonical && !is_canonical_k1(&compact) {
        return Err(CryptoError::InvalidSignature {
            reason: "K1 signature is not canonical",
        });
    }

    let recid = LibSecpRecId::try_from(i32::from((nv - 27) & 3)).map_err(|_| {
        CryptoError::InvalidSignature {
            reason: "invalid K1 recovery id",
        }
    })?;
    let rsig = LibSecpRecSig::from_compact(&compact[1..65], recid).map_err(|_| {
        CryptoError::InvalidSignature {
            reason: "invalid K1 (r, s) scalars",
        }
    })?;
    let msg = LibSecpMessage::from_digest(digest.0);

    SECP256K1
        .recover_ecdsa(&msg, &rsig)
        .map_err(|_| CryptoError::InvalidSignature {
            reason: "unable to recover K1 public key from signature",
        })
}

/// Pure-Rust `k256` secp256k1 key recovery used on `wasm32` (and cross-checked in unit tests
/// against native `libsecp256k1`).
#[cfg(any(target_arch = "wasm32", test))]
fn recover_k1_k256_pubkey(
    digest: &Checksum256,
    sig: &[u8],
    mode: CanonicalCheckMode,
) -> Result<K1VerifyingKey, CryptoError> {
    if sig.len() != COMPACT_SIGNATURE_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "K1 signature",
            expected: COMPACT_SIGNATURE_LEN,
            actual: sig.len(),
        });
    }
    let mut compact = [0u8; COMPACT_SIGNATURE_LEN];
    compact.copy_from_slice(sig);

    let nv = compact[0];
    if !(27..35).contains(&nv) {
        return Err(CryptoError::InvalidSignature {
            reason: "K1 recovery byte out of range (expected 27..35)",
        });
    }
    if mode == CanonicalCheckMode::EnforceCanonical && !is_canonical_k1(&compact) {
        return Err(CryptoError::InvalidSignature {
            reason: "K1 signature is not canonical",
        });
    }

    let recid = K1RecoveryId::from_byte((nv - 27) & 3).ok_or(CryptoError::InvalidSignature {
        reason: "invalid K1 recovery id",
    })?;
    let ksig = k256::ecdsa::Signature::from_slice(&compact[1..65]).map_err(|_| {
        CryptoError::InvalidSignature {
            reason: "invalid K1 (r, s) scalars",
        }
    })?;
    K1VerifyingKey::recover_from_prehash(digest.as_bytes(), &ksig, recid).map_err(|_| {
        CryptoError::InvalidSignature {
            reason: "unable to recover K1 public key from signature",
        }
    })
}

/// Recovers a 33-byte compressed SEC1 secp256k1 public key from a 65-byte Antelope compact
/// signature (`elliptic_secp256k1.cpp:143-163`).
pub fn recover_k1(
    digest: &Checksum256,
    sig: &[u8],
    mode: CanonicalCheckMode,
) -> Result<[u8; COMPACT_PUBLIC_KEY_LEN], CryptoError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let pk = recover_k1_secp_pubkey(digest, sig, mode)?;
        Ok(pk.serialize())
    }
    #[cfg(target_arch = "wasm32")]
    {
        let vk = recover_k1_k256_pubkey(digest, sig, mode)?;
        let encoded = vk.to_sec1_point(true);
        let mut out = [0u8; COMPACT_PUBLIC_KEY_LEN];
        out.copy_from_slice(encoded.as_bytes());
        Ok(out)
    }
}

/// Recovers a 65-byte uncompressed SEC1 secp256k1 public key (`0x04 || x || y`) matching
/// Spring's `fc::k1_recover` WASM host intrinsic (`AllowNonCanonicalK1`).
pub fn recover_k1_uncompressed(
    digest: &Checksum256,
    sig: &[u8],
) -> Result<[u8; UNCOMPRESSED_PUBLIC_KEY_LEN], CryptoError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let pk = recover_k1_secp_pubkey(digest, sig, CanonicalCheckMode::AllowNonCanonicalK1)?;
        Ok(pk.serialize_uncompressed())
    }
    #[cfg(target_arch = "wasm32")]
    {
        let vk = recover_k1_k256_pubkey(digest, sig, CanonicalCheckMode::AllowNonCanonicalK1)?;
        let encoded = vk.to_sec1_point(false);
        let mut out = [0u8; UNCOMPRESSED_PUBLIC_KEY_LEN];
        out.copy_from_slice(encoded.as_bytes());
        Ok(out)
    }
}

/// Verifies a 65-byte Antelope K1 compact signature against a 33-byte compressed public key.
pub fn verify_k1(
    pubkey: &[u8],
    digest: &Checksum256,
    sig: &[u8],
    mode: CanonicalCheckMode,
) -> Result<bool, CryptoError> {
    if pubkey.len() != COMPACT_PUBLIC_KEY_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "K1 public key",
            expected: COMPACT_PUBLIC_KEY_LEN,
            actual: pubkey.len(),
        });
    }
    // Validate the target public key is a valid SEC1 secp256k1 point.
    K1VerifyingKey::from_sec1_bytes(pubkey).map_err(|_| CryptoError::InvalidPublicKey {
        reason: "invalid compressed K1 SEC1 public key",
    })?;
    let recovered = recover_k1(digest, sig, mode)?;
    Ok(recovered.as_slice() == pubkey)
}

/// Signs `digest` with a 32-byte K1 secret key and returns an Antelope 65-byte compact signature
/// (`nV = 31 + recid`), incrementing an RFC 6979-like extra-entropy counter if needed so the
/// resulting signature satisfies Spring's [`is_canonical_k1`] check.
pub fn sign_k1_compact(
    secret: &[u8; 32],
    digest: &Checksum256,
) -> Result<[u8; COMPACT_SIGNATURE_LEN], CryptoError> {
    let sk =
        K1SigningKey::from_bytes(secret.into()).map_err(|_| CryptoError::InvalidPublicKey {
            reason: "invalid K1 secret key scalar",
        })?;
    // First attempt standard deterministic RFC 6979; if Spring's DER-bit canonicality fails,
    // deterministically re-derive with a 32-byte counter hashed with the digest until canonical.
    let mut attempt: u32 = 0;
    loop {
        let (sig, recid) = if attempt == 0 {
            sk.sign_prehash_recoverable(digest.as_bytes())
        } else {
            let mut entropy = [0u8; 36];
            entropy[0..32].copy_from_slice(digest.as_bytes());
            entropy[32..36].copy_from_slice(&attempt.to_le_bytes());
            let extra = sha256(&entropy);
            let mut rng = FixedBytesRng(extra.0);
            sk.sign_prehash_recoverable_with_rng(&mut rng, digest.as_bytes())
                .map_err(|_| CryptoError::InvalidSignature {
                    reason: "K1 signing failed",
                })?
        };
        let mut out = [0u8; COMPACT_SIGNATURE_LEN];
        out[0] = 31 + recid.to_byte();
        out[1..65].copy_from_slice(&sig.to_bytes());
        if is_canonical_k1(&out) {
            return Ok(out);
        }
        attempt = attempt.wrapping_add(1);
    }
}

/// Exact pure-Rust port of Spring's OpenSSL/BoringSSL `ECDSA_SIG_recover_key_GFp`
/// (`libraries/libfc/src/crypto/elliptic_r1.cpp:61-133, 413-428, 491-522` and
/// `elliptic_webauthn.cpp:254-273`):
/// - Does NOT reject `r >= n` (only requires `x = (recid / 2) * n + r < p` and `r mod n != 0`).
/// - Does NOT reject `s == 0` (nor `s >= n` when `enforce_low_s == false` for WebAuthn).
/// - Computes `Q = (-e * r^-1 mod n) * G + (s * r^-1 mod n) * R`.
/// - When `Q` is the point at infinity:
///   - Plain R1 (`allow_infinity_zero_key == true`): Spring's `ECDSA_SIG_recover_key_GFp` calls
///     `EC_KEY_set_public_key` with no infinity check and returns `1`; `public_key::serialize()`
///     zero-initializes `public_key_data` (`[0u8; 33]`) and ignores `i2o_ECPublicKey`'s return
///     value (BoringSSL returns `-1` leaving the buffer untouched; OpenSSL writes `0x00`),
///     returning `[0u8; 33]`.
///   - WebAuthn (`allow_infinity_zero_key == false`): `elliptic_webauthn.cpp:269-273` calls
///     `EC_POINT_point2oct` and requires `sz == 33`, which fails on infinity (`0` in BoringSSL,
///     `1` in OpenSSL), rejecting the signature.
fn recover_r1_inner(
    digest: &Checksum256,
    compact: &[u8; COMPACT_SIGNATURE_LEN],
    enforce_low_s: bool,
    min_nv: u8,
    allow_infinity_zero_key: bool,
) -> Result<[u8; COMPACT_PUBLIC_KEY_LEN], CryptoError> {
    let nv = compact[0];
    if nv < min_nv || nv >= 35 {
        return Err(CryptoError::InvalidSignature {
            reason: "R1 recovery byte out of range",
        });
    }

    if enforce_low_s {
        let mut s_bytes = [0u8; 32];
        s_bytes.copy_from_slice(&compact[33..65]);
        if !is_low_s_r1(&s_bytes) {
            return Err(CryptoError::InvalidSignature {
                reason: "invalid high s-value encountered in R1 signature",
            });
        }
    }

    let recid = if nv >= 31 { nv - 31 } else { nv - 27 };
    let i = recid / 2;
    let y_odd = (recid & 1) != 0;

    let r_u256 = U256::from_be_slice(&compact[1..33]);
    let s_u256 = U256::from_be_slice(&compact[33..65]);

    // x = i * n + r; must satisfy x < p (`elliptic_r1.cpp:91-96`).
    let x = if i == 0 {
        r_u256
    } else {
        Option::<U256>::from(r_u256.checked_add(&P256_CURVE_ORDER)).ok_or(
            CryptoError::InvalidSignature {
                reason: "R1 recovered x coordinate overflowed 256 bits",
            },
        )?
    };
    if x >= P256_FIELD_MODULUS {
        return Err(CryptoError::InvalidSignature {
            reason: "R1 recovered x coordinate >= field modulus p",
        });
    }

    // Decompress R = (x, y) with parity `recid % 2` (`elliptic_r1.cpp:98`).
    let mut sec1_r = [0u8; 33];
    sec1_r[0] = if y_odd { 0x03 } else { 0x02 };
    sec1_r[1..33].copy_from_slice(&x.to_be_bytes());
    let encoded_r = Sec1Point::from_bytes(sec1_r).map_err(|_| CryptoError::InvalidSignature {
        reason: "unable to encode R1 candidate R point",
    })?;
    let r_point = Option::<AffinePoint>::from(AffinePoint::from_sec1_point(&encoded_r)).ok_or(
        CryptoError::InvalidSignature {
            reason: "unable to decompress R1 candidate R point on P-256",
        },
    )?;

    // r_s = r mod n; BN_mod_inverse fails iff r == 0 mod n (`elliptic_r1.cpp:114`).
    let r_scalar = <Scalar as Reduce<U256>>::reduce(&r_u256);
    let rr = Option::<Scalar>::from(r_scalar.invert()).ok_or(CryptoError::InvalidSignature {
        reason: "R1 r scalar is zero modulo curve order n",
    })?;

    // s_s = s mod n (allows s == 0 and s >= n) and e_s = digest mod n (`elliptic_r1.cpp:108-118`).
    let s_scalar = <Scalar as Reduce<U256>>::reduce(&s_u256);
    let e_scalar = <Scalar as Reduce<U256>>::reduce(&U256::from_be_slice(digest.as_bytes()));

    let eor = (-e_scalar) * rr;
    let sor = s_scalar * rr;

    // Q = eor * G + sor * R (`elliptic_r1.cpp:119`).
    let q_proj = ProjectivePoint::GENERATOR * eor + ProjectivePoint::from(r_point) * sor;
    if bool::from(q_proj.is_identity()) {
        if allow_infinity_zero_key {
            return Ok([0u8; COMPACT_PUBLIC_KEY_LEN]);
        }
        return Err(CryptoError::InvalidSignature {
            reason: "unable to reconstruct R1 public key from signature (point at infinity)",
        });
    }

    let encoded_q = q_proj.to_affine().to_sec1_point(true);
    let bytes = encoded_q.as_bytes();
    if bytes.len() != COMPACT_PUBLIC_KEY_LEN {
        return Err(CryptoError::InvalidPublicKey {
            reason: "unexpected compressed R1 key length",
        });
    }
    let mut out = [0u8; COMPACT_PUBLIC_KEY_LEN];
    out.copy_from_slice(bytes);
    Ok(out)
}

/// Recovers a 33-byte compressed SEC1 P-256 public key from a 65-byte Antelope R1 signature,
/// **unconditionally** enforcing low-S (`elliptic_r1.cpp:491-522`).
pub fn recover_r1(
    digest: &Checksum256,
    sig: &[u8],
) -> Result<[u8; COMPACT_PUBLIC_KEY_LEN], CryptoError> {
    if sig.len() != COMPACT_SIGNATURE_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "R1 signature",
            expected: COMPACT_SIGNATURE_LEN,
            actual: sig.len(),
        });
    }
    let mut compact = [0u8; COMPACT_SIGNATURE_LEN];
    compact.copy_from_slice(sig);
    recover_r1_inner(digest, &compact, true, 27, true)
}

/// Verifies a 65-byte Antelope R1 compact signature against a 33-byte compressed P-256 public key.
///
/// Accepts `[0u8; 33]` as the infinity-recovered R1 key matching Spring `elliptic_r1.cpp:413-462`
/// so `verify_r1(&recover_r1(digest, sig)?, digest, sig)` is consistent with `recover_r1`.
pub fn verify_r1(pubkey: &[u8], digest: &Checksum256, sig: &[u8]) -> Result<bool, CryptoError> {
    if pubkey.len() != COMPACT_PUBLIC_KEY_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "R1 public key",
            expected: COMPACT_PUBLIC_KEY_LEN,
            actual: pubkey.len(),
        });
    }
    if pubkey != [0u8; COMPACT_PUBLIC_KEY_LEN] {
        R1VerifyingKey::from_sec1_bytes(pubkey).map_err(|_| CryptoError::InvalidPublicKey {
            reason: "invalid compressed R1 SEC1 public key",
        })?;
    }
    let recovered = recover_r1(digest, sig)?;
    Ok(recovered.as_slice() == pubkey)
}

/// Signs `digest` with a 32-byte P-256 secret key and returns an Antelope low-S 65-byte R1
/// compact signature (`nV = 31 + recid`).
pub fn sign_r1_compact(
    secret: &[u8; 32],
    digest: &Checksum256,
) -> Result<[u8; COMPACT_SIGNATURE_LEN], CryptoError> {
    let sk =
        R1SigningKey::from_bytes(secret.into()).map_err(|_| CryptoError::InvalidPublicKey {
            reason: "invalid R1 secret key scalar",
        })?;
    let (raw_sig, raw_recid) = sk.sign_prehash_recoverable(digest.as_bytes());
    let normalized = raw_sig.normalize_s();
    let recid = if normalized == raw_sig {
        raw_recid
    } else {
        R1RecoveryId::new(!raw_recid.is_y_odd(), raw_recid.is_x_reduced())
    };
    let mut out = [0u8; COMPACT_SIGNATURE_LEN];
    out[0] = 31 + recid.to_byte();
    out[1..65].copy_from_slice(&normalized.to_bytes());
    Ok(out)
}

/// Iterative Spring RapidJSON-compatible `client_json` parser mirroring
/// `libraries/libfc/src/crypto/elliptic_webauthn.cpp:20-224`:
/// - Truncates input at the first NUL (`0x00`) byte (`StringStream(c.client_json.c_str())`).
/// - Uses an explicit heap stack (`kParseIterativeFlag`) with no 128-depth recursion limit.
/// - Does NOT validate UTF-8 on raw bytes outside JSON syntax (passes raw bytes `>= 0x80` through).
/// - Accepts a lone low-surrogate escape (`\uDC00`..`\uDFFF`) and emits its 3-byte encoding, as
///   the pinned RapidJSON commit does; only a high surrogate without a low partner is an error.
/// - Implements the exact `webauthn_json_handler` state machine where first failure wins on
///   duplicate keys (e.g. `"type": 123, "type": "webauthn.get"` fails immediately on `123`) and
///   top-level keys are matched as C-strings up to any embedded NUL (`"type"s == str`).
mod webauthn_json {
    #[derive(Debug, Default)]
    pub(super) struct ParsedClientJson {
        pub(super) found_challenge: Vec<u8>,
        pub(super) found_origin: Vec<u8>,
        pub(super) found_type: Vec<u8>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum HandlerState {
        ExpectFirstObjectStart,
        ExpectFirstObjectKey,
        ExpectFirstObjectDontCareValue,
        ExpectChallengeValue,
        ExpectOriginValue,
        ExpectTypeValue,
        InNestedContainer,
    }

    struct Handler {
        out: ParsedClientJson,
        state: HandlerState,
        nested_depth: usize,
    }

    impl Handler {
        fn new() -> Self {
            Self {
                out: ParsedClientJson::default(),
                state: HandlerState::ExpectFirstObjectStart,
                nested_depth: 0,
            }
        }

        fn basic_stuff(&mut self) -> bool {
            match self.state {
                HandlerState::InNestedContainer => true,
                HandlerState::ExpectFirstObjectDontCareValue => {
                    self.state = HandlerState::ExpectFirstObjectKey;
                    true
                }
                _ => false,
            }
        }

        fn on_string(&mut self, bytes: Vec<u8>) -> bool {
            match self.state {
                HandlerState::ExpectFirstObjectStart | HandlerState::ExpectFirstObjectKey => false,
                HandlerState::ExpectChallengeValue => {
                    self.out.found_challenge = bytes;
                    self.state = HandlerState::ExpectFirstObjectKey;
                    true
                }
                HandlerState::ExpectOriginValue => {
                    self.out.found_origin = bytes;
                    self.state = HandlerState::ExpectFirstObjectKey;
                    true
                }
                HandlerState::ExpectTypeValue => {
                    self.out.found_type = bytes;
                    self.state = HandlerState::ExpectFirstObjectKey;
                    true
                }
                HandlerState::ExpectFirstObjectDontCareValue => {
                    self.state = HandlerState::ExpectFirstObjectKey;
                    true
                }
                HandlerState::InNestedContainer => true,
            }
        }

        fn on_start_object(&mut self) -> bool {
            match self.state {
                HandlerState::ExpectFirstObjectStart => {
                    self.state = HandlerState::ExpectFirstObjectKey;
                    true
                }
                HandlerState::ExpectFirstObjectDontCareValue => {
                    self.state = HandlerState::InNestedContainer;
                    self.nested_depth += 1;
                    true
                }
                HandlerState::InNestedContainer => {
                    self.nested_depth += 1;
                    true
                }
                _ => false,
            }
        }

        fn on_key(&mut self, bytes: &[u8]) -> bool {
            match self.state {
                HandlerState::ExpectFirstObjectKey => {
                    // Spring compares `"challenge"s == str` as a C-string (stops at first NUL).
                    let cstr = bytes.split(|&b| b == 0).next().unwrap_or(&[]);
                    if cstr == b"challenge" {
                        self.state = HandlerState::ExpectChallengeValue;
                    } else if cstr == b"origin" {
                        self.state = HandlerState::ExpectOriginValue;
                    } else if cstr == b"type" {
                        self.state = HandlerState::ExpectTypeValue;
                    } else {
                        self.state = HandlerState::ExpectFirstObjectDontCareValue;
                    }
                    true
                }
                HandlerState::InNestedContainer => true,
                _ => false,
            }
        }

        fn on_end_object(&mut self) -> bool {
            match self.state {
                HandlerState::InNestedContainer => {
                    self.nested_depth -= 1;
                    if self.nested_depth == 0 {
                        self.state = HandlerState::ExpectFirstObjectKey;
                    }
                    true
                }
                HandlerState::ExpectFirstObjectKey => true,
                _ => false,
            }
        }

        fn on_start_array(&mut self) -> bool {
            match self.state {
                HandlerState::ExpectFirstObjectDontCareValue => {
                    self.state = HandlerState::InNestedContainer;
                    self.nested_depth += 1;
                    true
                }
                HandlerState::InNestedContainer => {
                    self.nested_depth += 1;
                    true
                }
                _ => false,
            }
        }

        fn on_end_array(&mut self) -> bool {
            match self.state {
                HandlerState::InNestedContainer => {
                    self.nested_depth -= 1;
                    if self.nested_depth == 0 {
                        self.state = HandlerState::ExpectFirstObjectKey;
                    }
                    true
                }
                _ => false,
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Frame {
        ObjectStart,
        ObjectComma,
        ArrayStart,
        ArrayComma,
    }

    fn is_ws(b: u8) -> bool {
        matches!(b, b' ' | b'\n' | b'\r' | b'\t')
    }

    fn skip_ws(src: &[u8], pos: &mut usize) {
        while *pos < src.len() && is_ws(src[*pos]) {
            *pos += 1;
        }
    }

    fn parse_hex4(src: &[u8], pos: &mut usize) -> Option<u16> {
        if *pos + 4 > src.len() {
            return None;
        }
        let mut v = 0u16;
        for _ in 0..4 {
            let b = src[*pos];
            *pos += 1;
            let d = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return None,
            };
            v = (v << 4) | d;
        }
        Some(v)
    }

    /// Byte-exact port of RapidJSON `UTF8<>::Encode` at the pinned commit (`encodings.h`).
    /// Unlike `char::encode_utf8` it accepts surrogate code points (`0xD800..=0xDFFF`) and
    /// writes them as 3-byte sequences, which RapidJSON does for lone low surrogates.
    fn rapidjson_utf8_encode(out: &mut Vec<u8>, cp: u32) {
        if cp <= 0x7F {
            out.push(cp as u8);
        } else if cp <= 0x7FF {
            out.push(0xC0 | ((cp >> 6) & 0xFF) as u8);
            out.push(0x80 | (cp & 0x3F) as u8);
        } else if cp <= 0xFFFF {
            out.push(0xE0 | ((cp >> 12) & 0xFF) as u8);
            out.push(0x80 | ((cp >> 6) & 0x3F) as u8);
            out.push(0x80 | (cp & 0x3F) as u8);
        } else {
            out.push(0xF0 | ((cp >> 18) & 0xFF) as u8);
            out.push(0x80 | ((cp >> 12) & 0x3F) as u8);
            out.push(0x80 | ((cp >> 6) & 0x3F) as u8);
            out.push(0x80 | (cp & 0x3F) as u8);
        }
    }

    fn parse_string(src: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        if *pos >= src.len() || src[*pos] != b'"' {
            return None;
        }
        *pos += 1;
        let mut out = Vec::new();
        while *pos < src.len() {
            let b = src[*pos];
            *pos += 1;
            match b {
                b'"' => return Some(out),
                b'\\' => {
                    if *pos >= src.len() {
                        return None;
                    }
                    let esc = src[*pos];
                    *pos += 1;
                    match esc {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let code = parse_hex4(src, pos)?;
                            let cp = if (0xD800..=0xDBFF).contains(&code) {
                                // High surrogate must be followed by \uXXXX low surrogate.
                                if *pos + 2 > src.len()
                                    || src[*pos] != b'\\'
                                    || src[*pos + 1] != b'u'
                                {
                                    return None;
                                }
                                *pos += 2;
                                let low = parse_hex4(src, pos)?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return None;
                                }
                                0x10000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00)
                            } else {
                                // A lone LOW surrogate (`\uDC00`..`\uDFFF`) is NOT an error at
                                // the pinned commit (`reader.h:1020-1030` only checks the high
                                // range); it reaches `UTF8::Encode` and is emitted as the 3-byte
                                // sequence `ED B0..BF 80..BF`. Later RapidJSON releases reject
                                // it, but Spring builds against `01950eb7`.
                                u32::from(code)
                            };
                            rapidjson_utf8_encode(&mut out, cp);
                        }
                        _ => return None,
                    }
                }
                0x00..=0x1f => return None,
                // Pass all other bytes (including raw non-UTF-8 bytes >= 0x80) verbatim,
                // matching RapidJSON's default non-validating UTF8<> reader.
                other => out.push(other),
            }
        }
        None
    }

    /// Exact power-of-10 lookup table from Spring's pinned RapidJSON submodule
    /// (`webauthn_json` commit `01950eb7`, `include/rapidjson/internal/pow10.h:28-50`).
    #[rustfmt::skip]
    const RAPIDJSON_POW10: [f64; 309] = [
        1e+0,
        1e+1,  1e+2,  1e+3,  1e+4,  1e+5,  1e+6,  1e+7,  1e+8,  1e+9,  1e+10,
        1e+11, 1e+12, 1e+13, 1e+14, 1e+15, 1e+16, 1e+17, 1e+18, 1e+19, 1e+20,
        1e+21, 1e+22, 1e+23, 1e+24, 1e+25, 1e+26, 1e+27, 1e+28, 1e+29, 1e+30,
        1e+31, 1e+32, 1e+33, 1e+34, 1e+35, 1e+36, 1e+37, 1e+38, 1e+39, 1e+40,
        1e+41, 1e+42, 1e+43, 1e+44, 1e+45, 1e+46, 1e+47, 1e+48, 1e+49, 1e+50,
        1e+51, 1e+52, 1e+53, 1e+54, 1e+55, 1e+56, 1e+57, 1e+58, 1e+59, 1e+60,
        1e+61, 1e+62, 1e+63, 1e+64, 1e+65, 1e+66, 1e+67, 1e+68, 1e+69, 1e+70,
        1e+71, 1e+72, 1e+73, 1e+74, 1e+75, 1e+76, 1e+77, 1e+78, 1e+79, 1e+80,
        1e+81, 1e+82, 1e+83, 1e+84, 1e+85, 1e+86, 1e+87, 1e+88, 1e+89, 1e+90,
        1e+91, 1e+92, 1e+93, 1e+94, 1e+95, 1e+96, 1e+97, 1e+98, 1e+99, 1e+100,
        1e+101,1e+102,1e+103,1e+104,1e+105,1e+106,1e+107,1e+108,1e+109,1e+110,
        1e+111,1e+112,1e+113,1e+114,1e+115,1e+116,1e+117,1e+118,1e+119,1e+120,
        1e+121,1e+122,1e+123,1e+124,1e+125,1e+126,1e+127,1e+128,1e+129,1e+130,
        1e+131,1e+132,1e+133,1e+134,1e+135,1e+136,1e+137,1e+138,1e+139,1e+140,
        1e+141,1e+142,1e+143,1e+144,1e+145,1e+146,1e+147,1e+148,1e+149,1e+150,
        1e+151,1e+152,1e+153,1e+154,1e+155,1e+156,1e+157,1e+158,1e+159,1e+160,
        1e+161,1e+162,1e+163,1e+164,1e+165,1e+166,1e+167,1e+168,1e+169,1e+170,
        1e+171,1e+172,1e+173,1e+174,1e+175,1e+176,1e+177,1e+178,1e+179,1e+180,
        1e+181,1e+182,1e+183,1e+184,1e+185,1e+186,1e+187,1e+188,1e+189,1e+190,
        1e+191,1e+192,1e+193,1e+194,1e+195,1e+196,1e+197,1e+198,1e+199,1e+200,
        1e+201,1e+202,1e+203,1e+204,1e+205,1e+206,1e+207,1e+208,1e+209,1e+210,
        1e+211,1e+212,1e+213,1e+214,1e+215,1e+216,1e+217,1e+218,1e+219,1e+220,
        1e+221,1e+222,1e+223,1e+224,1e+225,1e+226,1e+227,1e+228,1e+229,1e+230,
        1e+231,1e+232,1e+233,1e+234,1e+235,1e+236,1e+237,1e+238,1e+239,1e+240,
        1e+241,1e+242,1e+243,1e+244,1e+245,1e+246,1e+247,1e+248,1e+249,1e+250,
        1e+251,1e+252,1e+253,1e+254,1e+255,1e+256,1e+257,1e+258,1e+259,1e+260,
        1e+261,1e+262,1e+263,1e+264,1e+265,1e+266,1e+267,1e+268,1e+269,1e+270,
        1e+271,1e+272,1e+273,1e+274,1e+275,1e+276,1e+277,1e+278,1e+279,1e+280,
        1e+281,1e+282,1e+283,1e+284,1e+285,1e+286,1e+287,1e+288,1e+289,1e+290,
        1e+291,1e+292,1e+293,1e+294,1e+295,1e+296,1e+297,1e+298,1e+299,1e+300,
        1e+301,1e+302,1e+303,1e+304,1e+305,1e+306,1e+307,1e+308,
    ];

    #[inline]
    fn rapidjson_fast_path(significand: f64, exp: i32) -> f64 {
        if exp < -308 {
            0.0
        } else if exp >= 0 {
            significand * RAPIDJSON_POW10[exp as usize]
        } else {
            significand / RAPIDJSON_POW10[(-exp) as usize]
        }
    }

    /// Exact port of RapidJSON `internal::StrtodNormalPrecision` (`strtod.h:37-46`),
    /// which is used by Spring's `reader.Parse<kParseIterativeFlag>` (no `kParseFullPrecisionFlag`).
    #[inline]
    fn rapidjson_strtod_normal_precision(mut d: f64, p: i32) -> f64 {
        if p < -308 {
            d = rapidjson_fast_path(d, -308);
            d = rapidjson_fast_path(d, p + 308);
        } else {
            d = rapidjson_fast_path(d, p);
        }
        d
    }

    /// Exact port of RapidJSON `GenericReader::ParseNumber<kParseIterativeFlag>`
    /// from Spring's pinned `libraries/libfc/include/fc/crypto/webauthn_json` submodule
    /// (Tencent/rapidjson commit `01950eb7acec78818d68b762efc869bba2420d82`, `reader.h:1454-1732`,
    /// 64-bit path `RAPIDJSON_64BIT = 1`).
    fn parse_number(src: &[u8], pos: &mut usize) -> bool {
        let mut d: f64 = 0.0;

        // Parse minus
        let minus = if *pos < src.len() && src[*pos] == b'-' {
            *pos += 1;
            true
        } else {
            false
        };

        // Parse int: zero / ( digit1-9 *DIGIT )
        let mut i: u32;
        let mut i64_val: u64 = 0;
        let mut use_64bit = false;
        let mut significand_digit: i32 = 0;

        if *pos < src.len() && src[*pos] == b'0' {
            i = 0;
            *pos += 1;
        } else if *pos < src.len() && (b'1'..=b'9').contains(&src[*pos]) {
            i = u32::from(src[*pos] - b'0');
            *pos += 1;

            if minus {
                while *pos < src.len() && src[*pos].is_ascii_digit() {
                    if i >= 214_748_364 && (i != 214_748_364 || src[*pos] > b'8') {
                        i64_val = u64::from(i);
                        use_64bit = true;
                        break;
                    }
                    i = i * 10 + u32::from(src[*pos] - b'0');
                    *pos += 1;
                    significand_digit += 1;
                }
            } else {
                while *pos < src.len() && src[*pos].is_ascii_digit() {
                    if i >= 429_496_729 && (i != 429_496_729 || src[*pos] > b'5') {
                        i64_val = u64::from(i);
                        use_64bit = true;
                        break;
                    }
                    i = i * 10 + u32::from(src[*pos] - b'0');
                    *pos += 1;
                    significand_digit += 1;
                }
            }
        } else {
            return false;
        }

        // Parse 64bit int
        let mut use_double = false;
        if use_64bit {
            if minus {
                while *pos < src.len() && src[*pos].is_ascii_digit() {
                    if i64_val >= 0x0CCC_CCCC_CCCC_CCCC
                        && (i64_val != 0x0CCC_CCCC_CCCC_CCCC || src[*pos] > b'8')
                    {
                        d = i64_val as f64;
                        use_double = true;
                        break;
                    }
                    i64_val = i64_val * 10 + u64::from(src[*pos] - b'0');
                    *pos += 1;
                    significand_digit += 1;
                }
            } else {
                while *pos < src.len() && src[*pos].is_ascii_digit() {
                    if i64_val >= 0x1999_9999_9999_9999
                        && (i64_val != 0x1999_9999_9999_9999 || src[*pos] > b'5')
                    {
                        d = i64_val as f64;
                        use_double = true;
                        break;
                    }
                    i64_val = i64_val * 10 + u64::from(src[*pos] - b'0');
                    *pos += 1;
                    significand_digit += 1;
                }
            }
        }

        // Force double for big integer (`reader.h:1561-1566`: note Spring's pinned commit
        // `01950eb7` accumulates into `d` without an early `1.7976931348623157e307` cutoff;
        // overflow to `+inf` is caught at the final `d > f64::MAX` check unless masked by
        // `StrtodNormalPrecision` when `p < -616`).
        if use_double {
            while *pos < src.len() && src[*pos].is_ascii_digit() {
                d = d * 10.0 + f64::from(src[*pos] - b'0');
                *pos += 1;
            }
        }

        // Parse frac = decimal-point 1*DIGIT (`reader.h:1569-1612`)
        let mut exp_frac: i32 = 0;
        if *pos < src.len() && src[*pos] == b'.' {
            *pos += 1;
            if *pos >= src.len() || !src[*pos].is_ascii_digit() {
                return false;
            }
            if !use_double {
                if !use_64bit {
                    i64_val = u64::from(i);
                }
                while *pos < src.len() && src[*pos].is_ascii_digit() {
                    if i64_val > 0x001F_FFFF_FFFF_FFFF {
                        break;
                    }
                    i64_val = i64_val * 10 + u64::from(src[*pos] - b'0');
                    *pos += 1;
                    exp_frac -= 1;
                    if i64_val != 0 {
                        significand_digit += 1;
                    }
                }
                d = i64_val as f64;
                use_double = true;
            }
            while *pos < src.len() && src[*pos].is_ascii_digit() {
                if significand_digit < 17 {
                    d = d * 10.0 + f64::from(src[*pos] - b'0');
                    *pos += 1;
                    exp_frac -= 1;
                    if d > 0.0 {
                        significand_digit += 1;
                    }
                } else {
                    *pos += 1;
                }
            }
        }

        // Parse exp = e [ minus / plus ] 1*DIGIT (`reader.h:1617-1664`)
        let mut exp: i32 = 0;
        if *pos < src.len() && matches!(src[*pos], b'e' | b'E') {
            *pos += 1;
            if !use_double {
                d = if use_64bit {
                    i64_val as f64
                } else {
                    f64::from(i)
                };
                use_double = true;
            }
            let mut exp_minus = false;
            if *pos < src.len() && src[*pos] == b'+' {
                *pos += 1;
            } else if *pos < src.len() && src[*pos] == b'-' {
                *pos += 1;
                exp_minus = true;
            }
            if *pos < src.len() && src[*pos].is_ascii_digit() {
                exp = i32::from(src[*pos] - b'0');
                *pos += 1;
                if exp_minus {
                    let max_exp = (exp_frac + 2_147_483_639) / 10;
                    while *pos < src.len() && src[*pos].is_ascii_digit() {
                        exp = exp * 10 + i32::from(src[*pos] - b'0');
                        *pos += 1;
                        if exp > max_exp {
                            while *pos < src.len() && src[*pos].is_ascii_digit() {
                                *pos += 1;
                            }
                        }
                    }
                } else {
                    // Positive exponent: RapidJSON aborts immediately with `kParseErrorNumberTooBig`
                    // whenever `exp > 308 - expFrac`, even if the significand is 0 (e.g. `0e309`, `0e400`).
                    let max_exp = 308 - exp_frac;
                    while *pos < src.len() && src[*pos].is_ascii_digit() {
                        let digit = i32::from(src[*pos] - b'0');
                        *pos += 1;
                        let Some(next) = exp.checked_mul(10).and_then(|v| v.checked_add(digit))
                        else {
                            return false;
                        };
                        exp = next;
                        if exp > max_exp {
                            return false;
                        }
                    }
                }
            } else {
                return false;
            }
            if exp_minus {
                exp = -exp;
            }
        }

        // Final double conversion and overflow check (`reader.h:1696-1708`)
        if use_double {
            let p = exp + exp_frac;
            d = rapidjson_strtod_normal_precision(d, p);
            if !d.is_finite() || d > f64::MAX {
                return false;
            }
        }
        true
    }

    pub(super) fn parse(raw_client_json: &[u8]) -> Option<ParsedClientJson> {
        // Spring constructs `rapidjson::StringStream(c.client_json.c_str())`, stopping at first NUL.
        let src = raw_client_json.split(|&b| b == 0).next().unwrap_or(&[]);
        let mut pos = 0usize;
        let mut handler = Handler::new();
        let mut stack: Vec<Frame> = Vec::new();
        let mut expect_value = true;

        loop {
            skip_ws(src, &mut pos);
            if expect_value {
                if pos >= src.len() {
                    return None;
                }
                match src[pos] {
                    b'{' => {
                        pos += 1;
                        if !handler.on_start_object() {
                            return None;
                        }
                        stack.push(Frame::ObjectStart);
                        expect_value = false;
                    }
                    b'[' => {
                        pos += 1;
                        if !handler.on_start_array() {
                            return None;
                        }
                        stack.push(Frame::ArrayStart);
                        expect_value = false;
                    }
                    b'"' => {
                        let s = parse_string(src, &mut pos)?;
                        if !handler.on_string(s) {
                            return None;
                        }
                        expect_value = false;
                    }
                    b't' => {
                        if src.get(pos..pos + 4) != Some(b"true") || !handler.basic_stuff() {
                            return None;
                        }
                        pos += 4;
                        expect_value = false;
                    }
                    b'f' => {
                        if src.get(pos..pos + 5) != Some(b"false") || !handler.basic_stuff() {
                            return None;
                        }
                        pos += 5;
                        expect_value = false;
                    }
                    b'n' => {
                        if src.get(pos..pos + 4) != Some(b"null") || !handler.basic_stuff() {
                            return None;
                        }
                        pos += 4;
                        expect_value = false;
                    }
                    b'-' | b'0'..=b'9' => {
                        if !parse_number(src, &mut pos) || !handler.basic_stuff() {
                            return None;
                        }
                        expect_value = false;
                    }
                    _ => return None,
                }
            } else {
                let Some(top) = stack.last_mut() else {
                    // Finished root value; reject any trailing non-whitespace before NUL.
                    return if pos == src.len() {
                        Some(handler.out)
                    } else {
                        None
                    };
                };
                match *top {
                    Frame::ObjectStart => {
                        if pos >= src.len() {
                            return None;
                        }
                        if src[pos] == b'}' {
                            pos += 1;
                            stack.pop();
                            if !handler.on_end_object() {
                                return None;
                            }
                        } else if src[pos] == b'"' {
                            let key = parse_string(src, &mut pos)?;
                            if !handler.on_key(&key) {
                                return None;
                            }
                            skip_ws(src, &mut pos);
                            if pos >= src.len() || src[pos] != b':' {
                                return None;
                            }
                            pos += 1;
                            *top = Frame::ObjectComma;
                            expect_value = true;
                        } else {
                            return None;
                        }
                    }
                    Frame::ObjectComma => {
                        if pos >= src.len() {
                            return None;
                        }
                        if src[pos] == b'}' {
                            pos += 1;
                            stack.pop();
                            if !handler.on_end_object() {
                                return None;
                            }
                        } else if src[pos] == b',' {
                            pos += 1;
                            skip_ws(src, &mut pos);
                            if pos >= src.len() || src[pos] != b'"' {
                                return None;
                            }
                            let key = parse_string(src, &mut pos)?;
                            if !handler.on_key(&key) {
                                return None;
                            }
                            skip_ws(src, &mut pos);
                            if pos >= src.len() || src[pos] != b':' {
                                return None;
                            }
                            pos += 1;
                            expect_value = true;
                        } else {
                            return None;
                        }
                    }
                    Frame::ArrayStart => {
                        if pos >= src.len() {
                            return None;
                        }
                        if src[pos] == b']' {
                            pos += 1;
                            stack.pop();
                            if !handler.on_end_array() {
                                return None;
                            }
                        } else {
                            *top = Frame::ArrayComma;
                            expect_value = true;
                        }
                    }
                    Frame::ArrayComma => {
                        if pos >= src.len() {
                            return None;
                        }
                        if src[pos] == b']' {
                            pos += 1;
                            stack.pop();
                            if !handler.on_end_array() {
                                return None;
                            }
                        } else if src[pos] == b',' {
                            pos += 1;
                            expect_value = true;
                        } else {
                            return None;
                        }
                    }
                }
            }
        }
    }
}

/// Recovers a `fc::raw`-packed WebAuthn public key (`WireWebAuthnPublicKey`) from a
/// `fc::raw`-packed WebAuthn signature (`WireWebAuthnSignature`) matching Spring
/// `elliptic_webauthn.cpp:219-278`:
/// - Parses `client_json` up to the first NUL byte with an iterative RapidJSON-compatible
///   state machine (no 128-depth limit, no UTF-8 validation, first-failure-wins on duplicate keys).
/// - Validates `type == "webauthn.get"`, `challenge` (base64url == 32-byte `digest`), and
///   `origin` starting with `"https://"`.
/// - Extracts `rpid` by stripping `"https://"` and any `:port` suffix (`rfind(':')`).
/// - Verifies `auth_data.len() >= 37` and `auth_data[0..32] == sha256(rpid)`.
/// - Recovers P-256 key over `sha256(auth_data || sha256(full_client_json_bytes))` with
///   `31 <= nV < 35`, OpenSSL `ECDSA_SIG_recover_key_GFp` scalar rules, and **NO** low-S check.
pub fn recover_webauthn(digest: &Checksum256, sig_bytes: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let wa_sig = WireWebAuthnSignature::from_fc_bytes_exact(sig_bytes, "WireWebAuthnSignature")
        .map_err(|_| CryptoError::InvalidSignature {
            reason: "failed to unpack WebAuthn signature payload",
        })?;
    recover_webauthn_key(digest, &wa_sig)?
        .to_fc_bytes()
        .map_err(|_| CryptoError::InvalidPublicKey {
            reason: "failed to pack recovered WebAuthn public key",
        })
}

pub(crate) fn recover_webauthn_key(
    digest: &Checksum256,
    wa_sig: &WireWebAuthnSignature,
) -> Result<WireWebAuthnPublicKey, CryptoError> {
    let parsed =
        webauthn_json::parse(&wa_sig.client_json).ok_or(CryptoError::InvalidSignature {
            reason: "Failed to parse client data JSON",
        })?;

    if parsed.found_type.as_slice() != b"webauthn.get" {
        return Err(CryptoError::InvalidSignature {
            reason: "webauthn signature type not an assertion",
        });
    }

    // Match Spring `fc::base64url_decode(handler.found_challenge)` (`elliptic_webauthn.cpp:227`):
    // decode directly from raw bytes without UTF-8 pre-validation so non-UTF-8 bytes after `=`
    // padding that `base64url::decode` never inspects do not falsely fail verification.
    let challenge_bytes = base64url::decode(&parsed.found_challenge)?;
    if challenge_bytes.len() != 32 {
        return Err(CryptoError::InvalidSignature {
            reason: "webauthn challenge sha256: size mismatch",
        });
    }
    if challenge_bytes.as_slice() != digest.as_bytes() {
        return Err(CryptoError::InvalidSignature {
            reason: "Wrong webauthn challenge",
        });
    }

    let mut rpid = parsed.found_origin;
    if !rpid.starts_with(b"https://") {
        return Err(CryptoError::InvalidSignature {
            reason: "webauthn origin must begin with https://",
        });
    }
    rpid.drain(..b"https://".len());
    // Mirrors `origin.substr(8, origin.rfind(':') - 8)` in `elliptic_webauthn.cpp:233`.
    if let Some(port_sep) = rpid.iter().rposition(|&b| b == b':') {
        rpid.truncate(port_sep);
    }

    const MIN_AUTH_DATA_SIZE: usize = 37;
    if wa_sig.auth_data.len() < MIN_AUTH_DATA_SIZE {
        return Err(CryptoError::InvalidSignature {
            reason: "auth_data not as large as required",
        });
    }

    let mut user_verification_type: u8 = 0; // USER_PRESENCE_NONE
    if (wa_sig.auth_data[32] & 0x01) != 0 {
        user_verification_type = 1; // USER_PRESENCE_PRESENT
    }
    if (wa_sig.auth_data[32] & 0x04) != 0 {
        user_verification_type = 2; // USER_PRESENCE_VERIFIED
    }

    let rpid_hash = sha256(&rpid);
    if &wa_sig.auth_data[0..32] != rpid_hash.as_bytes() {
        return Err(CryptoError::InvalidSignature {
            reason: "webauthn rpid hash doesn't match origin",
        });
    }

    // Signed digest = SHA-256(auth_data || SHA-256(FULL client_json bytes including NUL/trailing)).
    let client_data_hash = sha256(&wa_sig.client_json);
    let signed_digest = Checksum256(
        Sha256::new()
            .chain_update(&wa_sig.auth_data)
            .chain_update(client_data_hash.as_bytes())
            .finalize()
            .into(),
    );

    // WebAuthn requires 31 <= nV < 35, does NOT enforce low-S, and REJECTS point at infinity
    // (`elliptic_webauthn.cpp:269-273` checks `EC_POINT_point2oct(...) == 33`).
    let key_data = recover_r1_inner(&signed_digest, &wa_sig.compact_signature, false, 31, false)?;

    Ok(WireWebAuthnPublicKey {
        key_data,
        user_verification_type,
        rpid,
    })
}

/// Verifies a WebAuthn signature against a packed WebAuthn public key.
pub fn verify_webauthn(
    pubkey: &[u8],
    digest: &Checksum256,
    sig_bytes: &[u8],
) -> Result<bool, CryptoError> {
    let expected = WireWebAuthnPublicKey::from_fc_bytes_exact(pubkey, "WireWebAuthnPublicKey")
        .map_err(|_| CryptoError::InvalidPublicKey {
            reason: "invalid packed WebAuthn public key",
        })?;
    let recovered_bytes = recover_webauthn(digest, sig_bytes)?;
    let recovered =
        WireWebAuthnPublicKey::from_fc_bytes_exact(&recovered_bytes, "WireWebAuthnPublicKey")
            .map_err(|_| CryptoError::InvalidPublicKey {
                reason: "invalid recovered WebAuthn public key",
            })?;
    Ok(expected == recovered)
}

/// Strictly verifies an Ed25519 signature over raw `message` bytes (RFC 8032 / fork extension
/// `KeyType::Ed`), rejecting small-order keys and non-canonical signatures.
pub fn verify_ed25519(pubkey: &[u8], message: &[u8], sig: &[u8]) -> Result<bool, CryptoError> {
    if pubkey.len() != ED25519_PUBLIC_KEY_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "Ed25519 public key",
            expected: ED25519_PUBLIC_KEY_LEN,
            actual: pubkey.len(),
        });
    }
    if sig.len() != ED25519_SIGNATURE_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "Ed25519 signature",
            expected: ED25519_SIGNATURE_LEN,
            actual: sig.len(),
        });
    }
    let mut pk_arr = [0u8; ED25519_PUBLIC_KEY_LEN];
    pk_arr.copy_from_slice(pubkey);
    let mut sig_arr = [0u8; ED25519_SIGNATURE_LEN];
    sig_arr.copy_from_slice(sig);

    let vk = EdVerifyingKey::from_bytes(&pk_arr).map_err(|_| CryptoError::InvalidPublicKey {
        reason: "invalid Ed25519 public key",
    })?;
    let ed_sig = EdSignature::from_bytes(&sig_arr);
    Ok(vk.verify_strict(message, &ed_sig).is_ok())
}

/// Computes Ethereum Keccak-256 (original pre-NIST padding `0x01`, NOT SHA3-256).
#[must_use]
pub fn keccak256(data: &[u8]) -> Checksum256 {
    let digest = Keccak256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Checksum256(out)
}

/// Builds the exact Alcor transaction signing text signed by `EM` (MetaMask `personal_sign`)
/// and `ED` (Solana `signMessage`) wallets (`alcor-chain/fc/crypto/signing_message.hpp`):
///
/// `"Alcor Chain transaction\nSign only in an app you trust\n" + lowercase_hex(digest)`
#[must_use]
pub fn alcor_transaction_signing_text(digest: &Checksum256) -> String {
    let mut text = String::with_capacity(ALCOR_TRANSACTION_SIGNING_PREFIX.len() + 64);
    text.push_str(ALCOR_TRANSACTION_SIGNING_PREFIX);
    text.push_str(&digest.to_string());
    text
}

/// A wallet that signs the transaction signing text as a "personal message", the way MetaMask's
/// `personal_sign` does: `keccak256(prefix || decimal byte length || text)`, signed with
/// secp256k1 into a 65-byte `r || s || v` (`v ∈ {27, 28}`, low `s`). Only the prefix differs
/// between wallets, so they share one implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PersonalSignWallet {
    /// MetaMask and other EVM wallets: EIP-191 `personal_sign` (`EM` keys).
    Ethereum,
    /// TronLink `signMessageV2` (`TR` keys).
    Tron,
}

impl PersonalSignWallet {
    /// The prefix the wallet puts before the decimal byte length of the text.
    #[must_use]
    pub const fn prefix(self) -> &'static [u8] {
        match self {
            Self::Ethereum => b"\x19Ethereum Signed Message:\n",
            Self::Tron => b"\x19TRON Signed Message:\n",
        }
    }

    /// Wraps `text` in the wallet's envelope (`prefix || len || text`).
    #[must_use]
    pub fn personal_message(self, text: &str) -> Vec<u8> {
        let prefix = self.prefix();
        let len_dec = text.len().to_string();
        let mut out = Vec::with_capacity(prefix.len() + len_dec.len() + text.len());
        out.extend_from_slice(prefix);
        out.extend_from_slice(len_dec.as_bytes());
        out.extend_from_slice(text.as_bytes());
        out
    }

    /// The exact 32-byte Keccak-256 digest the wallet signs for a transaction signing digest.
    #[must_use]
    pub fn message_hash(self, digest: &Checksum256) -> Checksum256 {
        let text = alcor_transaction_signing_text(digest);
        keccak256(&self.personal_message(&text))
    }
}

/// Wraps `text` in an EIP-191 `personal_sign` envelope (`"\x19Ethereum Signed Message:\n" || len || text`).
#[must_use]
pub fn em_personal_message(text: &str) -> Vec<u8> {
    PersonalSignWallet::Ethereum.personal_message(text)
}

/// Computes the exact 32-byte Keccak-256 digest signed by an Alcor `EM` key for a
/// transaction signing digest (`alcor-chain/libraries/libfc/src/crypto/elliptic_em.cpp`).
#[must_use]
pub fn em_message_hash(digest: &Checksum256) -> Checksum256 {
    PersonalSignWallet::Ethereum.message_hash(digest)
}

/// Computes the exact 32-byte Keccak-256 digest a TronLink (`signMessageV2`) `TR` key signs
/// for a transaction signing digest.
#[must_use]
pub fn tr_message_hash(digest: &Checksum256) -> Checksum256 {
    PersonalSignWallet::Tron.message_hash(digest)
}

/// Validates that `pubkey` is a 33-byte compressed SEC1 point on secp256k1 (`0x02`/`0x03 || x`).
pub fn validate_em_public_key(pubkey: &[u8]) -> Result<(), CryptoError> {
    validate_wallet_k1_public_key(pubkey)
}

/// Validates a `TR` public key: a 33-byte compressed SEC1 point on secp256k1, as for `EM`.
pub fn validate_tr_public_key(pubkey: &[u8]) -> Result<(), CryptoError> {
    validate_wallet_k1_public_key(pubkey)
}

fn validate_wallet_k1_public_key(pubkey: &[u8]) -> Result<(), CryptoError> {
    if pubkey.len() != COMPACT_PUBLIC_KEY_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "EM/TR public key",
            expected: COMPACT_PUBLIC_KEY_LEN,
            actual: pubkey.len(),
        });
    }
    if pubkey[0] != 0x02 && pubkey[0] != 0x03 {
        return Err(CryptoError::InvalidPublicKey {
            reason: "EM/TR compressed public key must start with 0x02 or 0x03",
        });
    }
    K1VerifyingKey::from_sec1_bytes(pubkey).map_err(|_| CryptoError::InvalidPublicKey {
        reason: "EM/TR public key point is not on secp256k1",
    })?;
    Ok(())
}

/// Recovers a 33-byte compressed secp256k1 `EM` public key from a 65-byte Ethereum
/// `r(32) || s(32) || v(1)` signature matching `alcor-chain/elliptic_em.cpp`:
/// - Strictly requires `v == 27 || v == 28` (one canonical encoding per signature).
/// - Strictly requires `0 < r < n` and `0 < s <= floor(n / 2)` (EIP-2 low-S).
/// - Recovers over `em_message_hash(digest)`.
pub fn recover_em(
    digest: &Checksum256,
    sig: &[u8],
) -> Result<[u8; COMPACT_PUBLIC_KEY_LEN], CryptoError> {
    recover_personal_sign(PersonalSignWallet::Ethereum, digest, sig)
}

/// Recovers a 33-byte compressed secp256k1 `TR` public key from a 65-byte TronLink
/// `r(32) || s(32) || v(1)` signature, with the same rules as [`recover_em`] over
/// `tr_message_hash(digest)`.
pub fn recover_tr(
    digest: &Checksum256,
    sig: &[u8],
) -> Result<[u8; COMPACT_PUBLIC_KEY_LEN], CryptoError> {
    recover_personal_sign(PersonalSignWallet::Tron, digest, sig)
}

fn recover_personal_sign(
    wallet: PersonalSignWallet,
    digest: &Checksum256,
    sig: &[u8],
) -> Result<[u8; COMPACT_PUBLIC_KEY_LEN], CryptoError> {
    if sig.len() != EM_SIGNATURE_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "EM/TR signature",
            expected: EM_SIGNATURE_LEN,
            actual: sig.len(),
        });
    }
    let v = sig[64];
    if v != 27 && v != 28 {
        return Err(CryptoError::InvalidSignature {
            reason: "EM/TR signature v must be 27 or 28",
        });
    }
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[0..32]);
    s_bytes.copy_from_slice(&sig[32..64]);
    if r_bytes == [0u8; 32] || s_bytes == [0u8; 32] {
        return Err(CryptoError::InvalidSignature {
            reason: "EM/TR signature r or s is zero",
        });
    }
    if s_bytes > SECP256K1_HALF_ORDER {
        return Err(CryptoError::InvalidSignature {
            reason: "EM/TR signature has high s (non-canonical EIP-2)",
        });
    }
    let msg_hash = wallet.message_hash(digest);

    #[cfg(not(target_arch = "wasm32"))]
    {
        let recid = LibSecpRecId::try_from(i32::from(v - 27)).map_err(|_| {
            CryptoError::InvalidSignature {
                reason: "invalid EM/TR recovery id",
            }
        })?;
        let rsig = LibSecpRecSig::from_compact(&sig[0..64], recid).map_err(|_| {
            CryptoError::InvalidSignature {
                reason: "EM/TR signature r or s out of curve range",
            }
        })?;
        let msg = LibSecpMessage::from_digest(msg_hash.0);
        let pk =
            SECP256K1
                .recover_ecdsa(&msg, &rsig)
                .map_err(|_| CryptoError::InvalidSignature {
                    reason: "unable to recover EM/TR public key from signature",
                })?;
        Ok(pk.serialize())
    }
    #[cfg(target_arch = "wasm32")]
    {
        recover_personal_sign_k256_inner(&msg_hash, sig, v)
    }
}

#[cfg(any(target_arch = "wasm32", test))]
fn recover_personal_sign_k256_inner(
    msg_hash: &Checksum256,
    sig: &[u8],
    v: u8,
) -> Result<[u8; COMPACT_PUBLIC_KEY_LEN], CryptoError> {
    let recid = K1RecoveryId::from_byte(v - 27).ok_or(CryptoError::InvalidSignature {
        reason: "invalid EM/TR recovery id",
    })?;
    let ksig = k256::ecdsa::Signature::from_slice(&sig[0..64]).map_err(|_| {
        CryptoError::InvalidSignature {
            reason: "EM/TR signature r or s out of curve range",
        }
    })?;
    let vk =
        K1VerifyingKey::recover_from_prehash(msg_hash.as_bytes(), &ksig, recid).map_err(|_| {
            CryptoError::InvalidSignature {
                reason: "unable to recover EM/TR public key from signature",
            }
        })?;
    let encoded = vk.to_sec1_point(true);
    let mut out = [0u8; COMPACT_PUBLIC_KEY_LEN];
    out.copy_from_slice(encoded.as_bytes());
    Ok(out)
}

/// Verifies a 65-byte Alcor `EM` signature (`r || s || v`) against a 33-byte compressed secp256k1 key.
pub fn verify_em(pubkey: &[u8], digest: &Checksum256, sig: &[u8]) -> Result<bool, CryptoError> {
    validate_em_public_key(pubkey)?;
    let recovered = recover_em(digest, sig)?;
    Ok(recovered.as_slice() == pubkey)
}

/// Verifies a 65-byte `TR` signature (`r || s || v`) against a 33-byte compressed secp256k1 key.
pub fn verify_tr(pubkey: &[u8], digest: &Checksum256, sig: &[u8]) -> Result<bool, CryptoError> {
    validate_tr_public_key(pubkey)?;
    let recovered = recover_tr(digest, sig)?;
    Ok(recovered.as_slice() == pubkey)
}

/// Signs `digest` as an Alcor `EM` (Ethereum/MetaMask `personal_sign`) key using RFC 6979,
/// producing canonical low-S `r(32) || s(32) || v(1)` (`v ∈ {27, 28}`).
pub fn sign_em_compact(
    secret: &[u8; 32],
    digest: &Checksum256,
) -> Result<[u8; EM_SIGNATURE_LEN], CryptoError> {
    sign_personal_sign_compact(PersonalSignWallet::Ethereum, secret, digest)
}

/// Signs `digest` as a `TR` (TronLink `signMessageV2`) key, like [`sign_em_compact`].
pub fn sign_tr_compact(
    secret: &[u8; 32],
    digest: &Checksum256,
) -> Result<[u8; EM_SIGNATURE_LEN], CryptoError> {
    sign_personal_sign_compact(PersonalSignWallet::Tron, secret, digest)
}

fn sign_personal_sign_compact(
    wallet: PersonalSignWallet,
    secret: &[u8; 32],
    digest: &Checksum256,
) -> Result<[u8; EM_SIGNATURE_LEN], CryptoError> {
    let sk =
        K1SigningKey::from_bytes(secret.into()).map_err(|_| CryptoError::InvalidPublicKey {
            reason: "invalid EM/TR secret key scalar",
        })?;
    let msg_hash = wallet.message_hash(digest);
    let (raw_sig, raw_recid) = sk.sign_prehash_recoverable(msg_hash.as_bytes());
    let normalized = raw_sig.normalize_s();
    let recid = if normalized == raw_sig {
        raw_recid
    } else {
        K1RecoveryId::new(!raw_recid.is_y_odd(), raw_recid.is_x_reduced())
    };
    if recid.is_x_reduced() {
        return Err(CryptoError::InvalidSignature {
            reason: "EM/TR signature produced x-reduced recovery id > 1",
        });
    }
    let mut out = [0u8; EM_SIGNATURE_LEN];
    out[0..64].copy_from_slice(&normalized.to_bytes());
    out[64] = 27 + recid.to_byte();
    Ok(out)
}

/// Validates that `pubkey` is a canonical 32-byte Ed25519 point not of small order
/// (matching libsodium `crypto_core_ed25519_is_valid_point`).
pub fn validate_ed_public_key(pubkey: &[u8]) -> Result<(), CryptoError> {
    if pubkey.len() != ED25519_PUBLIC_KEY_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "ED public key",
            expected: ED25519_PUBLIC_KEY_LEN,
            actual: pubkey.len(),
        });
    }
    let mut arr = [0u8; ED25519_PUBLIC_KEY_LEN];
    arr.copy_from_slice(pubkey);
    let vk = EdVerifyingKey::from_bytes(&arr).map_err(|_| CryptoError::InvalidPublicKey {
        reason: "invalid Ed25519 public key encoding",
    })?;
    if vk.is_weak() {
        return Err(CryptoError::InvalidPublicKey {
            reason: "Ed25519 public key is a small-order torsion point",
        });
    }
    Ok(())
}

/// Derives the 32-byte Ed25519 public key (`PUB_ED_`) from a 32-byte secret seed.
#[must_use]
pub fn ed25519_public_key_from_seed(seed: &[u8; 32]) -> [u8; ED25519_PUBLIC_KEY_LEN] {
    EdSigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// Signs `digest` as an Alcor `ED` (Solana/Phantom `signMessage`) key over
/// [`alcor_transaction_signing_text`], returning the 96-byte wire signature `pubkey(32) || sig(64)`.
#[must_use]
pub fn sign_ed_wire(seed: &[u8; 32], digest: &Checksum256) -> [u8; ED_WIRE_SIGNATURE_LEN] {
    let sk = EdSigningKey::from_bytes(seed);
    let pub_bytes = sk.verifying_key().to_bytes();
    let text = alcor_transaction_signing_text(digest);
    let sig = sk.sign(text.as_bytes());
    let mut out = [0u8; ED_WIRE_SIGNATURE_LEN];
    out[0..32].copy_from_slice(&pub_bytes);
    out[32..96].copy_from_slice(&sig.to_bytes());
    out
}

/// Verifies an Alcor 96-byte wire `ED` signature (`pubkey(32) || detached_sig(64)`) over
/// [`alcor_transaction_signing_text`] and returns the embedded 32-byte Ed25519 public key
/// (`alcor-chain/libraries/libfc/src/crypto/elliptic_ed.cpp`).
pub fn recover_ed(
    digest: &Checksum256,
    sig_96: &[u8],
) -> Result<[u8; ED25519_PUBLIC_KEY_LEN], CryptoError> {
    if sig_96.len() != ED_WIRE_SIGNATURE_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "ED wire signature",
            expected: ED_WIRE_SIGNATURE_LEN,
            actual: sig_96.len(),
        });
    }
    let pub_slice = &sig_96[0..32];
    let sig_slice = &sig_96[32..96];
    validate_ed_public_key(pub_slice)?;
    let text = alcor_transaction_signing_text(digest);
    if !verify_ed25519(pub_slice, text.as_bytes(), sig_slice)? {
        return Err(CryptoError::InvalidSignature {
            reason: "ED signature does not verify against its public key",
        });
    }
    let mut pk = [0u8; ED25519_PUBLIC_KEY_LEN];
    pk.copy_from_slice(pub_slice);
    Ok(pk)
}

/// Deterministic 32-byte RNG adapter used only for canonical-K1 retry counter derivation.
struct FixedBytesRng([u8; 32]);

impl k256::ecdsa::signature::rand_core::TryRng for FixedBytesRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(u32::from_le_bytes([
            self.0[0], self.0[1], self.0[2], self.0[3],
        ]))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.0[0..8]);
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for (i, byte) in dst.iter_mut().enumerate() {
            *byte = self.0[i % 32];
        }
        Ok(())
    }
}

impl k256::ecdsa::signature::rand_core::TryCryptoRng for FixedBytesRng {}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod wasm_parity_tests {
    use super::*;

    #[test]
    fn k256_wasm_fallback_matches_libsecp256k1_for_k1_and_em() {
        let secret = [0x42u8; 32];
        for i in 0u8..16 {
            let digest = sha256(&[b"wasm-k256-parity".as_slice(), &[i]].concat());
            let k1_sig = sign_k1_compact(&secret, &digest).expect("sign k1");

            let native_comp =
                recover_k1(&digest, &k1_sig, CanonicalCheckMode::EnforceCanonical).unwrap();
            let k256_vk =
                recover_k1_k256_pubkey(&digest, &k1_sig, CanonicalCheckMode::EnforceCanonical)
                    .unwrap();
            assert_eq!(k256_vk.to_sec1_point(true).as_bytes(), &native_comp[..]);

            let native_uncomp = recover_k1_uncompressed(&digest, &k1_sig).unwrap();
            let k256_uncomp =
                recover_k1_k256_pubkey(&digest, &k1_sig, CanonicalCheckMode::AllowNonCanonicalK1)
                    .unwrap();
            assert_eq!(
                k256_uncomp.to_sec1_point(false).as_bytes(),
                &native_uncomp[..]
            );

            // EM signature parity
            let em_sig = sign_em_compact(&secret, &digest).expect("sign em");
            let native_em = recover_em(&digest, &em_sig).unwrap();
            let k256_em =
                recover_personal_sign_k256_inner(&em_message_hash(&digest), &em_sig, em_sig[64])
                    .unwrap();
            assert_eq!(k256_em, native_em);

            // TR signature parity
            let tr_sig = sign_tr_compact(&secret, &digest).expect("sign tr");
            let native_tr = recover_tr(&digest, &tr_sig).unwrap();
            let k256_tr =
                recover_personal_sign_k256_inner(&tr_message_hash(&digest), &tr_sig, tr_sig[64])
                    .unwrap();
            assert_eq!(k256_tr, native_tr);
        }

        // Invalid recovery byte rejected identically
        let digest = sha256(b"bad-nv");
        let mut bad_sig = sign_k1_compact(&secret, &digest).unwrap();
        bad_sig[0] = 35;
        assert!(recover_k1(&digest, &bad_sig, CanonicalCheckMode::EnforceCanonical).is_err());
        assert!(
            recover_k1_k256_pubkey(&digest, &bad_sig, CanonicalCheckMode::EnforceCanonical)
                .is_err()
        );

        // Non-canonical K1 bit rejected under EnforceCanonical on both paths
        let mut non_canon = sign_k1_compact(&secret, &digest).unwrap();
        non_canon[1] |= 0x80;
        assert!(recover_k1(&digest, &non_canon, CanonicalCheckMode::EnforceCanonical).is_err());
        assert!(
            recover_k1_k256_pubkey(&digest, &non_canon, CanonicalCheckMode::EnforceCanonical)
                .is_err()
        );
    }
}

#[cfg(test)]
mod personal_sign_wallet_tests {
    use super::*;

    // Reference values from Foundry `cast` (alloy), independent of this crate: the hash is
    // `cast keccak` of `prefix || len || <transaction signing text of digest>`, the
    // signatures `cast wallet sign --no-hash` of it with the public Anvil test key 0. For EM,
    // `cast wallet sign <text>` (EIP-191 `personal_sign`) gives the same signature, which
    // checks how the envelope was built.
    const ANVIL_KEY_0: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    const ANVIL_PUB_0: &str = "038318535b54105d4a7aae60c08fc45f9687181b4fdfc625bd1a753fa7397fed75";
    const TR_HASH: &str = "1c733f542cd8d0b9d33551e1b523f98b164ae828c6274a5c2978a056857fef63";
    const TR_SIG: &str = concat!(
        "07ecaaa816701bc0954ac62182e0455d0a7a229c6b4b5077526feb1372e7bdb2",
        "665696034727880ab806b0c33f0b7552ed0a17b0b8923bb03729857e8159b0f01c",
    );
    const EM_HASH: &str = "600b63eb2235c4a4462298b918dc72b4ebf15c94af830e63064dcb9e045e0349";
    const EM_SIG: &str = concat!(
        "34252a5374d7186ac940f78ccda079f34965b57fb80e3f26955cca803ea15be2",
        "790518dbd5ded282a2505a0e413d4193a38e51b17ae7893f898cd402e39e9d381c",
    );

    fn bytes<const N: usize>(hex_str: &str) -> [u8; N] {
        hex::decode(hex_str).unwrap().try_into().unwrap()
    }

    #[test]
    fn tr_matches_an_independent_tronlink_style_signature() {
        let digest = Checksum256([0x11; 32]);
        let secret: [u8; 32] = bytes(ANVIL_KEY_0);
        let key: [u8; 33] = bytes(ANVIL_PUB_0);
        let tr_sig: [u8; 65] = bytes(TR_SIG);
        let em_sig: [u8; 65] = bytes(EM_SIG);

        assert_eq!(tr_message_hash(&digest).0, bytes::<32>(TR_HASH));
        assert_eq!(em_message_hash(&digest).0, bytes::<32>(EM_HASH));
        assert_eq!(recover_tr(&digest, &tr_sig).unwrap(), key);
        assert_eq!(recover_em(&digest, &em_sig).unwrap(), key);
        assert_eq!(verify_tr(&key, &digest, &tr_sig), Ok(true));
        // RFC 6979 on both sides: the signer reproduces the reference signatures.
        assert_eq!(sign_tr_compact(&secret, &digest).unwrap(), tr_sig);
        assert_eq!(sign_em_compact(&secret, &digest).unwrap(), em_sig);
    }

    #[test]
    fn a_signature_for_one_wallet_never_verifies_as_the_other() {
        let digest = Checksum256([0x11; 32]);
        let key: [u8; 33] = bytes(ANVIL_PUB_0);
        let tr_sig: [u8; 65] = bytes(TR_SIG);
        let em_sig: [u8; 65] = bytes(EM_SIG);

        assert_eq!(verify_em(&key, &digest, &tr_sig), Ok(false));
        assert_eq!(verify_tr(&key, &digest, &em_sig), Ok(false));
        assert_ne!(recover_em(&digest, &tr_sig).ok(), Some(key));
        assert_ne!(recover_tr(&digest, &em_sig).ok(), Some(key));
    }

    #[test]
    fn tr_keeps_the_em_signature_rules() {
        let digest = Checksum256([0x11; 32]);
        let tr_sig: [u8; 65] = bytes(TR_SIG);

        let mut bad_v = tr_sig;
        bad_v[64] = 1;
        assert!(recover_tr(&digest, &bad_v).is_err());
        // (r, n - s) with the flipped recovery id is the high-s twin: refused.
        let s = <Scalar as Reduce<U256>>::reduce(&U256::from_be_slice(&tr_sig[32..64]));
        let mut high_s = tr_sig;
        high_s[32..64].copy_from_slice(&(-s).to_bytes());
        high_s[64] = if tr_sig[64] == 27 { 28 } else { 27 };
        assert!(recover_tr(&digest, &high_s).is_err());
        assert!(recover_tr(&digest, &tr_sig[..64]).is_err());
        assert!(validate_tr_public_key(&[0x04; 33]).is_err());
    }
}

#[cfg(test)]
mod prr_regression_tests {
    use super::*;
    use crate::keys::{CryptoBackend, DefaultCryptoBackend, PublicKey, Signature};
    use antelope_primitives::FcWriter;

    /// Crafts a valid low-S R1 compact signature `(nV, r, s)` for `digest` whose recovered
    /// public key `Q = (-e * r^-1) * G + (s * r^-1) * R` is strictly the point at infinity `O`
    /// by choosing `R = (e * s^-1 mod n) * G`.
    fn craft_r1_infinity_sig(digest: &Checksum256, s_val: u64, compressed_nv: bool) -> [u8; 65] {
        let e = <Scalar as Reduce<U256>>::reduce(&U256::from_be_slice(digest.as_bytes()));
        let s = Scalar::from(s_val);
        let s_inv = Option::<Scalar>::from(s.invert()).expect("non-zero s");
        let k = e * s_inv;
        let r_affine = (ProjectivePoint::GENERATOR * k).to_affine();
        let r_sec1 = r_affine.to_sec1_point(true);
        let r_bytes = r_sec1.as_bytes();
        assert_eq!(r_bytes.len(), 33);
        let y_odd = match r_bytes[0] {
            0x02 => 0u8,
            0x03 => 1u8,
            other => panic!("unexpected SEC1 prefix {other:#x}"),
        };

        let mut sig = [0u8; 65];
        sig[0] = if compressed_nv {
            31 + y_odd
        } else {
            27 + y_odd
        };
        sig[1..33].copy_from_slice(&r_bytes[1..33]);
        let s_be: [u8; 32] = s.to_bytes().into();
        assert!(is_low_s_r1(&s_be), "crafted s must satisfy R1 low-S");
        sig[33..65].copy_from_slice(&s_be);
        sig
    }

    #[test]
    fn prr006_r1_infinity_recovers_zero_key_and_webauthn_rejects() {
        // Case 1: non-zero digest, low s = 1, both compressed (nV = 31/32) and uncompressed (nV = 27/28)
        let digest = sha256(b"prr006-r1-infinity-digest");
        for compressed_nv in [false, true] {
            let inf_sig = craft_r1_infinity_sig(&digest, 1, compressed_nv);
            let recovered = recover_r1(&digest, &inf_sig)
                .expect("Spring R1 recovery returns [0u8; 33] when Q = O");
            assert_eq!(recovered, [0u8; COMPACT_PUBLIC_KEY_LEN]);

            let backend = DefaultCryptoBackend;
            for mode in [
                CanonicalCheckMode::EnforceCanonical,
                CanonicalCheckMode::AllowNonCanonicalK1,
            ] {
                let pk = backend
                    .recover_key(&digest, &Signature::R1(inf_sig.to_vec()), mode)
                    .expect("DefaultCryptoBackend R1 infinity recovery");
                assert_eq!(pk, PublicKey::R1(vec![0u8; COMPACT_PUBLIC_KEY_LEN]));
            }

            // verify_r1 accepts [0u8; 33] as target for an infinity-recovering signature.
            assert!(verify_r1(&[0u8; 33], &digest, &inf_sig).expect("verify_r1 zero key"));
            assert!(
                backend
                    .verify_signature(
                        &PublicKey::R1(vec![0u8; 33]),
                        digest.as_bytes(),
                        &Signature::R1(inf_sig.to_vec())
                    )
                    .expect("backend verify zero R1 key")
            );
        }

        // Case 2: non-zero digest, low s = 7
        let digest2 = sha256(b"prr006-r1-infinity-s7");
        let inf_sig2 = craft_r1_infinity_sig(&digest2, 7, true);
        assert_eq!(
            recover_r1(&digest2, &inf_sig2).expect("s=7 infinity recovery"),
            [0u8; 33]
        );

        // Real valid R1 key does NOT match the infinity signature, and [0u8; 33] does NOT
        // match a normal signature; malformed non-zero SEC1 key still returns InvalidPublicKey.
        let secret = [0x29u8; 32];
        let normal_sig = sign_r1_compact(&secret, &digest).expect("sign r1");
        let normal_pk = recover_r1(&digest, &normal_sig).expect("recover normal r1");
        assert!(
            !verify_r1(
                &normal_pk,
                &digest,
                &craft_r1_infinity_sig(&digest, 1, true)
            )
            .unwrap()
        );
        assert!(!verify_r1(&[0u8; 33], &digest, &normal_sig).unwrap());
        let mut bogus_pk = [0u8; 33];
        bogus_pk[32] = 1;
        assert!(matches!(
            verify_r1(&bogus_pk, &digest, &normal_sig),
            Err(CryptoError::InvalidPublicKey { .. })
        ));

        // Case 3: degenerate e = 0, s = 0 -> eor = 0, sor = 0 -> Q = O -> [0u8; 33]
        let mut deg_sig = [0u8; 65];
        deg_sig[0] = 31;
        deg_sig[1..33].copy_from_slice(
            &ProjectivePoint::GENERATOR
                .to_affine()
                .to_sec1_point(true)
                .as_bytes()[1..33],
        );
        assert_eq!(
            recover_r1(&Checksum256::ZERO, &deg_sig).expect("e=0,s=0 infinity recovery"),
            [0u8; 33]
        );

        // Case 4: WebAuthn MUST REJECT Q = O (`elliptic_webauthn.cpp:269-273` checks
        // `EC_POINT_point2oct(...) == 33`, which returns 0 in BoringSSL / 1 in OpenSSL).
        let rpid = b"fctesting.invalid";
        let rpid_hash = sha256(rpid);
        let mut auth_data = vec![0u8; 37];
        auth_data[..32].copy_from_slice(rpid_hash.as_bytes());
        let challenge = base64url::encode(digest.as_bytes());
        let client_json = format!(
            r#"{{"origin":"https://fctesting.invalid","type":"webauthn.get","challenge":"{challenge}"}}"#
        );
        let client_hash = sha256(client_json.as_bytes());
        let mut preimage = Vec::with_capacity(auth_data.len() + 32);
        preimage.extend_from_slice(&auth_data);
        preimage.extend_from_slice(client_hash.as_bytes());
        let signed_digest = sha256(&preimage);
        let wa_inf_compact = craft_r1_infinity_sig(&signed_digest, 1, true);
        let mut w = FcWriter::new();
        w.write_raw(&wa_inf_compact);
        w.write_bytes(&auth_data).unwrap();
        w.write_raw_string(client_json.as_bytes()).unwrap();
        let wa_wire = w.into_bytes();
        assert!(
            recover_webauthn(&digest, &wa_wire).is_err(),
            "WebAuthn MUST reject point at infinity (EC_POINT_point2oct != 33)"
        );
    }

    #[test]
    fn prr035_webauthn_json_number_parser_matches_spring_rapidjson_01950eb7_oracle() {
        // Every expected verdict below was differentially generated directly against Spring's
        // pinned RapidJSON submodule (`webauthn_json` commit `01950eb7acec78818d68b762efc869bba2420d82`)
        // using `Reader::Parse<kParseIterativeFlag>`.
        let cases: Vec<(String, bool)> = vec![
            // Basic integers and leading-zero rejections
            ("0".into(), true),
            ("-0".into(), true),
            ("1".into(), true),
            ("-1".into(), true),
            ("00".into(), false),
            ("-00".into(), false),
            ("01".into(), false),
            ("-01".into(), false),
            // PRR-035 headline cases: zero significand with positive exponent > 308 - expFrac
            ("0e0".into(), true),
            ("-0e0".into(), true),
            ("0e308".into(), true),
            ("-0e308".into(), true),
            ("0e309".into(), false),
            ("-0e309".into(), false),
            ("0e400".into(), false),
            ("-0e400".into(), false),
            ("0e+308".into(), true),
            ("0e+309".into(), false),
            ("0e0000000000000000000308".into(), true),
            ("0e0000000000000000000309".into(), false),
            // expFrac shifts maxExp = 308 - expFrac for zero and non-zero fractional literals
            ("0.0".into(), true),
            ("0.0e308".into(), true),
            ("0.0e309".into(), true),
            ("0.0e310".into(), false),
            ("0.00e310".into(), true),
            ("0.00e311".into(), false),
            ("0.00000000000000000000e328".into(), true),
            ("0.00000000000000000000e329".into(), false),
            (format!("0.{}e358", "0".repeat(50)), true),
            (format!("0.{}e359", "0".repeat(50)), false),
            (format!("0.{}1e358", "0".repeat(50)), true),
            (format!("0.{}1e359", "0".repeat(50)), true),
            (format!("0.{}1e360", "0".repeat(50)), false),
            // Positive exponent boundaries near DBL_MAX
            ("1e308".into(), true),
            ("-1e308".into(), true),
            ("1e+308".into(), true),
            ("1e+309".into(), false),
            ("1e309".into(), false),
            ("0.1e309".into(), true),
            ("0.1e310".into(), false),
            ("0.01e310".into(), true),
            ("0.01e311".into(), false),
            ("1.7976931348623157e308".into(), true),
            ("-1.7976931348623157e308".into(), true),
            ("1.7976931348623158e308".into(), false),
            ("1.7976931348623159e308".into(), false),
            ("1.79769313486231570e308".into(), true),
            ("1.79769313486231579e308".into(), true),
            ("1.79769313486231585e308".into(), true),
            ("1.8e308".into(), false),
            ("17.976931348623157e307".into(), true),
            ("17976931348623157e292".into(), true),
            ("17976931348623158e292".into(), false),
            ("17976931348623159e292".into(), false),
            (format!("1.7976931348623157{}e308", "0".repeat(100)), true),
            ("17976931348623157000.0e289".into(), false),
            ("17976931348623157000.0e290".into(), false),
            (format!("1.{}e324", "0".repeat(30)), false),
            (format!("1.{}e325", "0".repeat(30)), false),
            (format!("1.{}e326", "0".repeat(30)), false),
            (format!("1.{}e324", "0".repeat(17)), false),
            (format!("1.{}e325", "0".repeat(17)), false),
            (format!("1.{}e326", "0".repeat(17)), false),
            // Negative exponents (including huge exponents hitting negative-exp overflow guard)
            ("1e-308".into(), true),
            ("1e-309".into(), true),
            ("1e-324".into(), true),
            ("1e-400".into(), true),
            ("1e-1000".into(), true),
            ("1e-9999999999999999999999999999".into(), true),
            ("-1e-9999999999999999999999999999".into(), true),
            ("0e-9999999999999999999999999999".into(), true),
            // 64-bit integer and >308-digit big-integer boundaries
            ("9223372036854775807".into(), true),
            ("-9223372036854775808".into(), true),
            ("18446744073709551615".into(), true),
            ("18446744073709551616".into(), true),
            (format!("1{}", "0".repeat(307)), true),
            (format!("1{}", "0".repeat(308)), true),
            (format!("1{}", "0".repeat(309)), false),
            (format!("17976931348623157{}", "0".repeat(292)), true),
            (format!("17976931348623158{}", "0".repeat(292)), true),
            (format!("17976931348623159{}", "0".repeat(292)), true),
            (format!("2{}", "0".repeat(308)), false),
            // Big integer overflow to +inf interacting with StrtodNormalPrecision
            (format!("1{}e-1", "0".repeat(309)), false),
            (format!("1{}e-308", "0".repeat(309)), false),
            (format!("1{}e-616", "0".repeat(309)), false),
            (format!("1{}e-617", "0".repeat(309)), true),
            (format!("1{}e-1000", "0".repeat(309)), true),
            // Invalid JSON number syntax
            ("1.".into(), false),
            (".1".into(), false),
            ("1e".into(), false),
            ("1e+".into(), false),
            ("1e-".into(), false),
            ("+1".into(), false),
            ("-".into(), false),
            ("NaN".into(), false),
            ("Infinity".into(), false),
            ("-Infinity".into(), false),
        ];

        for (num, expected) in &cases {
            let json = format!(r#"{{"x":{num}}}"#);
            let got = webauthn_json::parse(json.as_bytes()).is_some();
            assert_eq!(
                got, *expected,
                "RapidJSON 01950eb7 parity mismatch for number `{num}`: expected {expected}, got {got}"
            );
        }
    }

    #[test]
    fn webauthn_json_lone_low_surrogate_matches_spring_rapidjson_01950eb7() {
        // Parser level. RapidJSON 01950eb7 (`reader.h:1020-1030`) only validates the HIGH
        // surrogate range, so a lone low surrogate is encoded by `UTF8::Encode` as 3 bytes.
        let parsed = webauthn_json::parse(br#"{"origin":"https://a\uDC00\uDFFF","x":"\uDC00"}"#)
            .expect("lone low surrogates parse");
        assert_eq!(
            parsed.found_origin,
            b"https://a\xED\xB0\x80\xED\xBF\xBF".to_vec()
        );
        // A lone low surrogate in a top-level key is just an unknown (don't-care) key.
        assert!(webauthn_json::parse(br#"{"\uDC00":1}"#).is_some());
        // A high surrogate still needs a low partner, and a valid pair is one 4-byte code point.
        assert!(webauthn_json::parse(br#"{"x":"\uD800"}"#).is_none());
        assert!(webauthn_json::parse(br#"{"x":"\uD800A"}"#).is_none());
        assert!(webauthn_json::parse(br#"{"x":"\uD800\uD800"}"#).is_none());
        // `esc("0041")` builds the six-character JSON escape for U+0041.
        let esc = |hex: &str| format!("{}u{hex}", '\\');
        let high_then_bmp = format!(r#"{{"x":"{}{}"}}"#, esc("D800"), esc("0041"));
        assert!(webauthn_json::parse(high_then_bmp.as_bytes()).is_none());
        let pair_json = format!(r#"{{"type":"{}{}"}}"#, esc("D83D"), esc("DE00"));
        let pair = webauthn_json::parse(pair_json.as_bytes()).expect("surrogate pair");
        assert_eq!(pair.found_type, vec![0xF0, 0x9F, 0x98, 0x80]);
        // Non-surrogate escapes keep their UTF-8 encoding.
        let bmp_json = format!(
            r#"{{"type":"{}{}{}"}}"#,
            esc("0041"),
            esc("00e9"),
            esc("20ac")
        );
        let bmp = webauthn_json::parse(bmp_json.as_bytes()).expect("bmp escapes");
        assert_eq!(bmp.found_type, vec![0x41, 0xC3, 0xA9, 0xE2, 0x82, 0xAC]);

        // Signature level. A user who controls a WebAuthn key can put lone low surrogates in
        // a don't-care member, a nested container and the origin; Spring recovers the key, so
        // a block carrying this signature must not be refused here.
        let secret = [0x31u8; 32];
        let digest = sha256(b"webauthn-lone-low-surrogate");
        let rpid: &[u8] = b"fctesting.invalid\xED\xB0\x80";
        let mut auth_data = vec![0u8; 37];
        auth_data[..32].copy_from_slice(sha256(rpid).as_bytes());
        auth_data[32] = 0x01;
        let challenge = base64url::encode(digest.as_bytes());
        let client_json = format!(
            r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"https://fctesting.invalid\uDC00","pad":"\uDFFF","nested":[{{"k":"\uDC80"}}]}}"#
        );
        let mut preimage = auth_data.clone();
        preimage.extend_from_slice(sha256(client_json.as_bytes()).as_bytes());
        let signed_digest = sha256(&preimage);
        let compact = sign_r1_compact(&secret, &signed_digest).expect("sign webauthn assertion");

        let secret_scalar = <Scalar as Reduce<U256>>::reduce(&U256::from_be_slice(&secret));
        let expected_key = (ProjectivePoint::GENERATOR * secret_scalar)
            .to_affine()
            .to_sec1_point(true);

        let wa = WireWebAuthnSignature {
            compact_signature: compact,
            auth_data: auth_data.clone(),
            client_json: client_json.clone().into_bytes(),
        };
        let key = recover_webauthn_key(&digest, &wa).expect("Spring accepts lone low surrogates");
        assert_eq!(key.rpid, rpid.to_vec());
        assert_eq!(key.user_verification_type, 1);
        assert_eq!(key.key_data.as_slice(), expected_key.as_bytes());

        // Same assertion through the packed-signature entry point used for transactions.
        let mut w = FcWriter::new();
        w.write_raw(&compact);
        w.write_bytes(&auth_data).unwrap();
        w.write_raw_string(client_json.as_bytes()).unwrap();
        let packed_key = recover_webauthn(&digest, &w.into_bytes()).expect("packed recovery");
        assert_eq!(packed_key, key.to_fc_bytes().unwrap());
    }
}

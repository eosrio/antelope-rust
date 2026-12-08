//! Spring-exact ECDSA (secp256k1 K1, secp256r1 R1), WebAuthn (P-256), and Ed25519
//! signature recovery and verification.
//!
//! Mirrors Spring `libraries/libfc/src/crypto/`:
//! - `elliptic_secp256k1.cpp:143-163` + `elliptic_common.cpp:120-125` (K1)
//! - `elliptic_r1.cpp:491-522` (R1 unconditional low-S)
//! - `elliptic_webauthn.cpp:20-278` (WebAuthn JSON/base64url/rpid/auth_data + P-256 recovery without low-S)
//! - RFC 8032 strict Ed25519 verification (`ed25519-dalek` v3, fork extension `KeyType::Ed`)

use antelope_primitives::{
    Checksum256, FcDecode, FcWriter, WireWebAuthnPublicKey, WireWebAuthnSignature,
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
use sha3::{Digest as Sha3Digest, Keccak256};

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

/// Exact pure-Rust port of Spring's OpenSSL `ECDSA_SIG_recover_key_GFp`
/// (`libraries/libfc/src/crypto/elliptic_r1.cpp:61-133, 491-522` and
/// `elliptic_webauthn.cpp:254-273`):
/// - Does NOT reject `r >= n` (only requires `x = (recid / 2) * n + r < p` and `r mod n != 0`).
/// - Does NOT reject `s == 0` (nor `s >= n` when `enforce_low_s == false` for WebAuthn).
/// - Computes `Q = (-e * r^-1 mod n) * G + (s * r^-1 mod n) * R` and rejects identity `Q`.
fn recover_r1_inner(
    digest: &Checksum256,
    compact: &[u8; COMPACT_SIGNATURE_LEN],
    enforce_low_s: bool,
    min_nv: u8,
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
    recover_r1_inner(digest, &compact, true, 27)
}

/// Verifies a 65-byte Antelope R1 compact signature against a 33-byte compressed P-256 public key.
pub fn verify_r1(pubkey: &[u8], digest: &Checksum256, sig: &[u8]) -> Result<bool, CryptoError> {
    if pubkey.len() != COMPACT_PUBLIC_KEY_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "R1 public key",
            expected: COMPACT_PUBLIC_KEY_LEN,
            actual: pubkey.len(),
        });
    }
    R1VerifyingKey::from_sec1_bytes(pubkey).map_err(|_| CryptoError::InvalidPublicKey {
        reason: "invalid compressed R1 SEC1 public key",
    })?;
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
                            let ch = if (0xD800..=0xDBFF).contains(&code) {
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
                                let cp = 0x10000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                char::from_u32(cp)?
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return None;
                            } else {
                                char::from_u32(u32::from(code))?
                            };
                            let mut utf8 = [0u8; 4];
                            let s = ch.encode_utf8(&mut utf8);
                            out.extend_from_slice(s.as_bytes());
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

    fn parse_number(src: &[u8], pos: &mut usize) -> bool {
        let start = *pos;
        if *pos < src.len() && src[*pos] == b'-' {
            *pos += 1;
        }
        if *pos >= src.len() {
            return false;
        }
        if src[*pos] == b'0' {
            *pos += 1;
        } else if src[*pos].is_ascii_digit() {
            while *pos < src.len() && src[*pos].is_ascii_digit() {
                *pos += 1;
            }
        } else {
            return false;
        }
        let mut is_float = false;
        if *pos < src.len() && src[*pos] == b'.' {
            is_float = true;
            *pos += 1;
            let frac_start = *pos;
            while *pos < src.len() && src[*pos].is_ascii_digit() {
                *pos += 1;
            }
            if *pos == frac_start {
                return false;
            }
        }
        if *pos < src.len() && matches!(src[*pos], b'e' | b'E') {
            is_float = true;
            *pos += 1;
            if *pos < src.len() && matches!(src[*pos], b'+' | b'-') {
                *pos += 1;
            }
            let exp_start = *pos;
            while *pos < src.len() && src[*pos].is_ascii_digit() {
                *pos += 1;
            }
            if *pos == exp_start {
                return false;
            }
        }
        if is_float {
            let Ok(s) = core::str::from_utf8(&src[start..*pos]) else {
                return false;
            };
            s.parse::<f64>().is_ok_and(f64::is_finite)
        } else {
            // Integers within double range are valid in RapidJSON (falls back to double if > u64).
            let Ok(s) = core::str::from_utf8(&src[start..*pos]) else {
                return false;
            };
            s.parse::<i64>().is_ok()
                || s.parse::<u64>().is_ok()
                || s.parse::<f64>().is_ok_and(f64::is_finite)
        }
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

    let parsed =
        webauthn_json::parse(&wa_sig.client_json).ok_or(CryptoError::InvalidSignature {
            reason: "Failed to parse client data JSON",
        })?;

    if parsed.found_type.as_slice() != b"webauthn.get" {
        return Err(CryptoError::InvalidSignature {
            reason: "webauthn signature type not an assertion",
        });
    }

    let challenge_str = core::str::from_utf8(&parsed.found_challenge).map_err(|_| {
        CryptoError::InvalidSignature {
            reason: "webauthn challenge contains non-UTF-8 bytes",
        }
    })?;
    let challenge_bytes = base64url::decode(challenge_str)?;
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

    let Some(origin_rest) = parsed.found_origin.strip_prefix(b"https://") else {
        return Err(CryptoError::InvalidSignature {
            reason: "webauthn origin must begin with https://",
        });
    };
    // Mirrors `origin.substr(8, origin.rfind(':') - 8)` in `elliptic_webauthn.cpp:233`.
    let rpid_bytes = match origin_rest.iter().rposition(|&b| b == b':') {
        Some(port_sep) => &origin_rest[..port_sep],
        None => origin_rest,
    };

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

    let rpid_hash = sha256(rpid_bytes);
    if &wa_sig.auth_data[0..32] != rpid_hash.as_bytes() {
        return Err(CryptoError::InvalidSignature {
            reason: "webauthn rpid hash doesn't match origin",
        });
    }

    // Signed digest = SHA-256(auth_data || SHA-256(FULL client_json bytes including NUL/trailing)).
    let client_data_hash = sha256(&wa_sig.client_json);
    let mut preimage = Vec::with_capacity(wa_sig.auth_data.len() + 32);
    preimage.extend_from_slice(&wa_sig.auth_data);
    preimage.extend_from_slice(client_data_hash.as_bytes());
    let signed_digest = sha256(&preimage);

    // WebAuthn requires 31 <= nV < 35 and does NOT enforce low-S.
    let key_data = recover_r1_inner(&signed_digest, &wa_sig.compact_signature, false, 31)?;

    // Pack WireWebAuthnPublicKey (`key_data || user_verification_type || rpid_bytes`) using raw string
    // encoding so even non-UTF-8 rpid bytes pack identically to Spring `fc::raw::pack(public_key)`.
    let mut writer = FcWriter::new();
    writer.write_raw(&key_data);
    writer.write_u8(user_verification_type);
    writer
        .write_raw_string(rpid_bytes)
        .map_err(|_| CryptoError::InvalidPublicKey {
            reason: "failed to pack recovered WebAuthn public key",
        })?;
    Ok(writer.into_bytes())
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

/// Wraps `text` in an EIP-191 `personal_sign` envelope (`"\x19Ethereum Signed Message:\n" || len || text`).
#[must_use]
pub fn em_personal_message(text: &str) -> Vec<u8> {
    let prefix = b"\x19Ethereum Signed Message:\n";
    let len_dec = text.len().to_string();
    let mut out = Vec::with_capacity(prefix.len() + len_dec.len() + text.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(len_dec.as_bytes());
    out.extend_from_slice(text.as_bytes());
    out
}

/// Computes the exact 32-byte Keccak-256 digest signed by an Alcor `EM` key for a
/// transaction signing digest (`alcor-chain/libraries/libfc/src/crypto/elliptic_em.cpp`).
#[must_use]
pub fn em_message_hash(digest: &Checksum256) -> Checksum256 {
    let text = alcor_transaction_signing_text(digest);
    let personal = em_personal_message(&text);
    keccak256(&personal)
}

/// Validates that `pubkey` is a 33-byte compressed SEC1 point on secp256k1 (`0x02`/`0x03 || x`).
pub fn validate_em_public_key(pubkey: &[u8]) -> Result<(), CryptoError> {
    if pubkey.len() != COMPACT_PUBLIC_KEY_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "EM public key",
            expected: COMPACT_PUBLIC_KEY_LEN,
            actual: pubkey.len(),
        });
    }
    if pubkey[0] != 0x02 && pubkey[0] != 0x03 {
        return Err(CryptoError::InvalidPublicKey {
            reason: "EM compressed public key must start with 0x02 or 0x03",
        });
    }
    K1VerifyingKey::from_sec1_bytes(pubkey).map_err(|_| CryptoError::InvalidPublicKey {
        reason: "EM public key point is not on secp256k1",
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
    if sig.len() != EM_SIGNATURE_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "EM signature",
            expected: EM_SIGNATURE_LEN,
            actual: sig.len(),
        });
    }
    let v = sig[64];
    if v != 27 && v != 28 {
        return Err(CryptoError::InvalidSignature {
            reason: "EM signature v must be 27 or 28",
        });
    }
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[0..32]);
    s_bytes.copy_from_slice(&sig[32..64]);
    if r_bytes == [0u8; 32] || s_bytes == [0u8; 32] {
        return Err(CryptoError::InvalidSignature {
            reason: "EM signature r or s is zero",
        });
    }
    if s_bytes > SECP256K1_HALF_ORDER {
        return Err(CryptoError::InvalidSignature {
            reason: "EM signature has high s (non-canonical EIP-2)",
        });
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        let recid = LibSecpRecId::try_from(i32::from(v - 27)).map_err(|_| {
            CryptoError::InvalidSignature {
                reason: "invalid EM recovery id",
            }
        })?;
        let rsig = LibSecpRecSig::from_compact(&sig[0..64], recid).map_err(|_| {
            CryptoError::InvalidSignature {
                reason: "EM signature r or s out of curve range",
            }
        })?;

        let msg_hash = em_message_hash(digest);
        let msg = LibSecpMessage::from_digest(msg_hash.0);
        let pk =
            SECP256K1
                .recover_ecdsa(&msg, &rsig)
                .map_err(|_| CryptoError::InvalidSignature {
                    reason: "unable to recover EM public key from signature",
                })?;
        Ok(pk.serialize())
    }
    #[cfg(target_arch = "wasm32")]
    {
        recover_em_k256_inner(digest, sig, v)
    }
}

#[cfg(any(target_arch = "wasm32", test))]
fn recover_em_k256_inner(
    digest: &Checksum256,
    sig: &[u8],
    v: u8,
) -> Result<[u8; COMPACT_PUBLIC_KEY_LEN], CryptoError> {
    let recid = K1RecoveryId::from_byte(v - 27).ok_or(CryptoError::InvalidSignature {
        reason: "invalid EM recovery id",
    })?;
    let ksig = k256::ecdsa::Signature::from_slice(&sig[0..64]).map_err(|_| {
        CryptoError::InvalidSignature {
            reason: "EM signature r or s out of curve range",
        }
    })?;
    let msg_hash = em_message_hash(digest);
    let vk =
        K1VerifyingKey::recover_from_prehash(msg_hash.as_bytes(), &ksig, recid).map_err(|_| {
            CryptoError::InvalidSignature {
                reason: "unable to recover EM public key from signature",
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

/// Signs `digest` as an Alcor `EM` (Ethereum/MetaMask `personal_sign`) key using RFC 6979,
/// producing canonical low-S `r(32) || s(32) || v(1)` (`v ∈ {27, 28}`).
pub fn sign_em_compact(
    secret: &[u8; 32],
    digest: &Checksum256,
) -> Result<[u8; EM_SIGNATURE_LEN], CryptoError> {
    let sk =
        K1SigningKey::from_bytes(secret.into()).map_err(|_| CryptoError::InvalidPublicKey {
            reason: "invalid EM secret key scalar",
        })?;
    let msg_hash = em_message_hash(digest);
    let (raw_sig, raw_recid) = sk.sign_prehash_recoverable(msg_hash.as_bytes());
    let normalized = raw_sig.normalize_s();
    let recid = if normalized == raw_sig {
        raw_recid
    } else {
        K1RecoveryId::new(!raw_recid.is_y_odd(), raw_recid.is_x_reduced())
    };
    if recid.is_x_reduced() {
        return Err(CryptoError::InvalidSignature {
            reason: "EM signature produced x-reduced recovery id > 1",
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
            let k256_em = recover_em_k256_inner(&digest, &em_sig, em_sig[64]).unwrap();
            assert_eq!(k256_em, native_em);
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

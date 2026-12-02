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
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use k256::ecdsa::{
    RecoveryId as K1RecoveryId, Signature as K1Signature, SigningKey as K1SigningKey,
    VerifyingKey as K1VerifyingKey,
};
use p256::ecdsa::{
    RecoveryId as R1RecoveryId, Signature as R1Signature, SigningKey as R1SigningKey,
    VerifyingKey as R1VerifyingKey,
};
use serde_json::Value;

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

/// Ed25519 signature byte length.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Half the NIST P-256 curve order: `floor(n / 2)` where
/// `n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551`.
const P256_HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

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

fn recover_k1_verifying_key(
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
    let rs =
        K1Signature::from_slice(&compact[1..65]).map_err(|_| CryptoError::InvalidSignature {
            reason: "invalid K1 (r, s) scalars",
        })?;

    K1VerifyingKey::recover_from_prehash(digest.as_bytes(), &rs, recid).map_err(|_| {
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
    let vk = recover_k1_verifying_key(digest, sig, mode)?;
    let encoded = vk.to_sec1_point(true);
    let bytes = encoded.as_bytes();
    if bytes.len() != COMPACT_PUBLIC_KEY_LEN {
        return Err(CryptoError::InvalidPublicKey {
            reason: "unexpected compressed K1 key length",
        });
    }
    let mut out = [0u8; COMPACT_PUBLIC_KEY_LEN];
    out.copy_from_slice(bytes);
    Ok(out)
}

/// Recovers a 65-byte uncompressed SEC1 secp256k1 public key (`0x04 || x || y`) matching
/// Spring's `fc::k1_recover` WASM host intrinsic (`AllowNonCanonicalK1`).
pub fn recover_k1_uncompressed(
    digest: &Checksum256,
    sig: &[u8],
) -> Result<[u8; UNCOMPRESSED_PUBLIC_KEY_LEN], CryptoError> {
    let vk = recover_k1_verifying_key(digest, sig, CanonicalCheckMode::AllowNonCanonicalK1)?;
    let encoded = vk.to_sec1_point(false);
    let bytes = encoded.as_bytes();
    if bytes.len() != UNCOMPRESSED_PUBLIC_KEY_LEN {
        return Err(CryptoError::InvalidPublicKey {
            reason: "unexpected uncompressed K1 key length",
        });
    }
    let mut out = [0u8; UNCOMPRESSED_PUBLIC_KEY_LEN];
    out.copy_from_slice(bytes);
    Ok(out)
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

    let recid_byte = if nv >= 31 { nv - 31 } else { nv - 27 };
    let recid = R1RecoveryId::from_byte(recid_byte).ok_or(CryptoError::InvalidSignature {
        reason: "invalid R1 recovery id",
    })?;
    let rs =
        R1Signature::from_slice(&compact[1..65]).map_err(|_| CryptoError::InvalidSignature {
            reason: "invalid R1 (r, s) scalars",
        })?;

    let vk = R1VerifyingKey::recover_from_prehash(digest.as_bytes(), &rs, recid).map_err(|_| {
        CryptoError::InvalidSignature {
            reason: "unable to reconstruct R1 public key from signature",
        }
    })?;

    let encoded = vk.to_sec1_point(true);
    let bytes = encoded.as_bytes();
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

/// Recovers a `fc::raw`-packed WebAuthn public key (`WireWebAuthnPublicKey`) from a
/// `fc::raw`-packed WebAuthn signature (`WireWebAuthnSignature`) matching Spring
/// `elliptic_webauthn.cpp:219-278`:
/// - Strictly validates top-level JSON object and string fields `type == "webauthn.get"`,
///   `challenge` (base64url == 32-byte `digest`), and `origin` starting with `"https://"`.
/// - Extracts `rpid` by stripping `"https://"` and any `:port` suffix (`rfind(':')`).
/// - Verifies `auth_data.len() >= 37` and `auth_data[0..32] == sha256(rpid)`.
/// - Recovers P-256 key over `sha256(auth_data || sha256(client_json))` with `31 <= nV < 35`
///   and **NO** low-S check.
pub fn recover_webauthn(digest: &Checksum256, sig_bytes: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let wa_sig = WireWebAuthnSignature::from_fc_bytes_exact(sig_bytes, "WireWebAuthnSignature")
        .map_err(|_| CryptoError::InvalidSignature {
            reason: "failed to unpack WebAuthn signature payload",
        })?;

    let json: Value =
        serde_json::from_str(&wa_sig.client_json).map_err(|_| CryptoError::InvalidSignature {
            reason: "Failed to parse client data JSON",
        })?;
    let obj = json.as_object().ok_or(CryptoError::InvalidSignature {
        reason: "Failed to parse client data JSON",
    })?;

    // Mirror RapidJSON webauthn_json_handler: if type/origin/challenge exist, they MUST be strings.
    let found_type = match obj.get("type") {
        Some(Value::String(s)) => s.as_str(),
        Some(_) => {
            return Err(CryptoError::InvalidSignature {
                reason: "Failed to parse client data JSON",
            });
        }
        None => "",
    };
    let found_challenge = match obj.get("challenge") {
        Some(Value::String(s)) => s.as_str(),
        Some(_) => {
            return Err(CryptoError::InvalidSignature {
                reason: "Failed to parse client data JSON",
            });
        }
        None => "",
    };
    let found_origin = match obj.get("origin") {
        Some(Value::String(s)) => s.as_str(),
        Some(_) => {
            return Err(CryptoError::InvalidSignature {
                reason: "Failed to parse client data JSON",
            });
        }
        None => "",
    };

    if found_type != "webauthn.get" {
        return Err(CryptoError::InvalidSignature {
            reason: "webauthn signature type not an assertion",
        });
    }

    let challenge_bytes = base64url::decode(found_challenge)?;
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

    let Some(origin_rest) = found_origin.strip_prefix("https://") else {
        return Err(CryptoError::InvalidSignature {
            reason: "webauthn origin must begin with https://",
        });
    };
    // Mirrors `origin.substr(8, origin.rfind(':') - 8)` in `elliptic_webauthn.cpp:233`.
    let rpid = match origin_rest.rfind(':') {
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

    let rpid_hash = sha256(rpid.as_bytes());
    if &wa_sig.auth_data[0..32] != rpid_hash.as_bytes() {
        return Err(CryptoError::InvalidSignature {
            reason: "webauthn rpid hash doesn't match origin",
        });
    }

    // Signed digest = SHA-256(auth_data || SHA-256(client_json)).
    let client_data_hash = sha256(wa_sig.client_json.as_bytes());
    let mut preimage = Vec::with_capacity(wa_sig.auth_data.len() + 32);
    preimage.extend_from_slice(&wa_sig.auth_data);
    preimage.extend_from_slice(client_data_hash.as_bytes());
    let signed_digest = sha256(&preimage);

    // WebAuthn requires 31 <= nV < 35 and does NOT enforce low-S.
    let key_data = recover_r1_inner(&signed_digest, &wa_sig.compact_signature, false, 31)?;

    let pub_key = WireWebAuthnPublicKey {
        key_data,
        user_verification_type,
        rpid: rpid.to_owned(),
    };
    pub_key
        .to_fc_bytes()
        .map_err(|_| CryptoError::InvalidPublicKey {
            reason: "failed to pack recovered WebAuthn public key",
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

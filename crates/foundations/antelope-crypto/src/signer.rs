//! Antelope block/finalizer private-key codecs (`WIF`, `PVT_K1_`, `PVT_R1_`, `PVT_BLS_`),
//! Spring-compatible `PUB=KEY:...` signature-provider parsing, and the extensible
//! [`BlockSigner`] trait + [`LocalKeyStore`].
//!
//! Mirrors Spring (`e6a99f68b`):
//! - `libraries/libfc/src/crypto/private_key.cpp:62-125`
//! - `libraries/libfc/src/crypto/public_key.cpp:31-85`
//! - `libraries/chain/block_state.cpp:71-82` (`sign` with WTMsig `BlockSigningAuthority`)
//!
//! All secret material is redacted from `Debug` output and never logged. Zero `unsafe` code.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use antelope_primitives::{
    BlockSigningAuthority, Checksum256, FcDecode, FcEncode, FcReader, WirePublicKey, WireSignature,
    WireWebAuthnPublicKey,
};
use k256::ecdsa::SigningKey as K1SigningKey;
use p256::ecdsa::SigningKey as R1SigningKey;
use ripemd::{Digest as RipemdDigest, Ripemd160};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::bls::{
    BLS_PUBLIC_KEY_PREFIX, bls_public_key_from_secret, bls_public_key_from_str,
    bls_public_key_to_str, bls_secret_key_from_str,
};
use crate::ecdsa::{COMPACT_PUBLIC_KEY_LEN, sign_k1_compact, sign_r1_compact};
use crate::fndsa::{
    FNDSA512_PRIVATE_KEY_PREFIX, FNDSA512_PUBLIC_KEY_PREFIX, FNDSA1024_PRIVATE_KEY_PREFIX,
    FNDSA1024_PUBLIC_KEY_PREFIX, FnDsa512PublicKey, FnDsa512SecretKey, FnDsa1024PublicKey,
    FnDsa1024SecretKey, fndsa512_public_key_from_str, fndsa512_public_key_to_str,
    fndsa512_secret_key_from_str, fndsa1024_public_key_from_str, fndsa1024_public_key_to_str,
    fndsa1024_secret_key_from_str,
};
use crate::keys::{BlsPublicKey, CryptoError, sha256};
use crate::lms::{
    LMS_PRIVATE_KEY_PREFIX, LMS_PUBLIC_KEY_PREFIX, LmsPublicKey, LmsSecretState,
    lms_public_key_from_str, lms_public_key_to_str, lms_secret_state_from_str,
};
use crate::mldsa::{
    MLDSA_PRIVATE_KEY_PREFIX, MLDSA_PUBLIC_KEY_PREFIX, MLDSA65_PRIVATE_KEY_PREFIX,
    MLDSA65_PUBLIC_KEY_PREFIX, MlDsa65PublicKey, MlDsa65SecretKey, MlDsaPublicKey, MlDsaSecretKey,
    mldsa_public_key_from_str, mldsa_public_key_to_str, mldsa_secret_key_from_str,
    mldsa65_public_key_from_str, mldsa65_public_key_to_str, mldsa65_secret_key_from_str,
};

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const WIF_VERSION_MAINNET: u8 = 0x80;
const CHECKSUM_LEN: usize = 4;
const SECRET_KEY_LEN: usize = 32;

/// Encodes `input` into Bitcoin / Antelope Base58 notation.
#[must_use]
pub fn base58_encode(input: &[u8]) -> String {
    let leading_zeros = input.iter().take_while(|&&b| b == 0).count();
    let mut digits: Vec<u8> = Vec::with_capacity(input.len() * 138 / 100 + 1);
    for &byte in input {
        let mut carry = u32::from(byte);
        for d in &mut digits {
            carry += u32::from(*d) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(leading_zeros + digits.len());
    for _ in 0..leading_zeros {
        out.push('1');
    }
    for &d in digits.iter().rev() {
        out.push(BASE58_ALPHABET[usize::from(d)] as char);
    }
    out
}

/// Decodes a Bitcoin / Antelope Base58 string into raw bytes.
pub fn base58_decode(input: &str) -> Result<Vec<u8>, CryptoError> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let leading_ones = input.bytes().take_while(|&b| b == b'1').count();
    let mut bytes: Vec<u8> = Vec::with_capacity(input.len() * 733 / 1000 + 1);
    for ch in input.bytes() {
        let val =
            BASE58_ALPHABET
                .iter()
                .position(|&c| c == ch)
                .ok_or(CryptoError::InvalidPublicKey {
                    reason: "invalid base58 character",
                })?;
        let mut carry = val as u32;
        for b in &mut bytes {
            carry += u32::from(*b) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = Vec::with_capacity(leading_ones + bytes.len());
    out.resize(leading_ones, 0u8);
    out.extend(bytes.into_iter().rev());
    Ok(out)
}

fn ripemd160_checksum(data: &[u8], suffix: &[u8]) -> [u8; CHECKSUM_LEN] {
    let mut hasher = Ripemd160::new();
    hasher.update(data);
    if !suffix.is_empty() {
        hasher.update(suffix);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; CHECKSUM_LEN];
    out.copy_from_slice(&digest[..CHECKSUM_LEN]);
    out
}

fn encode_ripemd_b58(prefix: &str, data: &[u8], suffix: &[u8]) -> String {
    let check = ripemd160_checksum(data, suffix);
    let mut raw = Vec::with_capacity(data.len() + CHECKSUM_LEN);
    raw.extend_from_slice(data);
    raw.extend_from_slice(&check);
    format!("{prefix}{}", base58_encode(&raw))
}

fn decode_ripemd_b58<const N: usize>(
    encoded: &str,
    suffix: &[u8],
    bad_checksum_reason: &'static str,
) -> Result<[u8; N], CryptoError> {
    let raw = base58_decode(encoded)?;
    if raw.len() != N + CHECKSUM_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "base58 checksummed key",
            expected: N + CHECKSUM_LEN,
            actual: raw.len(),
        });
    }
    let expected = ripemd160_checksum(&raw[..N], suffix);
    if raw[N..] != expected {
        return Err(CryptoError::InvalidPublicKey {
            reason: bad_checksum_reason,
        });
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&raw[..N]);
    Ok(out)
}

/// Parses a Spring ECDSA public key string (`PUB_K1_...`, `PUB_R1_...`, or legacy `EOS...`)
/// into a [`WirePublicKey`], validating checksum and SEC1 point structure.
pub fn parse_ecdsa_public_key_str(s: &str) -> Result<WirePublicKey, CryptoError> {
    let trimmed = s.trim();
    if let Some(rest) = trimmed.strip_prefix("PUB_K1_") {
        let raw = decode_ripemd_b58::<COMPACT_PUBLIC_KEY_LEN>(
            rest,
            b"K1",
            "PUB_K1_ RIPEMD-160 checksum mismatch",
        )?;
        k256::ecdsa::VerifyingKey::from_sec1_bytes(&raw).map_err(|_| {
            CryptoError::InvalidPublicKey {
                reason: "invalid compressed K1 SEC1 public key",
            }
        })?;
        Ok(WirePublicKey::K1(raw))
    } else if let Some(rest) = trimmed.strip_prefix("PUB_R1_") {
        let raw = decode_ripemd_b58::<COMPACT_PUBLIC_KEY_LEN>(
            rest,
            b"R1",
            "PUB_R1_ RIPEMD-160 checksum mismatch",
        )?;
        p256::ecdsa::VerifyingKey::from_sec1_bytes(&raw).map_err(|_| {
            CryptoError::InvalidPublicKey {
                reason: "invalid compressed R1 SEC1 public key",
            }
        })?;
        Ok(WirePublicKey::R1(raw))
    } else if let Some(rest) = trimmed.strip_prefix("EOS")
        && !trimmed.contains('_')
    {
        let raw = decode_ripemd_b58::<COMPACT_PUBLIC_KEY_LEN>(
            rest,
            b"",
            "legacy EOS public key RIPEMD-160 checksum mismatch",
        )?;
        k256::ecdsa::VerifyingKey::from_sec1_bytes(&raw).map_err(|_| {
            CryptoError::InvalidPublicKey {
                reason: "invalid compressed legacy K1 SEC1 public key",
            }
        })?;
        Ok(WirePublicKey::K1(raw))
    } else {
        Err(CryptoError::InvalidPublicKey {
            reason: "unsupported public key prefix (expected PUB_K1_, PUB_R1_, or EOS)",
        })
    }
}

/// Formats a K1 or R1 [`WirePublicKey`] in canonical Spring `PUB_K1_...` / `PUB_R1_...` notation.
pub fn format_ecdsa_public_key(key: &WirePublicKey) -> Result<String, CryptoError> {
    match key {
        WirePublicKey::K1(raw) => Ok(encode_ripemd_b58("PUB_K1_", raw, b"K1")),
        WirePublicKey::R1(raw) => Ok(encode_ripemd_b58("PUB_R1_", raw, b"R1")),
        _ => Err(CryptoError::InvalidPublicKey {
            reason: "only K1 and R1 block-signing public keys can be formatted as PUB_K1_/PUB_R1_",
        }),
    }
}

/// Parses an Antelope block/account public key string (`PUB_K1_`, `PUB_R1_`, legacy `EOS`,
/// `PUB_MLDSA_`, `PUB_MLDSA65_`, `PUB_FNDSA512_`, `PUB_FNDSA1024_`, or `PUB_LMS_`) into a
/// [`WirePublicKey`].
pub fn parse_public_key_str(s: &str) -> Result<WirePublicKey, CryptoError> {
    let trimmed = s.trim();
    if trimmed.starts_with(MLDSA_PUBLIC_KEY_PREFIX) {
        Ok(mldsa_public_key_from_str(trimmed)?.to_wire())
    } else if trimmed.starts_with(MLDSA65_PUBLIC_KEY_PREFIX) {
        Ok(mldsa65_public_key_from_str(trimmed)?.to_wire())
    } else if trimmed.starts_with(FNDSA512_PUBLIC_KEY_PREFIX) {
        Ok(fndsa512_public_key_from_str(trimmed)?.to_wire())
    } else if trimmed.starts_with(FNDSA1024_PUBLIC_KEY_PREFIX) {
        Ok(fndsa1024_public_key_from_str(trimmed)?.to_wire())
    } else if trimmed.starts_with(LMS_PUBLIC_KEY_PREFIX) {
        Ok(lms_public_key_from_str(trimmed)?.to_wire())
    } else {
        parse_ecdsa_public_key_str(trimmed)
    }
}

/// Formats a [`WirePublicKey`] into canonical `PUB_*_` notation.
pub fn format_public_key(key: &WirePublicKey) -> Result<String, CryptoError> {
    match key {
        WirePublicKey::K1(_) | WirePublicKey::R1(_) => format_ecdsa_public_key(key),
        WirePublicKey::MlDsa(raw) => Ok(mldsa_public_key_to_str(&MlDsaPublicKey::from_boxed(
            raw.clone(),
        ))),
        WirePublicKey::MlDsa65(raw) => Ok(mldsa65_public_key_to_str(
            &MlDsa65PublicKey::from_boxed(raw.clone()),
        )),
        WirePublicKey::FnDsa512(raw) => Ok(fndsa512_public_key_to_str(
            &FnDsa512PublicKey::from_boxed(raw.clone()),
        )),
        WirePublicKey::FnDsa1024(raw) => Ok(fndsa1024_public_key_to_str(
            &FnDsa1024PublicKey::from_boxed(raw.clone()),
        )),
        WirePublicKey::Lms(raw) => Ok(lms_public_key_to_str(&LmsPublicKey::from_bytes(raw)?)),
        _ => Err(CryptoError::InvalidPublicKey {
            reason: "public key type has no canonical PUB_*_ formatting",
        }),
    }
}

/// Parses a Spring WebAuthn public key string (`PUB_WA_...`) into [`WirePublicKey::WebAuthn`].
pub fn parse_webauthn_public_key_str(s: &str) -> Result<WirePublicKey, CryptoError> {
    let trimmed = s.trim();
    let rest = trimmed
        .strip_prefix("PUB_WA_")
        .ok_or(CryptoError::InvalidPublicKey {
            reason: "expected PUB_WA_ prefix",
        })?;
    let raw = base58_decode(rest)?;
    if raw.len() <= CHECKSUM_LEN {
        return Err(CryptoError::InvalidPublicKey {
            reason: "PUB_WA_ payload too short",
        });
    }
    let payload_len = raw.len() - CHECKSUM_LEN;
    let expected = ripemd160_checksum(&raw[..payload_len], b"WA");
    if raw[payload_len..] != expected {
        return Err(CryptoError::InvalidPublicKey {
            reason: "PUB_WA_ RIPEMD-160 checksum mismatch",
        });
    }
    let mut reader = FcReader::new(&raw[..payload_len]);
    let wa = WireWebAuthnPublicKey::fc_decode(&mut reader).map_err(|_| {
        CryptoError::InvalidPublicKey {
            reason: "invalid fc-encoded WebAuthn public key",
        }
    })?;
    if reader.remaining() != 0 {
        return Err(CryptoError::InvalidPublicKey {
            reason: "trailing bytes in PUB_WA_ public key payload",
        });
    }
    if wa.user_verification_type > 2 {
        return Err(CryptoError::InvalidPublicKey {
            reason: "invalid WebAuthn user_verification_type (expected 0..=2)",
        });
    }
    p256::ecdsa::VerifyingKey::from_sec1_bytes(&wa.key_data).map_err(|_| {
        CryptoError::InvalidPublicKey {
            reason: "invalid compressed P-256 key inside PUB_WA_ public key",
        }
    })?;
    Ok(WirePublicKey::WebAuthn(wa))
}

/// Formats a [`WireWebAuthnPublicKey`] into canonical Spring `PUB_WA_...` notation.
pub fn format_webauthn_public_key(wa: &WireWebAuthnPublicKey) -> Result<String, CryptoError> {
    let fc_bytes = wa
        .to_fc_bytes()
        .map_err(|_| CryptoError::InvalidPublicKey {
            reason: "failed fc-encoding WebAuthn public key",
        })?;
    Ok(encode_ripemd_b58("PUB_WA_", &fc_bytes, b"WA"))
}

/// Parses any Antelope account/authority public key string into its canonical [`WirePublicKey`]:
/// `EOS...` (normalized to `WirePublicKey::K1`), `PUB_K1_...`, `PUB_R1_...`, `PUB_WA_...`,
/// `PUB_EM_...`, `PUB_ED_...`, `PUB_TR_...`, and post-quantum `PUB_MLDSA_...`, `PUB_MLDSA65_...`,
/// `PUB_FNDSA512_...`, `PUB_FNDSA1024_...`, `PUB_LMS_...`.
pub fn parse_any_public_key_str(s: &str) -> Result<WirePublicKey, CryptoError> {
    let trimmed = s.trim();
    if trimmed.starts_with("PUB_WA_") {
        parse_webauthn_public_key_str(trimmed)
    } else if let Some(body) = trimmed.strip_prefix("PUB_EM_") {
        let key = crate::alcor_strings::parse_em_public_key_body(body)?;
        Ok(WirePublicKey::Em(key))
    } else if let Some(body) = trimmed.strip_prefix("PUB_TR_") {
        let key = crate::alcor_strings::parse_em_public_key_body(body)?;
        Ok(WirePublicKey::Tr(key))
    } else if let Some(body) = trimmed.strip_prefix("PUB_ED_") {
        let key = crate::alcor_strings::parse_ed_body::<32>(body, "ED public key")?;
        Ok(WirePublicKey::Ed(key))
    } else {
        parse_public_key_str(trimmed)
    }
}

/// Formats any [`WirePublicKey`] variant into canonical `PUB_*_` notation.
pub fn format_any_public_key(key: &WirePublicKey) -> Result<String, CryptoError> {
    match key {
        WirePublicKey::WebAuthn(wa) => format_webauthn_public_key(wa),
        WirePublicKey::Em(bytes) => Ok(format!(
            "PUB_EM_{}",
            crate::alcor_strings::em_public_key_body(bytes)
        )),
        WirePublicKey::Ed(bytes) => Ok(format!("PUB_ED_{}", crate::alcor_strings::ed_body(bytes))),
        WirePublicKey::Tr(bytes) => Ok(format!(
            "PUB_TR_{}",
            crate::alcor_strings::em_public_key_body(bytes)
        )),
        _ => format_public_key(key),
    }
}

/// Validated Antelope block/account signing private key (`K1`, `R1`, `MlDsa`, `MlDsa65`,
/// `FnDsa512`, `FnDsa1024`, or stateful `Lms`).
///
/// Secret key scalars and seeds are zeroized on drop and strictly redacted in `Debug`.
/// Stateful `Lms` keys share a synchronized monotonic leaf counter across clones so
/// calling [`BlockSigner::sign_block_id`] or [`PrivateKey::sign_digest`] through `&self`
/// never reuses a one-time signature leaf.
pub enum PrivateKey {
    /// secp256k1 (`K1`) 32-byte big-endian private scalar.
    K1([u8; SECRET_KEY_LEN]),
    /// NIST P-256 (`R1`) 32-byte big-endian private scalar.
    R1([u8; SECRET_KEY_LEN]),
    /// FIPS 204 `ML-DSA-87` post-quantum signing key (boxed to keep enum size compact).
    MlDsa(Box<MlDsaSecretKey>),
    /// RFC 8554 stateful `LMS` signing key backed by a synchronized monotonic leaf state.
    Lms(Arc<Mutex<LmsSecretState>>),
    /// FIPS 204 `ML-DSA-65` post-quantum signing key.
    MlDsa65(Box<MlDsa65SecretKey>),
    /// Draft FIPS 206 `FN-DSA-512` post-quantum signing key.
    FnDsa512(Box<FnDsa512SecretKey>),
    /// Draft FIPS 206 `FN-DSA-1024` post-quantum signing key.
    FnDsa1024(Box<FnDsa1024SecretKey>),
}

impl Clone for PrivateKey {
    fn clone(&self) -> Self {
        match self {
            Self::K1(s) => Self::K1(*s),
            Self::R1(s) => Self::R1(*s),
            Self::MlDsa(sk) => Self::MlDsa(sk.clone()),
            Self::Lms(state) => Self::Lms(Arc::clone(state)),
            Self::MlDsa65(sk) => Self::MlDsa65(sk.clone()),
            Self::FnDsa512(sk) => Self::FnDsa512(sk.clone()),
            Self::FnDsa1024(sk) => Self::FnDsa1024(sk.clone()),
        }
    }
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        match self {
            Self::K1(s) | Self::R1(s) => s.zeroize(),
            Self::MlDsa(_)
            | Self::Lms(_)
            | Self::MlDsa65(_)
            | Self::FnDsa512(_)
            | Self::FnDsa1024(_) => {
                // All PQ secret key structs implement `ZeroizeOnDrop`.
            }
        }
    }
}

impl ZeroizeOnDrop for PrivateKey {}

impl PartialEq for PrivateKey {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::K1(a), Self::K1(b)) | (Self::R1(a), Self::R1(b)) => {
                let mut diff = 0u8;
                for (&x, &y) in a.iter().zip(b.iter()) {
                    diff |= x ^ y;
                }
                diff == 0
            }
            (Self::MlDsa(a), Self::MlDsa(b)) => a == b,
            (Self::MlDsa65(a), Self::MlDsa65(b)) => a == b,
            (Self::FnDsa512(a), Self::FnDsa512(b)) => a == b,
            (Self::FnDsa1024(a), Self::FnDsa1024(b)) => a == b,
            (Self::Lms(a), Self::Lms(b)) => {
                if Arc::ptr_eq(a, b) {
                    return true;
                }
                // Acquire locks in canonical pointer address order to avoid ABBA deadlock.
                let pa = Arc::as_ptr(a) as usize;
                let pb = Arc::as_ptr(b) as usize;
                if pa < pb {
                    let Ok(ga) = a.lock() else { return false };
                    let Ok(gb) = b.lock() else { return false };
                    *ga == *gb
                } else {
                    let Ok(gb) = b.lock() else { return false };
                    let Ok(ga) = a.lock() else { return false };
                    *ga == *gb
                }
            }
            _ => false,
        }
    }
}

impl Eq for PrivateKey {}

impl core::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::K1(_) => f.write_str("PrivateKey::K1(<redacted>)"),
            Self::R1(_) => f.write_str("PrivateKey::R1(<redacted>)"),
            Self::MlDsa(_) => f.write_str("PrivateKey::MlDsa(<redacted>)"),
            Self::Lms(_) => f.write_str("PrivateKey::Lms(<redacted>)"),
            Self::MlDsa65(_) => f.write_str("PrivateKey::MlDsa65(<redacted>)"),
            Self::FnDsa512(_) => f.write_str("PrivateKey::FnDsa512(<redacted>)"),
            Self::FnDsa1024(_) => f.write_str("PrivateKey::FnDsa1024(<redacted>)"),
        }
    }
}

impl PrivateKey {
    /// Constructs a validated `K1` (secp256k1) private key from a 32-byte big-endian scalar.
    pub fn from_k1_bytes(secret: [u8; SECRET_KEY_LEN]) -> Result<Self, CryptoError> {
        K1SigningKey::from_bytes((&secret).into()).map_err(|_| CryptoError::InvalidPublicKey {
            reason: "invalid K1 secret key scalar",
        })?;
        Ok(Self::K1(secret))
    }

    /// Constructs a validated `R1` (secp256r1) private key from a 32-byte big-endian scalar.
    pub fn from_r1_bytes(secret: [u8; SECRET_KEY_LEN]) -> Result<Self, CryptoError> {
        R1SigningKey::from_bytes((&secret).into()).map_err(|_| CryptoError::InvalidPublicKey {
            reason: "invalid R1 secret key scalar",
        })?;
        Ok(Self::R1(secret))
    }

    /// Wraps a FIPS 204 `ML-DSA-87` [`MlDsaSecretKey`].
    #[must_use]
    pub fn from_mldsa(secret: MlDsaSecretKey) -> Self {
        Self::MlDsa(Box::new(secret))
    }

    /// Wraps a FIPS 204 `ML-DSA-65` [`MlDsa65SecretKey`].
    #[must_use]
    pub fn from_mldsa65(secret: MlDsa65SecretKey) -> Self {
        Self::MlDsa65(Box::new(secret))
    }

    /// Wraps a draft FIPS 206 `FN-DSA-512` [`FnDsa512SecretKey`].
    #[must_use]
    pub fn from_fndsa512(secret: FnDsa512SecretKey) -> Self {
        Self::FnDsa512(Box::new(secret))
    }

    /// Wraps a draft FIPS 206 `FN-DSA-1024` [`FnDsa1024SecretKey`].
    #[must_use]
    pub fn from_fndsa1024(secret: FnDsa1024SecretKey) -> Self {
        Self::FnDsa1024(Box::new(secret))
    }

    /// Wraps a stateful RFC 8554 [`LmsSecretState`].
    #[must_use]
    pub fn from_lms(state: LmsSecretState) -> Self {
        Self::Lms(Arc::new(Mutex::new(state)))
    }

    /// Parses a private key from legacy WIF (`5...`), `PVT_K1_...`, `PVT_R1_...`,
    /// `PVT_MLDSA_...`, `PVT_MLDSA65_...`, `PVT_FNDSA512_...`, `PVT_FNDSA1024_...`,
    /// or `PVT_LMS_...`.
    pub fn parse_str(s: &str) -> Result<Self, CryptoError> {
        let trimmed = s.trim();
        if let Some(rest) = trimmed.strip_prefix("PVT_K1_") {
            let raw = decode_ripemd_b58::<SECRET_KEY_LEN>(
                rest,
                b"K1",
                "PVT_K1_ RIPEMD-160 checksum mismatch",
            )?;
            Self::from_k1_bytes(raw)
        } else if let Some(rest) = trimmed.strip_prefix("PVT_R1_") {
            let raw = decode_ripemd_b58::<SECRET_KEY_LEN>(
                rest,
                b"R1",
                "PVT_R1_ RIPEMD-160 checksum mismatch",
            )?;
            Self::from_r1_bytes(raw)
        } else if trimmed.starts_with(MLDSA_PRIVATE_KEY_PREFIX) {
            Ok(Self::from_mldsa(mldsa_secret_key_from_str(trimmed)?))
        } else if trimmed.starts_with(MLDSA65_PRIVATE_KEY_PREFIX) {
            Ok(Self::from_mldsa65(mldsa65_secret_key_from_str(trimmed)?))
        } else if trimmed.starts_with(FNDSA512_PRIVATE_KEY_PREFIX) {
            Ok(Self::from_fndsa512(fndsa512_secret_key_from_str(trimmed)?))
        } else if trimmed.starts_with(FNDSA1024_PRIVATE_KEY_PREFIX) {
            Ok(Self::from_fndsa1024(fndsa1024_secret_key_from_str(
                trimmed,
            )?))
        } else if trimmed.starts_with(LMS_PRIVATE_KEY_PREFIX) {
            Ok(Self::from_lms(lms_secret_state_from_str(trimmed)?))
        } else if !trimmed.contains('_') && !trimmed.is_empty() {
            // Legacy Bitcoin-WIF K1 key (`0x80 || sk(32) || check(4)`).
            let raw = base58_decode(trimmed)?;
            if raw.len() != 1 + SECRET_KEY_LEN + CHECKSUM_LEN {
                return Err(CryptoError::InvalidLength {
                    kind: "WIF private key",
                    expected: 1 + SECRET_KEY_LEN + CHECKSUM_LEN,
                    actual: raw.len(),
                });
            }
            if raw[0] != WIF_VERSION_MAINNET {
                return Err(CryptoError::InvalidPublicKey {
                    reason: "invalid WIF version byte (expected 0x80)",
                });
            }
            let payload = &raw[..1 + SECRET_KEY_LEN];
            let check1 = sha256(payload);
            let check2 = sha256(check1.as_bytes());
            let checksum = &raw[1 + SECRET_KEY_LEN..];
            if checksum != &check2.as_bytes()[..CHECKSUM_LEN]
                && checksum != &check1.as_bytes()[..CHECKSUM_LEN]
            {
                return Err(CryptoError::InvalidPublicKey {
                    reason: "WIF SHA-256 checksum mismatch",
                });
            }
            let mut secret = [0u8; SECRET_KEY_LEN];
            secret.copy_from_slice(&raw[1..1 + SECRET_KEY_LEN]);
            Self::from_k1_bytes(secret)
        } else {
            Err(CryptoError::InvalidPublicKey {
                reason: "unsupported private key format (expected WIF, PVT_K1_, PVT_R1_, PVT_MLDSA_, PVT_MLDSA65_, PVT_FNDSA512_, PVT_FNDSA1024_, or PVT_LMS_)",
            })
        }
    }

    /// Formats a `K1` key in legacy Bitcoin-MainNet WIF notation (`5...`).
    pub fn to_wif(&self) -> Result<String, CryptoError> {
        let Self::K1(secret) = self else {
            return Err(CryptoError::InvalidPublicKey {
                reason: "WIF encoding is only defined for K1 private keys",
            });
        };
        let mut raw = [0u8; 1 + SECRET_KEY_LEN + CHECKSUM_LEN];
        raw[0] = WIF_VERSION_MAINNET;
        raw[1..1 + SECRET_KEY_LEN].copy_from_slice(secret);
        let check1 = sha256(&raw[..1 + SECRET_KEY_LEN]);
        let check2 = sha256(check1.as_bytes());
        raw[1 + SECRET_KEY_LEN..].copy_from_slice(&check2.as_bytes()[..CHECKSUM_LEN]);
        let encoded = base58_encode(&raw);
        raw.zeroize();
        Ok(encoded)
    }

    /// Formats this private key as canonical `PVT_*_...`.
    #[must_use]
    pub fn to_pvt_string(&self) -> String {
        match self {
            Self::K1(secret) => encode_ripemd_b58("PVT_K1_", secret, b"K1"),
            Self::R1(secret) => encode_ripemd_b58("PVT_R1_", secret, b"R1"),
            Self::MlDsa(sk) => sk.to_pvt_string(),
            Self::MlDsa65(sk) => sk.to_pvt_string(),
            Self::FnDsa512(sk) => sk.to_pvt_string(),
            Self::FnDsa1024(sk) => sk.to_pvt_string(),
            Self::Lms(state) => state
                .lock()
                .expect("LMS secret state mutex poisoned")
                .to_pvt_string(),
        }
    }

    /// Derives the corresponding [`WirePublicKey`].
    #[must_use]
    pub fn public_key(&self) -> WirePublicKey {
        match self {
            Self::K1(secret) => {
                let sk = K1SigningKey::from_bytes(secret.into())
                    .expect("PrivateKey::K1 validated on construction");
                let encoded = sk.verifying_key().to_sec1_point(true);
                let mut out = [0u8; COMPACT_PUBLIC_KEY_LEN];
                out.copy_from_slice(encoded.as_bytes());
                WirePublicKey::K1(out)
            }
            Self::R1(secret) => {
                let sk = R1SigningKey::from_bytes(secret.into())
                    .expect("PrivateKey::R1 validated on construction");
                let encoded = sk.verifying_key().to_sec1_point(true);
                let mut out = [0u8; COMPACT_PUBLIC_KEY_LEN];
                out.copy_from_slice(encoded.as_bytes());
                WirePublicKey::R1(out)
            }
            Self::MlDsa(sk) => sk.public_key().to_wire(),
            Self::MlDsa65(sk) => sk.public_key().to_wire(),
            Self::FnDsa512(sk) => sk.public_key().to_wire(),
            Self::FnDsa1024(sk) => sk.public_key().to_wire(),
            Self::Lms(state) => state
                .lock()
                .expect("LMS secret state mutex poisoned")
                .public_key()
                .to_wire(),
        }
    }

    /// Signs a 32-byte `digest` and returns a canonical Antelope [`WireSignature`].
    ///
    /// For stateful `Lms`, advances the monotonic leaf counter atomically before signing.
    pub fn sign_digest(&self, digest: &Checksum256) -> Result<WireSignature, CryptoError> {
        match self {
            Self::K1(secret) => Ok(WireSignature::K1(sign_k1_compact(secret, digest)?)),
            Self::R1(secret) => Ok(WireSignature::R1(sign_r1_compact(secret, digest)?)),
            Self::MlDsa(sk) => sk.sign_wire(digest.as_bytes()),
            Self::MlDsa65(sk) => sk.sign_wire(digest.as_bytes()),
            Self::FnDsa512(sk) => sk.sign_wire(digest.as_bytes()),
            Self::FnDsa1024(sk) => sk.sign_wire(digest.as_bytes()),
            Self::Lms(state) => {
                let mut guard = state.lock().map_err(|_| CryptoError::InvalidSignature {
                    reason: "LMS secret state mutex poisoned",
                })?;
                guard.sign_next_wire(digest.as_bytes())
            }
        }
    }
}

/// Parsed entry from a Spring-compatible `--signature-provider PUB=KEY:...` spec or key file.
#[derive(Clone, PartialEq, Eq)]
pub enum SignatureProviderEntry {
    /// ECDSA block-signing key (`K1` or `R1`).
    BlockKey {
        /// Verified compressed SEC1 public key matching `private_key`.
        public_key: WirePublicKey,
        /// Private signing key.
        private_key: PrivateKey,
    },
    /// BLS12-381 Savanna finalizer voting key.
    FinalizerBls {
        /// Verified 96-byte uncompressed LE affine G1 public key matching `secret_key`.
        public_key: BlsPublicKey,
        /// 32-byte little-endian BLS12-381 secret scalar.
        secret_key: [u8; SECRET_KEY_LEN],
    },
}

impl core::fmt::Debug for SignatureProviderEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BlockKey { public_key, .. } => f
                .debug_struct("SignatureProviderEntry::BlockKey")
                .field(
                    "public_key",
                    &format_public_key(public_key).unwrap_or_else(|_| "<invalid>".into()),
                )
                .field("private_key", &"<redacted>")
                .finish(),
            Self::FinalizerBls { public_key, .. } => f
                .debug_struct("SignatureProviderEntry::FinalizerBls")
                .field("public_key", &bls_public_key_to_str(public_key))
                .field("secret_key", &"<redacted>")
                .finish(),
        }
    }
}

/// Parses one Spring-compatible `--signature-provider` specification of the form
/// `PUB_K1_...=KEY:5...`, `PUB_K1_...=KEY:PVT_K1_...`, `EOS...=KEY:5...`,
/// `PUB_R1_...=KEY:PVT_R1_...`, `PUB_MLDSA_...=KEY:PVT_MLDSA_...`,
/// `PUB_LMS_...=KEY:PVT_LMS_...`, or `PUB_BLS_...=KEY:PVT_BLS_...`.
///
/// Strictly verifies that the derived public key matches the declared `PUB` prefix.
pub fn parse_signature_provider(spec: &str) -> Result<SignatureProviderEntry, CryptoError> {
    let trimmed = spec.trim();
    let (pub_str, provider_str) = trimmed
        .split_once('=')
        .ok_or(CryptoError::InvalidPublicKey {
            reason: "signature-provider must have form '<PUB>=KEY:<SECRET>'",
        })?;
    let pub_str = pub_str.trim();
    let provider_str = provider_str.trim();
    let secret_str = provider_str
        .strip_prefix("KEY:")
        .ok_or(CryptoError::InvalidPublicKey {
            reason: "unsupported signature-provider scheme (only 'KEY:' is supported)",
        })?
        .trim();

    if pub_str.starts_with(BLS_PUBLIC_KEY_PREFIX) {
        let declared_pk = bls_public_key_from_str(pub_str)?;
        let secret_key = bls_secret_key_from_str(secret_str)?;
        let derived_pk = bls_public_key_from_secret(&secret_key)?;
        if derived_pk != declared_pk {
            return Err(CryptoError::InvalidPublicKey {
                reason: "BLS secret key does not match declared PUB_BLS_ public key",
            });
        }
        Ok(SignatureProviderEntry::FinalizerBls {
            public_key: declared_pk,
            secret_key,
        })
    } else {
        let declared_pk = parse_public_key_str(pub_str)?;
        let private_key = PrivateKey::parse_str(secret_str)?;
        let derived_pk = private_key.public_key();
        if derived_pk != declared_pk {
            return Err(CryptoError::InvalidPublicKey {
                reason: "private key does not match declared public key",
            });
        }
        Ok(SignatureProviderEntry::BlockKey {
            public_key: declared_pk,
            private_key,
        })
    }
}

/// Parses a line-oriented `--signature-provider-file` containing one `PUB=KEY:...` entry per
/// non-empty, non-`#`-comment line.
pub fn parse_signature_provider_lines(
    contents: &str,
) -> Result<Vec<SignatureProviderEntry>, CryptoError> {
    let mut entries = Vec::new();
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        entries.push(parse_signature_provider(line)?);
    }
    Ok(entries)
}

/// Extensible trait for signing Savanna block IDs to satisfy a [`BlockSigningAuthority`].
///
/// Designed so hardware signers, KMS backends, remote `keosd`, or threshold-MPC signers
/// can plug into [`antelope_chain`] without modifying consensus code.
pub trait BlockSigner: Send + Sync {
    /// Returns `true` iff this signer holds enough keys to satisfy `authority`.
    fn can_satisfy(&self, authority: &BlockSigningAuthority) -> bool;

    /// Signs `block_id` with a minimal sufficient subset of keys satisfying `authority`.
    ///
    /// Matches Spring `block_state.cpp:71-82`: returns non-empty signatures whose last element
    /// becomes `SignedBlockHeader.producer_signature` and any preceding elements become
    /// `BlockExtension::AdditionalBlockSignatures`.
    fn sign_block_id(
        &self,
        block_id: &Checksum256,
        authority: &BlockSigningAuthority,
    ) -> Result<Vec<WireSignature>, CryptoError>;
}

/// Pure-Rust in-memory key store implementing [`BlockSigner`] for `K1`/`R1` block signing
/// and storing optional BLS12-381 Savanna finalizer voting keys.
#[derive(Clone, Default)]
pub struct LocalKeyStore {
    block_keys: BTreeMap<WirePublicKey, PrivateKey>,
    finalizer_keys: BTreeMap<BlsPublicKey, [u8; SECRET_KEY_LEN]>,
}

impl core::fmt::Debug for LocalKeyStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let block_pubs: Vec<String> = self
            .block_keys
            .keys()
            .filter_map(|k| format_public_key(k).ok())
            .collect();
        let fin_pubs: Vec<String> = self
            .finalizer_keys
            .keys()
            .map(bls_public_key_to_str)
            .collect();
        f.debug_struct("LocalKeyStore")
            .field("block_keys", &block_pubs)
            .field("finalizer_keys", &fin_pubs)
            .finish()
    }
}

impl LocalKeyStore {
    /// Creates an empty [`LocalKeyStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a validated `K1`/`R1` block-signing [`PrivateKey`], returning its public key.
    pub fn insert_block_key(&mut self, private_key: PrivateKey) -> WirePublicKey {
        let pub_key = private_key.public_key();
        self.block_keys.insert(pub_key.clone(), private_key);
        pub_key
    }

    /// Inserts a validated 32-byte little-endian BLS12-381 finalizer secret scalar.
    pub fn insert_finalizer_bls_key(
        &mut self,
        secret_key: [u8; SECRET_KEY_LEN],
    ) -> Result<BlsPublicKey, CryptoError> {
        let pub_key = bls_public_key_from_secret(&secret_key)?;
        self.finalizer_keys.insert(pub_key, secret_key);
        Ok(pub_key)
    }

    /// Inserts a parsed [`SignatureProviderEntry`].
    pub fn insert_provider_entry(&mut self, entry: SignatureProviderEntry) {
        match entry {
            SignatureProviderEntry::BlockKey {
                public_key,
                private_key,
            } => {
                self.block_keys.insert(public_key, private_key);
            }
            SignatureProviderEntry::FinalizerBls {
                public_key,
                secret_key,
            } => {
                self.finalizer_keys.insert(public_key, secret_key);
            }
        }
    }

    /// Parses and inserts a `PUB=KEY:...` signature-provider specification.
    pub fn add_signature_provider(
        &mut self,
        spec: &str,
    ) -> Result<SignatureProviderEntry, CryptoError> {
        let entry = parse_signature_provider(spec)?;
        self.insert_provider_entry(entry.clone());
        Ok(entry)
    }

    /// Returns the number of configured ECDSA block-signing keys.
    #[must_use]
    pub fn block_key_count(&self) -> usize {
        self.block_keys.len()
    }

    /// Returns the number of configured BLS12-381 finalizer voting keys.
    #[must_use]
    pub fn finalizer_key_count(&self) -> usize {
        self.finalizer_keys.len()
    }

    /// Iterates all configured BLS12-381 finalizer `(public_key, secret_key_le)` pairs.
    pub fn finalizer_bls_keys(
        &self,
    ) -> impl Iterator<Item = (&BlsPublicKey, &[u8; SECRET_KEY_LEN])> {
        self.finalizer_keys.iter()
    }

    /// Looks up a configured ECDSA block-signing key by its [`WirePublicKey`].
    #[must_use]
    pub fn get_block_key(&self, public_key: &WirePublicKey) -> Option<&PrivateKey> {
        self.block_keys.get(public_key)
    }
}

impl BlockSigner for LocalKeyStore {
    fn can_satisfy(&self, authority: &BlockSigningAuthority) -> bool {
        let BlockSigningAuthority::V0(auth) = authority;
        if auth.threshold == 0 {
            return false;
        }
        let mut weight: u32 = 0;
        for kw in &auth.keys {
            if self.block_keys.contains_key(&kw.key) {
                weight = weight.saturating_add(u32::from(kw.weight));
                if weight >= auth.threshold {
                    return true;
                }
            }
        }
        false
    }

    fn sign_block_id(
        &self,
        block_id: &Checksum256,
        authority: &BlockSigningAuthority,
    ) -> Result<Vec<WireSignature>, CryptoError> {
        let BlockSigningAuthority::V0(auth) = authority;
        if auth.threshold == 0 {
            return Err(CryptoError::InvalidSignature {
                reason: "block signing authority threshold cannot be zero",
            });
        }
        let mut sigs = Vec::new();
        let mut weight: u32 = 0;
        for kw in &auth.keys {
            if let Some(sk) = self.block_keys.get(&kw.key) {
                sigs.push(sk.sign_digest(block_id)?);
                weight = weight.saturating_add(u32::from(kw.weight));
                if weight >= auth.threshold {
                    return Ok(sigs);
                }
            }
        }
        Err(CryptoError::InvalidSignature {
            reason: "local key store lacks sufficient keys to satisfy block signing authority",
        })
    }
}

#[cfg(test)]
mod tests {
    use antelope_primitives::{BlockSigningAuthorityV0, KeyWeight};

    use super::*;
    use crate::bls::{bls_secret_key_from_seed, bls_secret_key_to_str};
    use crate::keys::{
        CanonicalCheckMode, CryptoBackend, DefaultCryptoBackend, PublicKey, Signature,
    };

    #[test]
    fn k1_r1_wif_and_pvt_string_round_trip_and_signing() {
        let k1 = PrivateKey::from_k1_bytes([0x11u8; 32]).expect("k1");
        let wif = k1.to_wif().expect("wif");
        assert!(wif.starts_with('5'));
        assert_eq!(PrivateKey::parse_str(&wif).expect("parse wif"), k1);

        let pvt_k1 = k1.to_pvt_string();
        assert!(pvt_k1.starts_with("PVT_K1_"));
        assert_eq!(PrivateKey::parse_str(&pvt_k1).expect("parse pvt_k1"), k1);

        // Corrupt last char -> checksum mismatch.
        let mut bad_wif = wif.clone();
        bad_wif.pop();
        bad_wif.push(if wif.ends_with('1') { '2' } else { '1' });
        assert!(PrivateKey::parse_str(&bad_wif).is_err());

        let r1 = PrivateKey::from_r1_bytes([0x22u8; 32]).expect("r1");
        assert!(r1.to_wif().is_err());
        let pvt_r1 = r1.to_pvt_string();
        assert!(pvt_r1.starts_with("PVT_R1_"));
        assert_eq!(PrivateKey::parse_str(&pvt_r1).expect("parse pvt_r1"), r1);

        // Sign a digest with both K1 and R1 and recover canonical public keys.
        let digest = sha256(b"phase5 block signing test");
        let crypto = DefaultCryptoBackend;
        for sk in [&k1, &r1] {
            let sig = sk.sign_digest(&digest).expect("sign");
            let recovered = crypto
                .recover_key(
                    &digest,
                    &Signature::try_from(&sig).expect("sig"),
                    CanonicalCheckMode::EnforceCanonical,
                )
                .expect("recover");
            assert_eq!(
                recovered,
                PublicKey::try_from(&sk.public_key()).expect("pk")
            );
        }

        // Redacted Debug never prints secret strings.
        assert!(!format!("{k1:?}").contains(&pvt_k1));
        assert!(!format!("{r1:?}").contains(&pvt_r1));
    }

    #[test]
    fn signature_provider_parsing_verifies_pubkey_match_and_wtmsig_authority() {
        let k1 = PrivateKey::from_k1_bytes([0x33u8; 32]).expect("k1");
        let r1 = PrivateKey::from_r1_bytes([0x44u8; 32]).expect("r1");
        let bls_sk = bls_secret_key_from_seed(&[0x55u8; 32]).expect("bls seed");
        let bls_pk = bls_public_key_from_secret(&bls_sk).expect("bls pk");

        let k1_pub_str = format_ecdsa_public_key(&k1.public_key()).expect("k1 pub");
        let r1_pub_str = format_ecdsa_public_key(&r1.public_key()).expect("r1 pub");
        let bls_pub_str = bls_public_key_to_str(&bls_pk);

        // Legacy EOS... prefix works too.
        let WirePublicKey::K1(k1_raw) = k1.public_key() else {
            unreachable!()
        };
        let legacy_eos_pub = encode_ripemd_b58("EOS", &k1_raw, b"");
        assert_eq!(
            parse_ecdsa_public_key_str(&legacy_eos_pub).expect("legacy EOS"),
            k1.public_key()
        );

        let file_text = format!(
            "# comment line\n\n{k1_pub_str}=KEY:{}\n{r1_pub_str}=KEY:{}\n{bls_pub_str}=KEY:{}\n",
            k1.to_wif().unwrap(),
            r1.to_pvt_string(),
            bls_secret_key_to_str(&bls_sk),
        );
        let entries = parse_signature_provider_lines(&file_text).expect("parse provider lines");
        assert_eq!(entries.len(), 3);

        // Mismatched public/private key MUST be rejected!
        let bad_spec = format!("{k1_pub_str}=KEY:{}", r1.to_pvt_string());
        assert!(parse_signature_provider(&bad_spec).is_err());

        let mut store = LocalKeyStore::new();
        for e in entries {
            store.insert_provider_entry(e);
        }
        assert_eq!(store.block_key_count(), 2);
        assert_eq!(store.finalizer_key_count(), 1);

        // WTMsig threshold=2 across K1(1) + R1(1) -> requires both signatures.
        let authority = BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 2,
            keys: vec![
                KeyWeight {
                    key: k1.public_key(),
                    weight: 1,
                },
                KeyWeight {
                    key: r1.public_key(),
                    weight: 1,
                },
            ],
        });
        assert!(store.can_satisfy(&authority));
        let block_id = sha256(b"savanna wtmsig block id");
        let sigs = store
            .sign_block_id(&block_id, &authority)
            .expect("sign wtmsig");
        assert_eq!(sigs.len(), 2);

        // Higher threshold=3 cannot be satisfied -> error.
        let impossible = BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 3,
            keys: vec![KeyWeight {
                key: k1.public_key(),
                weight: 1,
            }],
        });
        assert!(!store.can_satisfy(&impossible));
        assert!(store.sign_block_id(&block_id, &impossible).is_err());
    }
}

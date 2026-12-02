//! Antelope public key, signature, `CryptoBackend` trait, and [`DefaultCryptoBackend`].

use antelope_primitives::{
    Checksum256, CodecError, FcDecode, FcEncode, FcReader, FcWriter, WireBlsPublicKey,
    WireBlsSignature, WirePublicKey, WireSignature,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::bls::{bls_validate_public_key, bls_verify, bls_verify_aggregate};
use crate::ecdsa::{
    recover_k1, recover_r1, recover_webauthn, verify_ed25519, verify_k1, verify_r1, verify_webauthn,
};

/// Uncompressed little-endian non-Montgomery affine G1 byte length in Spring (`bls_public_key.cpp:15-20`).
pub const BLS_PUBLIC_KEY_LEN: usize = 96;

/// Uncompressed little-endian non-Montgomery affine G2 byte length in Spring (`bls_signature.cpp`).
pub const BLS_SIGNATURE_LEN: usize = 192;

/// Error returned by cryptographic validation, key recovery, or BLS operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    /// Fixed-size byte array had an unexpected length.
    #[error("invalid byte length for {kind}: expected {expected}, got {actual}")]
    InvalidLength {
        /// Human-readable key or signature kind.
        kind: &'static str,
        /// Expected exact byte length.
        expected: usize,
        /// Actual byte length provided.
        actual: usize,
    },
    /// Key type is not activated under `protocol_state_object::num_supported_key_types` or `ChainSpec`.
    #[error("key type {0:?} is not supported or activated on this chain")]
    UnsupportedKeyType(KeyType),
    /// Signature failed canonicality or curve/subgroup validation.
    #[error("invalid signature: {reason}")]
    InvalidSignature {
        /// Diagnostic detail.
        reason: &'static str,
    },
    /// Public key point is not on the curve or not in the prime-order subgroup.
    #[error("invalid public key: {reason}")]
    InvalidPublicKey {
        /// Diagnostic detail.
        reason: &'static str,
    },
    /// Backend method is not yet implemented by a stub provider.
    #[error("crypto backend operation '{0}' is not implemented")]
    Unimplemented(&'static str),
}

/// Antelope signature/key algorithm tag.
///
/// Includes core Antelope types (`K1`, `R1`, `WebAuthn`, `Bls`) plus fork-extension
/// variants (`Em`, `Ed`, e.g. Alcor's 5-key-type extensions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum KeyType {
    /// secp256k1 ECDSA (`PUB_K1_` / legacy `EOS`, variant index 0).
    K1,
    /// secp256r1 / P-256 ECDSA (`PUB_R1_`, variant index 1).
    R1,
    /// WebAuthn / FIDO2 P-256 (`PUB_WA_`, variant index 2).
    WebAuthn,
    /// Savanna BLS12-381 G1/G2 (`PUB_BLS_` / `SIG_BLS_`).
    Bls,
    /// Fork extension: Ethereum-compatible secp256k1 key type (`EM`).
    Em,
    /// Fork extension: Ed25519 key type (`ED`).
    Ed,
}

impl KeyType {
    /// Returns `true` for standard upstream Spring key types (`K1`, `R1`, `WebAuthn`, `Bls`).
    #[must_use]
    pub const fn is_core_antelope(self) -> bool {
        matches!(self, Self::K1 | Self::R1 | Self::WebAuthn | Self::Bls)
    }

    /// Returns `true` for fork-only key extensions (`Em`, `Ed`).
    #[must_use]
    pub const fn is_fork_extension(self) -> bool {
        !self.is_core_antelope()
    }
}

/// Controls K1 canonicality enforcement to match Spring's asymmetric rules:
/// - Transaction and block signatures pass `EnforceCanonical` (`check_canonical = true`).
/// - WASM `recover_key`/`assert_recover_key`/`k1_recover` pass `AllowNonCanonicalK1`
///   (`check_canonical = false`), while R1 unconditionally checks low-S and WebAuthn skips it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CanonicalCheckMode {
    /// Enforce Spring's K1 `is_canonical` check (block/tx verification).
    EnforceCanonical,
    /// Allow non-canonical K1 signatures (WASM crypto host intrinsics).
    AllowNonCanonicalK1,
}

/// Uncompressed little-endian non-Montgomery affine BLS12-381 G1 public key (96 bytes).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlsPublicKey(pub [u8; BLS_PUBLIC_KEY_LEN]);

impl BlsPublicKey {
    /// Constructs a [`BlsPublicKey`] from a slice, enforcing exact 96-byte length.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != BLS_PUBLIC_KEY_LEN {
            return Err(CryptoError::InvalidLength {
                kind: "BlsPublicKey",
                expected: BLS_PUBLIC_KEY_LEN,
                actual: bytes.len(),
            });
        }
        let mut out = [0u8; BLS_PUBLIC_KEY_LEN];
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    /// Returns the raw 96-byte uncompressed LE affine G1 encoding.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; BLS_PUBLIC_KEY_LEN] {
        &self.0
    }
}

impl From<WireBlsPublicKey> for BlsPublicKey {
    fn from(wire: WireBlsPublicKey) -> Self {
        Self(wire.0)
    }
}

impl From<BlsPublicKey> for WireBlsPublicKey {
    fn from(key: BlsPublicKey) -> Self {
        Self(key.0)
    }
}

impl FcEncode for BlsPublicKey {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        WireBlsPublicKey(self.0).fc_encode(writer)
    }
}

impl FcDecode for BlsPublicKey {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self(WireBlsPublicKey::fc_decode(reader)?.0))
    }
}

impl core::fmt::Debug for BlsPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "BlsPublicKey([96 bytes; head={:02x?})]", &self.0[..4])
    }
}

impl Serialize for BlsPublicKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for BlsPublicKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        Self::from_slice(&bytes).map_err(de::Error::custom)
    }
}

/// Uncompressed little-endian non-Montgomery affine BLS12-381 G2 signature (192 bytes).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlsSignature(pub [u8; BLS_SIGNATURE_LEN]);

impl BlsSignature {
    /// Constructs a [`BlsSignature`] from a slice, enforcing exact 192-byte length.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != BLS_SIGNATURE_LEN {
            return Err(CryptoError::InvalidLength {
                kind: "BlsSignature",
                expected: BLS_SIGNATURE_LEN,
                actual: bytes.len(),
            });
        }
        let mut out = [0u8; BLS_SIGNATURE_LEN];
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    /// Returns the raw 192-byte uncompressed LE affine G2 encoding.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; BLS_SIGNATURE_LEN] {
        &self.0
    }
}

impl From<WireBlsSignature> for BlsSignature {
    fn from(wire: WireBlsSignature) -> Self {
        Self(wire.0)
    }
}

impl From<BlsSignature> for WireBlsSignature {
    fn from(sig: BlsSignature) -> Self {
        Self(sig.0)
    }
}

impl FcEncode for BlsSignature {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        WireBlsSignature(self.0).fc_encode(writer)
    }
}

impl FcDecode for BlsSignature {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self(WireBlsSignature::fc_decode(reader)?.0))
    }
}

impl core::fmt::Debug for BlsSignature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "BlsSignature([192 bytes; head={:02x?})]", &self.0[..4])
    }
}

impl Serialize for BlsSignature {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for BlsSignature {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        Self::from_slice(&bytes).map_err(de::Error::custom)
    }
}

/// Typed Antelope public key across core and fork-extension algorithms.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PublicKey {
    /// 33-byte compressed secp256k1 public key.
    K1(Vec<u8>),
    /// 33-byte compressed secp256r1 public key.
    R1(Vec<u8>),
    /// WebAuthn public key payload (33-byte P-256 key + user-presence + rpid).
    WebAuthn(Vec<u8>),
    /// 96-byte uncompressed LE affine BLS12-381 G1 key.
    Bls(BlsPublicKey),
    /// Fork-extension Ethereum-style secp256k1 key payload.
    Em(Vec<u8>),
    /// Fork-extension Ed25519 key payload (32 bytes).
    Ed(Vec<u8>),
}

impl PublicKey {
    /// Returns the [`KeyType`] discriminant of this key.
    #[must_use]
    pub const fn key_type(&self) -> KeyType {
        match self {
            Self::K1(_) => KeyType::K1,
            Self::R1(_) => KeyType::R1,
            Self::WebAuthn(_) => KeyType::WebAuthn,
            Self::Bls(_) => KeyType::Bls,
            Self::Em(_) => KeyType::Em,
            Self::Ed(_) => KeyType::Ed,
        }
    }
}

impl TryFrom<&WirePublicKey> for PublicKey {
    type Error = CodecError;

    fn try_from(wire: &WirePublicKey) -> Result<Self, Self::Error> {
        match wire {
            WirePublicKey::K1(bytes) => Ok(Self::K1(bytes.to_vec())),
            WirePublicKey::R1(bytes) => Ok(Self::R1(bytes.to_vec())),
            WirePublicKey::WebAuthn(wa) => Ok(Self::WebAuthn(wa.to_fc_bytes()?)),
        }
    }
}

/// Typed Antelope signature across core and fork-extension algorithms.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Signature {
    /// 65-byte compact recoverable secp256k1 signature.
    K1(Vec<u8>),
    /// 65-byte compact recoverable secp256r1 signature.
    R1(Vec<u8>),
    /// WebAuthn signature payload (65-byte P-256 sig + authenticator_data + client_json).
    WebAuthn(Vec<u8>),
    /// 192-byte uncompressed LE affine BLS12-381 G2 signature.
    Bls(BlsSignature),
    /// Fork-extension Ethereum-style signature payload.
    Em(Vec<u8>),
    /// Fork-extension Ed25519 signature payload (64 bytes).
    Ed(Vec<u8>),
}

impl Signature {
    /// Returns the [`KeyType`] discriminant of this signature.
    #[must_use]
    pub const fn key_type(&self) -> KeyType {
        match self {
            Self::K1(_) => KeyType::K1,
            Self::R1(_) => KeyType::R1,
            Self::WebAuthn(_) => KeyType::WebAuthn,
            Self::Bls(_) => KeyType::Bls,
            Self::Em(_) => KeyType::Em,
            Self::Ed(_) => KeyType::Ed,
        }
    }
}

impl TryFrom<&WireSignature> for Signature {
    type Error = CodecError;

    fn try_from(wire: &WireSignature) -> Result<Self, Self::Error> {
        match wire {
            WireSignature::K1(bytes) => Ok(Self::K1(bytes.to_vec())),
            WireSignature::R1(bytes) => Ok(Self::R1(bytes.to_vec())),
            WireSignature::WebAuthn(wa) => Ok(Self::WebAuthn(wa.to_fc_bytes()?)),
        }
    }
}

/// Computes standard SHA-256 over `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> Checksum256 {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Checksum256(out)
}

/// Computes `SHA-256(left || right)` over two 32-byte digests.
#[must_use]
pub fn sha256_pair(left: &Checksum256, right: &Checksum256) -> Checksum256 {
    let mut hasher = Sha256::new();
    hasher.update(left.as_bytes());
    hasher.update(right.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Checksum256(out)
}

/// Pluggable consensus cryptographic backend.
///
/// Separates trait contracts from concrete curve libraries so implementations can be
/// swapped or benchmarked while matching Spring `libfc` and `AntelopeIO/bls12-381`
/// consensus semantics bit-for-bit.
pub trait CryptoBackend: Send + Sync {
    /// Computes SHA-256 over an arbitrary byte slice.
    fn sha256(&self, data: &[u8]) -> Checksum256 {
        sha256(data)
    }

    /// Recovers the signing [`PublicKey`] from a digest and signature under the
    /// specified [`CanonicalCheckMode`].
    fn recover_key(
        &self,
        digest: &Checksum256,
        signature: &Signature,
        mode: CanonicalCheckMode,
    ) -> Result<PublicKey, CryptoError>;

    /// Non-recoverable signature verification supporting K1, R1, WebAuthn, BLS, and
    /// Ed25519 (which does not support public-key recovery).
    ///
    /// For K1/R1/WebAuthn, `message` must be the 32-byte digest being signed; for Ed25519
    /// and BLS, `message` is the raw message byte slice.
    fn verify_signature(
        &self,
        public_key: &PublicKey,
        message: &[u8],
        signature: &Signature,
    ) -> Result<bool, CryptoError> {
        let _ = (public_key, message, signature);
        Err(CryptoError::Unimplemented("verify_signature"))
    }

    /// Validates that a 96-byte uncompressed LE affine G1 point lies on BLS12-381
    /// and in the prime-order subgroup (rejecting infinity).
    fn validate_bls_public_key(&self, key: &BlsPublicKey) -> Result<(), CryptoError>;

    /// Verifies an aggregated Savanna BLS12-381 quorum-certificate signature over `digest`.
    fn verify_bls_aggregate(
        &self,
        keys: &[BlsPublicKey],
        digest: &Checksum256,
        signature: &BlsSignature,
    ) -> Result<bool, CryptoError>;
}

/// Pure-Rust consensus [`CryptoBackend`] powered by `k256`, `p256`, `ed25519-dalek`,
/// and `bls12_381` matching Spring `libfc` & `AntelopeIO/bls12-381` semantics.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultCryptoBackend;

impl CryptoBackend for DefaultCryptoBackend {
    fn recover_key(
        &self,
        digest: &Checksum256,
        signature: &Signature,
        mode: CanonicalCheckMode,
    ) -> Result<PublicKey, CryptoError> {
        match signature {
            Signature::K1(bytes) => Ok(PublicKey::K1(recover_k1(digest, bytes, mode)?.to_vec())),
            Signature::R1(bytes) => Ok(PublicKey::R1(recover_r1(digest, bytes)?.to_vec())),
            Signature::WebAuthn(bytes) => Ok(PublicKey::WebAuthn(recover_webauthn(digest, bytes)?)),
            Signature::Bls(_) => Err(CryptoError::UnsupportedKeyType(KeyType::Bls)),
            Signature::Ed(_) => Err(CryptoError::UnsupportedKeyType(KeyType::Ed)),
            Signature::Em(_) => Err(CryptoError::UnsupportedKeyType(KeyType::Em)),
        }
    }

    fn verify_signature(
        &self,
        public_key: &PublicKey,
        message: &[u8],
        signature: &Signature,
    ) -> Result<bool, CryptoError> {
        match (public_key, signature) {
            (PublicKey::K1(pk), Signature::K1(sig)) => {
                let digest = digest_from_slice(message)?;
                verify_k1(pk, &digest, sig, CanonicalCheckMode::EnforceCanonical)
            }
            (PublicKey::R1(pk), Signature::R1(sig)) => {
                let digest = digest_from_slice(message)?;
                verify_r1(pk, &digest, sig)
            }
            (PublicKey::WebAuthn(pk), Signature::WebAuthn(sig)) => {
                let digest = digest_from_slice(message)?;
                verify_webauthn(pk, &digest, sig)
            }
            (PublicKey::Ed(pk), Signature::Ed(sig)) => verify_ed25519(pk, message, sig),
            (PublicKey::Bls(pk), Signature::Bls(sig)) => bls_verify(pk, message, sig),
            (PublicKey::Em(_), _) | (_, Signature::Em(_)) => {
                Err(CryptoError::UnsupportedKeyType(KeyType::Em))
            }
            _ => Err(CryptoError::InvalidSignature {
                reason: "public key and signature algorithm mismatch",
            }),
        }
    }

    fn validate_bls_public_key(&self, key: &BlsPublicKey) -> Result<(), CryptoError> {
        bls_validate_public_key(key)
    }

    fn verify_bls_aggregate(
        &self,
        keys: &[BlsPublicKey],
        digest: &Checksum256,
        signature: &BlsSignature,
    ) -> Result<bool, CryptoError> {
        bls_verify_aggregate(keys, digest.as_bytes(), signature)
    }
}

fn digest_from_slice(slice: &[u8]) -> Result<Checksum256, CryptoError> {
    if slice.len() != 32 {
        return Err(CryptoError::InvalidLength {
            kind: "digest",
            expected: 32,
            actual: slice.len(),
        });
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(slice);
    Ok(Checksum256(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bls_fixed_lengths_enforced() {
        let pk = BlsPublicKey::from_slice(&[0x11u8; BLS_PUBLIC_KEY_LEN]).expect("96 bytes");
        assert_eq!(pk.as_bytes().len(), 96);
        assert!(matches!(
            BlsPublicKey::from_slice(&[0u8; 48]),
            Err(CryptoError::InvalidLength {
                expected: 96,
                actual: 48,
                ..
            })
        ));

        let sig = BlsSignature::from_slice(&[0x22u8; BLS_SIGNATURE_LEN]).expect("192 bytes");
        assert_eq!(sig.as_bytes().len(), 192);
        assert!(matches!(
            BlsSignature::from_slice(&[0u8; 96]),
            Err(CryptoError::InvalidLength {
                expected: 192,
                actual: 96,
                ..
            })
        ));
    }

    #[test]
    fn key_type_classification() {
        assert!(KeyType::K1.is_core_antelope());
        assert!(KeyType::Bls.is_core_antelope());
        assert!(KeyType::Em.is_fork_extension());
        assert!(KeyType::Ed.is_fork_extension());
    }
}

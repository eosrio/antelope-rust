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
    ED_WIRE_SIGNATURE_LEN, ED25519_SIGNATURE_LEN, recover_ed, recover_em, recover_k1, recover_r1,
    recover_tr, recover_webauthn, verify_ed25519, verify_em, verify_k1, verify_r1, verify_tr,
    verify_webauthn,
};
use crate::fndsa::{
    FnDsa512PublicKey, FnDsa1024PublicKey, fndsa512_verify_bytes, fndsa1024_verify_bytes,
};
use crate::lms::{LmsPublicKey, lms_verify_bytes};
use crate::mldsa::{MlDsa65PublicKey, MlDsaPublicKey, mldsa_verify_bytes, mldsa65_verify_bytes};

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
    /// Signing operation was intentionally refused by policy or lease enforcement (e.g. expired HA lease).
    #[error("signing refused: {0}")]
    SigningRefused(String),
    /// Stateful LMS / HSS one-time signature tree has no remaining unused leaves.
    #[error("LMS/HSS signature tree exhausted; no remaining leaf indices")]
    LmsExhausted,
    /// Attempted to sign with a previously used or skipped LMS leaf index.
    #[error(
        "refused LMS leaf reuse: requested leaf {requested} < monotonic next_leaf_index {next_leaf_index}"
    )]
    LmsLeafReuse {
        /// Leaf index requested by caller.
        requested: u64,
        /// Current strict monotonic next unused leaf index.
        next_leaf_index: u64,
    },
}

/// Antelope signature/key algorithm tag.
///
/// Includes core Antelope types (`K1`, `R1`, `WebAuthn`, `Bls`), fork-extension
/// variants (`Em`, `Ed`, e.g. Alcor's 5-key-type extensions), and CNSA 2.0
/// post-quantum variants (`MlDsa`, `Lms`).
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
    /// Fork extension: Tron/TronLink secp256k1 key type (`TR`, variant index 10).
    Tr,
    /// CNSA 2.0 post-quantum FIPS 204 `ML-DSA-87` (`PUB_MLDSA_` / `SIG_MLDSA_`, variant index 5).
    MlDsa,
    /// CNSA 2.0 post-quantum RFC 8554 stateful `LMS` / `HSS` (`PUB_LMS_` / `SIG_LMS_`, variant index 6).
    Lms,
    /// Post-quantum FIPS 204 `ML-DSA-65` (`PUB_MLDSA65_` / `SIG_MLDSA65_`, variant index 7).
    MlDsa65,
    /// Experimental draft FIPS 206 `FN-DSA-512` (`PUB_FNDSA512_` / `SIG_FNDSA512_`, variant index 8).
    FnDsa512,
    /// Experimental draft FIPS 206 `FN-DSA-1024` (`PUB_FNDSA1024_` / `SIG_FNDSA1024_`, variant index 9).
    FnDsa1024,
}

impl KeyType {
    /// Returns `true` for standard upstream Spring key types (`K1`, `R1`, `WebAuthn`, `Bls`).
    #[must_use]
    pub const fn is_core_antelope(self) -> bool {
        matches!(self, Self::K1 | Self::R1 | Self::WebAuthn | Self::Bls)
    }

    /// Returns `true` for fork-only or post-quantum key extensions.
    #[must_use]
    pub const fn is_fork_extension(self) -> bool {
        !self.is_core_antelope()
    }

    /// Returns `true` for post-quantum key types (`MlDsa`, `Lms`, `MlDsa65`, `FnDsa512`, `FnDsa1024`).
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        matches!(
            self,
            Self::MlDsa | Self::Lms | Self::MlDsa65 | Self::FnDsa512 | Self::FnDsa1024
        )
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

/// Typed Antelope public key across core, fork-extension, and CNSA 2.0 PQ algorithms.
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
    /// Fork-extension Tron secp256k1 key payload (33 bytes compressed).
    Tr(Vec<u8>),
    /// CNSA 2.0 FIPS 204 `ML-DSA-87` public key (`2,592` bytes).
    MlDsa(MlDsaPublicKey),
    /// CNSA 2.0 RFC 8554 `LMS` public key (`56` bytes).
    Lms(LmsPublicKey),
    /// FIPS 204 `ML-DSA-65` public key (`1,952` bytes).
    MlDsa65(MlDsa65PublicKey),
    /// Draft FIPS 206 `FN-DSA-512` public key (`897` bytes).
    FnDsa512(FnDsa512PublicKey),
    /// Draft FIPS 206 `FN-DSA-1024` public key (`1,793` bytes).
    FnDsa1024(FnDsa1024PublicKey),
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
            Self::Tr(_) => KeyType::Tr,
            Self::MlDsa(_) => KeyType::MlDsa,
            Self::Lms(_) => KeyType::Lms,
            Self::MlDsa65(_) => KeyType::MlDsa65,
            Self::FnDsa512(_) => KeyType::FnDsa512,
            Self::FnDsa1024(_) => KeyType::FnDsa1024,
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
            WirePublicKey::Em(bytes) => Ok(Self::Em(bytes.to_vec())),
            WirePublicKey::Ed(bytes) => Ok(Self::Ed(bytes.to_vec())),
            WirePublicKey::Tr(bytes) => Ok(Self::Tr(bytes.to_vec())),
            WirePublicKey::MlDsa(bytes) => {
                Ok(Self::MlDsa(MlDsaPublicKey::from_boxed(bytes.clone())))
            }
            WirePublicKey::Lms(bytes) => {
                LmsPublicKey::from_bytes(bytes).map(Self::Lms).map_err(|_| {
                    CodecError::InvalidValue {
                        reason: "invalid RFC 8554 LMS wire public key typecode",
                    }
                })
            }
            WirePublicKey::MlDsa65(bytes) => {
                Ok(Self::MlDsa65(MlDsa65PublicKey::from_boxed(bytes.clone())))
            }
            WirePublicKey::FnDsa512(bytes) => FnDsa512PublicKey::from_slice(bytes.as_slice())
                .map(Self::FnDsa512)
                .map_err(|_| CodecError::InvalidValue {
                    reason: "invalid FN-DSA-512 wire public key encoding",
                }),
            WirePublicKey::FnDsa1024(bytes) => FnDsa1024PublicKey::from_slice(bytes.as_slice())
                .map(Self::FnDsa1024)
                .map_err(|_| CodecError::InvalidValue {
                    reason: "invalid FN-DSA-1024 wire public key encoding",
                }),
        }
    }
}

/// Typed Antelope signature across core, fork-extension, and CNSA 2.0 PQ algorithms.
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
    /// Fork-extension Ed25519 signature payload (64 bytes or 96-byte wire `pk || sig`).
    Ed(Vec<u8>),
    /// Fork-extension Tron signature payload (65-byte `r || s || v`).
    Tr(Vec<u8>),
    /// CNSA 2.0 `ML-DSA-87` signature payload (`4,627` B raw or `4,659` B `key_hint || sig`).
    MlDsa(Vec<u8>),
    /// CNSA 2.0 `LMS` / 2-level `HSS` signature payload (raw or `key_hint || sig`).
    Lms(Vec<u8>),
    /// FIPS 204 `ML-DSA-65` signature payload (`3,309` B raw or `3,341` B `key_hint || sig`).
    MlDsa65(Vec<u8>),
    /// Draft FIPS 206 `FN-DSA-512` signature payload (`666` B raw or `698` B `key_hint || sig`).
    FnDsa512(Vec<u8>),
    /// Draft FIPS 206 `FN-DSA-1024` signature payload (`1,280` B raw or `1,312` B `key_hint || sig`).
    FnDsa1024(Vec<u8>),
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
            Self::Tr(_) => KeyType::Tr,
            Self::MlDsa(_) => KeyType::MlDsa,
            Self::Lms(_) => KeyType::Lms,
            Self::MlDsa65(_) => KeyType::MlDsa65,
            Self::FnDsa512(_) => KeyType::FnDsa512,
            Self::FnDsa1024(_) => KeyType::FnDsa1024,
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
            WireSignature::Em(bytes) => Ok(Self::Em(bytes.to_vec())),
            WireSignature::Ed(bytes) => Ok(Self::Ed(bytes.to_vec())),
            WireSignature::Tr(bytes) => Ok(Self::Tr(bytes.to_vec())),
            WireSignature::MlDsa { key_hint, sig } => {
                let mut payload = Vec::with_capacity(key_hint.len() + sig.len());
                payload.extend_from_slice(key_hint);
                payload.extend_from_slice(sig.as_slice());
                Ok(Self::MlDsa(payload))
            }
            WireSignature::Lms { key_hint, sig } => {
                let mut payload = Vec::with_capacity(key_hint.len() + sig.len());
                payload.extend_from_slice(key_hint);
                payload.extend_from_slice(sig);
                Ok(Self::Lms(payload))
            }
            WireSignature::MlDsa65 { key_hint, sig } => {
                let mut payload = Vec::with_capacity(key_hint.len() + sig.len());
                payload.extend_from_slice(key_hint);
                payload.extend_from_slice(sig.as_slice());
                Ok(Self::MlDsa65(payload))
            }
            WireSignature::FnDsa512 { key_hint, sig } => {
                let mut payload = Vec::with_capacity(key_hint.len() + sig.len());
                payload.extend_from_slice(key_hint);
                payload.extend_from_slice(sig.as_slice());
                Ok(Self::FnDsa512(payload))
            }
            WireSignature::FnDsa1024 { key_hint, sig } => {
                let mut payload = Vec::with_capacity(key_hint.len() + sig.len());
                payload.extend_from_slice(key_hint);
                payload.extend_from_slice(sig.as_slice());
                Ok(Self::FnDsa1024(payload))
            }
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
            Signature::Em(bytes) => Ok(PublicKey::Em(recover_em(digest, bytes)?.to_vec())),
            Signature::Tr(bytes) => Ok(PublicKey::Tr(recover_tr(digest, bytes)?.to_vec())),
            Signature::Ed(bytes) => match bytes.len() {
                ED_WIRE_SIGNATURE_LEN => Ok(PublicKey::Ed(recover_ed(digest, bytes)?.to_vec())),
                ED25519_SIGNATURE_LEN => Err(CryptoError::UnsupportedKeyType(KeyType::Ed)),
                actual => Err(CryptoError::InvalidLength {
                    kind: "ED wire signature",
                    expected: ED_WIRE_SIGNATURE_LEN,
                    actual,
                }),
            },
            Signature::Bls(_) => Err(CryptoError::UnsupportedKeyType(KeyType::Bls)),
            Signature::MlDsa(_) => Err(CryptoError::UnsupportedKeyType(KeyType::MlDsa)),
            Signature::Lms(_) => Err(CryptoError::UnsupportedKeyType(KeyType::Lms)),
            Signature::MlDsa65(_) => Err(CryptoError::UnsupportedKeyType(KeyType::MlDsa65)),
            Signature::FnDsa512(_) => Err(CryptoError::UnsupportedKeyType(KeyType::FnDsa512)),
            Signature::FnDsa1024(_) => Err(CryptoError::UnsupportedKeyType(KeyType::FnDsa1024)),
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
            (PublicKey::Em(pk), Signature::Em(sig)) => {
                let digest = digest_from_slice(message)?;
                verify_em(pk, &digest, sig)
            }
            (PublicKey::Tr(pk), Signature::Tr(sig)) => {
                let digest = digest_from_slice(message)?;
                verify_tr(pk, &digest, sig)
            }
            (PublicKey::Ed(pk), Signature::Ed(sig)) => {
                if sig.len() == ED_WIRE_SIGNATURE_LEN && message.len() == 32 {
                    let digest = digest_from_slice(message)?;
                    let recovered = recover_ed(&digest, sig)?;
                    Ok(recovered.as_slice() == pk.as_slice())
                } else {
                    verify_ed25519(pk, message, sig)
                }
            }
            (PublicKey::Bls(pk), Signature::Bls(sig)) => bls_verify(pk, message, sig),
            (PublicKey::MlDsa(pk), Signature::MlDsa(sig)) => {
                mldsa_verify_bytes(pk.as_bytes(), message, sig)
            }
            (PublicKey::Lms(pk), Signature::Lms(sig)) => {
                lms_verify_bytes(&pk.to_bytes(), message, sig)
            }
            (PublicKey::MlDsa65(pk), Signature::MlDsa65(sig)) => {
                mldsa65_verify_bytes(pk.as_bytes(), message, sig)
            }
            (PublicKey::FnDsa512(pk), Signature::FnDsa512(sig)) => {
                fndsa512_verify_bytes(pk.as_bytes(), message, sig)
            }
            (PublicKey::FnDsa1024(pk), Signature::FnDsa1024(sig)) => {
                fndsa1024_verify_bytes(pk.as_bytes(), message, sig)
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

    #[test]
    fn em_and_ed_alcor_sign_recover_and_negative_checks() {
        use crate::ecdsa::{
            alcor_transaction_signing_text, ed25519_public_key_from_seed, em_message_hash,
            keccak256, recover_ed, recover_em, sign_ed_wire, sign_em_compact,
            validate_ed_public_key, validate_em_public_key, verify_em,
        };

        // Known Ethereum Keccak-256 empty string vector: c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470
        assert_eq!(
            keccak256(b"").to_string(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );

        let digest = sha256(b"alcor-stage2-tx-digest");
        let text = alcor_transaction_signing_text(&digest);
        assert!(text.starts_with("Alcor Chain transaction\nSign only in an app you trust\n"));
        assert_eq!(text.len(), 54 + 64);
        assert!(!em_message_hash(&digest).is_zero());

        // EM sign / recover / verify + reject v=0/1 and high-S.
        let mut em_sk = [0u8; 32];
        em_sk[0] = 0x11;
        em_sk[31] = 0x42;
        let em_sig = sign_em_compact(&em_sk, &digest).expect("sign em");
        assert!(em_sig[64] == 27 || em_sig[64] == 28);
        let em_pk = recover_em(&digest, &em_sig).expect("recover em");
        validate_em_public_key(&em_pk).expect("valid em pk");
        assert!(verify_em(&em_pk, &digest, &em_sig).expect("verify em"));

        // DefaultCryptoBackend integration for EM.
        let backend = DefaultCryptoBackend;
        let wire_em_sig = WireSignature::Em(em_sig);
        let crypto_em_sig = Signature::try_from(&wire_em_sig).expect("try_from em sig");
        let rec_em = backend
            .recover_key(
                &digest,
                &crypto_em_sig,
                CanonicalCheckMode::EnforceCanonical,
            )
            .expect("backend recover em");
        assert_eq!(rec_em, PublicKey::Em(em_pk.to_vec()));
        assert!(
            backend
                .verify_signature(&rec_em, digest.as_bytes(), &crypto_em_sig)
                .expect("backend verify em")
        );

        // Reject v = 0 (Ethereum wallet raw recid must be normalized to 27/28).
        let mut bad_v = em_sig;
        bad_v[64] -= 27;
        assert!(recover_em(&digest, &bad_v).is_err());

        // Reject high-S malleated EM signature (`s' = n - s`, `v' = v ^ 1`).
        const SECP256K1_N: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c,
            0xd0, 0x36, 0x41, 0x41,
        ];
        let mut high_s_sig = em_sig;
        let mut borrow = 0u16;
        for i in (0..32).rev() {
            let a = u16::from(SECP256K1_N[i]);
            let b = u16::from(em_sig[32 + i]) + borrow;
            if a < b {
                high_s_sig[32 + i] = (a + 256 - b) as u8;
                borrow = 1;
            } else {
                high_s_sig[32 + i] = (a - b) as u8;
                borrow = 0;
            }
        }
        high_s_sig[64] = if em_sig[64] == 27 { 28 } else { 27 };
        assert!(recover_em(&digest, &high_s_sig).is_err());

        // ED sign / recover / verify + reject tampered sig & small-order identity key.
        let ed_seed = [0x37u8; 32];
        let ed_pk = ed25519_public_key_from_seed(&ed_seed);
        validate_ed_public_key(&ed_pk).expect("valid ed pk");
        let ed_sig = sign_ed_wire(&ed_seed, &digest);
        assert_eq!(&ed_sig[0..32], &ed_pk);
        let rec_ed_pk = recover_ed(&digest, &ed_sig).expect("recover ed");
        assert_eq!(rec_ed_pk, ed_pk);

        let wire_ed_sig = WireSignature::Ed(ed_sig);
        let crypto_ed_sig = Signature::try_from(&wire_ed_sig).expect("try_from ed sig");
        let rec_ed = backend
            .recover_key(
                &digest,
                &crypto_ed_sig,
                CanonicalCheckMode::EnforceCanonical,
            )
            .expect("backend recover ed");
        assert_eq!(rec_ed, PublicKey::Ed(ed_pk.to_vec()));
        assert!(
            backend
                .verify_signature(&rec_ed, digest.as_bytes(), &crypto_ed_sig)
                .expect("backend verify ed wire")
        );

        // Tampered ED signature or wrong digest must fail.
        let mut bad_ed = ed_sig;
        bad_ed[40] ^= 0x01;
        assert!(recover_ed(&digest, &bad_ed).is_err());
        assert!(recover_ed(&sha256(b"other-digest"), &ed_sig).is_err());

        // Small-order Ed25519 identity point (`0x01 || [0; 31]`) must be rejected.
        let mut identity_ed = [0u8; 32];
        identity_ed[0] = 1;
        assert!(validate_ed_public_key(&identity_ed).is_err());
    }

    #[test]
    fn signing_refused_error_formats_and_compares() {
        let err = CryptoError::SigningRefused("HA lease expired".to_owned());
        assert_eq!(err.to_string(), "signing refused: HA lease expired");
        assert_eq!(
            err.clone(),
            CryptoError::SigningRefused("HA lease expired".to_owned())
        );
    }
}

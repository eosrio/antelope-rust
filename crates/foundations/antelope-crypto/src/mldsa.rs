//! FIPS 204 `ML-DSA-87` (CNSA 2.0 Category 5) post-quantum signatures, Proof-of-Possession,
//! and SHA-256-checksummed Antelope string codecs (`PUB_MLDSA_`, `PVT_MLDSA_`, `SIG_MLDSA_`).
//!
//! Security invariants:
//! - Pure Rust (`ml-dsa 0.1.2` by default; optional experimental `fast-ml-dsa 0.1.1` for
//!   verification under `feature = "fast-mldsa"`), zero `unsafe` code in `antelope-crypto`.
//! - Secret keys (`MlDsaSecretKey`) implement `ZeroizeOnDrop` and strictly redact `Debug`.
//! - Non-recoverable wire signatures carry a 32-byte `key_hint = SHA-256(pk_bytes)` alongside
//!   the 4,627-byte FIPS 204 signature (`4,659` B total, saving `2,560` B vs. embedding `pk`).
//! - Proof-of-Possession uses FIPS 204 context domain separation (`ANTELOPE_MLDSA87_POP_V1`)
//!   over the raw 2,592-byte public key so a PoP signature can never be replayed as a normal
//!   transaction, block-header, or Savanna finality signature.

use antelope_primitives::{
    WIRE_MLDSA65_PUBLIC_KEY_LEN, WIRE_MLDSA65_SIGNATURE_LEN, WIRE_MLDSA87_PUBLIC_KEY_LEN,
    WIRE_MLDSA87_SIGNATURE_LEN, WIRE_PQ_KEY_HINT_LEN, WirePublicKey, WireSignature,
};
#[cfg(not(feature = "fast-mldsa"))]
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa44, Signature as RawMlDsaSignature,
    VerifyingKey as RawMlDsaVerifyingKey,
};
use ml_dsa::{Generate, Keypair, MlDsa65, MlDsa87, Seed, SigningKey as RawMlDsaSigningKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::keys::CryptoError;
use crate::signer::{base58_decode, base58_encode};

#[cfg(feature = "native-mldsa")]
mod native_shadow;

/// Captured input sample from a Stage 1 `native-mldsa` shadow disagreement.
///
/// Retained in memory up to a bounded cap (`8` samples, `64 KiB` message prefix per sample)
/// so disagreements can be reproduced offline without unbounded memory growth or raw-byte
/// log leakage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlDsaShadowDisagreementSample {
    /// FIPS 204 ML-DSA security parameter set (`44`, `65`, or `87`).
    pub level: u8,
    /// Raw FIPS 204 public key bytes.
    pub pk: Vec<u8>,
    /// Message bytes (truncated to `65,536` bytes if [`Self::msg_truncated`] is `true`).
    pub msg: Vec<u8>,
    /// `true` when the original message exceeded the `65,536`-byte capture cap.
    pub msg_truncated: bool,
    /// FIPS 204 context bytes (`0..=255`).
    pub ctx: Vec<u8>,
    /// Raw FIPS 204 signature bytes.
    pub sig: Vec<u8>,
    /// Result returned by the deciding pure-Rust verifier (`ml-dsa 0.1.2`).
    pub rust_result: bool,
    /// Result returned by `antelope-mldsa-native`.
    pub native_result: bool,
    /// Lowercase hex `SHA-256(level || pk || msg || ctx || sig)` computed over the full input.
    pub input_sha256: String,
}

/// Name of the active deciding FIPS 204 ML-DSA verifier compiled into this build.
pub(crate) const ACTIVE_MLDSA_DECIDER: &str = {
    #[cfg(feature = "fast-mldsa")]
    {
        "fast-ml-dsa 0.1.1"
    }
    #[cfg(not(feature = "fast-mldsa"))]
    {
        "ml-dsa 0.1.2"
    }
};

/// Runtime status of the ML-DSA verifier configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MlDsaVerifierStatus {
    /// Deciding FIPS 204 verifier (`"fast-ml-dsa 0.1.1"` when `fast-mldsa` is enabled,
    /// otherwise `"ml-dsa 0.1.2"`).
    pub decider: &'static str,
    /// Whether the experimental opt-in `fast-mldsa` Cargo feature was compiled in.
    pub fast_mldsa_compiled: bool,
    /// Whether the optional `native-mldsa` Cargo feature was compiled in.
    pub native_compiled: bool,
    /// Whether off-thread `antelope-mldsa-native` shadow verification is compiled for this target
    /// and its background worker thread has spawned and has not exited or panicked.
    pub native_shadow_active: bool,
    /// Whether `antelope-mldsa-native` detected runtime x86-64 AVX2 + POPCNT support.
    pub native_avx2_available: bool,
}

/// Reports which ML-DSA verifier decides and whether optional verification features are active.
#[must_use]
pub fn mldsa_verifier_status() -> MlDsaVerifierStatus {
    #[cfg(feature = "native-mldsa")]
    {
        MlDsaVerifierStatus {
            decider: ACTIVE_MLDSA_DECIDER,
            fast_mldsa_compiled: cfg!(feature = "fast-mldsa"),
            native_compiled: true,
            native_shadow_active: native_shadow::worker_active(),
            native_avx2_available: antelope_mldsa_native::has_runtime_avx2(),
        }
    }
    #[cfg(not(feature = "native-mldsa"))]
    {
        MlDsaVerifierStatus {
            decider: ACTIVE_MLDSA_DECIDER,
            fast_mldsa_compiled: cfg!(feature = "fast-mldsa"),
            native_compiled: false,
            native_shadow_active: false,
            native_avx2_available: false,
        }
    }
}

/// Cumulative count of Stage 1 `native-mldsa` shadow disagreements observed against `ml-dsa 0.1.2`.
#[must_use]
pub fn mldsa_native_shadow_disagreements() -> u64 {
    #[cfg(feature = "native-mldsa")]
    {
        native_shadow::disagreement_count()
    }
    #[cfg(not(feature = "native-mldsa"))]
    {
        0
    }
}

/// Cumulative count of Stage 1 `native-mldsa` shadow verifications completed off-thread.
#[must_use]
pub fn mldsa_native_shadow_checked() -> u64 {
    #[cfg(feature = "native-mldsa")]
    {
        native_shadow::checked_count()
    }
    #[cfg(not(feature = "native-mldsa"))]
    {
        0
    }
}

/// Cumulative count of Stage 1 `native-mldsa` shadow jobs dropped due to bounded queue backpressure.
#[must_use]
pub fn mldsa_native_shadow_dropped() -> u64 {
    #[cfg(feature = "native-mldsa")]
    {
        native_shadow::dropped_count()
    }
    #[cfg(not(feature = "native-mldsa"))]
    {
        0
    }
}

/// Cumulative count of Stage 1 `native-mldsa` shadow jobs skipped because the worker thread
/// exited or disconnected (distinguished from bounded full-queue drops).
#[must_use]
pub fn mldsa_native_shadow_disconnected() -> u64 {
    #[cfg(feature = "native-mldsa")]
    {
        native_shadow::disconnected_count()
    }
    #[cfg(not(feature = "native-mldsa"))]
    {
        0
    }
}

/// Returns a snapshot of captured Stage 1 `native-mldsa` shadow disagreement inputs (capped at 8).
#[must_use]
pub fn mldsa_shadow_disagreement_samples() -> Vec<MlDsaShadowDisagreementSample> {
    #[cfg(feature = "native-mldsa")]
    {
        native_shadow::disagreement_samples()
    }
    #[cfg(not(feature = "native-mldsa"))]
    {
        Vec::new()
    }
}

/// Configures an optional on-disk JSONL path where up to the first 8 Stage 1 `native-mldsa`
/// shadow disagreements are persisted (bounded hex records; no file is created when zero
/// disagreements occur).
pub fn set_mldsa_shadow_disagreement_file(path: std::path::PathBuf) {
    #[cfg(feature = "native-mldsa")]
    {
        native_shadow::set_disagreement_file(path);
    }
    #[cfg(not(feature = "native-mldsa"))]
    {
        let _ = path;
    }
}

/// Flushes any captured Stage 1 `native-mldsa` shadow disagreements to the configured on-disk
/// JSONL capture file. Does nothing (and creates no file) when zero disagreements occurred.
pub fn flush_mldsa_shadow_disagreements_to_disk() {
    #[cfg(feature = "native-mldsa")]
    {
        native_shadow::flush_disagreements_to_disk();
    }
}

/// Waits until all previously enqueued Stage 1 shadow verification jobs have been processed.
#[cfg(feature = "native-mldsa")]
#[doc(hidden)]
pub fn mldsa_native_shadow_flush() {
    native_shadow::flush();
}

/// Test-only hook: enqueues an ML-DSA-87 shadow job with an explicit expected outcome so
/// integration tests can exercise the production disagreement capture and rate-limiter path.
#[cfg(all(feature = "native-mldsa", any(test, feature = "test-hooks")))]
#[doc(hidden)]
pub fn mldsa_native_shadow_test_enqueue_87(
    pk: &[u8; MLDSA87_PUBLIC_KEY_LEN],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8; MLDSA87_SIGNATURE_LEN],
    expected: bool,
) {
    native_shadow::enqueue_87(pk, msg, ctx, sig, expected);
}

/// Test-only hook: pauses the shadow worker thread until the returned guard is dropped so tests
/// can deterministically fill the 64-slot queue and verify backpressure drops.
#[cfg(all(feature = "native-mldsa", any(test, feature = "test-hooks")))]
#[doc(hidden)]
pub use native_shadow::MlDsaShadowPauseGuard;

/// Test-only hook: acquires a pause guard on the Stage 1 shadow worker thread.
#[cfg(all(feature = "native-mldsa", any(test, feature = "test-hooks")))]
#[doc(hidden)]
#[must_use]
pub fn mldsa_native_shadow_test_pause_worker() -> MlDsaShadowPauseGuard {
    native_shadow::test_pause_worker()
}

/// Test-only hook: clears captured disagreement samples between synthetic disagreement tests.
#[cfg(all(feature = "native-mldsa", any(test, feature = "test-hooks")))]
#[doc(hidden)]
pub fn mldsa_native_shadow_test_clear_samples() {
    native_shadow::test_clear_samples();
}

/// Test-only hook: stops the real global shadow worker thread and waits for it to finish so
/// dedicated isolated tests can exercise `worker_active() == false` and disconnected sends.
#[cfg(all(feature = "native-mldsa", any(test, feature = "test-hooks")))]
#[doc(hidden)]
pub fn stop_mldsa_shadow_worker_for_test() {
    native_shadow::test_stop_worker();
}

/// Raw byte length of a FIPS 204 `ML-DSA-44` public key (`1,312` bytes, FIPS 204 Table 2).
pub const MLDSA44_PUBLIC_KEY_LEN: usize = 1_312;

/// Raw byte length of a FIPS 204 `ML-DSA-44` signature (`2,420` bytes, FIPS 204 Table 2).
pub const MLDSA44_SIGNATURE_LEN: usize = 2_420;

/// Maximum byte length of a FIPS 204 context string `ctx` (`255` bytes, FIPS 204 Algorithm 3).
pub const MLDSA_MAX_CONTEXT_LEN: usize = 255;

/// Raw byte length of a FIPS 204 `ML-DSA-87` public key (`2,592` bytes).
pub const MLDSA87_PUBLIC_KEY_LEN: usize = WIRE_MLDSA87_PUBLIC_KEY_LEN;

/// Raw byte length of a FIPS 204 `ML-DSA-87` signature (`4,627` bytes).
pub const MLDSA87_SIGNATURE_LEN: usize = WIRE_MLDSA87_SIGNATURE_LEN;

/// Byte length of a FIPS 204 `ML-DSA-87` seed `xi` (`32` bytes).
pub const MLDSA87_SEED_LEN: usize = 32;

/// Byte length of a `key_hint = SHA-256(pk_bytes)` (`32` bytes).
pub const MLDSA87_KEY_HINT_LEN: usize = WIRE_PQ_KEY_HINT_LEN;

/// Combined wire payload length (`key_hint(32) || sig(4627) = 4,659` bytes).
pub const MLDSA87_WIRE_SIGNATURE_PAYLOAD_LEN: usize = MLDSA87_KEY_HINT_LEN + MLDSA87_SIGNATURE_LEN;

/// Antelope string prefix for ML-DSA-87 public keys.
pub const MLDSA_PUBLIC_KEY_PREFIX: &str = "PUB_MLDSA_";

/// Antelope string prefix for ML-DSA-87 private keys (32-byte FIPS 204 seed).
pub const MLDSA_PRIVATE_KEY_PREFIX: &str = "PVT_MLDSA_";

/// Antelope string prefix for ML-DSA-87 signatures.
pub const MLDSA_SIGNATURE_PREFIX: &str = "SIG_MLDSA_";

/// Checksum domain tag appended before SHA-256 truncation for `*_MLDSA_*` Base58 strings.
pub const MLDSA_CHECKSUM_DOMAIN: &[u8] = b"MLDSA";

/// FIPS 204 context string isolating ML-DSA-87 Proof-of-Possession from all normal signatures.
pub const ANTELOPE_MLDSA87_POP_CTX: &[u8] = b"ANTELOPE_MLDSA87_POP_V1";

const CHECKSUM_LEN: usize = 4;

fn sha256_domain_checksum(payload: &[u8], domain: &[u8]) -> [u8; CHECKSUM_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(payload);
    hasher.update(domain);
    let digest = hasher.finalize();
    let mut out = [0u8; CHECKSUM_LEN];
    out.copy_from_slice(&digest[..CHECKSUM_LEN]);
    out
}

fn encode_sha256_b58(prefix: &str, payload: &[u8], domain: &[u8]) -> String {
    let check = sha256_domain_checksum(payload, domain);
    let mut raw = Zeroizing::new(Vec::with_capacity(payload.len() + CHECKSUM_LEN));
    raw.extend_from_slice(payload);
    raw.extend_from_slice(&check);
    format!("{prefix}{}", base58_encode(&raw))
}

fn decode_sha256_b58(
    encoded: &str,
    domain: &[u8],
    bad_checksum_reason: &'static str,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let raw = Zeroizing::new(base58_decode(encoded)?);
    if raw.len() < CHECKSUM_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "MLDSA base58 payload",
            expected: CHECKSUM_LEN,
            actual: raw.len(),
        });
    }
    let split = raw.len() - CHECKSUM_LEN;
    let expected = sha256_domain_checksum(&raw[..split], domain);
    if !ct_eq_slice(&raw[split..], &expected) {
        return Err(CryptoError::InvalidPublicKey {
            reason: bad_checksum_reason,
        });
    }
    Ok(Zeroizing::new(raw[..split].to_vec()))
}

fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// FIPS 204 `ML-DSA-87` public key (`2,592` bytes, heap-boxed to keep stack frames compact).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MlDsaPublicKey(Box<[u8; MLDSA87_PUBLIC_KEY_LEN]>);

impl MlDsaPublicKey {
    /// Wraps a raw 2,592-byte FIPS 204 `ML-DSA-87` public key.
    #[must_use]
    pub fn from_bytes(bytes: [u8; MLDSA87_PUBLIC_KEY_LEN]) -> Self {
        Self(Box::new(bytes))
    }

    /// Wraps a boxed 2,592-byte `ML-DSA-87` public key without copying.
    #[must_use]
    pub const fn from_boxed(bytes: Box<[u8; MLDSA87_PUBLIC_KEY_LEN]>) -> Self {
        Self(bytes)
    }

    /// Constructs an [`MlDsaPublicKey`] from a byte slice, enforcing exact 2,592-byte length.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != MLDSA87_PUBLIC_KEY_LEN {
            return Err(CryptoError::InvalidLength {
                kind: "MlDsaPublicKey",
                expected: MLDSA87_PUBLIC_KEY_LEN,
                actual: bytes.len(),
            });
        }
        let mut out = Box::new([0u8; MLDSA87_PUBLIC_KEY_LEN]);
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    /// Returns the raw 2,592-byte FIPS 204 public key encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; MLDSA87_PUBLIC_KEY_LEN] {
        &self.0
    }

    /// Consumes `self` and returns the boxed 2,592-byte array.
    #[must_use]
    pub fn into_boxed(self) -> Box<[u8; MLDSA87_PUBLIC_KEY_LEN]> {
        self.0
    }

    /// Computes the canonical 32-byte key identifier `key_hint = SHA-256(pk_bytes)`.
    #[must_use]
    pub fn key_hint(&self) -> [u8; MLDSA87_KEY_HINT_LEN] {
        mldsa_key_hint(self.as_bytes())
    }

    /// Converts into [`WirePublicKey::MlDsa`].
    #[must_use]
    pub fn to_wire(&self) -> WirePublicKey {
        WirePublicKey::MlDsa(self.0.clone())
    }

    /// Formats as canonical Antelope `PUB_MLDSA_...` (Base58 + 4-byte SHA-256 checksum).
    #[must_use]
    pub fn to_pub_string(&self) -> String {
        mldsa_public_key_to_str(self)
    }

    /// Parses a canonical `PUB_MLDSA_...` string, validating checksum and exact 2,592-byte length.
    pub fn from_pub_str(s: &str) -> Result<Self, CryptoError> {
        mldsa_public_key_from_str(s)
    }

    /// Verifies a FIPS 204 `ML-DSA-87` signature over `msg` (empty context string).
    pub fn verify(&self, msg: &[u8], sig: &MlDsaSignature) -> Result<bool, CryptoError> {
        mldsa_verify(self, msg, sig)
    }

    /// Verifies a FIPS 204 `ML-DSA-87` signature over `msg` with explicit FIPS 204 context `ctx`.
    pub fn verify_with_context(
        &self,
        msg: &[u8],
        ctx: &[u8],
        sig: &MlDsaSignature,
    ) -> Result<bool, CryptoError> {
        mldsa_verify_with_context(self, msg, ctx, sig)
    }

    /// Verifies a domain-separated Proof-of-Possession signature produced by [`MlDsaSecretKey::sign_pop`].
    pub fn verify_pop(&self, pop: &MlDsaSignature) -> Result<bool, CryptoError> {
        mldsa_verify_pop(self, pop)
    }
}

impl core::fmt::Debug for MlDsaPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let hint = self.key_hint();
        write!(
            f,
            "MlDsaPublicKey([2592 bytes; hint={:02x}{:02x}{:02x}{:02x}..])",
            hint[0], hint[1], hint[2], hint[3]
        )
    }
}

impl Serialize for MlDsaPublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.as_bytes())
    }
}

impl<'de> Deserialize<'de> for MlDsaPublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        Self::from_slice(&bytes).map_err(de::Error::custom)
    }
}

/// FIPS 204 `ML-DSA-87` signature (`4,627` bytes, heap-boxed).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MlDsaSignature(Box<[u8; MLDSA87_SIGNATURE_LEN]>);

impl MlDsaSignature {
    /// Wraps a raw 4,627-byte FIPS 204 `ML-DSA-87` signature.
    #[must_use]
    pub fn from_bytes(bytes: [u8; MLDSA87_SIGNATURE_LEN]) -> Self {
        Self(Box::new(bytes))
    }

    /// Wraps a boxed 4,627-byte signature without copying.
    #[must_use]
    pub const fn from_boxed(bytes: Box<[u8; MLDSA87_SIGNATURE_LEN]>) -> Self {
        Self(bytes)
    }

    /// Constructs an [`MlDsaSignature`] from a byte slice, enforcing exact 4,627-byte length.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != MLDSA87_SIGNATURE_LEN {
            return Err(CryptoError::InvalidLength {
                kind: "MlDsaSignature",
                expected: MLDSA87_SIGNATURE_LEN,
                actual: bytes.len(),
            });
        }
        let mut out = Box::new([0u8; MLDSA87_SIGNATURE_LEN]);
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    /// Returns the raw 4,627-byte FIPS 204 signature encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; MLDSA87_SIGNATURE_LEN] {
        &self.0
    }

    /// Consumes `self` and returns the boxed 4,627-byte array.
    #[must_use]
    pub fn into_boxed(self) -> Box<[u8; MLDSA87_SIGNATURE_LEN]> {
        self.0
    }

    /// Wraps this signature with `key_hint` into [`WireSignature::MlDsa`].
    #[must_use]
    pub fn to_wire(&self, key_hint: [u8; MLDSA87_KEY_HINT_LEN]) -> WireSignature {
        WireSignature::MlDsa {
            key_hint,
            sig: self.0.clone(),
        }
    }

    /// Encodes the raw 4,627-byte signature as `SIG_MLDSA_...` (Base58 + SHA-256 checksum).
    #[must_use]
    pub fn to_sig_string(&self) -> String {
        mldsa_signature_to_str(self)
    }

    /// Parses a raw 4,627-byte `SIG_MLDSA_...` signature string.
    pub fn from_sig_str(s: &str) -> Result<Self, CryptoError> {
        mldsa_signature_from_str(s)
    }

    /// Encodes `key_hint(32) || sig(4627)` (`4,659` B) as `SIG_MLDSA_...`.
    #[must_use]
    pub fn to_wire_sig_string(&self, key_hint: &[u8; MLDSA87_KEY_HINT_LEN]) -> String {
        mldsa_wire_signature_to_str(key_hint, self)
    }
}

impl core::fmt::Debug for MlDsaSignature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "MlDsaSignature([4627 bytes; head={:02x?})]",
            &self.0[..4]
        )
    }
}

impl Serialize for MlDsaSignature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.as_bytes())
    }
}

impl<'de> Deserialize<'de> for MlDsaSignature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        Self::from_slice(&bytes).map_err(de::Error::custom)
    }
}

/// FIPS 204 `ML-DSA-87` secret signing key.
///
/// Stores the 32-byte FIPS 204 seed `xi` alongside the pre-expanded `ml_dsa::SigningKey<MlDsa87>`.
/// Both the seed and expanded lattice vectors are automatically zeroized on drop, and `Debug`
/// strictly redacts all secret key material.
#[derive(Clone)]
pub struct MlDsaSecretKey {
    seed: Zeroizing<[u8; MLDSA87_SEED_LEN]>,
    signing_key: RawMlDsaSigningKey<MlDsa87>,
}

impl Drop for MlDsaSecretKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl ZeroizeOnDrop for MlDsaSecretKey {}

impl PartialEq for MlDsaSecretKey {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_slice(self.seed.as_slice(), other.seed.as_slice())
    }
}

impl Eq for MlDsaSecretKey {}

impl core::fmt::Debug for MlDsaSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MlDsaSecretKey(<redacted>)")
    }
}

impl MlDsaSecretKey {
    /// Deterministically derives a FIPS 204 `ML-DSA-87` keypair from a 32-byte seed `xi`
    /// (`ML-DSA.KeyGen_internal(xi)`).
    #[must_use]
    pub fn generate_from_seed(seed: &[u8; MLDSA87_SEED_LEN]) -> Self {
        let mut seed_arr = Seed::from(*seed);
        let signing_key = RawMlDsaSigningKey::<MlDsa87>::from_seed(&seed_arr);
        seed_arr.zeroize();
        Self {
            seed: Zeroizing::new(*seed),
            signing_key,
        }
    }

    /// Generates a fresh random FIPS 204 `ML-DSA-87` keypair using the OS CSPRNG.
    #[must_use]
    pub fn generate_random() -> Self {
        let signing_key = RawMlDsaSigningKey::<MlDsa87>::generate();
        let mut raw_seed = signing_key.to_seed();
        let mut seed = [0u8; MLDSA87_SEED_LEN];
        seed.copy_from_slice(raw_seed.as_slice());
        raw_seed.zeroize();
        Self {
            seed: Zeroizing::new(seed),
            signing_key,
        }
    }

    /// Borrows the 32-byte FIPS 204 seed `xi`. Treat as sensitive key material.
    #[must_use]
    pub fn seed_bytes(&self) -> &[u8; MLDSA87_SEED_LEN] {
        &self.seed
    }

    /// Derives the corresponding 2,592-byte [`MlDsaPublicKey`].
    #[must_use]
    pub fn public_key(&self) -> MlDsaPublicKey {
        let encoded = self.signing_key.verifying_key().encode();
        let mut out = Box::new([0u8; MLDSA87_PUBLIC_KEY_LEN]);
        out.copy_from_slice(encoded.as_slice());
        MlDsaPublicKey::from_boxed(out)
    }

    /// Returns `SHA-256(public_key_bytes)`.
    #[must_use]
    pub fn key_hint(&self) -> [u8; MLDSA87_KEY_HINT_LEN] {
        self.public_key().key_hint()
    }

    /// Produces a deterministic FIPS 204 `ML-DSA-87` signature over `msg` (empty context).
    pub fn sign(&self, msg: &[u8]) -> Result<MlDsaSignature, CryptoError> {
        self.sign_with_context(msg, &[])
    }

    /// Produces a deterministic FIPS 204 `ML-DSA-87` signature over `msg` with context `ctx`
    /// (`ctx.len() <= 255`).
    pub fn sign_with_context(&self, msg: &[u8], ctx: &[u8]) -> Result<MlDsaSignature, CryptoError> {
        if ctx.len() > 255 {
            return Err(CryptoError::InvalidSignature {
                reason: "ML-DSA-87 context exceeds FIPS 204 255-byte limit",
            });
        }
        let sig = self
            .signing_key
            .expanded_key()
            .sign_deterministic(msg, ctx)
            .map_err(|_| CryptoError::InvalidSignature {
                reason: "ML-DSA-87 signing failed",
            })?;
        let encoded = sig.encode();
        let mut out = Box::new([0u8; MLDSA87_SIGNATURE_LEN]);
        out.copy_from_slice(encoded.as_slice());
        Ok(MlDsaSignature::from_boxed(out))
    }

    /// Signs `msg` and packages `(key_hint, sig)` directly into [`WireSignature::MlDsa`].
    pub fn sign_wire(&self, msg: &[u8]) -> Result<WireSignature, CryptoError> {
        let sig = self.sign(msg)?;
        Ok(sig.to_wire(self.key_hint()))
    }

    /// Produces a domain-separated Proof-of-Possession signature over this key's 2,592-byte
    /// public key using FIPS 204 context [`ANTELOPE_MLDSA87_POP_CTX`].
    pub fn sign_pop(&self) -> Result<MlDsaSignature, CryptoError> {
        let pk = self.public_key();
        self.sign_with_context(pk.as_bytes(), ANTELOPE_MLDSA87_POP_CTX)
    }

    /// Formats the 32-byte seed as canonical `PVT_MLDSA_...` (Base58 + 4-byte SHA-256 checksum).
    #[must_use]
    pub fn to_pvt_string(&self) -> String {
        mldsa_secret_key_to_str(self)
    }

    /// Parses a `PVT_MLDSA_...` string, validating checksum and exact 32-byte seed length.
    pub fn from_pvt_str(s: &str) -> Result<Self, CryptoError> {
        mldsa_secret_key_from_str(s)
    }
}

/// Computes `key_hint = SHA-256(pk_bytes)` for a 2,592-byte ML-DSA-87 public key.
#[must_use]
pub fn mldsa_key_hint(pk_bytes: &[u8; MLDSA87_PUBLIC_KEY_LEN]) -> [u8; MLDSA87_KEY_HINT_LEN] {
    let digest = Sha256::digest(pk_bytes);
    let mut out = [0u8; MLDSA87_KEY_HINT_LEN];
    out.copy_from_slice(&digest);
    out
}

/// Signs `msg` using `sk` (FIPS 204 `ML-DSA-87`, empty context).
pub fn mldsa_sign(sk: &MlDsaSecretKey, msg: &[u8]) -> Result<MlDsaSignature, CryptoError> {
    sk.sign(msg)
}

/// Verifies a FIPS 204 `ML-DSA-87` signature over `msg` (empty context).
pub fn mldsa_verify(
    pk: &MlDsaPublicKey,
    msg: &[u8],
    sig: &MlDsaSignature,
) -> Result<bool, CryptoError> {
    mldsa_verify_with_context(pk, msg, &[], sig)
}

fn verify_fips204_44(
    pk_bytes: &[u8; MLDSA44_PUBLIC_KEY_LEN],
    msg: &[u8],
    ctx: &[u8],
    sig_bytes: &[u8; MLDSA44_SIGNATURE_LEN],
) -> bool {
    if ctx.len() > MLDSA_MAX_CONTEXT_LEN {
        return false;
    }
    #[cfg(feature = "fast-mldsa")]
    {
        let Ok(enc_vk) = <&fast_ml_dsa::EncodedVerifyingKey<fast_ml_dsa::MlDsa44>>::try_from(
            pk_bytes.as_slice(),
        ) else {
            return false;
        };
        let Ok(enc_sig) =
            <&fast_ml_dsa::EncodedSignature<fast_ml_dsa::MlDsa44>>::try_from(sig_bytes.as_slice())
        else {
            return false;
        };
        fast_ml_dsa::VerifyingKey::<fast_ml_dsa::MlDsa44>::verify_encoded(enc_vk, msg, ctx, enc_sig)
    }
    #[cfg(not(feature = "fast-mldsa"))]
    {
        let Ok(enc_vk) = <&EncodedVerifyingKey<MlDsa44>>::try_from(pk_bytes.as_slice()) else {
            return false;
        };
        let Ok(enc_sig) = <&EncodedSignature<MlDsa44>>::try_from(sig_bytes.as_slice()) else {
            return false;
        };
        match RawMlDsaSignature::<MlDsa44>::decode(enc_sig) {
            Some(parsed_sig) => {
                let vk = RawMlDsaVerifyingKey::<MlDsa44>::decode(enc_vk);
                vk.verify_with_context(msg, ctx, &parsed_sig)
            }
            None => false,
        }
    }
}

fn verify_fips204_65(
    pk_bytes: &[u8; MLDSA65_PUBLIC_KEY_LEN],
    msg: &[u8],
    ctx: &[u8],
    sig_bytes: &[u8; MLDSA65_SIGNATURE_LEN],
) -> bool {
    if ctx.len() > MLDSA_MAX_CONTEXT_LEN {
        return false;
    }
    #[cfg(feature = "fast-mldsa")]
    {
        let Ok(enc_vk) = <&fast_ml_dsa::EncodedVerifyingKey<fast_ml_dsa::MlDsa65>>::try_from(
            pk_bytes.as_slice(),
        ) else {
            return false;
        };
        let Ok(enc_sig) =
            <&fast_ml_dsa::EncodedSignature<fast_ml_dsa::MlDsa65>>::try_from(sig_bytes.as_slice())
        else {
            return false;
        };
        fast_ml_dsa::VerifyingKey::<fast_ml_dsa::MlDsa65>::verify_encoded(enc_vk, msg, ctx, enc_sig)
    }
    #[cfg(not(feature = "fast-mldsa"))]
    {
        let Ok(enc_vk) = <&EncodedVerifyingKey<MlDsa65>>::try_from(pk_bytes.as_slice()) else {
            return false;
        };
        let Ok(enc_sig) = <&EncodedSignature<MlDsa65>>::try_from(sig_bytes.as_slice()) else {
            return false;
        };
        match RawMlDsaSignature::<MlDsa65>::decode(enc_sig) {
            Some(parsed_sig) => {
                let vk = RawMlDsaVerifyingKey::<MlDsa65>::decode(enc_vk);
                vk.verify_with_context(msg, ctx, &parsed_sig)
            }
            None => false,
        }
    }
}

fn verify_fips204_87(
    pk_bytes: &[u8; MLDSA87_PUBLIC_KEY_LEN],
    msg: &[u8],
    ctx: &[u8],
    sig_bytes: &[u8; MLDSA87_SIGNATURE_LEN],
) -> bool {
    if ctx.len() > MLDSA_MAX_CONTEXT_LEN {
        return false;
    }
    #[cfg(feature = "fast-mldsa")]
    {
        let Ok(enc_vk) = <&fast_ml_dsa::EncodedVerifyingKey<fast_ml_dsa::MlDsa87>>::try_from(
            pk_bytes.as_slice(),
        ) else {
            return false;
        };
        let Ok(enc_sig) =
            <&fast_ml_dsa::EncodedSignature<fast_ml_dsa::MlDsa87>>::try_from(sig_bytes.as_slice())
        else {
            return false;
        };
        fast_ml_dsa::VerifyingKey::<fast_ml_dsa::MlDsa87>::verify_encoded(enc_vk, msg, ctx, enc_sig)
    }
    #[cfg(not(feature = "fast-mldsa"))]
    {
        let Ok(enc_vk) = <&EncodedVerifyingKey<MlDsa87>>::try_from(pk_bytes.as_slice()) else {
            return false;
        };
        let Ok(enc_sig) = <&EncodedSignature<MlDsa87>>::try_from(sig_bytes.as_slice()) else {
            return false;
        };
        match RawMlDsaSignature::<MlDsa87>::decode(enc_sig) {
            Some(parsed_sig) => {
                let vk = RawMlDsaVerifyingKey::<MlDsa87>::decode(enc_vk);
                vk.verify_with_context(msg, ctx, &parsed_sig)
            }
            None => false,
        }
    }
}

/// Verifies a FIPS 204 `ML-DSA-87` signature over `msg` with explicit FIPS 204 context `ctx`.
pub fn mldsa_verify_with_context(
    pk: &MlDsaPublicKey,
    msg: &[u8],
    ctx: &[u8],
    sig: &MlDsaSignature,
) -> Result<bool, CryptoError> {
    if ctx.len() > MLDSA_MAX_CONTEXT_LEN {
        return Ok(false);
    }
    let ok = verify_fips204_87(pk.as_bytes(), msg, ctx, sig.as_bytes());
    #[cfg(feature = "native-mldsa")]
    native_shadow::enqueue_87(pk.as_bytes(), msg, ctx, sig.as_bytes(), ok);
    Ok(ok)
}

/// Verifies raw ML-DSA-87 byte slices, accepting either a raw `4,627`-byte signature OR a
/// `4,659`-byte wire payload (`key_hint(32) || sig(4627)`). When `key_hint` is present,
/// a mismatch against `SHA-256(pk_bytes)` immediately fails closed (`Ok(false)`).
pub fn mldsa_verify_bytes(
    pk_bytes: &[u8],
    msg: &[u8],
    sig_bytes: &[u8],
) -> Result<bool, CryptoError> {
    let pk = MlDsaPublicKey::from_slice(pk_bytes)?;
    match sig_bytes.len() {
        MLDSA87_SIGNATURE_LEN => {
            let sig = MlDsaSignature::from_slice(sig_bytes)?;
            mldsa_verify(&pk, msg, &sig)
        }
        MLDSA87_WIRE_SIGNATURE_PAYLOAD_LEN => {
            let expected_hint = pk.key_hint();
            if !ct_eq_slice(&sig_bytes[..MLDSA87_KEY_HINT_LEN], &expected_hint) {
                return Ok(false);
            }
            let sig = MlDsaSignature::from_slice(&sig_bytes[MLDSA87_KEY_HINT_LEN..])?;
            mldsa_verify(&pk, msg, &sig)
        }
        actual => Err(CryptoError::InvalidLength {
            kind: "ML-DSA-87 signature",
            expected: MLDSA87_SIGNATURE_LEN,
            actual,
        }),
    }
}

/// Produces a domain-separated Proof-of-Possession signature for `sk`.
pub fn mldsa_sign_pop(sk: &MlDsaSecretKey) -> Result<MlDsaSignature, CryptoError> {
    sk.sign_pop()
}

/// Verifies a domain-separated Proof-of-Possession signature against `pk`.
pub fn mldsa_verify_pop(pk: &MlDsaPublicKey, pop: &MlDsaSignature) -> Result<bool, CryptoError> {
    mldsa_verify_with_context(pk, pk.as_bytes(), ANTELOPE_MLDSA87_POP_CTX, pop)
}

/// Encodes an [`MlDsaPublicKey`] as `PUB_MLDSA_...` (Base58 + 4-byte SHA-256 domain checksum).
#[must_use]
pub fn mldsa_public_key_to_str(pk: &MlDsaPublicKey) -> String {
    encode_sha256_b58(
        MLDSA_PUBLIC_KEY_PREFIX,
        pk.as_bytes(),
        MLDSA_CHECKSUM_DOMAIN,
    )
}

/// Decodes a `PUB_MLDSA_...` string into an [`MlDsaPublicKey`].
pub fn mldsa_public_key_from_str(s: &str) -> Result<MlDsaPublicKey, CryptoError> {
    let trimmed = s.trim();
    let rest =
        trimmed
            .strip_prefix(MLDSA_PUBLIC_KEY_PREFIX)
            .ok_or(CryptoError::InvalidPublicKey {
                reason: "ML-DSA-87 public key must start with PUB_MLDSA_",
            })?;
    let payload = decode_sha256_b58(
        rest,
        MLDSA_CHECKSUM_DOMAIN,
        "PUB_MLDSA_ SHA-256 checksum mismatch",
    )?;
    MlDsaPublicKey::from_slice(&payload)
}

/// Encodes an [`MlDsaSecretKey`] (32-byte seed) as `PVT_MLDSA_...`.
#[must_use]
pub fn mldsa_secret_key_to_str(sk: &MlDsaSecretKey) -> String {
    encode_sha256_b58(
        MLDSA_PRIVATE_KEY_PREFIX,
        sk.seed_bytes(),
        MLDSA_CHECKSUM_DOMAIN,
    )
}

/// Decodes a `PVT_MLDSA_...` string into an [`MlDsaSecretKey`].
pub fn mldsa_secret_key_from_str(s: &str) -> Result<MlDsaSecretKey, CryptoError> {
    let trimmed = s.trim();
    let rest =
        trimmed
            .strip_prefix(MLDSA_PRIVATE_KEY_PREFIX)
            .ok_or(CryptoError::InvalidPublicKey {
                reason: "ML-DSA-87 private key must start with PVT_MLDSA_",
            })?;
    let payload = decode_sha256_b58(
        rest,
        MLDSA_CHECKSUM_DOMAIN,
        "PVT_MLDSA_ SHA-256 checksum mismatch",
    )?;
    if payload.len() != MLDSA87_SEED_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "PVT_MLDSA_ seed",
            expected: MLDSA87_SEED_LEN,
            actual: payload.len(),
        });
    }
    let mut seed = Zeroizing::new([0u8; MLDSA87_SEED_LEN]);
    seed.copy_from_slice(&payload);
    Ok(MlDsaSecretKey::generate_from_seed(&seed))
}

/// Encodes a raw 4,627-byte [`MlDsaSignature`] as `SIG_MLDSA_...`.
#[must_use]
pub fn mldsa_signature_to_str(sig: &MlDsaSignature) -> String {
    encode_sha256_b58(
        MLDSA_SIGNATURE_PREFIX,
        sig.as_bytes(),
        MLDSA_CHECKSUM_DOMAIN,
    )
}

/// Decodes a raw 4,627-byte `SIG_MLDSA_...` string into an [`MlDsaSignature`].
pub fn mldsa_signature_from_str(s: &str) -> Result<MlDsaSignature, CryptoError> {
    let trimmed = s.trim();
    let rest =
        trimmed
            .strip_prefix(MLDSA_SIGNATURE_PREFIX)
            .ok_or(CryptoError::InvalidSignature {
                reason: "ML-DSA-87 signature must start with SIG_MLDSA_",
            })?;
    let payload = decode_sha256_b58(
        rest,
        MLDSA_CHECKSUM_DOMAIN,
        "SIG_MLDSA_ SHA-256 checksum mismatch",
    )?;
    MlDsaSignature::from_slice(&payload)
}

/// Encodes a wire ML-DSA-87 signature (`key_hint(32) || sig(4627) = 4,659` B) as `SIG_MLDSA_...`.
#[must_use]
pub fn mldsa_wire_signature_to_str(
    key_hint: &[u8; MLDSA87_KEY_HINT_LEN],
    sig: &MlDsaSignature,
) -> String {
    let mut payload = Vec::with_capacity(MLDSA87_WIRE_SIGNATURE_PAYLOAD_LEN);
    payload.extend_from_slice(key_hint);
    payload.extend_from_slice(sig.as_bytes());
    encode_sha256_b58(MLDSA_SIGNATURE_PREFIX, &payload, MLDSA_CHECKSUM_DOMAIN)
}

/// Decodes a `4,659`-byte wire `SIG_MLDSA_...` string into `(key_hint, MlDsaSignature)`.
pub fn mldsa_wire_signature_from_str(
    s: &str,
) -> Result<([u8; MLDSA87_KEY_HINT_LEN], MlDsaSignature), CryptoError> {
    let trimmed = s.trim();
    let rest =
        trimmed
            .strip_prefix(MLDSA_SIGNATURE_PREFIX)
            .ok_or(CryptoError::InvalidSignature {
                reason: "ML-DSA-87 wire signature must start with SIG_MLDSA_",
            })?;
    let payload = decode_sha256_b58(
        rest,
        MLDSA_CHECKSUM_DOMAIN,
        "SIG_MLDSA_ SHA-256 checksum mismatch",
    )?;
    if payload.len() != MLDSA87_WIRE_SIGNATURE_PAYLOAD_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "SIG_MLDSA_ wire payload",
            expected: MLDSA87_WIRE_SIGNATURE_PAYLOAD_LEN,
            actual: payload.len(),
        });
    }
    let mut hint = [0u8; MLDSA87_KEY_HINT_LEN];
    hint.copy_from_slice(&payload[..MLDSA87_KEY_HINT_LEN]);
    let sig = MlDsaSignature::from_slice(&payload[MLDSA87_KEY_HINT_LEN..])?;
    Ok((hint, sig))
}

// =============================================================================
// FIPS 204 ML-DSA-65 (NIST Level 3: 1,952 B pk, 3,309 B sig, 32 B seed)
// =============================================================================

/// Raw byte length of a FIPS 204 `ML-DSA-65` public key (`1,952` bytes).
pub const MLDSA65_PUBLIC_KEY_LEN: usize = WIRE_MLDSA65_PUBLIC_KEY_LEN;

/// Raw byte length of a FIPS 204 `ML-DSA-65` signature (`3,309` bytes).
pub const MLDSA65_SIGNATURE_LEN: usize = WIRE_MLDSA65_SIGNATURE_LEN;

/// Byte length of a FIPS 204 `ML-DSA-65` seed `xi` (`32` bytes).
pub const MLDSA65_SEED_LEN: usize = 32;

/// Combined wire payload length for `ML-DSA-65` (`key_hint(32) || sig(3309) = 3,341` bytes).
pub const MLDSA65_WIRE_SIGNATURE_PAYLOAD_LEN: usize = WIRE_PQ_KEY_HINT_LEN + MLDSA65_SIGNATURE_LEN;

/// Antelope string prefix for `ML-DSA-65` public keys.
pub const MLDSA65_PUBLIC_KEY_PREFIX: &str = "PUB_MLDSA65_";

/// Antelope string prefix for `ML-DSA-65` private keys (32-byte FIPS 204 seed).
pub const MLDSA65_PRIVATE_KEY_PREFIX: &str = "PVT_MLDSA65_";

/// Antelope string prefix for `ML-DSA-65` signatures.
pub const MLDSA65_SIGNATURE_PREFIX: &str = "SIG_MLDSA65_";

/// Checksum domain tag appended before SHA-256 truncation for `*_MLDSA65_*` Base58 strings.
pub const MLDSA65_CHECKSUM_DOMAIN: &[u8] = b"MLDSA65";

/// FIPS 204 context string isolating `ML-DSA-65` Proof-of-Possession signatures.
pub const ANTELOPE_MLDSA65_POP_CTX: &[u8] = b"ANTELOPE_MLDSA65_POP_V1";

/// FIPS 204 `ML-DSA-65` public key (`1,952` bytes, heap-boxed).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MlDsa65PublicKey(Box<[u8; MLDSA65_PUBLIC_KEY_LEN]>);

impl MlDsa65PublicKey {
    /// Wraps a raw 1,952-byte FIPS 204 `ML-DSA-65` public key.
    #[must_use]
    pub fn from_bytes(bytes: [u8; MLDSA65_PUBLIC_KEY_LEN]) -> Self {
        Self(Box::new(bytes))
    }

    /// Wraps a boxed 1,952-byte `ML-DSA-65` public key without copying.
    #[must_use]
    pub const fn from_boxed(bytes: Box<[u8; MLDSA65_PUBLIC_KEY_LEN]>) -> Self {
        Self(bytes)
    }

    /// Constructs an [`MlDsa65PublicKey`] from a byte slice, enforcing exact 1,952-byte length.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != MLDSA65_PUBLIC_KEY_LEN {
            return Err(CryptoError::InvalidLength {
                kind: "MlDsa65PublicKey",
                expected: MLDSA65_PUBLIC_KEY_LEN,
                actual: bytes.len(),
            });
        }
        let mut out = Box::new([0u8; MLDSA65_PUBLIC_KEY_LEN]);
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    /// Returns the raw 1,952-byte FIPS 204 public key encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; MLDSA65_PUBLIC_KEY_LEN] {
        &self.0
    }

    /// Consumes `self` and returns the boxed 1,952-byte array.
    #[must_use]
    pub fn into_boxed(self) -> Box<[u8; MLDSA65_PUBLIC_KEY_LEN]> {
        self.0
    }

    /// Computes `key_hint = SHA-256(pk_bytes)` (`32` bytes).
    #[must_use]
    pub fn key_hint(&self) -> [u8; WIRE_PQ_KEY_HINT_LEN] {
        mldsa65_key_hint(self.as_bytes())
    }

    /// Converts into [`WirePublicKey::MlDsa65`].
    #[must_use]
    pub fn to_wire(&self) -> WirePublicKey {
        WirePublicKey::MlDsa65(self.0.clone())
    }

    /// Formats as canonical `PUB_MLDSA65_...`.
    #[must_use]
    pub fn to_pub_string(&self) -> String {
        mldsa65_public_key_to_str(self)
    }

    /// Parses a canonical `PUB_MLDSA65_...` string.
    pub fn from_pub_str(s: &str) -> Result<Self, CryptoError> {
        mldsa65_public_key_from_str(s)
    }

    /// Verifies a FIPS 204 `ML-DSA-65` signature over `msg` (empty context).
    pub fn verify(&self, msg: &[u8], sig: &MlDsa65Signature) -> Result<bool, CryptoError> {
        mldsa65_verify(self, msg, sig)
    }

    /// Verifies a FIPS 204 `ML-DSA-65` signature over `msg` with context `ctx`.
    pub fn verify_with_context(
        &self,
        msg: &[u8],
        ctx: &[u8],
        sig: &MlDsa65Signature,
    ) -> Result<bool, CryptoError> {
        mldsa65_verify_with_context(self, msg, ctx, sig)
    }

    /// Verifies a domain-separated Proof-of-Possession signature.
    pub fn verify_pop(&self, pop: &MlDsa65Signature) -> Result<bool, CryptoError> {
        mldsa65_verify_pop(self, pop)
    }
}

impl core::fmt::Debug for MlDsa65PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let hint = self.key_hint();
        write!(
            f,
            "MlDsa65PublicKey([1952 bytes; hint={:02x}{:02x}{:02x}{:02x}..])",
            hint[0], hint[1], hint[2], hint[3]
        )
    }
}

impl Serialize for MlDsa65PublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.as_bytes())
    }
}

impl<'de> Deserialize<'de> for MlDsa65PublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        Self::from_slice(&bytes).map_err(de::Error::custom)
    }
}

/// FIPS 204 `ML-DSA-65` signature (`3,309` bytes, heap-boxed).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MlDsa65Signature(Box<[u8; MLDSA65_SIGNATURE_LEN]>);

impl MlDsa65Signature {
    /// Wraps a raw 3,309-byte FIPS 204 `ML-DSA-65` signature.
    #[must_use]
    pub fn from_bytes(bytes: [u8; MLDSA65_SIGNATURE_LEN]) -> Self {
        Self(Box::new(bytes))
    }

    /// Wraps a boxed 3,309-byte signature.
    #[must_use]
    pub const fn from_boxed(bytes: Box<[u8; MLDSA65_SIGNATURE_LEN]>) -> Self {
        Self(bytes)
    }

    /// Constructs from a byte slice, enforcing exact 3,309-byte length.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != MLDSA65_SIGNATURE_LEN {
            return Err(CryptoError::InvalidLength {
                kind: "MlDsa65Signature",
                expected: MLDSA65_SIGNATURE_LEN,
                actual: bytes.len(),
            });
        }
        let mut out = Box::new([0u8; MLDSA65_SIGNATURE_LEN]);
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    /// Returns the raw 3,309-byte FIPS 204 signature encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; MLDSA65_SIGNATURE_LEN] {
        &self.0
    }

    /// Consumes `self` and returns the boxed 3,309-byte array.
    #[must_use]
    pub fn into_boxed(self) -> Box<[u8; MLDSA65_SIGNATURE_LEN]> {
        self.0
    }

    /// Wraps into [`WireSignature::MlDsa65`].
    #[must_use]
    pub fn to_wire(&self, key_hint: [u8; WIRE_PQ_KEY_HINT_LEN]) -> WireSignature {
        WireSignature::MlDsa65 {
            key_hint,
            sig: self.0.clone(),
        }
    }

    /// Encodes the raw 3,309-byte signature as `SIG_MLDSA65_...`.
    #[must_use]
    pub fn to_sig_string(&self) -> String {
        mldsa65_signature_to_str(self)
    }

    /// Parses a raw 3,309-byte `SIG_MLDSA65_...` string.
    pub fn from_sig_str(s: &str) -> Result<Self, CryptoError> {
        mldsa65_signature_from_str(s)
    }

    /// Encodes `key_hint(32) || sig(3309)` (`3,341` B) as `SIG_MLDSA65_...`.
    #[must_use]
    pub fn to_wire_sig_string(&self, key_hint: &[u8; WIRE_PQ_KEY_HINT_LEN]) -> String {
        mldsa65_wire_signature_to_str(key_hint, self)
    }
}

impl core::fmt::Debug for MlDsa65Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "MlDsa65Signature([3309 bytes; head={:02x?})]",
            &self.0[..4]
        )
    }
}

impl Serialize for MlDsa65Signature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.as_bytes())
    }
}

impl<'de> Deserialize<'de> for MlDsa65Signature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        Self::from_slice(&bytes).map_err(de::Error::custom)
    }
}

/// FIPS 204 `ML-DSA-65` secret signing key (32-byte seed `xi` + expanded signing key).
#[derive(Clone)]
pub struct MlDsa65SecretKey {
    seed: Zeroizing<[u8; MLDSA65_SEED_LEN]>,
    signing_key: RawMlDsaSigningKey<MlDsa65>,
}

impl Drop for MlDsa65SecretKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl ZeroizeOnDrop for MlDsa65SecretKey {}

impl PartialEq for MlDsa65SecretKey {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_slice(self.seed.as_slice(), other.seed.as_slice())
    }
}

impl Eq for MlDsa65SecretKey {}

impl core::fmt::Debug for MlDsa65SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MlDsa65SecretKey(<redacted>)")
    }
}

impl MlDsa65SecretKey {
    /// Deterministically derives a FIPS 204 `ML-DSA-65` keypair from a 32-byte seed `xi`.
    #[must_use]
    pub fn generate_from_seed(seed: &[u8; MLDSA65_SEED_LEN]) -> Self {
        let mut seed_arr = Seed::from(*seed);
        let signing_key = RawMlDsaSigningKey::<MlDsa65>::from_seed(&seed_arr);
        seed_arr.zeroize();
        Self {
            seed: Zeroizing::new(*seed),
            signing_key,
        }
    }

    /// Generates a fresh random FIPS 204 `ML-DSA-65` keypair using the OS CSPRNG.
    #[must_use]
    pub fn generate_random() -> Self {
        let signing_key = RawMlDsaSigningKey::<MlDsa65>::generate();
        let mut raw_seed = signing_key.to_seed();
        let mut seed = [0u8; MLDSA65_SEED_LEN];
        seed.copy_from_slice(raw_seed.as_slice());
        raw_seed.zeroize();
        Self {
            seed: Zeroizing::new(seed),
            signing_key,
        }
    }

    /// Borrows the 32-byte FIPS 204 seed `xi`. Treat as sensitive key material.
    #[must_use]
    pub fn seed_bytes(&self) -> &[u8; MLDSA65_SEED_LEN] {
        &self.seed
    }

    /// Derives the corresponding 1,952-byte [`MlDsa65PublicKey`].
    #[must_use]
    pub fn public_key(&self) -> MlDsa65PublicKey {
        let encoded = self.signing_key.verifying_key().encode();
        let mut out = Box::new([0u8; MLDSA65_PUBLIC_KEY_LEN]);
        out.copy_from_slice(encoded.as_slice());
        MlDsa65PublicKey::from_boxed(out)
    }

    /// Returns `SHA-256(public_key_bytes)`.
    #[must_use]
    pub fn key_hint(&self) -> [u8; WIRE_PQ_KEY_HINT_LEN] {
        self.public_key().key_hint()
    }

    /// Produces a deterministic FIPS 204 `ML-DSA-65` signature over `msg` (empty context).
    pub fn sign(&self, msg: &[u8]) -> Result<MlDsa65Signature, CryptoError> {
        self.sign_with_context(msg, &[])
    }

    /// Produces a deterministic FIPS 204 `ML-DSA-65` signature over `msg` with context `ctx`.
    pub fn sign_with_context(
        &self,
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<MlDsa65Signature, CryptoError> {
        if ctx.len() > 255 {
            return Err(CryptoError::InvalidSignature {
                reason: "ML-DSA-65 context exceeds FIPS 204 255-byte limit",
            });
        }
        let sig = self
            .signing_key
            .expanded_key()
            .sign_deterministic(msg, ctx)
            .map_err(|_| CryptoError::InvalidSignature {
                reason: "ML-DSA-65 signing failed",
            })?;
        let encoded = sig.encode();
        let mut out = Box::new([0u8; MLDSA65_SIGNATURE_LEN]);
        out.copy_from_slice(encoded.as_slice());
        Ok(MlDsa65Signature::from_boxed(out))
    }

    /// Signs `msg` and packages `(key_hint, sig)` into [`WireSignature::MlDsa65`].
    pub fn sign_wire(&self, msg: &[u8]) -> Result<WireSignature, CryptoError> {
        let sig = self.sign(msg)?;
        Ok(sig.to_wire(self.key_hint()))
    }

    /// Produces a domain-separated Proof-of-Possession signature over `public_key` bytes.
    pub fn sign_pop(&self) -> Result<MlDsa65Signature, CryptoError> {
        let pk = self.public_key();
        self.sign_with_context(pk.as_bytes(), ANTELOPE_MLDSA65_POP_CTX)
    }

    /// Formats the 32-byte seed as canonical `PVT_MLDSA65_...`.
    #[must_use]
    pub fn to_pvt_string(&self) -> String {
        mldsa65_secret_key_to_str(self)
    }

    /// Parses a `PVT_MLDSA65_...` string.
    pub fn from_pvt_str(s: &str) -> Result<Self, CryptoError> {
        mldsa65_secret_key_from_str(s)
    }
}

/// Computes `key_hint = SHA-256(pk_bytes)` for a 1,952-byte `ML-DSA-65` public key.
#[must_use]
pub fn mldsa65_key_hint(pk_bytes: &[u8; MLDSA65_PUBLIC_KEY_LEN]) -> [u8; WIRE_PQ_KEY_HINT_LEN] {
    let digest = Sha256::digest(pk_bytes);
    let mut out = [0u8; WIRE_PQ_KEY_HINT_LEN];
    out.copy_from_slice(&digest);
    out
}

/// Signs `msg` using `sk` (FIPS 204 `ML-DSA-65`, empty context).
pub fn mldsa65_sign(sk: &MlDsa65SecretKey, msg: &[u8]) -> Result<MlDsa65Signature, CryptoError> {
    sk.sign(msg)
}

/// Verifies a FIPS 204 `ML-DSA-65` signature over `msg` (empty context).
pub fn mldsa65_verify(
    pk: &MlDsa65PublicKey,
    msg: &[u8],
    sig: &MlDsa65Signature,
) -> Result<bool, CryptoError> {
    mldsa65_verify_with_context(pk, msg, &[], sig)
}

/// Verifies a FIPS 204 `ML-DSA-65` signature over `msg` with context `ctx`.
pub fn mldsa65_verify_with_context(
    pk: &MlDsa65PublicKey,
    msg: &[u8],
    ctx: &[u8],
    sig: &MlDsa65Signature,
) -> Result<bool, CryptoError> {
    if ctx.len() > MLDSA_MAX_CONTEXT_LEN {
        return Ok(false);
    }
    let ok = verify_fips204_65(pk.as_bytes(), msg, ctx, sig.as_bytes());
    #[cfg(feature = "native-mldsa")]
    native_shadow::enqueue_65(pk.as_bytes(), msg, ctx, sig.as_bytes(), ok);
    Ok(ok)
}

/// Verifies raw `ML-DSA-65` byte slices, accepting either a raw `3,309`-byte signature OR a
/// `3,341`-byte wire payload (`key_hint(32) || sig(3309)`).
pub fn mldsa65_verify_bytes(
    pk_bytes: &[u8],
    msg: &[u8],
    sig_bytes: &[u8],
) -> Result<bool, CryptoError> {
    let pk = MlDsa65PublicKey::from_slice(pk_bytes)?;
    match sig_bytes.len() {
        MLDSA65_SIGNATURE_LEN => {
            let sig = MlDsa65Signature::from_slice(sig_bytes)?;
            mldsa65_verify(&pk, msg, &sig)
        }
        MLDSA65_WIRE_SIGNATURE_PAYLOAD_LEN => {
            let expected_hint = pk.key_hint();
            if !ct_eq_slice(&sig_bytes[..WIRE_PQ_KEY_HINT_LEN], &expected_hint) {
                return Ok(false);
            }
            let sig = MlDsa65Signature::from_slice(&sig_bytes[WIRE_PQ_KEY_HINT_LEN..])?;
            mldsa65_verify(&pk, msg, &sig)
        }
        actual => Err(CryptoError::InvalidLength {
            kind: "ML-DSA-65 signature",
            expected: MLDSA65_SIGNATURE_LEN,
            actual,
        }),
    }
}

/// Unified FIPS 204 pure ML-DSA verifier (`Algorithm 3: ML-DSA.Verify`) with explicit context
/// string `ctx` (`0..=255` bytes), dispatching strictly on raw FIPS 204 Table 2 byte lengths:
/// - `ML-DSA-44`: `1,312`-byte public key, `2,420`-byte signature
/// - `ML-DSA-65`: `1,952`-byte public key, `3,309`-byte signature
/// - `ML-DSA-87`: `2,592`-byte public key, `4,627`-byte signature
///
/// Rejects (`Ok(false)`) any `key_hint`-prefixed wire payload, mismatched or unknown sizes,
/// `ctx.len() > 255`, malformed encodings, norm-bound failures, or invalid signatures.
/// Used by the cross-client `env.mldsa_verify(msg, ctx, sig, pub)` WASM host intrinsic.
pub fn mldsa_fips204_verify_bytes(
    pk_bytes: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig_bytes: &[u8],
) -> Result<bool, CryptoError> {
    if ctx.len() > MLDSA_MAX_CONTEXT_LEN {
        return Ok(false);
    }
    match (pk_bytes.len(), sig_bytes.len()) {
        (MLDSA44_PUBLIC_KEY_LEN, MLDSA44_SIGNATURE_LEN) => {
            let (Ok(pk_arr), Ok(sig_arr)) = (
                <&[u8; MLDSA44_PUBLIC_KEY_LEN]>::try_from(pk_bytes),
                <&[u8; MLDSA44_SIGNATURE_LEN]>::try_from(sig_bytes),
            ) else {
                return Ok(false);
            };
            let ok = verify_fips204_44(pk_arr, msg, ctx, sig_arr);
            #[cfg(feature = "native-mldsa")]
            native_shadow::enqueue_44(pk_arr, msg, ctx, sig_arr, ok);
            Ok(ok)
        }
        (MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SIGNATURE_LEN) => {
            let (Ok(pk_arr), Ok(sig_arr)) = (
                <&[u8; MLDSA65_PUBLIC_KEY_LEN]>::try_from(pk_bytes),
                <&[u8; MLDSA65_SIGNATURE_LEN]>::try_from(sig_bytes),
            ) else {
                return Ok(false);
            };
            let ok = verify_fips204_65(pk_arr, msg, ctx, sig_arr);
            #[cfg(feature = "native-mldsa")]
            native_shadow::enqueue_65(pk_arr, msg, ctx, sig_arr, ok);
            Ok(ok)
        }
        (MLDSA87_PUBLIC_KEY_LEN, MLDSA87_SIGNATURE_LEN) => {
            let (Ok(pk_arr), Ok(sig_arr)) = (
                <&[u8; MLDSA87_PUBLIC_KEY_LEN]>::try_from(pk_bytes),
                <&[u8; MLDSA87_SIGNATURE_LEN]>::try_from(sig_bytes),
            ) else {
                return Ok(false);
            };
            let ok = verify_fips204_87(pk_arr, msg, ctx, sig_arr);
            #[cfg(feature = "native-mldsa")]
            native_shadow::enqueue_87(pk_arr, msg, ctx, sig_arr, ok);
            Ok(ok)
        }
        _ => Ok(false),
    }
}

/// Unified FIPS 204 verifier dispatching by exact public key byte length (`1,952 B` = `ML-DSA-65`,
/// `2,592 B` = `ML-DSA-87`), accepting both raw and `key_hint`-prefixed Antelope wire payloads.
pub fn mldsa_any_verify_bytes(
    pk_bytes: &[u8],
    msg: &[u8],
    sig_bytes: &[u8],
) -> Result<bool, CryptoError> {
    match pk_bytes.len() {
        MLDSA87_PUBLIC_KEY_LEN => mldsa_verify_bytes(pk_bytes, msg, sig_bytes),
        MLDSA65_PUBLIC_KEY_LEN => mldsa65_verify_bytes(pk_bytes, msg, sig_bytes),
        actual => Err(CryptoError::InvalidLength {
            kind: "ML-DSA public key (expected 1952 or 2592)",
            expected: MLDSA87_PUBLIC_KEY_LEN,
            actual,
        }),
    }
}

/// Produces a domain-separated `ML-DSA-65` Proof-of-Possession signature.
pub fn mldsa65_sign_pop(sk: &MlDsa65SecretKey) -> Result<MlDsa65Signature, CryptoError> {
    sk.sign_pop()
}

/// Verifies a domain-separated `ML-DSA-65` Proof-of-Possession signature.
pub fn mldsa65_verify_pop(
    pk: &MlDsa65PublicKey,
    pop: &MlDsa65Signature,
) -> Result<bool, CryptoError> {
    mldsa65_verify_with_context(pk, pk.as_bytes(), ANTELOPE_MLDSA65_POP_CTX, pop)
}

/// Encodes an [`MlDsa65PublicKey`] as `PUB_MLDSA65_...`.
#[must_use]
pub fn mldsa65_public_key_to_str(pk: &MlDsa65PublicKey) -> String {
    encode_sha256_b58(
        MLDSA65_PUBLIC_KEY_PREFIX,
        pk.as_bytes(),
        MLDSA65_CHECKSUM_DOMAIN,
    )
}

/// Decodes a `PUB_MLDSA65_...` string.
pub fn mldsa65_public_key_from_str(s: &str) -> Result<MlDsa65PublicKey, CryptoError> {
    let trimmed = s.trim();
    let rest =
        trimmed
            .strip_prefix(MLDSA65_PUBLIC_KEY_PREFIX)
            .ok_or(CryptoError::InvalidPublicKey {
                reason: "ML-DSA-65 public key must start with PUB_MLDSA65_",
            })?;
    let payload = decode_sha256_b58(
        rest,
        MLDSA65_CHECKSUM_DOMAIN,
        "PUB_MLDSA65_ SHA-256 checksum mismatch",
    )?;
    MlDsa65PublicKey::from_slice(&payload)
}

/// Encodes an [`MlDsa65SecretKey`] (32-byte seed) as `PVT_MLDSA65_...`.
#[must_use]
pub fn mldsa65_secret_key_to_str(sk: &MlDsa65SecretKey) -> String {
    encode_sha256_b58(
        MLDSA65_PRIVATE_KEY_PREFIX,
        sk.seed_bytes(),
        MLDSA65_CHECKSUM_DOMAIN,
    )
}

/// Decodes a `PVT_MLDSA65_...` string.
pub fn mldsa65_secret_key_from_str(s: &str) -> Result<MlDsa65SecretKey, CryptoError> {
    let trimmed = s.trim();
    let rest =
        trimmed
            .strip_prefix(MLDSA65_PRIVATE_KEY_PREFIX)
            .ok_or(CryptoError::InvalidPublicKey {
                reason: "ML-DSA-65 private key must start with PVT_MLDSA65_",
            })?;
    let payload = decode_sha256_b58(
        rest,
        MLDSA65_CHECKSUM_DOMAIN,
        "PVT_MLDSA65_ SHA-256 checksum mismatch",
    )?;
    if payload.len() != MLDSA65_SEED_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "PVT_MLDSA65_ seed",
            expected: MLDSA65_SEED_LEN,
            actual: payload.len(),
        });
    }
    let mut seed = Zeroizing::new([0u8; MLDSA65_SEED_LEN]);
    seed.copy_from_slice(&payload);
    Ok(MlDsa65SecretKey::generate_from_seed(&seed))
}

/// Encodes a raw 3,309-byte [`MlDsa65Signature`] as `SIG_MLDSA65_...`.
#[must_use]
pub fn mldsa65_signature_to_str(sig: &MlDsa65Signature) -> String {
    encode_sha256_b58(
        MLDSA65_SIGNATURE_PREFIX,
        sig.as_bytes(),
        MLDSA65_CHECKSUM_DOMAIN,
    )
}

/// Decodes a raw 3,309-byte `SIG_MLDSA65_...` string.
pub fn mldsa65_signature_from_str(s: &str) -> Result<MlDsa65Signature, CryptoError> {
    let trimmed = s.trim();
    let rest =
        trimmed
            .strip_prefix(MLDSA65_SIGNATURE_PREFIX)
            .ok_or(CryptoError::InvalidSignature {
                reason: "ML-DSA-65 signature must start with SIG_MLDSA65_",
            })?;
    let payload = decode_sha256_b58(
        rest,
        MLDSA65_CHECKSUM_DOMAIN,
        "SIG_MLDSA65_ SHA-256 checksum mismatch",
    )?;
    MlDsa65Signature::from_slice(&payload)
}

/// Encodes `key_hint(32) || sig(3309)` (`3,341` B) as `SIG_MLDSA65_...`.
#[must_use]
pub fn mldsa65_wire_signature_to_str(
    key_hint: &[u8; WIRE_PQ_KEY_HINT_LEN],
    sig: &MlDsa65Signature,
) -> String {
    let mut payload = Vec::with_capacity(MLDSA65_WIRE_SIGNATURE_PAYLOAD_LEN);
    payload.extend_from_slice(key_hint);
    payload.extend_from_slice(sig.as_bytes());
    encode_sha256_b58(MLDSA65_SIGNATURE_PREFIX, &payload, MLDSA65_CHECKSUM_DOMAIN)
}

/// Decodes a `3,341`-byte wire `SIG_MLDSA65_...` string into `(key_hint, MlDsa65Signature)`.
pub fn mldsa65_wire_signature_from_str(
    s: &str,
) -> Result<([u8; WIRE_PQ_KEY_HINT_LEN], MlDsa65Signature), CryptoError> {
    let trimmed = s.trim();
    let rest =
        trimmed
            .strip_prefix(MLDSA65_SIGNATURE_PREFIX)
            .ok_or(CryptoError::InvalidSignature {
                reason: "ML-DSA-65 wire signature must start with SIG_MLDSA65_",
            })?;
    let payload = decode_sha256_b58(
        rest,
        MLDSA65_CHECKSUM_DOMAIN,
        "SIG_MLDSA65_ SHA-256 checksum mismatch",
    )?;
    if payload.len() != MLDSA65_WIRE_SIGNATURE_PAYLOAD_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "SIG_MLDSA65_ wire payload",
            expected: MLDSA65_WIRE_SIGNATURE_PAYLOAD_LEN,
            actual: payload.len(),
        });
    }
    let mut hint = [0u8; WIRE_PQ_KEY_HINT_LEN];
    hint.copy_from_slice(&payload[..WIRE_PQ_KEY_HINT_LEN]);
    let sig = MlDsa65Signature::from_slice(&payload[WIRE_PQ_KEY_HINT_LEN..])?;
    Ok((hint, sig))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifier_status_matches_compiled_features() {
        let status = mldsa_verifier_status();
        let expected_decider = if cfg!(feature = "fast-mldsa") {
            "fast-ml-dsa 0.1.1"
        } else {
            "ml-dsa 0.1.2"
        };
        assert_eq!(status.decider, expected_decider);
        assert_eq!(status.fast_mldsa_compiled, cfg!(feature = "fast-mldsa"));
        assert_eq!(status.native_compiled, cfg!(feature = "native-mldsa"));
    }

    #[test]
    fn verify_context_limit_and_roundtrip() {
        let sk87 = MlDsaSecretKey::generate_from_seed(&[0x19u8; 32]);
        let pk87 = sk87.public_key();
        let ctx255 = [0x42u8; MLDSA_MAX_CONTEXT_LEN];
        let ctx256 = [0x42u8; MLDSA_MAX_CONTEXT_LEN + 1];
        let sig87 = sk87.sign_with_context(b"hello-87", &ctx255).unwrap();
        assert!(mldsa_verify_with_context(&pk87, b"hello-87", &ctx255, &sig87).unwrap());
        assert!(!mldsa_verify_with_context(&pk87, b"hello-87", &ctx256, &sig87).unwrap());
        assert!(
            mldsa_fips204_verify_bytes(pk87.as_bytes(), b"hello-87", &ctx255, sig87.as_bytes())
                .unwrap()
        );
        assert!(
            !mldsa_fips204_verify_bytes(pk87.as_bytes(), b"hello-87", &ctx256, sig87.as_bytes())
                .unwrap()
        );

        let sk65 = MlDsa65SecretKey::generate_from_seed(&[0x29u8; 32]);
        let pk65 = sk65.public_key();
        let sig65 = sk65.sign_with_context(b"hello-65", &ctx255).unwrap();
        assert!(mldsa65_verify_with_context(&pk65, b"hello-65", &ctx255, &sig65).unwrap());
        assert!(!mldsa65_verify_with_context(&pk65, b"hello-65", &ctx256, &sig65).unwrap());
        assert!(
            mldsa_fips204_verify_bytes(pk65.as_bytes(), b"hello-65", &ctx255, sig65.as_bytes())
                .unwrap()
        );
        assert!(
            !mldsa_fips204_verify_bytes(pk65.as_bytes(), b"hello-65", &ctx256, sig65.as_bytes())
                .unwrap()
        );
    }
}

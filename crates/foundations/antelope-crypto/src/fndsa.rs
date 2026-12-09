//! Experimental draft FIPS 206 `FN-DSA-512` (Falcon-512, Level I) and `FN-DSA-1024`
//! (Falcon-1024, Level V) post-quantum signatures, Proof-of-Possession, and SHA-256-checksummed
//! Antelope string codecs (`PUB_FNDSA512_` / `PUB_FNDSA1024_`, `PVT_FNDSA512_` / `PVT_FNDSA1024_`,
//! `SIG_FNDSA512_` / `SIG_FNDSA1024_`).
//!
//! Backed by Thomas Pornin's pure-Rust `no_std` [`fn_dsa`] (`v0.4.0`) crate:
//! - Verification (`VerifyingKey512` / `VerifyingKey1024`) uses **pure integer NTT arithmetic**
//!   with zero floating-point operations and compiles identically to native x86_64/aarch64 and
//!   `wasm32-unknown-unknown` (`antelope-light-wasm`).
//! - Secret keys (`FnDsa512SecretKey` / `FnDsa1024SecretKey`) implement `ZeroizeOnDrop`, box
//!   their large FFT signing scratch buffers behind `Arc<Mutex<Box<...>>>` to keep stack frames
//!   small while supporting concurrent `&self` signing, and strictly redact `Debug`.
//! - Non-recoverable wire signatures carry a 32-byte `key_hint = SHA-256(pk_bytes)` alongside
//!   the raw signature (`698 B` total for `FN-DSA-512`, `1,312 B` total for `FN-DSA-1024`).
//!
//! **Pre-Standard Notice:** Draft FIPS 206 is not yet finalized; `FN-DSA` keys are strictly gated
//! to `specs/pq-devnet.toml` and disabled on all existing public chain specs (`Non-Goal #2`).

use std::sync::{Arc, Mutex};

use antelope_primitives::{
    WIRE_FNDSA512_PUBLIC_KEY_LEN, WIRE_FNDSA512_SIGNATURE_LEN, WIRE_FNDSA1024_PUBLIC_KEY_LEN,
    WIRE_FNDSA1024_SIGNATURE_LEN, WIRE_PQ_KEY_HINT_LEN, WirePublicKey, WireSignature,
};
use fn_dsa::{
    CryptoRng, DOMAIN_NONE, DomainContext, FN_DSA_LOGN_512, FN_DSA_LOGN_1024, HASH_ID_RAW,
    KeyPairGenerator, KeyPairGenerator512, KeyPairGenerator1024, RngCore, RngError, SigningKey,
    SigningKey512, SigningKey1024, VerifyingKey, VerifyingKey512, VerifyingKey1024, sign_key_size,
    signature_size, vrfy_key_size,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::keys::CryptoError;
use crate::signer::{base58_decode, base58_encode};

/// Raw byte length of a draft FIPS 206 `FN-DSA-512` public key (`897` bytes).
pub const FNDSA512_PUBLIC_KEY_LEN: usize = WIRE_FNDSA512_PUBLIC_KEY_LEN;

/// Raw byte length of a draft FIPS 206 `FN-DSA-512` signature (`666` bytes).
pub const FNDSA512_SIGNATURE_LEN: usize = WIRE_FNDSA512_SIGNATURE_LEN;

/// Raw byte length of a draft FIPS 206 `FN-DSA-512` encoded secret key (`1,345` bytes).
pub const FNDSA512_SECRET_KEY_LEN: usize = sign_key_size(FN_DSA_LOGN_512);

/// Combined wire payload length for `FN-DSA-512` (`key_hint(32) || sig(666) = 698` bytes).
pub const FNDSA512_WIRE_SIGNATURE_PAYLOAD_LEN: usize =
    WIRE_PQ_KEY_HINT_LEN + FNDSA512_SIGNATURE_LEN;

/// Raw byte length of a draft FIPS 206 `FN-DSA-1024` public key (`1,793` bytes).
pub const FNDSA1024_PUBLIC_KEY_LEN: usize = WIRE_FNDSA1024_PUBLIC_KEY_LEN;

/// Raw byte length of a draft FIPS 206 `FN-DSA-1024` signature (`1,280` bytes).
pub const FNDSA1024_SIGNATURE_LEN: usize = WIRE_FNDSA1024_SIGNATURE_LEN;

/// Raw byte length of a draft FIPS 206 `FN-DSA-1024` encoded secret key (`2,369` bytes).
pub const FNDSA1024_SECRET_KEY_LEN: usize = sign_key_size(FN_DSA_LOGN_1024);

/// Combined wire payload length for `FN-DSA-1024` (`key_hint(32) || sig(1280) = 1,312` bytes).
pub const FNDSA1024_WIRE_SIGNATURE_PAYLOAD_LEN: usize =
    WIRE_PQ_KEY_HINT_LEN + FNDSA1024_SIGNATURE_LEN;

const _: () = {
    assert!(FNDSA512_PUBLIC_KEY_LEN == vrfy_key_size(FN_DSA_LOGN_512));
    assert!(FNDSA512_SIGNATURE_LEN == signature_size(FN_DSA_LOGN_512));
    assert!(FNDSA512_SECRET_KEY_LEN == 1345);
    assert!(FNDSA1024_PUBLIC_KEY_LEN == vrfy_key_size(FN_DSA_LOGN_1024));
    assert!(FNDSA1024_SIGNATURE_LEN == signature_size(FN_DSA_LOGN_1024));
    assert!(FNDSA1024_SECRET_KEY_LEN == 2369);
};

/// Antelope string prefix for `FN-DSA-512` public keys.
pub const FNDSA512_PUBLIC_KEY_PREFIX: &str = "PUB_FNDSA512_";

/// Antelope string prefix for `FN-DSA-512` private keys.
pub const FNDSA512_PRIVATE_KEY_PREFIX: &str = "PVT_FNDSA512_";

/// Antelope string prefix for `FN-DSA-512` signatures.
pub const FNDSA512_SIGNATURE_PREFIX: &str = "SIG_FNDSA512_";

/// Checksum domain tag for `*_FNDSA512_*` Base58 strings.
pub const FNDSA512_CHECKSUM_DOMAIN: &[u8] = b"FNDSA512";

/// Domain separation context isolating `FN-DSA-512` Proof-of-Possession signatures.
pub const ANTELOPE_FNDSA512_POP_CTX: &[u8] = b"ANTELOPE_FNDSA512_POP_V1";

/// Antelope string prefix for `FN-DSA-1024` public keys.
pub const FNDSA1024_PUBLIC_KEY_PREFIX: &str = "PUB_FNDSA1024_";

/// Antelope string prefix for `FN-DSA-1024` private keys.
pub const FNDSA1024_PRIVATE_KEY_PREFIX: &str = "PVT_FNDSA1024_";

/// Antelope string prefix for `FN-DSA-1024` signatures.
pub const FNDSA1024_SIGNATURE_PREFIX: &str = "SIG_FNDSA1024_";

/// Checksum domain tag for `*_FNDSA1024_*` Base58 strings.
pub const FNDSA1024_CHECKSUM_DOMAIN: &[u8] = b"FNDSA1024";

/// Domain separation context isolating `FN-DSA-1024` Proof-of-Possession signatures.
pub const ANTELOPE_FNDSA1024_POP_CTX: &[u8] = b"ANTELOPE_FNDSA1024_POP_V1";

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
            kind: "FNDSA base58 payload",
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

/// OS CSPRNG adapter implementing `fn_dsa::{RngCore, CryptoRng}` across native and `wasm32`
/// targets without adding an extra `rand_core 0.6` dependency.
struct OsFnDsaRng;

impl RngCore for OsFnDsaRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut offset = 0usize;
        while offset < dest.len() {
            let secret = x25519_dalek::StaticSecret::random();
            let chunk = secret.as_bytes();
            let take = (dest.len() - offset).min(chunk.len());
            dest[offset..offset + take].copy_from_slice(&chunk[..take]);
            offset += take;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for OsFnDsaRng {}

/// Deterministic SHA-256 CTR PRNG for reproducible seed-based key generation and DST testing.
struct SeededFnDsaRng {
    seed: [u8; 32],
    counter: u64,
    buf: [u8; 32],
    pos: usize,
}

impl Drop for SeededFnDsaRng {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.buf.zeroize();
    }
}

impl SeededFnDsaRng {
    fn new(seed: &[u8; 32], domain: &[u8]) -> Self {
        let mut h = Sha256::new();
        h.update(domain);
        h.update(seed);
        let d = h.finalize();
        let mut derived = [0u8; 32];
        derived.copy_from_slice(&d);
        Self {
            seed: derived,
            counter: 0,
            buf: [0u8; 32],
            pos: 32,
        }
    }

    fn refill(&mut self) {
        let mut h = Sha256::new();
        h.update(self.seed);
        h.update(self.counter.to_le_bytes());
        let d = h.finalize();
        self.buf.copy_from_slice(&d);
        self.counter = self.counter.wrapping_add(1);
        self.pos = 0;
    }
}

impl RngCore for SeededFnDsaRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut offset = 0usize;
        while offset < dest.len() {
            if self.pos >= self.buf.len() {
                self.refill();
            }
            let avail = self.buf.len() - self.pos;
            let take = (dest.len() - offset).min(avail);
            dest[offset..offset + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            offset += take;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for SeededFnDsaRng {}

// =============================================================================
// FN-DSA-512 (Falcon-512, Level I: 897 B pk, 666 B sig, 1,345 B sk)
// =============================================================================

/// Draft FIPS 206 `FN-DSA-512` public key (`897` bytes, heap-boxed).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FnDsa512PublicKey(Box<[u8; FNDSA512_PUBLIC_KEY_LEN]>);

impl FnDsa512PublicKey {
    /// Wraps a raw 897-byte `FN-DSA-512` public key without validating polynomial encoding.
    #[must_use]
    pub fn from_bytes(bytes: [u8; FNDSA512_PUBLIC_KEY_LEN]) -> Self {
        Self(Box::new(bytes))
    }

    /// Wraps a boxed 897-byte `FN-DSA-512` public key.
    #[must_use]
    pub const fn from_boxed(bytes: Box<[u8; FNDSA512_PUBLIC_KEY_LEN]>) -> Self {
        Self(bytes)
    }

    /// Parses and validates an 897-byte `FN-DSA-512` public key (verifying exact length and
    /// canonical NTT polynomial encoding via `VerifyingKey512::decode`).
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != FNDSA512_PUBLIC_KEY_LEN {
            return Err(CryptoError::InvalidLength {
                kind: "FnDsa512PublicKey",
                expected: FNDSA512_PUBLIC_KEY_LEN,
                actual: bytes.len(),
            });
        }
        if VerifyingKey512::decode(bytes).is_none() {
            return Err(CryptoError::InvalidPublicKey {
                reason: "invalid FN-DSA-512 public key encoding",
            });
        }
        let mut out = Box::new([0u8; FNDSA512_PUBLIC_KEY_LEN]);
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    /// Returns the raw 897-byte verifying key encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; FNDSA512_PUBLIC_KEY_LEN] {
        &self.0
    }

    /// Consumes `self` and returns the boxed 897-byte array.
    #[must_use]
    pub fn into_boxed(self) -> Box<[u8; FNDSA512_PUBLIC_KEY_LEN]> {
        self.0
    }

    /// Computes `key_hint = SHA-256(pk_bytes)` (`32` bytes).
    #[must_use]
    pub fn key_hint(&self) -> [u8; WIRE_PQ_KEY_HINT_LEN] {
        fndsa512_key_hint(self.as_bytes())
    }

    /// Converts into [`WirePublicKey::FnDsa512`].
    #[must_use]
    pub fn to_wire(&self) -> WirePublicKey {
        WirePublicKey::FnDsa512(self.0.clone())
    }

    /// Formats as canonical `PUB_FNDSA512_...`.
    #[must_use]
    pub fn to_pub_string(&self) -> String {
        fndsa512_public_key_to_str(self)
    }

    /// Parses a `PUB_FNDSA512_...` string.
    pub fn from_pub_str(s: &str) -> Result<Self, CryptoError> {
        fndsa512_public_key_from_str(s)
    }

    /// Verifies an `FN-DSA-512` signature over `msg` (empty domain context).
    pub fn verify(&self, msg: &[u8], sig: &FnDsa512Signature) -> Result<bool, CryptoError> {
        fndsa512_verify(self, msg, sig)
    }

    /// Verifies an `FN-DSA-512` signature over `msg` with explicit domain context `ctx`.
    pub fn verify_with_context(
        &self,
        msg: &[u8],
        ctx: &[u8],
        sig: &FnDsa512Signature,
    ) -> Result<bool, CryptoError> {
        fndsa512_verify_with_context(self, msg, ctx, sig)
    }

    /// Verifies a domain-separated Proof-of-Possession signature.
    pub fn verify_pop(&self, pop: &FnDsa512Signature) -> Result<bool, CryptoError> {
        fndsa512_verify_pop(self, pop)
    }
}

impl core::fmt::Debug for FnDsa512PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let hint = self.key_hint();
        write!(
            f,
            "FnDsa512PublicKey([897 bytes; hint={:02x}{:02x}{:02x}{:02x}..])",
            hint[0], hint[1], hint[2], hint[3]
        )
    }
}

impl Serialize for FnDsa512PublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.as_bytes())
    }
}

impl<'de> Deserialize<'de> for FnDsa512PublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        Self::from_slice(&bytes).map_err(de::Error::custom)
    }
}

/// Draft FIPS 206 `FN-DSA-512` signature (`666` bytes, heap-boxed).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FnDsa512Signature(Box<[u8; FNDSA512_SIGNATURE_LEN]>);

impl FnDsa512Signature {
    /// Wraps a raw 666-byte `FN-DSA-512` signature.
    #[must_use]
    pub fn from_bytes(bytes: [u8; FNDSA512_SIGNATURE_LEN]) -> Self {
        Self(Box::new(bytes))
    }

    /// Wraps a boxed 666-byte `FN-DSA-512` signature.
    #[must_use]
    pub const fn from_boxed(bytes: Box<[u8; FNDSA512_SIGNATURE_LEN]>) -> Self {
        Self(bytes)
    }

    /// Constructs from a byte slice, enforcing exact 666-byte length.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != FNDSA512_SIGNATURE_LEN {
            return Err(CryptoError::InvalidLength {
                kind: "FnDsa512Signature",
                expected: FNDSA512_SIGNATURE_LEN,
                actual: bytes.len(),
            });
        }
        let mut out = Box::new([0u8; FNDSA512_SIGNATURE_LEN]);
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    /// Returns the raw 666-byte signature encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; FNDSA512_SIGNATURE_LEN] {
        &self.0
    }

    /// Consumes `self` and returns the boxed 666-byte array.
    #[must_use]
    pub fn into_boxed(self) -> Box<[u8; FNDSA512_SIGNATURE_LEN]> {
        self.0
    }

    /// Wraps into [`WireSignature::FnDsa512`].
    #[must_use]
    pub fn to_wire(&self, key_hint: [u8; WIRE_PQ_KEY_HINT_LEN]) -> WireSignature {
        WireSignature::FnDsa512 {
            key_hint,
            sig: self.0.clone(),
        }
    }

    /// Encodes the raw 666-byte signature as `SIG_FNDSA512_...`.
    #[must_use]
    pub fn to_sig_string(&self) -> String {
        fndsa512_signature_to_str(self)
    }

    /// Parses a raw 666-byte `SIG_FNDSA512_...` string.
    pub fn from_sig_str(s: &str) -> Result<Self, CryptoError> {
        fndsa512_signature_from_str(s)
    }

    /// Encodes `key_hint(32) || sig(666)` (`698` B) as `SIG_FNDSA512_...`.
    #[must_use]
    pub fn to_wire_sig_string(&self, key_hint: &[u8; WIRE_PQ_KEY_HINT_LEN]) -> String {
        fndsa512_wire_signature_to_str(key_hint, self)
    }
}

impl core::fmt::Debug for FnDsa512Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "FnDsa512Signature([666 bytes; head={:02x?})]",
            &self.0[..4]
        )
    }
}

impl Serialize for FnDsa512Signature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.as_bytes())
    }
}

impl<'de> Deserialize<'de> for FnDsa512Signature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        Self::from_slice(&bytes).map_err(de::Error::custom)
    }
}

/// Draft FIPS 206 `FN-DSA-512` secret signing key (`1,345`-byte encoded key + cached FFT signer).
#[derive(Clone)]
pub struct FnDsa512SecretKey {
    raw_sk: Box<Zeroizing<[u8; FNDSA512_SECRET_KEY_LEN]>>,
    public_key: Box<[u8; FNDSA512_PUBLIC_KEY_LEN]>,
    signer: Arc<Mutex<Box<SigningKey512>>>,
}

impl Drop for FnDsa512SecretKey {
    fn drop(&mut self) {
        self.raw_sk.zeroize();
    }
}

impl ZeroizeOnDrop for FnDsa512SecretKey {}

impl PartialEq for FnDsa512SecretKey {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_slice(self.raw_sk.as_slice(), other.raw_sk.as_slice())
    }
}

impl Eq for FnDsa512SecretKey {}

impl core::fmt::Debug for FnDsa512SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("FnDsa512SecretKey(<redacted>)")
    }
}

impl FnDsa512SecretKey {
    /// Generates a fresh random `FN-DSA-512` keypair using the OS CSPRNG.
    #[must_use]
    pub fn generate_random() -> Self {
        let mut rng = OsFnDsaRng;
        Self::generate_with_rng(&mut rng)
    }

    /// Deterministically generates an `FN-DSA-512` keypair from a 32-byte seed (for reproducible
    /// testnets and Savanna DST campaigns).
    #[must_use]
    pub fn generate_from_seed(seed: &[u8; 32]) -> Self {
        let mut rng = SeededFnDsaRng::new(seed, b"ANTELOPE_FNDSA512_KEYGEN_V1");
        Self::generate_with_rng(&mut rng)
    }

    fn generate_with_rng<R: CryptoRng + RngCore>(rng: &mut R) -> Self {
        let mut kgen = Box::<KeyPairGenerator512>::default();
        let mut sk_buf = Box::new(Zeroizing::new([0u8; FNDSA512_SECRET_KEY_LEN]));
        let mut vk_buf = Box::new([0u8; FNDSA512_PUBLIC_KEY_LEN]);
        kgen.keygen(FN_DSA_LOGN_512, rng, &mut sk_buf[..], vk_buf.as_mut());
        let signer = Box::new(
            SigningKey512::decode(sk_buf.as_slice()).expect("fresh FN-DSA-512 signing key decodes"),
        );
        Self {
            raw_sk: sk_buf,
            public_key: vk_buf,
            signer: Arc::new(Mutex::new(signer)),
        }
    }

    /// Decodes a validated `1,345`-byte encoded `FN-DSA-512` signing key.
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != FNDSA512_SECRET_KEY_LEN {
            return Err(CryptoError::InvalidLength {
                kind: "FnDsa512SecretKey",
                expected: FNDSA512_SECRET_KEY_LEN,
                actual: bytes.len(),
            });
        }
        let signer = Box::new(SigningKey512::decode(bytes).ok_or(
            CryptoError::InvalidPublicKey {
                reason: "invalid FN-DSA-512 secret key encoding",
            },
        )?);
        let mut vk_buf = Box::new([0u8; FNDSA512_PUBLIC_KEY_LEN]);
        signer.to_verifying_key(vk_buf.as_mut());
        let mut sk_buf = Box::new(Zeroizing::new([0u8; FNDSA512_SECRET_KEY_LEN]));
        sk_buf.copy_from_slice(bytes);
        Ok(Self {
            raw_sk: sk_buf,
            public_key: vk_buf,
            signer: Arc::new(Mutex::new(signer)),
        })
    }

    /// Returns the raw `1,345`-byte encoded signing key. Treat as sensitive key material.
    #[must_use]
    pub fn secret_bytes(&self) -> &[u8; FNDSA512_SECRET_KEY_LEN] {
        &self.raw_sk
    }

    /// Returns the corresponding 897-byte [`FnDsa512PublicKey`].
    #[must_use]
    pub fn public_key(&self) -> FnDsa512PublicKey {
        FnDsa512PublicKey::from_boxed(self.public_key.clone())
    }

    /// Returns `SHA-256(public_key_bytes)`.
    #[must_use]
    pub fn key_hint(&self) -> [u8; WIRE_PQ_KEY_HINT_LEN] {
        fndsa512_key_hint(&self.public_key)
    }

    /// Signs `msg` using the OS CSPRNG (empty domain context).
    pub fn sign(&self, msg: &[u8]) -> Result<FnDsa512Signature, CryptoError> {
        self.sign_with_context(msg, &[])
    }

    /// Signs `msg` with explicit domain separation context `ctx` (`ctx.len() <= 255`).
    pub fn sign_with_context(
        &self,
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<FnDsa512Signature, CryptoError> {
        let mut rng = OsFnDsaRng;
        self.sign_with_rng(&mut rng, msg, ctx)
    }

    /// Signs `msg` deterministically using an explicit 32-byte signing seed (for DST/unit tests).
    pub fn sign_deterministic(
        &self,
        msg: &[u8],
        ctx: &[u8],
        seed: &[u8; 32],
    ) -> Result<FnDsa512Signature, CryptoError> {
        let mut rng = SeededFnDsaRng::new(seed, b"ANTELOPE_FNDSA512_SIGN_V1");
        self.sign_with_rng(&mut rng, msg, ctx)
    }

    fn sign_with_rng<R: CryptoRng + RngCore>(
        &self,
        rng: &mut R,
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<FnDsa512Signature, CryptoError> {
        if ctx.len() > 255 {
            return Err(CryptoError::InvalidSignature {
                reason: "FN-DSA-512 context exceeds 255-byte limit",
            });
        }
        let dom = if ctx.is_empty() {
            DOMAIN_NONE
        } else {
            DomainContext(ctx)
        };
        let mut sig_buf = Box::new([0u8; FNDSA512_SIGNATURE_LEN]);
        let mut guard = self
            .signer
            .lock()
            .map_err(|_| CryptoError::InvalidSignature {
                reason: "FN-DSA-512 signer mutex poisoned",
            })?;
        guard
            .sign(rng, &dom, &HASH_ID_RAW, msg, sig_buf.as_mut())
            .ok_or(CryptoError::InvalidSignature {
                reason: "FN-DSA-512 signing failed",
            })?;
        Ok(FnDsa512Signature::from_boxed(sig_buf))
    }

    /// Signs `msg` and packages `(key_hint, sig)` into [`WireSignature::FnDsa512`].
    pub fn sign_wire(&self, msg: &[u8]) -> Result<WireSignature, CryptoError> {
        let sig = self.sign(msg)?;
        Ok(sig.to_wire(self.key_hint()))
    }

    /// Produces a domain-separated Proof-of-Possession signature over `public_key` bytes.
    pub fn sign_pop(&self) -> Result<FnDsa512Signature, CryptoError> {
        self.sign_with_context(self.public_key.as_slice(), ANTELOPE_FNDSA512_POP_CTX)
    }

    /// Formats as `PVT_FNDSA512_...`.
    #[must_use]
    pub fn to_pvt_string(&self) -> String {
        fndsa512_secret_key_to_str(self)
    }

    /// Parses a `PVT_FNDSA512_...` string.
    pub fn from_pvt_str(s: &str) -> Result<Self, CryptoError> {
        fndsa512_secret_key_from_str(s)
    }
}

/// Computes `key_hint = SHA-256(pk_bytes)` for an 897-byte `FN-DSA-512` public key.
#[must_use]
pub fn fndsa512_key_hint(pk_bytes: &[u8; FNDSA512_PUBLIC_KEY_LEN]) -> [u8; WIRE_PQ_KEY_HINT_LEN] {
    let digest = Sha256::digest(pk_bytes);
    let mut out = [0u8; WIRE_PQ_KEY_HINT_LEN];
    out.copy_from_slice(&digest);
    out
}

/// Signs `msg` using `sk` (`FN-DSA-512`, empty context).
pub fn fndsa512_sign(sk: &FnDsa512SecretKey, msg: &[u8]) -> Result<FnDsa512Signature, CryptoError> {
    sk.sign(msg)
}

/// Verifies an `FN-DSA-512` signature over `msg` (empty context).
pub fn fndsa512_verify(
    pk: &FnDsa512PublicKey,
    msg: &[u8],
    sig: &FnDsa512Signature,
) -> Result<bool, CryptoError> {
    fndsa512_verify_with_context(pk, msg, &[], sig)
}

/// Verifies an `FN-DSA-512` signature over `msg` with domain context `ctx`.
pub fn fndsa512_verify_with_context(
    pk: &FnDsa512PublicKey,
    msg: &[u8],
    ctx: &[u8],
    sig: &FnDsa512Signature,
) -> Result<bool, CryptoError> {
    if ctx.len() > 255 {
        return Ok(false);
    }
    let Some(vk) = VerifyingKey512::decode(pk.as_bytes()) else {
        return Ok(false);
    };
    let dom = if ctx.is_empty() {
        DOMAIN_NONE
    } else {
        DomainContext(ctx)
    };
    Ok(vk.verify(sig.as_bytes(), &dom, &HASH_ID_RAW, msg))
}

/// Verifies raw `FN-DSA-512` byte slices, accepting either a raw `666`-byte signature OR a
/// `698`-byte wire payload (`key_hint(32) || sig(666)`).
pub fn fndsa512_verify_bytes(
    pk_bytes: &[u8],
    msg: &[u8],
    sig_bytes: &[u8],
) -> Result<bool, CryptoError> {
    if pk_bytes.len() != FNDSA512_PUBLIC_KEY_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "FnDsa512PublicKey",
            expected: FNDSA512_PUBLIC_KEY_LEN,
            actual: pk_bytes.len(),
        });
    }
    let Some(vk) = VerifyingKey512::decode(pk_bytes) else {
        return Ok(false);
    };
    match sig_bytes.len() {
        FNDSA512_SIGNATURE_LEN => Ok(vk.verify(sig_bytes, &DOMAIN_NONE, &HASH_ID_RAW, msg)),
        FNDSA512_WIRE_SIGNATURE_PAYLOAD_LEN => {
            let expected_hint = Sha256::digest(pk_bytes);
            if !ct_eq_slice(&sig_bytes[..WIRE_PQ_KEY_HINT_LEN], &expected_hint) {
                return Ok(false);
            }
            Ok(vk.verify(
                &sig_bytes[WIRE_PQ_KEY_HINT_LEN..],
                &DOMAIN_NONE,
                &HASH_ID_RAW,
                msg,
            ))
        }
        actual => Err(CryptoError::InvalidLength {
            kind: "FN-DSA-512 signature",
            expected: FNDSA512_SIGNATURE_LEN,
            actual,
        }),
    }
}

/// Verifies a domain-separated `FN-DSA-512` Proof-of-Possession signature.
pub fn fndsa512_verify_pop(
    pk: &FnDsa512PublicKey,
    pop: &FnDsa512Signature,
) -> Result<bool, CryptoError> {
    fndsa512_verify_with_context(pk, pk.as_bytes(), ANTELOPE_FNDSA512_POP_CTX, pop)
}

/// Encodes an [`FnDsa512PublicKey`] as `PUB_FNDSA512_...`.
#[must_use]
pub fn fndsa512_public_key_to_str(pk: &FnDsa512PublicKey) -> String {
    encode_sha256_b58(
        FNDSA512_PUBLIC_KEY_PREFIX,
        pk.as_bytes(),
        FNDSA512_CHECKSUM_DOMAIN,
    )
}

/// Decodes a `PUB_FNDSA512_...` string.
pub fn fndsa512_public_key_from_str(s: &str) -> Result<FnDsa512PublicKey, CryptoError> {
    let trimmed = s.trim();
    let rest =
        trimmed
            .strip_prefix(FNDSA512_PUBLIC_KEY_PREFIX)
            .ok_or(CryptoError::InvalidPublicKey {
                reason: "FN-DSA-512 public key must start with PUB_FNDSA512_",
            })?;
    let payload = decode_sha256_b58(
        rest,
        FNDSA512_CHECKSUM_DOMAIN,
        "PUB_FNDSA512_ SHA-256 checksum mismatch",
    )?;
    FnDsa512PublicKey::from_slice(&payload)
}

/// Encodes an [`FnDsa512SecretKey`] as `PVT_FNDSA512_...`.
#[must_use]
pub fn fndsa512_secret_key_to_str(sk: &FnDsa512SecretKey) -> String {
    encode_sha256_b58(
        FNDSA512_PRIVATE_KEY_PREFIX,
        sk.secret_bytes(),
        FNDSA512_CHECKSUM_DOMAIN,
    )
}

/// Decodes a `PVT_FNDSA512_...` string.
pub fn fndsa512_secret_key_from_str(s: &str) -> Result<FnDsa512SecretKey, CryptoError> {
    let trimmed = s.trim();
    let rest =
        trimmed
            .strip_prefix(FNDSA512_PRIVATE_KEY_PREFIX)
            .ok_or(CryptoError::InvalidPublicKey {
                reason: "FN-DSA-512 private key must start with PVT_FNDSA512_",
            })?;
    let payload = decode_sha256_b58(
        rest,
        FNDSA512_CHECKSUM_DOMAIN,
        "PVT_FNDSA512_ SHA-256 checksum mismatch",
    )?;
    FnDsa512SecretKey::from_secret_bytes(&payload)
}

/// Encodes a raw 666-byte [`FnDsa512Signature`] as `SIG_FNDSA512_...`.
#[must_use]
pub fn fndsa512_signature_to_str(sig: &FnDsa512Signature) -> String {
    encode_sha256_b58(
        FNDSA512_SIGNATURE_PREFIX,
        sig.as_bytes(),
        FNDSA512_CHECKSUM_DOMAIN,
    )
}

/// Decodes a raw 666-byte `SIG_FNDSA512_...` string.
pub fn fndsa512_signature_from_str(s: &str) -> Result<FnDsa512Signature, CryptoError> {
    let trimmed = s.trim();
    let rest =
        trimmed
            .strip_prefix(FNDSA512_SIGNATURE_PREFIX)
            .ok_or(CryptoError::InvalidSignature {
                reason: "FN-DSA-512 signature must start with SIG_FNDSA512_",
            })?;
    let payload = decode_sha256_b58(
        rest,
        FNDSA512_CHECKSUM_DOMAIN,
        "SIG_FNDSA512_ SHA-256 checksum mismatch",
    )?;
    FnDsa512Signature::from_slice(&payload)
}

/// Encodes `key_hint(32) || sig(666)` (`698` B) as `SIG_FNDSA512_...`.
#[must_use]
pub fn fndsa512_wire_signature_to_str(
    key_hint: &[u8; WIRE_PQ_KEY_HINT_LEN],
    sig: &FnDsa512Signature,
) -> String {
    let mut payload = Vec::with_capacity(FNDSA512_WIRE_SIGNATURE_PAYLOAD_LEN);
    payload.extend_from_slice(key_hint);
    payload.extend_from_slice(sig.as_bytes());
    encode_sha256_b58(
        FNDSA512_SIGNATURE_PREFIX,
        &payload,
        FNDSA512_CHECKSUM_DOMAIN,
    )
}

/// Decodes a `698`-byte wire `SIG_FNDSA512_...` string into `(key_hint, FnDsa512Signature)`.
pub fn fndsa512_wire_signature_from_str(
    s: &str,
) -> Result<([u8; WIRE_PQ_KEY_HINT_LEN], FnDsa512Signature), CryptoError> {
    let trimmed = s.trim();
    let rest =
        trimmed
            .strip_prefix(FNDSA512_SIGNATURE_PREFIX)
            .ok_or(CryptoError::InvalidSignature {
                reason: "FN-DSA-512 wire signature must start with SIG_FNDSA512_",
            })?;
    let payload = decode_sha256_b58(
        rest,
        FNDSA512_CHECKSUM_DOMAIN,
        "SIG_FNDSA512_ SHA-256 checksum mismatch",
    )?;
    if payload.len() != FNDSA512_WIRE_SIGNATURE_PAYLOAD_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "SIG_FNDSA512_ wire payload",
            expected: FNDSA512_WIRE_SIGNATURE_PAYLOAD_LEN,
            actual: payload.len(),
        });
    }
    let mut hint = [0u8; WIRE_PQ_KEY_HINT_LEN];
    hint.copy_from_slice(&payload[..WIRE_PQ_KEY_HINT_LEN]);
    let sig = FnDsa512Signature::from_slice(&payload[WIRE_PQ_KEY_HINT_LEN..])?;
    Ok((hint, sig))
}

// =============================================================================
// FN-DSA-1024 (Falcon-1024, Level V: 1,793 B pk, 1,280 B sig, 2,369 B sk)
// =============================================================================

/// Draft FIPS 206 `FN-DSA-1024` public key (`1,793` bytes, heap-boxed).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FnDsa1024PublicKey(Box<[u8; FNDSA1024_PUBLIC_KEY_LEN]>);

impl FnDsa1024PublicKey {
    /// Wraps a raw 1,793-byte `FN-DSA-1024` public key.
    #[must_use]
    pub fn from_bytes(bytes: [u8; FNDSA1024_PUBLIC_KEY_LEN]) -> Self {
        Self(Box::new(bytes))
    }

    /// Wraps a boxed 1,793-byte `FN-DSA-1024` public key.
    #[must_use]
    pub const fn from_boxed(bytes: Box<[u8; FNDSA1024_PUBLIC_KEY_LEN]>) -> Self {
        Self(bytes)
    }

    /// Parses and validates a 1,793-byte `FN-DSA-1024` public key.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != FNDSA1024_PUBLIC_KEY_LEN {
            return Err(CryptoError::InvalidLength {
                kind: "FnDsa1024PublicKey",
                expected: FNDSA1024_PUBLIC_KEY_LEN,
                actual: bytes.len(),
            });
        }
        if VerifyingKey1024::decode(bytes).is_none() {
            return Err(CryptoError::InvalidPublicKey {
                reason: "invalid FN-DSA-1024 public key encoding",
            });
        }
        let mut out = Box::new([0u8; FNDSA1024_PUBLIC_KEY_LEN]);
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    /// Returns the raw 1,793-byte verifying key encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; FNDSA1024_PUBLIC_KEY_LEN] {
        &self.0
    }

    /// Consumes `self` and returns the boxed 1,793-byte array.
    #[must_use]
    pub fn into_boxed(self) -> Box<[u8; FNDSA1024_PUBLIC_KEY_LEN]> {
        self.0
    }

    /// Computes `key_hint = SHA-256(pk_bytes)` (`32` bytes).
    #[must_use]
    pub fn key_hint(&self) -> [u8; WIRE_PQ_KEY_HINT_LEN] {
        fndsa1024_key_hint(self.as_bytes())
    }

    /// Converts into [`WirePublicKey::FnDsa1024`].
    #[must_use]
    pub fn to_wire(&self) -> WirePublicKey {
        WirePublicKey::FnDsa1024(self.0.clone())
    }

    /// Formats as canonical `PUB_FNDSA1024_...`.
    #[must_use]
    pub fn to_pub_string(&self) -> String {
        fndsa1024_public_key_to_str(self)
    }

    /// Parses a `PUB_FNDSA1024_...` string.
    pub fn from_pub_str(s: &str) -> Result<Self, CryptoError> {
        fndsa1024_public_key_from_str(s)
    }

    /// Verifies an `FN-DSA-1024` signature over `msg` (empty domain context).
    pub fn verify(&self, msg: &[u8], sig: &FnDsa1024Signature) -> Result<bool, CryptoError> {
        fndsa1024_verify(self, msg, sig)
    }

    /// Verifies an `FN-DSA-1024` signature over `msg` with domain context `ctx`.
    pub fn verify_with_context(
        &self,
        msg: &[u8],
        ctx: &[u8],
        sig: &FnDsa1024Signature,
    ) -> Result<bool, CryptoError> {
        fndsa1024_verify_with_context(self, msg, ctx, sig)
    }

    /// Verifies a domain-separated Proof-of-Possession signature.
    pub fn verify_pop(&self, pop: &FnDsa1024Signature) -> Result<bool, CryptoError> {
        fndsa1024_verify_pop(self, pop)
    }
}

impl core::fmt::Debug for FnDsa1024PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let hint = self.key_hint();
        write!(
            f,
            "FnDsa1024PublicKey([1793 bytes; hint={:02x}{:02x}{:02x}{:02x}..])",
            hint[0], hint[1], hint[2], hint[3]
        )
    }
}

impl Serialize for FnDsa1024PublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.as_bytes())
    }
}

impl<'de> Deserialize<'de> for FnDsa1024PublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        Self::from_slice(&bytes).map_err(de::Error::custom)
    }
}

/// Draft FIPS 206 `FN-DSA-1024` signature (`1,280` bytes, heap-boxed).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FnDsa1024Signature(Box<[u8; FNDSA1024_SIGNATURE_LEN]>);

impl FnDsa1024Signature {
    /// Wraps a raw 1,280-byte `FN-DSA-1024` signature.
    #[must_use]
    pub fn from_bytes(bytes: [u8; FNDSA1024_SIGNATURE_LEN]) -> Self {
        Self(Box::new(bytes))
    }

    /// Wraps a boxed 1,280-byte `FN-DSA-1024` signature.
    #[must_use]
    pub const fn from_boxed(bytes: Box<[u8; FNDSA1024_SIGNATURE_LEN]>) -> Self {
        Self(bytes)
    }

    /// Constructs from a byte slice, enforcing exact 1,280-byte length.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != FNDSA1024_SIGNATURE_LEN {
            return Err(CryptoError::InvalidLength {
                kind: "FnDsa1024Signature",
                expected: FNDSA1024_SIGNATURE_LEN,
                actual: bytes.len(),
            });
        }
        let mut out = Box::new([0u8; FNDSA1024_SIGNATURE_LEN]);
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    /// Returns the raw 1,280-byte signature encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; FNDSA1024_SIGNATURE_LEN] {
        &self.0
    }

    /// Consumes `self` and returns the boxed 1,280-byte array.
    #[must_use]
    pub fn into_boxed(self) -> Box<[u8; FNDSA1024_SIGNATURE_LEN]> {
        self.0
    }

    /// Wraps into [`WireSignature::FnDsa1024`].
    #[must_use]
    pub fn to_wire(&self, key_hint: [u8; WIRE_PQ_KEY_HINT_LEN]) -> WireSignature {
        WireSignature::FnDsa1024 {
            key_hint,
            sig: self.0.clone(),
        }
    }

    /// Encodes the raw 1,280-byte signature as `SIG_FNDSA1024_...`.
    #[must_use]
    pub fn to_sig_string(&self) -> String {
        fndsa1024_signature_to_str(self)
    }

    /// Parses a raw 1,280-byte `SIG_FNDSA1024_...` string.
    pub fn from_sig_str(s: &str) -> Result<Self, CryptoError> {
        fndsa1024_signature_from_str(s)
    }

    /// Encodes `key_hint(32) || sig(1280)` (`1,312` B) as `SIG_FNDSA1024_...`.
    #[must_use]
    pub fn to_wire_sig_string(&self, key_hint: &[u8; WIRE_PQ_KEY_HINT_LEN]) -> String {
        fndsa1024_wire_signature_to_str(key_hint, self)
    }
}

impl core::fmt::Debug for FnDsa1024Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "FnDsa1024Signature([1280 bytes; head={:02x?})]",
            &self.0[..4]
        )
    }
}

impl Serialize for FnDsa1024Signature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.as_bytes())
    }
}

impl<'de> Deserialize<'de> for FnDsa1024Signature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        Self::from_slice(&bytes).map_err(de::Error::custom)
    }
}

/// Draft FIPS 206 `FN-DSA-1024` secret signing key (`2,369`-byte encoded key + cached FFT signer).
#[derive(Clone)]
pub struct FnDsa1024SecretKey {
    raw_sk: Box<Zeroizing<[u8; FNDSA1024_SECRET_KEY_LEN]>>,
    public_key: Box<[u8; FNDSA1024_PUBLIC_KEY_LEN]>,
    signer: Arc<Mutex<Box<SigningKey1024>>>,
}

impl Drop for FnDsa1024SecretKey {
    fn drop(&mut self) {
        self.raw_sk.zeroize();
    }
}

impl ZeroizeOnDrop for FnDsa1024SecretKey {}

impl PartialEq for FnDsa1024SecretKey {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_slice(self.raw_sk.as_slice(), other.raw_sk.as_slice())
    }
}

impl Eq for FnDsa1024SecretKey {}

impl core::fmt::Debug for FnDsa1024SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("FnDsa1024SecretKey(<redacted>)")
    }
}

impl FnDsa1024SecretKey {
    /// Generates a fresh random `FN-DSA-1024` keypair using the OS CSPRNG.
    #[must_use]
    pub fn generate_random() -> Self {
        let mut rng = OsFnDsaRng;
        Self::generate_with_rng(&mut rng)
    }

    /// Deterministically generates an `FN-DSA-1024` keypair from a 32-byte seed.
    #[must_use]
    pub fn generate_from_seed(seed: &[u8; 32]) -> Self {
        let mut rng = SeededFnDsaRng::new(seed, b"ANTELOPE_FNDSA1024_KEYGEN_V1");
        Self::generate_with_rng(&mut rng)
    }

    fn generate_with_rng<R: CryptoRng + RngCore>(rng: &mut R) -> Self {
        let mut kgen = Box::<KeyPairGenerator1024>::default();
        let mut sk_buf = Box::new(Zeroizing::new([0u8; FNDSA1024_SECRET_KEY_LEN]));
        let mut vk_buf = Box::new([0u8; FNDSA1024_PUBLIC_KEY_LEN]);
        kgen.keygen(FN_DSA_LOGN_1024, rng, &mut sk_buf[..], vk_buf.as_mut());
        let signer = Box::new(
            SigningKey1024::decode(sk_buf.as_slice())
                .expect("fresh FN-DSA-1024 signing key decodes"),
        );
        Self {
            raw_sk: sk_buf,
            public_key: vk_buf,
            signer: Arc::new(Mutex::new(signer)),
        }
    }

    /// Decodes a validated `2,369`-byte encoded `FN-DSA-1024` signing key.
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != FNDSA1024_SECRET_KEY_LEN {
            return Err(CryptoError::InvalidLength {
                kind: "FnDsa1024SecretKey",
                expected: FNDSA1024_SECRET_KEY_LEN,
                actual: bytes.len(),
            });
        }
        let signer = Box::new(SigningKey1024::decode(bytes).ok_or(
            CryptoError::InvalidPublicKey {
                reason: "invalid FN-DSA-1024 secret key encoding",
            },
        )?);
        let mut vk_buf = Box::new([0u8; FNDSA1024_PUBLIC_KEY_LEN]);
        signer.to_verifying_key(vk_buf.as_mut());
        let mut sk_buf = Box::new(Zeroizing::new([0u8; FNDSA1024_SECRET_KEY_LEN]));
        sk_buf.copy_from_slice(bytes);
        Ok(Self {
            raw_sk: sk_buf,
            public_key: vk_buf,
            signer: Arc::new(Mutex::new(signer)),
        })
    }

    /// Returns the raw `2,369`-byte encoded signing key. Treat as sensitive key material.
    #[must_use]
    pub fn secret_bytes(&self) -> &[u8; FNDSA1024_SECRET_KEY_LEN] {
        &self.raw_sk
    }

    /// Returns the corresponding 1,793-byte [`FnDsa1024PublicKey`].
    #[must_use]
    pub fn public_key(&self) -> FnDsa1024PublicKey {
        FnDsa1024PublicKey::from_boxed(self.public_key.clone())
    }

    /// Returns `SHA-256(public_key_bytes)`.
    #[must_use]
    pub fn key_hint(&self) -> [u8; WIRE_PQ_KEY_HINT_LEN] {
        fndsa1024_key_hint(&self.public_key)
    }

    /// Signs `msg` using the OS CSPRNG (empty domain context).
    pub fn sign(&self, msg: &[u8]) -> Result<FnDsa1024Signature, CryptoError> {
        self.sign_with_context(msg, &[])
    }

    /// Signs `msg` with explicit domain separation context `ctx` (`ctx.len() <= 255`).
    pub fn sign_with_context(
        &self,
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<FnDsa1024Signature, CryptoError> {
        let mut rng = OsFnDsaRng;
        self.sign_with_rng(&mut rng, msg, ctx)
    }

    /// Signs `msg` deterministically using an explicit 32-byte signing seed (for DST/unit tests).
    pub fn sign_deterministic(
        &self,
        msg: &[u8],
        ctx: &[u8],
        seed: &[u8; 32],
    ) -> Result<FnDsa1024Signature, CryptoError> {
        let mut rng = SeededFnDsaRng::new(seed, b"ANTELOPE_FNDSA1024_SIGN_V1");
        self.sign_with_rng(&mut rng, msg, ctx)
    }

    fn sign_with_rng<R: CryptoRng + RngCore>(
        &self,
        rng: &mut R,
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<FnDsa1024Signature, CryptoError> {
        if ctx.len() > 255 {
            return Err(CryptoError::InvalidSignature {
                reason: "FN-DSA-1024 context exceeds 255-byte limit",
            });
        }
        let dom = if ctx.is_empty() {
            DOMAIN_NONE
        } else {
            DomainContext(ctx)
        };
        let mut sig_buf = Box::new([0u8; FNDSA1024_SIGNATURE_LEN]);
        let mut guard = self
            .signer
            .lock()
            .map_err(|_| CryptoError::InvalidSignature {
                reason: "FN-DSA-1024 signer mutex poisoned",
            })?;
        guard
            .sign(rng, &dom, &HASH_ID_RAW, msg, sig_buf.as_mut())
            .ok_or(CryptoError::InvalidSignature {
                reason: "FN-DSA-1024 signing failed",
            })?;
        Ok(FnDsa1024Signature::from_boxed(sig_buf))
    }

    /// Signs `msg` and packages `(key_hint, sig)` into [`WireSignature::FnDsa1024`].
    pub fn sign_wire(&self, msg: &[u8]) -> Result<WireSignature, CryptoError> {
        let sig = self.sign(msg)?;
        Ok(sig.to_wire(self.key_hint()))
    }

    /// Produces a domain-separated Proof-of-Possession signature over `public_key` bytes.
    pub fn sign_pop(&self) -> Result<FnDsa1024Signature, CryptoError> {
        self.sign_with_context(self.public_key.as_slice(), ANTELOPE_FNDSA1024_POP_CTX)
    }

    /// Formats as `PVT_FNDSA1024_...`.
    #[must_use]
    pub fn to_pvt_string(&self) -> String {
        fndsa1024_secret_key_to_str(self)
    }

    /// Parses a `PVT_FNDSA1024_...` string.
    pub fn from_pvt_str(s: &str) -> Result<Self, CryptoError> {
        fndsa1024_secret_key_from_str(s)
    }
}

/// Computes `key_hint = SHA-256(pk_bytes)` for a 1,793-byte `FN-DSA-1024` public key.
#[must_use]
pub fn fndsa1024_key_hint(pk_bytes: &[u8; FNDSA1024_PUBLIC_KEY_LEN]) -> [u8; WIRE_PQ_KEY_HINT_LEN] {
    let digest = Sha256::digest(pk_bytes);
    let mut out = [0u8; WIRE_PQ_KEY_HINT_LEN];
    out.copy_from_slice(&digest);
    out
}

/// Signs `msg` using `sk` (`FN-DSA-1024`, empty context).
pub fn fndsa1024_sign(
    sk: &FnDsa1024SecretKey,
    msg: &[u8],
) -> Result<FnDsa1024Signature, CryptoError> {
    sk.sign(msg)
}

/// Verifies an `FN-DSA-1024` signature over `msg` (empty context).
pub fn fndsa1024_verify(
    pk: &FnDsa1024PublicKey,
    msg: &[u8],
    sig: &FnDsa1024Signature,
) -> Result<bool, CryptoError> {
    fndsa1024_verify_with_context(pk, msg, &[], sig)
}

/// Verifies an `FN-DSA-1024` signature over `msg` with domain context `ctx`.
pub fn fndsa1024_verify_with_context(
    pk: &FnDsa1024PublicKey,
    msg: &[u8],
    ctx: &[u8],
    sig: &FnDsa1024Signature,
) -> Result<bool, CryptoError> {
    if ctx.len() > 255 {
        return Ok(false);
    }
    let Some(vk) = VerifyingKey1024::decode(pk.as_bytes()) else {
        return Ok(false);
    };
    let dom = if ctx.is_empty() {
        DOMAIN_NONE
    } else {
        DomainContext(ctx)
    };
    Ok(vk.verify(sig.as_bytes(), &dom, &HASH_ID_RAW, msg))
}

/// Verifies raw `FN-DSA-1024` byte slices, accepting either a raw `1,280`-byte signature OR a
/// `1,312`-byte wire payload (`key_hint(32) || sig(1280)`).
pub fn fndsa1024_verify_bytes(
    pk_bytes: &[u8],
    msg: &[u8],
    sig_bytes: &[u8],
) -> Result<bool, CryptoError> {
    if pk_bytes.len() != FNDSA1024_PUBLIC_KEY_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "FnDsa1024PublicKey",
            expected: FNDSA1024_PUBLIC_KEY_LEN,
            actual: pk_bytes.len(),
        });
    }
    let Some(vk) = VerifyingKey1024::decode(pk_bytes) else {
        return Ok(false);
    };
    match sig_bytes.len() {
        FNDSA1024_SIGNATURE_LEN => Ok(vk.verify(sig_bytes, &DOMAIN_NONE, &HASH_ID_RAW, msg)),
        FNDSA1024_WIRE_SIGNATURE_PAYLOAD_LEN => {
            let expected_hint = Sha256::digest(pk_bytes);
            if !ct_eq_slice(&sig_bytes[..WIRE_PQ_KEY_HINT_LEN], &expected_hint) {
                return Ok(false);
            }
            Ok(vk.verify(
                &sig_bytes[WIRE_PQ_KEY_HINT_LEN..],
                &DOMAIN_NONE,
                &HASH_ID_RAW,
                msg,
            ))
        }
        actual => Err(CryptoError::InvalidLength {
            kind: "FN-DSA-1024 signature",
            expected: FNDSA1024_SIGNATURE_LEN,
            actual,
        }),
    }
}

/// Verifies a domain-separated `FN-DSA-1024` Proof-of-Possession signature.
pub fn fndsa1024_verify_pop(
    pk: &FnDsa1024PublicKey,
    pop: &FnDsa1024Signature,
) -> Result<bool, CryptoError> {
    fndsa1024_verify_with_context(pk, pk.as_bytes(), ANTELOPE_FNDSA1024_POP_CTX, pop)
}

/// Unified verifier accepting either `FN-DSA-512` (`897 B` pk) or `FN-DSA-1024` (`1,793 B` pk),
/// with either raw or `key_hint || sig` signature payloads (used by `env.fndsa_verify`).
pub fn fndsa_verify_bytes(
    pk_bytes: &[u8],
    msg: &[u8],
    sig_bytes: &[u8],
) -> Result<bool, CryptoError> {
    match pk_bytes.len() {
        FNDSA512_PUBLIC_KEY_LEN => fndsa512_verify_bytes(pk_bytes, msg, sig_bytes),
        FNDSA1024_PUBLIC_KEY_LEN => fndsa1024_verify_bytes(pk_bytes, msg, sig_bytes),
        actual => Err(CryptoError::InvalidLength {
            kind: "FN-DSA public key (expected 897 or 1793)",
            expected: FNDSA512_PUBLIC_KEY_LEN,
            actual,
        }),
    }
}

/// Encodes an [`FnDsa1024PublicKey`] as `PUB_FNDSA1024_...`.
#[must_use]
pub fn fndsa1024_public_key_to_str(pk: &FnDsa1024PublicKey) -> String {
    encode_sha256_b58(
        FNDSA1024_PUBLIC_KEY_PREFIX,
        pk.as_bytes(),
        FNDSA1024_CHECKSUM_DOMAIN,
    )
}

/// Decodes a `PUB_FNDSA1024_...` string.
pub fn fndsa1024_public_key_from_str(s: &str) -> Result<FnDsa1024PublicKey, CryptoError> {
    let trimmed = s.trim();
    let rest =
        trimmed
            .strip_prefix(FNDSA1024_PUBLIC_KEY_PREFIX)
            .ok_or(CryptoError::InvalidPublicKey {
                reason: "FN-DSA-1024 public key must start with PUB_FNDSA1024_",
            })?;
    let payload = decode_sha256_b58(
        rest,
        FNDSA1024_CHECKSUM_DOMAIN,
        "PUB_FNDSA1024_ SHA-256 checksum mismatch",
    )?;
    FnDsa1024PublicKey::from_slice(&payload)
}

/// Encodes an [`FnDsa1024SecretKey`] as `PVT_FNDSA1024_...`.
#[must_use]
pub fn fndsa1024_secret_key_to_str(sk: &FnDsa1024SecretKey) -> String {
    encode_sha256_b58(
        FNDSA1024_PRIVATE_KEY_PREFIX,
        sk.secret_bytes(),
        FNDSA1024_CHECKSUM_DOMAIN,
    )
}

/// Decodes a `PVT_FNDSA1024_...` string.
pub fn fndsa1024_secret_key_from_str(s: &str) -> Result<FnDsa1024SecretKey, CryptoError> {
    let trimmed = s.trim();
    let rest = trimmed.strip_prefix(FNDSA1024_PRIVATE_KEY_PREFIX).ok_or(
        CryptoError::InvalidPublicKey {
            reason: "FN-DSA-1024 private key must start with PVT_FNDSA1024_",
        },
    )?;
    let payload = decode_sha256_b58(
        rest,
        FNDSA1024_CHECKSUM_DOMAIN,
        "PVT_FNDSA1024_ SHA-256 checksum mismatch",
    )?;
    FnDsa1024SecretKey::from_secret_bytes(&payload)
}

/// Encodes a raw 1,280-byte [`FnDsa1024Signature`] as `SIG_FNDSA1024_...`.
#[must_use]
pub fn fndsa1024_signature_to_str(sig: &FnDsa1024Signature) -> String {
    encode_sha256_b58(
        FNDSA1024_SIGNATURE_PREFIX,
        sig.as_bytes(),
        FNDSA1024_CHECKSUM_DOMAIN,
    )
}

/// Decodes a raw 1,280-byte `SIG_FNDSA1024_...` string.
pub fn fndsa1024_signature_from_str(s: &str) -> Result<FnDsa1024Signature, CryptoError> {
    let trimmed = s.trim();
    let rest =
        trimmed
            .strip_prefix(FNDSA1024_SIGNATURE_PREFIX)
            .ok_or(CryptoError::InvalidSignature {
                reason: "FN-DSA-1024 signature must start with SIG_FNDSA1024_",
            })?;
    let payload = decode_sha256_b58(
        rest,
        FNDSA1024_CHECKSUM_DOMAIN,
        "SIG_FNDSA1024_ SHA-256 checksum mismatch",
    )?;
    FnDsa1024Signature::from_slice(&payload)
}

/// Encodes `key_hint(32) || sig(1280)` (`1,312` B) as `SIG_FNDSA1024_...`.
#[must_use]
pub fn fndsa1024_wire_signature_to_str(
    key_hint: &[u8; WIRE_PQ_KEY_HINT_LEN],
    sig: &FnDsa1024Signature,
) -> String {
    let mut payload = Vec::with_capacity(FNDSA1024_WIRE_SIGNATURE_PAYLOAD_LEN);
    payload.extend_from_slice(key_hint);
    payload.extend_from_slice(sig.as_bytes());
    encode_sha256_b58(
        FNDSA1024_SIGNATURE_PREFIX,
        &payload,
        FNDSA1024_CHECKSUM_DOMAIN,
    )
}

/// Decodes a `1,312`-byte wire `SIG_FNDSA1024_...` string into `(key_hint, FnDsa1024Signature)`.
pub fn fndsa1024_wire_signature_from_str(
    s: &str,
) -> Result<([u8; WIRE_PQ_KEY_HINT_LEN], FnDsa1024Signature), CryptoError> {
    let trimmed = s.trim();
    let rest =
        trimmed
            .strip_prefix(FNDSA1024_SIGNATURE_PREFIX)
            .ok_or(CryptoError::InvalidSignature {
                reason: "FN-DSA-1024 wire signature must start with SIG_FNDSA1024_",
            })?;
    let payload = decode_sha256_b58(
        rest,
        FNDSA1024_CHECKSUM_DOMAIN,
        "SIG_FNDSA1024_ SHA-256 checksum mismatch",
    )?;
    if payload.len() != FNDSA1024_WIRE_SIGNATURE_PAYLOAD_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "SIG_FNDSA1024_ wire payload",
            expected: FNDSA1024_WIRE_SIGNATURE_PAYLOAD_LEN,
            actual: payload.len(),
        });
    }
    let mut hint = [0u8; WIRE_PQ_KEY_HINT_LEN];
    hint.copy_from_slice(&payload[..WIRE_PQ_KEY_HINT_LEN]);
    let sig = FnDsa1024Signature::from_slice(&payload[WIRE_PQ_KEY_HINT_LEN..])?;
    Ok((hint, sig))
}

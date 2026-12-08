//! Authenticated peer identity (Ed25519) and ephemeral Diffie-Hellman (X25519) helpers
//! for the private `[ha_mesh]` producer/finalizer failover transport.
//!
//! Zero `unsafe` code; secret key material is zeroized on drop.

use ed25519_dalek::{Signature as DalekSignature, Signer, SigningKey, Verifier, VerifyingKey};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::Zeroize;

use crate::keys::CryptoError;

/// Length in bytes of an Ed25519 mesh identity public key.
pub const MESH_IDENTITY_PUBLIC_LEN: usize = 32;
/// Length in bytes of an Ed25519 mesh identity secret seed.
pub const MESH_IDENTITY_SECRET_LEN: usize = 32;
/// Length in bytes of an Ed25519 handshake signature.
pub const MESH_SIGNATURE_LEN: usize = 64;
/// Length in bytes of an ephemeral X25519 public key or shared secret.
pub const MESH_X25519_LEN: usize = 32;

/// Optional human-readable prefix accepted by [`MeshIdentityPublic::from_str_hex`].
pub const MESH_PUBLIC_PREFIX: &str = "ed25519:";
/// Optional human-readable prefix accepted by [`MeshIdentitySecret::from_str_hex`].
pub const MESH_SECRET_PREFIX: &str = "ed25519-priv:";

/// Pinned static Ed25519 public identity of a node in an `[ha_mesh]` cluster.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MeshIdentityPublic([u8; MESH_IDENTITY_PUBLIC_LEN]);

impl MeshIdentityPublic {
    /// Parses and validates a 32-byte compressed Edwards25519 public key.
    pub fn from_bytes(bytes: [u8; MESH_IDENTITY_PUBLIC_LEN]) -> Result<Self, CryptoError> {
        let _ = VerifyingKey::from_bytes(&bytes).map_err(|_| CryptoError::InvalidPublicKey {
            reason: "invalid Ed25519 mesh identity key",
        })?;
        Ok(Self(bytes))
    }

    /// Parses a 64-char hex Ed25519 public key (with optional `ed25519:` prefix).
    pub fn from_str_hex(s: &str) -> Result<Self, CryptoError> {
        let trimmed = s.trim();
        let hex_part = trimmed.strip_prefix(MESH_PUBLIC_PREFIX).unwrap_or(trimmed);
        let bytes = decode_hex_32(hex_part).ok_or(CryptoError::InvalidPublicKey {
            reason: "invalid Ed25519 mesh identity hex",
        })?;
        Self::from_bytes(bytes)
    }

    /// Returns the raw 32-byte public key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; MESH_IDENTITY_PUBLIC_LEN] {
        &self.0
    }

    /// Formats as canonical `ed25519:<64-lowercase-hex>`.
    #[must_use]
    pub fn to_prefixed_hex(&self) -> String {
        format!("{MESH_PUBLIC_PREFIX}{}", encode_hex(&self.0))
    }

    /// Verifies a 64-byte Ed25519 signature over `message`.
    pub fn verify(
        &self,
        message: &[u8],
        signature: &[u8; MESH_SIGNATURE_LEN],
    ) -> Result<(), CryptoError> {
        let vk = VerifyingKey::from_bytes(&self.0).map_err(|_| CryptoError::InvalidPublicKey {
            reason: "invalid Ed25519 mesh identity key",
        })?;
        let sig = DalekSignature::from_bytes(signature);
        vk.verify(message, &sig)
            .map_err(|_| CryptoError::InvalidSignature {
                reason: "Ed25519 mesh handshake signature invalid",
            })
    }
}

impl core::fmt::Debug for MeshIdentityPublic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MeshIdentityPublic({})", self.to_prefixed_hex())
    }
}

impl core::fmt::Display for MeshIdentityPublic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.to_prefixed_hex())
    }
}

/// Static Ed25519 signing identity secret of an `[ha_mesh]` node (zeroized on drop).
#[derive(Clone)]
pub struct MeshIdentitySecret {
    seed: [u8; MESH_IDENTITY_SECRET_LEN],
}

impl Drop for MeshIdentitySecret {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl MeshIdentitySecret {
    /// Generates a fresh Ed25519 identity secret from OS CSPRNG entropy.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut seed = [0u8; MESH_IDENTITY_SECRET_LEN];
        fill_os_random(&mut seed)?;
        Ok(Self { seed })
    }

    /// Constructs an identity secret from a raw 32-byte seed.
    #[must_use]
    pub const fn from_bytes(seed: [u8; MESH_IDENTITY_SECRET_LEN]) -> Self {
        Self { seed }
    }

    /// Parses a 64-char hex Ed25519 secret seed (with optional `ed25519-priv:` prefix).
    pub fn from_str_hex(s: &str) -> Result<Self, CryptoError> {
        let trimmed = s.trim();
        let hex_part = trimmed.strip_prefix(MESH_SECRET_PREFIX).unwrap_or(trimmed);
        let seed = decode_hex_32(hex_part).ok_or(CryptoError::InvalidPublicKey {
            reason: "invalid Ed25519 mesh secret hex",
        })?;
        Ok(Self { seed })
    }

    /// Serializes the secret seed as `ed25519-priv:<64-lowercase-hex>`.
    #[must_use]
    pub fn to_prefixed_hex(&self) -> String {
        format!("{MESH_SECRET_PREFIX}{}", encode_hex(&self.seed))
    }

    /// Derives the corresponding [`MeshIdentityPublic`].
    #[must_use]
    pub fn public_key(&self) -> MeshIdentityPublic {
        let sk = SigningKey::from_bytes(&self.seed);
        MeshIdentityPublic(sk.verifying_key().to_bytes())
    }

    /// Signs `message` deterministically with Ed25519.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; MESH_SIGNATURE_LEN] {
        let sk = SigningKey::from_bytes(&self.seed);
        sk.sign(message).to_bytes()
    }
}

impl core::fmt::Debug for MeshIdentitySecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MeshIdentitySecret")
            .field("public_key", &self.public_key())
            .field("seed", &"<redacted>")
            .finish()
    }
}

/// Single-use ephemeral X25519 keypair for forward-secret `[ha_mesh]` session establishment.
pub struct MeshEphemeralKeyPair {
    secret: EphemeralSecret,
    public: [u8; MESH_X25519_LEN],
}

impl MeshEphemeralKeyPair {
    /// Generates a fresh ephemeral X25519 keypair from OS CSPRNG entropy.
    #[must_use]
    pub fn generate() -> Self {
        let secret = EphemeralSecret::random();
        let public = X25519PublicKey::from(&secret).to_bytes();
        Self { secret, public }
    }

    /// Returns the 32-byte X25519 public key to send in the handshake hello.
    #[must_use]
    pub const fn public_bytes(&self) -> &[u8; MESH_X25519_LEN] {
        &self.public
    }

    /// Consumes this ephemeral secret and computes the 32-byte X25519 shared secret against
    /// `peer_public`, rejecting low-order all-zero contributory failures.
    pub fn diffie_hellman(
        self,
        peer_public: &[u8; MESH_X25519_LEN],
    ) -> Result<[u8; MESH_X25519_LEN], CryptoError> {
        let peer = X25519PublicKey::from(*peer_public);
        let shared = self.secret.diffie_hellman(&peer);
        if !shared.was_contributory() {
            return Err(CryptoError::InvalidPublicKey {
                reason: "non-contributory X25519 peer public key",
            });
        }
        Ok(shared.to_bytes())
    }
}

fn fill_os_random(out: &mut [u8; 32]) -> Result<(), CryptoError> {
    // Derive 32 bytes of fresh OS CSPRNG entropy via `x25519_dalek`'s `getrandom` feature
    // (already enabled in `antelope-crypto`) without introducing extra crate dependencies.
    let a = EphemeralSecret::random();
    let b = EphemeralSecret::random();
    let pub_a = X25519PublicKey::from(&a).to_bytes();
    let pub_b = X25519PublicKey::from(&b).to_bytes();
    let dh = a.diffie_hellman(&X25519PublicKey::from(pub_b));
    let mut h = <sha2::Sha256 as sha2::Digest>::new();
    sha2::Digest::update(&mut h, b"antelope-ha-mesh-keygen-v1");
    sha2::Digest::update(&mut h, pub_a);
    sha2::Digest::update(&mut h, pub_b);
    sha2::Digest::update(&mut h, dh.as_bytes());
    out.copy_from_slice(&sha2::Digest::finalize(h));
    Ok(())
}

fn encode_hex(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let raw = hex.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(raw[i * 2])?;
        let lo = hex_nibble(raw[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mesh_identity_roundtrip_sign_and_verify() {
        let sk = MeshIdentitySecret::generate().expect("generate mesh key");
        let pk = sk.public_key();
        let sk2 = MeshIdentitySecret::from_str_hex(&sk.to_prefixed_hex()).expect("parse sk");
        let pk2 = MeshIdentityPublic::from_str_hex(&pk.to_prefixed_hex()).expect("parse pk");
        assert_eq!(pk, pk2);
        assert_eq!(sk2.public_key(), pk);

        let msg = b"antelope-ha-mesh-transcript";
        let sig = sk.sign(msg);
        pk2.verify(msg, &sig).expect("valid sig");
        assert!(pk2.verify(b"tampered", &sig).is_err());
    }

    #[test]
    fn mesh_ephemeral_x25519_agrees_and_rejects_zero() {
        let a = MeshEphemeralKeyPair::generate();
        let b = MeshEphemeralKeyPair::generate();
        let pa = *a.public_bytes();
        let pb = *b.public_bytes();
        let sa = a.diffie_hellman(&pb).expect("dh a");
        let sb = b.diffie_hellman(&pa).expect("dh b");
        assert_eq!(sa, sb);

        let c = MeshEphemeralKeyPair::generate();
        assert!(c.diffie_hellman(&[0u8; 32]).is_err());
    }
}

//! FIPS 203 `ML-KEM-768` / `ML-KEM-1024`, IETF TLS 1.3 hybrid **`X25519MLKEM768`** (`0x11ec`),
//! and CNSA 2.0 hybrid **`X25519MLKEM1024`** key encapsulation mechanisms.
//!
//! Wire layouts match `draft-ietf-tls-ecdhe-mlkem` verbatim:
//! - **`X25519MLKEM768` (`NamedGroup = 0x11ec`):**
//!   - Client key share (`1,216` B): `mlkem768_ek (1,184 B) || x25519_pk (32 B)`
//!   - Server key share (`1,120` B): `mlkem768_ct (1,088 B) || x25519_pk (32 B)`
//!   - Shared secret (`64` B):       `mlkem768_ss (32 B)    || x25519_ss (32 B)`
//! - **`X25519MLKEM1024` (CNSA 2.0 Category 5 hybrid):**
//!   - Client key share (`1,600` B): `mlkem1024_ek (1,568 B) || x25519_pk (32 B)`
//!   - Server key share (`1,600` B): `mlkem1024_ct (1,568 B) || x25519_pk (32 B)`
//!   - Shared secret (`64` B):       `mlkem1024_ss (32 B)    || x25519_ss (32 B)`
//!
//! Security invariants:
//! - Pure Rust (`ml-kem 0.3.4` + `x25519-dalek 3.0.0`), zero `unsafe` code.
//! - Every decapsulation key and shared secret implements `ZeroizeOnDrop` and redacts `Debug`.
//! - Rejects non-contributory (low-order / all-zero) X25519 shared secrets per RFC 8446 §7.4.2.

use ml_kem::{
    Ciphertext, Decapsulate, DecapsulationKey768, DecapsulationKey1024, Encapsulate,
    EncapsulationKey768, EncapsulationKey1024, Kem, KeyExport, MlKem768, MlKem1024,
};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::keys::CryptoError;

/// TLS 1.3 IANA `NamedGroup` codepoint for `X25519MLKEM768` (`0x11ec`).
pub const TLS_NAMED_GROUP_X25519MLKEM768: u16 = 0x11ec;

/// Raw byte length of an X25519 public key or Diffie-Hellman shared secret (`32` bytes).
pub const X25519_KEY_LEN: usize = 32;

/// Raw byte length of a FIPS 203 `ML-KEM-768` encapsulation key (`1,184` bytes).
pub const MLKEM768_EK_LEN: usize = 1184;

/// Raw byte length of a FIPS 203 `ML-KEM-768` ciphertext (`1,088` bytes).
pub const MLKEM768_CT_LEN: usize = 1088;

/// Raw byte length of a FIPS 203 `ML-KEM-1024` encapsulation key (`1,568` bytes).
pub const MLKEM1024_EK_LEN: usize = 1568;

/// Raw byte length of a FIPS 203 `ML-KEM-1024` ciphertext (`1,568` bytes).
pub const MLKEM1024_CT_LEN: usize = 1568;

/// Raw byte length of a standalone ML-KEM shared secret (`32` bytes).
pub const MLKEM_SHARED_SECRET_LEN: usize = 32;

/// Exact IETF `X25519MLKEM768` client key share length (`1184 + 32 = 1,216` bytes).
pub const X25519_MLKEM768_CLIENT_SHARE_LEN: usize = MLKEM768_EK_LEN + X25519_KEY_LEN;

/// Exact IETF `X25519MLKEM768` server key share length (`1088 + 32 = 1,120` bytes).
pub const X25519_MLKEM768_SERVER_SHARE_LEN: usize = MLKEM768_CT_LEN + X25519_KEY_LEN;

/// Exact IETF `X25519MLKEM768` combined shared secret length (`32 + 32 = 64` bytes).
pub const X25519_MLKEM768_SHARED_SECRET_LEN: usize = MLKEM_SHARED_SECRET_LEN + X25519_KEY_LEN;

/// Exact `X25519MLKEM1024` client key share length (`1568 + 32 = 1,600` bytes).
pub const X25519_MLKEM1024_CLIENT_SHARE_LEN: usize = MLKEM1024_EK_LEN + X25519_KEY_LEN;

/// Exact `X25519MLKEM1024` server key share length (`1568 + 32 = 1,600` bytes).
pub const X25519_MLKEM1024_SERVER_SHARE_LEN: usize = MLKEM1024_CT_LEN + X25519_KEY_LEN;

/// Exact `X25519MLKEM1024` combined shared secret length (`32 + 32 = 64` bytes).
pub const X25519_MLKEM1024_SHARED_SECRET_LEN: usize = MLKEM_SHARED_SECRET_LEN + X25519_KEY_LEN;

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

/// 32-byte FIPS 203 ML-KEM shared secret, zeroized on drop and redacted in `Debug`.
#[derive(Clone)]
pub struct MlKemSharedSecret([u8; MLKEM_SHARED_SECRET_LEN]);

impl MlKemSharedSecret {
    /// Returns the 32-byte shared secret slice.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; MLKEM_SHARED_SECRET_LEN] {
        &self.0
    }
}

impl Drop for MlKemSharedSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for MlKemSharedSecret {}

impl PartialEq for MlKemSharedSecret {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_slice(&self.0, &other.0)
    }
}

impl Eq for MlKemSharedSecret {}

impl core::fmt::Debug for MlKemSharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MlKemSharedSecret(<redacted>)")
    }
}

/// 64-byte hybrid KEM shared secret (`mlkem_ss(32) || x25519_ss(32)`), zeroized on drop
/// and strictly redacted in `Debug`.
#[derive(Clone)]
pub struct HybridSharedSecret([u8; X25519_MLKEM768_SHARED_SECRET_LEN]);

impl HybridSharedSecret {
    /// Returns the 64-byte combined shared secret (`mlkem_ss || x25519_ss`).
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; X25519_MLKEM768_SHARED_SECRET_LEN] {
        &self.0
    }

    /// Returns the leading 32-byte ML-KEM shared secret component.
    #[must_use]
    pub fn mlkem_part(&self) -> &[u8] {
        &self.0[..MLKEM_SHARED_SECRET_LEN]
    }

    /// Returns the trailing 32-byte X25519 Diffie-Hellman shared secret component.
    #[must_use]
    pub fn x25519_part(&self) -> &[u8] {
        &self.0[MLKEM_SHARED_SECRET_LEN..]
    }
}

impl Drop for HybridSharedSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for HybridSharedSecret {}

impl PartialEq for HybridSharedSecret {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_slice(&self.0, &other.0)
    }
}

impl Eq for HybridSharedSecret {}

impl core::fmt::Debug for HybridSharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HybridSharedSecret(<redacted>)")
    }
}

// ---------------------------------------------------------------------------
// Standalone FIPS 203 ML-KEM-768
// ---------------------------------------------------------------------------

/// Standalone FIPS 203 `ML-KEM-768` decapsulation key (`ZeroizeOnDrop`, redacted `Debug`).
pub struct MlKem768KeyPair {
    dk: DecapsulationKey768,
    ek_bytes: Box<[u8; MLKEM768_EK_LEN]>,
}

impl ZeroizeOnDrop for MlKem768KeyPair {}

impl core::fmt::Debug for MlKem768KeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MlKem768KeyPair(<redacted>)")
    }
}

impl MlKem768KeyPair {
    /// Generates a fresh random FIPS 203 `ML-KEM-768` keypair using the OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let (dk, ek) = MlKem768::generate_keypair();
        let raw_ek = ek.to_bytes();
        let mut ek_bytes = Box::new([0u8; MLKEM768_EK_LEN]);
        ek_bytes.copy_from_slice(raw_ek.as_slice());
        Self { dk, ek_bytes }
    }

    /// Returns the 1,184-byte `ML-KEM-768` encapsulation (public) key.
    #[must_use]
    pub fn encapsulation_key_bytes(&self) -> &[u8; MLKEM768_EK_LEN] {
        &self.ek_bytes
    }

    /// Decapsulates a 1,088-byte `ML-KEM-768` ciphertext into a 32-byte [`MlKemSharedSecret`].
    pub fn decapsulate(&self, ct_bytes: &[u8]) -> Result<MlKemSharedSecret, CryptoError> {
        if ct_bytes.len() != MLKEM768_CT_LEN {
            return Err(CryptoError::InvalidLength {
                kind: "ML-KEM-768 ciphertext",
                expected: MLKEM768_CT_LEN,
                actual: ct_bytes.len(),
            });
        }
        let ct = Ciphertext::<MlKem768>::try_from(ct_bytes).map_err(|_| {
            CryptoError::InvalidSignature {
                reason: "invalid ML-KEM-768 ciphertext length",
            }
        })?;
        let mut ss = self.dk.decapsulate(&ct);
        let mut out = [0u8; MLKEM_SHARED_SECRET_LEN];
        out.copy_from_slice(ss.as_slice());
        ss.zeroize();
        Ok(MlKemSharedSecret(out))
    }
}

/// Encapsulates a fresh 32-byte shared secret to a 1,184-byte `ML-KEM-768` encapsulation key.
pub fn mlkem768_encapsulate(
    ek_bytes: &[u8],
) -> Result<(Box<[u8; MLKEM768_CT_LEN]>, MlKemSharedSecret), CryptoError> {
    if ek_bytes.len() != MLKEM768_EK_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "ML-KEM-768 encapsulation key",
            expected: MLKEM768_EK_LEN,
            actual: ek_bytes.len(),
        });
    }
    let ek_arr = ml_kem::Key::<EncapsulationKey768>::try_from(ek_bytes).map_err(|_| {
        CryptoError::InvalidPublicKey {
            reason: "invalid ML-KEM-768 encapsulation key length",
        }
    })?;
    let ek = EncapsulationKey768::new(&ek_arr).map_err(|_| CryptoError::InvalidPublicKey {
        reason: "ML-KEM-768 encapsulation key failed FIPS 203 modulus validation",
    })?;
    let (ct, mut ss) = ek.encapsulate();
    let mut ct_out = Box::new([0u8; MLKEM768_CT_LEN]);
    ct_out.copy_from_slice(ct.as_slice());
    let mut ss_out = [0u8; MLKEM_SHARED_SECRET_LEN];
    ss_out.copy_from_slice(ss.as_slice());
    ss.zeroize();
    Ok((ct_out, MlKemSharedSecret(ss_out)))
}

// ---------------------------------------------------------------------------
// Standalone FIPS 203 ML-KEM-1024 (CNSA 2.0 Category 5)
// ---------------------------------------------------------------------------

/// Standalone FIPS 203 `ML-KEM-1024` decapsulation key (`ZeroizeOnDrop`, redacted `Debug`).
pub struct MlKem1024KeyPair {
    dk: DecapsulationKey1024,
    ek_bytes: Box<[u8; MLKEM1024_EK_LEN]>,
}

impl ZeroizeOnDrop for MlKem1024KeyPair {}

impl core::fmt::Debug for MlKem1024KeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MlKem1024KeyPair(<redacted>)")
    }
}

impl MlKem1024KeyPair {
    /// Generates a fresh random FIPS 203 `ML-KEM-1024` keypair using the OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let (dk, ek) = MlKem1024::generate_keypair();
        let raw_ek = ek.to_bytes();
        let mut ek_bytes = Box::new([0u8; MLKEM1024_EK_LEN]);
        ek_bytes.copy_from_slice(raw_ek.as_slice());
        Self { dk, ek_bytes }
    }

    /// Returns the 1,568-byte `ML-KEM-1024` encapsulation (public) key.
    #[must_use]
    pub fn encapsulation_key_bytes(&self) -> &[u8; MLKEM1024_EK_LEN] {
        &self.ek_bytes
    }

    /// Decapsulates a 1,568-byte `ML-KEM-1024` ciphertext into a 32-byte [`MlKemSharedSecret`].
    pub fn decapsulate(&self, ct_bytes: &[u8]) -> Result<MlKemSharedSecret, CryptoError> {
        if ct_bytes.len() != MLKEM1024_CT_LEN {
            return Err(CryptoError::InvalidLength {
                kind: "ML-KEM-1024 ciphertext",
                expected: MLKEM1024_CT_LEN,
                actual: ct_bytes.len(),
            });
        }
        let ct = Ciphertext::<MlKem1024>::try_from(ct_bytes).map_err(|_| {
            CryptoError::InvalidSignature {
                reason: "invalid ML-KEM-1024 ciphertext length",
            }
        })?;
        let mut ss = self.dk.decapsulate(&ct);
        let mut out = [0u8; MLKEM_SHARED_SECRET_LEN];
        out.copy_from_slice(ss.as_slice());
        ss.zeroize();
        Ok(MlKemSharedSecret(out))
    }
}

/// Encapsulates a fresh 32-byte shared secret to a 1,568-byte `ML-KEM-1024` encapsulation key.
pub fn mlkem1024_encapsulate(
    ek_bytes: &[u8],
) -> Result<(Box<[u8; MLKEM1024_CT_LEN]>, MlKemSharedSecret), CryptoError> {
    if ek_bytes.len() != MLKEM1024_EK_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "ML-KEM-1024 encapsulation key",
            expected: MLKEM1024_EK_LEN,
            actual: ek_bytes.len(),
        });
    }
    let ek_arr = ml_kem::Key::<EncapsulationKey1024>::try_from(ek_bytes).map_err(|_| {
        CryptoError::InvalidPublicKey {
            reason: "invalid ML-KEM-1024 encapsulation key length",
        }
    })?;
    let ek = EncapsulationKey1024::new(&ek_arr).map_err(|_| CryptoError::InvalidPublicKey {
        reason: "ML-KEM-1024 encapsulation key failed FIPS 203 modulus validation",
    })?;
    let (ct, mut ss) = ek.encapsulate();
    let mut ct_out = Box::new([0u8; MLKEM1024_CT_LEN]);
    ct_out.copy_from_slice(ct.as_slice());
    let mut ss_out = [0u8; MLKEM_SHARED_SECRET_LEN];
    ss_out.copy_from_slice(ss.as_slice());
    ss.zeroize();
    Ok((ct_out, MlKemSharedSecret(ss_out)))
}

// ---------------------------------------------------------------------------
// IETF TLS 1.3 Hybrid X25519MLKEM768 (NamedGroup 0x11ec)
// ---------------------------------------------------------------------------

/// IETF `X25519MLKEM768` (`0x11ec`) initiator (client) ephemeral keypair.
///
/// Client share layout (`1,216` B): `mlkem768_ek (1,184 B) || x25519_pk (32 B)`.
/// Server share layout (`1,120` B): `mlkem768_ct (1,088 B) || x25519_pk (32 B)`.
/// Shared secret (`64` B):          `mlkem768_ss (32 B)    || x25519_ss (32 B)`.
pub struct X25519MlKem768KeyPair {
    mlkem: MlKem768KeyPair,
    x25519_secret: X25519Secret,
    client_share: Box<[u8; X25519_MLKEM768_CLIENT_SHARE_LEN]>,
}

impl ZeroizeOnDrop for X25519MlKem768KeyPair {}

impl core::fmt::Debug for X25519MlKem768KeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("X25519MlKem768KeyPair(<redacted>)")
    }
}

impl X25519MlKem768KeyPair {
    /// Generates a fresh ephemeral `X25519MLKEM768` keypair using the OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mlkem = MlKem768KeyPair::generate();
        let x25519_secret = X25519Secret::random();
        let x25519_public = X25519PublicKey::from(&x25519_secret);
        let mut client_share = Box::new([0u8; X25519_MLKEM768_CLIENT_SHARE_LEN]);
        client_share[..MLKEM768_EK_LEN].copy_from_slice(mlkem.encapsulation_key_bytes());
        client_share[MLKEM768_EK_LEN..].copy_from_slice(x25519_public.as_bytes());
        Self {
            mlkem,
            x25519_secret,
            client_share,
        }
    }

    /// Returns the exact 1,216-byte IETF `X25519MLKEM768` client key share
    /// (`mlkem768_ek(1184) || x25519_pk(32)`).
    #[must_use]
    pub fn client_share(&self) -> &[u8; X25519_MLKEM768_CLIENT_SHARE_LEN] {
        &self.client_share
    }

    /// Decapsulates a 1,120-byte server share (`mlkem768_ct(1088) || x25519_pk(32)`) into the
    /// 64-byte hybrid shared secret (`mlkem768_ss(32) || x25519_ss(32)`).
    ///
    /// Rejects malformed share lengths and non-contributory (low-order / all-zero) X25519 keys.
    pub fn decapsulate(&self, server_share: &[u8]) -> Result<HybridSharedSecret, CryptoError> {
        if server_share.len() != X25519_MLKEM768_SERVER_SHARE_LEN {
            return Err(CryptoError::InvalidLength {
                kind: "X25519MLKEM768 server share",
                expected: X25519_MLKEM768_SERVER_SHARE_LEN,
                actual: server_share.len(),
            });
        }
        let mlkem_ss = self.mlkem.decapsulate(&server_share[..MLKEM768_CT_LEN])?;
        let mut peer_x25519_bytes = [0u8; X25519_KEY_LEN];
        peer_x25519_bytes.copy_from_slice(&server_share[MLKEM768_CT_LEN..]);
        let x25519_ss = self
            .x25519_secret
            .diffie_hellman(&X25519PublicKey::from(peer_x25519_bytes));
        if !x25519_ss.was_contributory() {
            return Err(CryptoError::InvalidPublicKey {
                reason: "non-contributory X25519 peer public key",
            });
        }
        let mut combined = [0u8; X25519_MLKEM768_SHARED_SECRET_LEN];
        combined[..MLKEM_SHARED_SECRET_LEN].copy_from_slice(mlkem_ss.as_bytes());
        combined[MLKEM_SHARED_SECRET_LEN..].copy_from_slice(x25519_ss.as_bytes());
        Ok(HybridSharedSecret(combined))
    }
}

/// Responder (server) encapsulation for IETF `X25519MLKEM768` (`0x11ec`).
///
/// Accepts a 1,216-byte client share (`mlkem768_ek || x25519_pk`) and returns:
/// - `1,120`-byte server share (`mlkem768_ct(1088) || x25519_pk(32)`),
/// - `64`-byte combined shared secret (`mlkem768_ss(32) || x25519_ss(32)`).
pub fn x25519_mlkem768_encapsulate(
    client_share: &[u8],
) -> Result<
    (
        Box<[u8; X25519_MLKEM768_SERVER_SHARE_LEN]>,
        HybridSharedSecret,
    ),
    CryptoError,
> {
    if client_share.len() != X25519_MLKEM768_CLIENT_SHARE_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "X25519MLKEM768 client share",
            expected: X25519_MLKEM768_CLIENT_SHARE_LEN,
            actual: client_share.len(),
        });
    }
    let (mlkem_ct, mlkem_ss) = mlkem768_encapsulate(&client_share[..MLKEM768_EK_LEN])?;
    let mut peer_x25519_bytes = [0u8; X25519_KEY_LEN];
    peer_x25519_bytes.copy_from_slice(&client_share[MLKEM768_EK_LEN..]);
    let server_x25519_secret = X25519Secret::random();
    let server_x25519_public = X25519PublicKey::from(&server_x25519_secret);
    let x25519_ss = server_x25519_secret.diffie_hellman(&X25519PublicKey::from(peer_x25519_bytes));
    if !x25519_ss.was_contributory() {
        return Err(CryptoError::InvalidPublicKey {
            reason: "non-contributory X25519 client public key",
        });
    }

    let mut server_share = Box::new([0u8; X25519_MLKEM768_SERVER_SHARE_LEN]);
    server_share[..MLKEM768_CT_LEN].copy_from_slice(mlkem_ct.as_slice());
    server_share[MLKEM768_CT_LEN..].copy_from_slice(server_x25519_public.as_bytes());

    let mut combined = [0u8; X25519_MLKEM768_SHARED_SECRET_LEN];
    combined[..MLKEM_SHARED_SECRET_LEN].copy_from_slice(mlkem_ss.as_bytes());
    combined[MLKEM_SHARED_SECRET_LEN..].copy_from_slice(x25519_ss.as_bytes());

    Ok((server_share, HybridSharedSecret(combined)))
}

// ---------------------------------------------------------------------------
// CNSA 2.0 Category 5 Hybrid X25519MLKEM1024
// ---------------------------------------------------------------------------

/// CNSA 2.0 Category 5 hybrid `X25519MLKEM1024` initiator keypair.
///
/// Client share layout (`1,600` B): `mlkem1024_ek (1,568 B) || x25519_pk (32 B)`.
/// Server share layout (`1,600` B): `mlkem1024_ct (1,568 B) || x25519_pk (32 B)`.
/// Shared secret (`64` B):          `mlkem1024_ss (32 B)    || x25519_ss (32 B)`.
pub struct X25519MlKem1024KeyPair {
    mlkem: MlKem1024KeyPair,
    x25519_secret: X25519Secret,
    client_share: Box<[u8; X25519_MLKEM1024_CLIENT_SHARE_LEN]>,
}

impl ZeroizeOnDrop for X25519MlKem1024KeyPair {}

impl core::fmt::Debug for X25519MlKem1024KeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("X25519MlKem1024KeyPair(<redacted>)")
    }
}

impl X25519MlKem1024KeyPair {
    /// Generates a fresh ephemeral `X25519MLKEM1024` keypair using the OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mlkem = MlKem1024KeyPair::generate();
        let x25519_secret = X25519Secret::random();
        let x25519_public = X25519PublicKey::from(&x25519_secret);
        let mut client_share = Box::new([0u8; X25519_MLKEM1024_CLIENT_SHARE_LEN]);
        client_share[..MLKEM1024_EK_LEN].copy_from_slice(mlkem.encapsulation_key_bytes());
        client_share[MLKEM1024_EK_LEN..].copy_from_slice(x25519_public.as_bytes());
        Self {
            mlkem,
            x25519_secret,
            client_share,
        }
    }

    /// Returns the 1,600-byte `X25519MLKEM1024` client key share
    /// (`mlkem1024_ek(1568) || x25519_pk(32)`).
    #[must_use]
    pub fn client_share(&self) -> &[u8; X25519_MLKEM1024_CLIENT_SHARE_LEN] {
        &self.client_share
    }

    /// Decapsulates a 1,600-byte server share (`mlkem1024_ct(1568) || x25519_pk(32)`) into the
    /// 64-byte hybrid shared secret (`mlkem1024_ss(32) || x25519_ss(32)`).
    pub fn decapsulate(&self, server_share: &[u8]) -> Result<HybridSharedSecret, CryptoError> {
        if server_share.len() != X25519_MLKEM1024_SERVER_SHARE_LEN {
            return Err(CryptoError::InvalidLength {
                kind: "X25519MLKEM1024 server share",
                expected: X25519_MLKEM1024_SERVER_SHARE_LEN,
                actual: server_share.len(),
            });
        }
        let mlkem_ss = self.mlkem.decapsulate(&server_share[..MLKEM1024_CT_LEN])?;
        let mut peer_x25519_bytes = [0u8; X25519_KEY_LEN];
        peer_x25519_bytes.copy_from_slice(&server_share[MLKEM1024_CT_LEN..]);
        let x25519_ss = self
            .x25519_secret
            .diffie_hellman(&X25519PublicKey::from(peer_x25519_bytes));
        if !x25519_ss.was_contributory() {
            return Err(CryptoError::InvalidPublicKey {
                reason: "non-contributory X25519 peer public key",
            });
        }
        let mut combined = [0u8; X25519_MLKEM1024_SHARED_SECRET_LEN];
        combined[..MLKEM_SHARED_SECRET_LEN].copy_from_slice(mlkem_ss.as_bytes());
        combined[MLKEM_SHARED_SECRET_LEN..].copy_from_slice(x25519_ss.as_bytes());
        Ok(HybridSharedSecret(combined))
    }
}

/// Responder (server) encapsulation for CNSA 2.0 hybrid `X25519MLKEM1024`.
///
/// Accepts a 1,600-byte client share (`mlkem1024_ek || x25519_pk`) and returns:
/// - `1,600`-byte server share (`mlkem1024_ct(1568) || x25519_pk(32)`),
/// - `64`-byte combined shared secret (`mlkem1024_ss(32) || x25519_ss(32)`).
pub fn x25519_mlkem1024_encapsulate(
    client_share: &[u8],
) -> Result<
    (
        Box<[u8; X25519_MLKEM1024_SERVER_SHARE_LEN]>,
        HybridSharedSecret,
    ),
    CryptoError,
> {
    if client_share.len() != X25519_MLKEM1024_CLIENT_SHARE_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "X25519MLKEM1024 client share",
            expected: X25519_MLKEM1024_CLIENT_SHARE_LEN,
            actual: client_share.len(),
        });
    }
    let (mlkem_ct, mlkem_ss) = mlkem1024_encapsulate(&client_share[..MLKEM1024_EK_LEN])?;
    let mut peer_x25519_bytes = [0u8; X25519_KEY_LEN];
    peer_x25519_bytes.copy_from_slice(&client_share[MLKEM1024_EK_LEN..]);
    let server_x25519_secret = X25519Secret::random();
    let server_x25519_public = X25519PublicKey::from(&server_x25519_secret);
    let x25519_ss = server_x25519_secret.diffie_hellman(&X25519PublicKey::from(peer_x25519_bytes));
    if !x25519_ss.was_contributory() {
        return Err(CryptoError::InvalidPublicKey {
            reason: "non-contributory X25519 client public key",
        });
    }

    let mut server_share = Box::new([0u8; X25519_MLKEM1024_SERVER_SHARE_LEN]);
    server_share[..MLKEM1024_CT_LEN].copy_from_slice(mlkem_ct.as_slice());
    server_share[MLKEM1024_CT_LEN..].copy_from_slice(server_x25519_public.as_bytes());

    let mut combined = [0u8; X25519_MLKEM1024_SHARED_SECRET_LEN];
    combined[..MLKEM_SHARED_SECRET_LEN].copy_from_slice(mlkem_ss.as_bytes());
    combined[MLKEM_SHARED_SECRET_LEN..].copy_from_slice(x25519_ss.as_bytes());

    Ok((server_share, HybridSharedSecret(combined)))
}

//! Authenticated, encrypted per-node threshold share vault (`ChaCha20-Poly1305` +
//! `PBKDF2-HMAC-SHA256`) with atomic persistence and zero-plaintext-on-disk guarantees.
//!
//! Each MPC node persists ONLY its own `KeyShare` across the 3 domains (`Secp256k1`, `Ed25519`,
//! `Bls12381G2`). Any single-bit tamper or wrong passphrase fails closed on load, and every loaded
//! share is immediately verified against its Feldman VSS commitments.

use std::collections::BTreeMap;
use std::fs;
use std::num::NonZeroU32;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::pbkdf2::{self, PBKDF2_HMAC_SHA256};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::curve::{Bls12381G2, Ed25519, MpcCurve, Secp256k1};
use crate::dkg::KeyShare;
use crate::error::{MpcError, MpcResult};

const VAULT_VERSION: u32 = 1;
const VAULT_AAD: &[u8] = b"antelope-mpc-encrypted-vault/v1";
const PBKDF2_ITERS: u32 = 100_000;

/// In-memory bundle of a single MPC node's 3-domain threshold shares at one epoch.
pub struct NodeKeyBundle {
    /// Participant ID (`1..=n`).
    pub participant_id: u16,
    /// Reconstruction threshold `t`.
    pub threshold: u16,
    /// Ordered committee IDs.
    pub participants: Vec<u16>,
    /// Key epoch.
    pub epoch: u64,
    /// Domain 0 secp256k1 share.
    pub ecdsa: KeyShare<Secp256k1>,
    /// Domain 1 Ed25519 share.
    pub ed25519: KeyShare<Ed25519>,
    /// Domain 2 BLS12-381 G2 share.
    pub bls: KeyShare<Bls12381G2>,
}

impl NodeKeyBundle {
    /// Validates internal consistency and Feldman VSS across all 3 shares.
    pub fn verify(&self) -> MpcResult<()> {
        self.ecdsa.verify_feldman()?;
        self.ed25519.verify_feldman()?;
        self.bls.verify_feldman()?;
        if self.ecdsa.participant_id != self.participant_id
            || self.ed25519.participant_id != self.participant_id
            || self.bls.participant_id != self.participant_id
        {
            return Err(MpcError::Verification(
                "vault shares have mismatched participant_id".into(),
            ));
        }
        if self.ecdsa.threshold != self.threshold
            || self.ed25519.threshold != self.threshold
            || self.bls.threshold != self.threshold
        {
            return Err(MpcError::Verification(
                "vault shares have mismatched threshold".into(),
            ));
        }
        if self.ecdsa.participants != self.participants
            || self.ed25519.participants != self.participants
            || self.bls.participants != self.participants
        {
            return Err(MpcError::Verification(
                "vault shares have mismatched committee lists".into(),
            ));
        }
        if self.ecdsa.epoch != self.epoch
            || self.ed25519.epoch != self.epoch
            || self.bls.epoch != self.epoch
        {
            return Err(MpcError::Verification(
                "vault shares have mismatched epochs".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct SerializedShare {
    participant_id: u16,
    threshold: u16,
    participants: Vec<u16>,
    epoch: u64,
    group_public_key_hex: String,
    feldman_commitments_hex: Vec<String>,
    public_key_shares_hex: BTreeMap<u16, String>,
    secret_share_hex: String,
}

impl SerializedShare {
    fn from_key_share<C: MpcCurve>(ks: &KeyShare<C>) -> Self {
        Self {
            participant_id: ks.participant_id,
            threshold: ks.threshold,
            participants: ks.participants.clone(),
            epoch: ks.epoch,
            group_public_key_hex: C::point_to_hex(&ks.group_public_key),
            feldman_commitments_hex: ks.feldman_commitments.iter().map(C::point_to_hex).collect(),
            public_key_shares_hex: ks
                .public_key_shares
                .iter()
                .map(|(&id, p)| (id, C::point_to_hex(p)))
                .collect(),
            secret_share_hex: C::scalar_to_hex(&ks.secret_share()),
        }
    }

    fn into_key_share<C: MpcCurve>(mut self) -> MpcResult<KeyShare<C>> {
        let group_public_key = C::point_from_hex(&self.group_public_key_hex)?;
        let feldman_commitments = self
            .feldman_commitments_hex
            .iter()
            .map(|h| C::point_from_hex(h))
            .collect::<MpcResult<Vec<_>>>()?;
        let mut public_key_shares = BTreeMap::new();
        for (&id, h) in &self.public_key_shares_hex {
            public_key_shares.insert(id, C::point_from_hex(h)?);
        }
        let secret_share = C::scalar_from_hex(&self.secret_share_hex)?;
        self.secret_share_hex.zeroize();
        KeyShare::from_parts(
            self.participant_id,
            self.threshold,
            self.participants,
            self.epoch,
            group_public_key,
            feldman_commitments,
            public_key_shares,
            secret_share,
        )
    }
}

#[derive(Serialize, Deserialize)]
struct PlainVaultPayload {
    participant_id: u16,
    threshold: u16,
    participants: Vec<u16>,
    epoch: u64,
    ecdsa: SerializedShare,
    ed25519: SerializedShare,
    bls: SerializedShare,
}

#[derive(Serialize, Deserialize)]
struct VaultEnvelopeFile {
    version: u32,
    kdf: String,
    iterations: u32,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

fn derive_vault_key(passphrase: &str, salt: &[u8; 32], iterations: u32) -> MpcResult<[u8; 32]> {
    if passphrase.is_empty() {
        return Err(MpcError::InvalidParameters(
            "vault passphrase cannot be empty".into(),
        ));
    }
    let iters = NonZeroU32::new(iterations)
        .ok_or_else(|| MpcError::InvalidParameters("PBKDF2 iterations must be > 0".into()))?;
    let mut key = [0u8; 32];
    pbkdf2::derive(
        PBKDF2_HMAC_SHA256,
        iters,
        salt,
        passphrase.as_bytes(),
        &mut key,
    );
    Ok(key)
}

/// Encrypts `bundle` with `ChaCha20-Poly1305` and writes it atomically to `path` (`0600` on Unix).
pub fn save_encrypted_vault(
    path: &Path,
    passphrase: &str,
    bundle: &NodeKeyBundle,
) -> MpcResult<()> {
    bundle.verify()?;
    let payload = PlainVaultPayload {
        participant_id: bundle.participant_id,
        threshold: bundle.threshold,
        participants: bundle.participants.clone(),
        epoch: bundle.epoch,
        ecdsa: SerializedShare::from_key_share(&bundle.ecdsa),
        ed25519: SerializedShare::from_key_share(&bundle.ed25519),
        bls: SerializedShare::from_key_share(&bundle.bls),
    };
    let mut plaintext = serde_json::to_vec(&payload)
        .map_err(|e| MpcError::Encoding(format!("serialize vault payload: {e}")))?;

    let mut salt = [0u8; 32];
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut salt).map_err(|e| MpcError::Rng(e.to_string()))?;
    getrandom::fill(&mut nonce_bytes).map_err(|e| MpcError::Rng(e.to_string()))?;

    let mut key_bytes = derive_vault_key(passphrase, &salt, PBKDF2_ITERS)?;
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key_bytes)
        .map_err(|_| MpcError::Protocol("failed to initialize ChaCha20-Poly1305 key".into()))?;
    key_bytes.zeroize();
    let key = LessSafeKey::new(unbound);

    let mut in_out = plaintext.clone();
    plaintext.zeroize();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(VAULT_AAD),
        &mut in_out,
    )
    .map_err(|_| MpcError::Protocol("vault AEAD seal failed".into()))?;

    let env = VaultEnvelopeFile {
        version: VAULT_VERSION,
        kdf: "pbkdf2-hmac-sha256".into(),
        iterations: PBKDF2_ITERS,
        salt_b64: B64.encode(salt),
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(&in_out),
    };
    let serialized = serde_json::to_vec_pretty(&env)
        .map_err(|e| MpcError::Encoding(format!("serialize vault envelope: {e}")))?;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| MpcError::Protocol(format!("create vault dir failed: {e}")))?;
    }
    let tmp = path.with_extension("vault.tmp");
    {
        use std::io::Write;
        let mut f = fs::File::create(&tmp)
            .map_err(|e| MpcError::Protocol(format!("create temp vault failed: {e}")))?;
        f.write_all(&serialized)
            .map_err(|e| MpcError::Protocol(format!("write temp vault failed: {e}")))?;
        f.sync_all()
            .map_err(|e| MpcError::Protocol(format!("fsync temp vault failed: {e}")))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        MpcError::Protocol(format!("atomic vault rename failed: {e}"))
    })?;
    Ok(())
}

/// Decrypts, authenticates, and Feldman-verifies a [`NodeKeyBundle`] from `path`.
pub fn load_encrypted_vault(path: &Path, passphrase: &str) -> MpcResult<NodeKeyBundle> {
    let raw = fs::read(path).map_err(|e| MpcError::Protocol(format!("read vault failed: {e}")))?;
    let env: VaultEnvelopeFile = serde_json::from_slice(&raw)
        .map_err(|e| MpcError::Encoding(format!("malformed vault envelope: {e}")))?;
    if env.version != VAULT_VERSION || env.kdf != "pbkdf2-hmac-sha256" {
        return Err(MpcError::Encoding(format!(
            "unsupported vault version/kdf ({}, {})",
            env.version, env.kdf
        )));
    }
    if env.iterations < 10_000 {
        return Err(MpcError::Verification(
            "vault PBKDF2 iteration count below minimum security floor".into(),
        ));
    }
    let salt: [u8; 32] = B64
        .decode(&env.salt_b64)
        .map_err(|e| MpcError::Encoding(format!("vault salt base64: {e}")))?
        .try_into()
        .map_err(|_| MpcError::Encoding("vault salt must be 32 bytes".into()))?;
    let nonce_bytes: [u8; 12] = B64
        .decode(&env.nonce_b64)
        .map_err(|e| MpcError::Encoding(format!("vault nonce base64: {e}")))?
        .try_into()
        .map_err(|_| MpcError::Encoding("vault nonce must be 12 bytes".into()))?;
    let mut ciphertext = B64
        .decode(&env.ciphertext_b64)
        .map_err(|e| MpcError::Encoding(format!("vault ciphertext base64: {e}")))?;

    let mut key_bytes = derive_vault_key(passphrase, &salt, env.iterations)?;
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key_bytes)
        .map_err(|_| MpcError::Protocol("failed to initialize ChaCha20-Poly1305 key".into()))?;
    key_bytes.zeroize();
    let key = LessSafeKey::new(unbound);

    let plain_len = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(VAULT_AAD),
            &mut ciphertext,
        )
        .map_err(|_| {
            MpcError::Verification(
                "vault decryption failed (wrong passphrase or tampered file)".into(),
            )
        })?
        .len();
    let parsed: Result<PlainVaultPayload, _> = serde_json::from_slice(&ciphertext[..plain_len]);
    ciphertext.zeroize();
    let payload = parsed.map_err(|e| MpcError::Encoding(format!("vault payload JSON: {e}")))?;

    let bundle = NodeKeyBundle {
        participant_id: payload.participant_id,
        threshold: payload.threshold,
        participants: payload.participants,
        epoch: payload.epoch,
        ecdsa: payload.ecdsa.into_key_share()?,
        ed25519: payload.ed25519.into_key_share()?,
        bls: payload.bls.into_key_share()?,
    };
    bundle.verify()?;
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkg::run_pedersen_dkg;

    #[test]
    fn encrypted_vault_roundtrips_and_rejects_wrong_passphrase_or_tamper() {
        let p = [1u16, 2, 3];
        let k1 = run_pedersen_dkg::<Secp256k1>(2, &p, 0).unwrap();
        let ed = run_pedersen_dkg::<Ed25519>(2, &p, 0).unwrap();
        let bls = run_pedersen_dkg::<Bls12381G2>(2, &p, 0).unwrap();

        let bundle = NodeKeyBundle {
            participant_id: 1,
            threshold: 2,
            participants: p.to_vec(),
            epoch: 0,
            ecdsa: k1[0].clone(),
            ed25519: ed[0].clone(),
            bls: bls[0].clone(),
        };

        let dir =
            std::env::temp_dir().join(format!("antelope-mpc-vault-test-{}", std::process::id()));
        let path = dir.join("node1.vault.json");
        save_encrypted_vault(&path, "strong-test-passphrase!", &bundle).unwrap();

        // Plaintext secret hex MUST NOT appear anywhere on disk!
        let disk = fs::read_to_string(&path).unwrap();
        assert!(!disk.contains(&Secp256k1::scalar_to_hex(&bundle.ecdsa.secret_share())));
        assert!(!disk.contains(&Ed25519::scalar_to_hex(&bundle.ed25519.secret_share())));

        // Round-trip load matches bit-for-bit.
        let loaded = load_encrypted_vault(&path, "strong-test-passphrase!").unwrap();
        assert_eq!(loaded.ecdsa.secret_share(), bundle.ecdsa.secret_share());
        assert_eq!(loaded.ed25519.secret_share(), bundle.ed25519.secret_share());
        assert_eq!(loaded.bls.secret_share(), bundle.bls.secret_share());

        // Wrong passphrase fails closed.
        assert!(load_encrypted_vault(&path, "wrong-passphrase").is_err());

        // 1-bit tamper fails AEAD auth tag!
        let mut raw = fs::read_to_string(&path).unwrap();
        let idx = raw.find("ciphertext_b64").unwrap() + 20;
        let ch = raw.as_bytes()[idx];
        let flipped = if ch == b'A' { b'B' } else { b'A' };
        let mut bytes = raw.into_bytes();
        bytes[idx] = flipped;
        raw = String::from_utf8(bytes).unwrap();
        fs::write(&path, raw).unwrap();
        assert!(load_encrypted_vault(&path, "strong-test-passphrase!").is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}

//! Domain 3: Native Bitcoin Taproot (BIP-340 Schnorr / FROST on `secp256k1` + BIP-341 `TapTweak`).
//!
//! Re-uses the committee's shared `secp256k1` DKG/reshared key shares with strict KDF domain
//! separation ([`crate::kdf::derive_taproot_tweak`]), producing standard 64-byte BIP-340 Schnorr
//! signatures (`r_x || s`) independently verified via [`antelope_crypto::verify_schnorr_bip340`]
//! (`k256::schnorr::VerifyingKey::verify_raw`).
//!
//! Protocol summary:
//! 1. **Domain-isolated internal key:** `P_int = Y + eps_taproot * G`, lifted to even `y`
//!    (`P_even = sigma_1 * P_int`).
//! 2. **Optional BIP-341 TapTweak:**
//!    - `KeyPathOnly` (default): `t = tagged_hash("TapTweak", x(P_even))`
//!    - `ScriptTree { merkle_root }`: `t = tagged_hash("TapTweak", x(P_even) || merkle_root)`
//!    - `Untweaked`: `t = 0`
//!
//!    Tweaked output key `Q_raw = P_even + t * G`, lifted to even `y` (`Q_even = sigma_2 * Q_raw`),
//!    giving unified effective shares `s_eff_i = (sigma_1 * sigma_2) * s_i + (sigma_1 * sigma_2 * eps + sigma_2 * t)`.
//! 3. **Round 1 (`frost_bip340_round1_commit`):** Single-use hedged `(d_i, e_i)` nonces derived via
//!    BIP-340 `BIP0340/aux` & `BIP0340/nonce` tagged hashes mixed with fresh OS entropy and the
//!    signer's secret share; consumed by value and zeroized on `Drop`.
//! 4. **Round 2 (`frost_bip340_round2_sign_share`):** RFC 9591 binding factors `rho_i`, group
//!    commitment `R = sum(D_i + rho_i * E_i)`, even-Y nonce lift `sigma_R in {+1, -1}`, BIP-340
//!    challenge `c = tagged_hash("BIP0340/challenge", x(R) || x(Q_even) || message) mod n`, and
//!    share `z_i = sigma_R * (d_i + rho_i * e_i) + lambda_i * s_eff_i * c`.
//! 5. **Aggregation (`frost_bip340_aggregate_and_verify`):** Per-share verification
//!    `z_i * G == sigma_R * R_i + (c * lambda_i) * Y_eff_i` blaming cheating participants by ID,
//!    followed by fail-closed verification via [`antelope_crypto::verify_schnorr_bip340`].

use std::collections::BTreeMap;
use std::fmt;

use antelope_crypto::verify_schnorr_bip340;
use k256::elliptic_curve::ops::Reduce;
use k256::{FieldBytes, ProjectivePoint, Scalar};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::cross_chain::{taproot_mainnet_address, taproot_script_pubkey, taproot_testnet_address};
use crate::curve::{MpcCurve, Secp256k1, lagrange_at_zero, validate_signer_set};
use crate::dkg::KeyShare;
use crate::error::{MpcError, MpcResult};
use crate::kdf::{derive_secp256k1_child_pk, secp256k1_tweak_scalar};

/// RFC 9591 ciphersuite context string for Taproot BIP-340 FROST on `secp256k1`.
pub const FROST_BIP340_CONTEXT: &[u8] = b"FROST-secp256k1-SHA256-TR-v1";

/// BIP-340 tagged hash `SHA-256(SHA-256(tag) || SHA-256(tag) || chunks...)`.
#[must_use]
pub fn bip340_tagged_hash(tag: &str, chunks: &[&[u8]]) -> [u8; 32] {
    let tag_hash: [u8; 32] = Sha256::digest(tag.as_bytes()).into();
    let mut h = Sha256::new();
    h.update(tag_hash);
    h.update(tag_hash);
    for chunk in chunks {
        h.update(chunk);
    }
    h.finalize().into()
}

fn scalar_from_hash_mod_n(digest: &[u8; 32]) -> Scalar {
    let fb = FieldBytes::from(*digest);
    <Scalar as Reduce<FieldBytes>>::reduce(&fb)
}

fn h1_rho(parts: &[&[u8]]) -> Scalar {
    let mut h = Sha256::new();
    h.update(FROST_BIP340_CONTEXT);
    h.update(b"rho");
    for p in parts {
        h.update(p);
    }
    let out: [u8; 32] = h.finalize().into();
    scalar_from_hash_mod_n(&out)
}

fn h4_msg(message: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(FROST_BIP340_CONTEXT);
    h.update(b"msg");
    h.update(message);
    h.finalize().into()
}

fn h5_com(encoded_commitments: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(FROST_BIP340_CONTEXT);
    h.update(b"com");
    h.update(encoded_commitments);
    h.finalize().into()
}

fn id_scalar_be(id: u16) -> [u8; 32] {
    Scalar::from(u64::from(id)).to_bytes().into()
}

/// Extracts `(x_only_32, y_is_odd)` from a non-identity `secp256k1` point.
fn point_xonly_and_parity(pt: &ProjectivePoint) -> MpcResult<([u8; 32], bool)> {
    if *pt == ProjectivePoint::IDENTITY {
        return Err(MpcError::Protocol(
            "degenerate identity secp256k1 point in BIP-340".into(),
        ));
    }
    let sec1 = Secp256k1::point_to_bytes(pt);
    if sec1.len() != 33 || (sec1[0] != 0x02 && sec1[0] != 0x03) {
        return Err(MpcError::Encoding(
            "unexpected secp256k1 compressed SEC1 encoding".into(),
        ));
    }
    let mut x = [0u8; 32];
    x.copy_from_slice(&sec1[1..33]);
    Ok((x, sec1[0] == 0x03))
}

/// Lifts a 32-byte x-only public key to its unique even-`y` curve point (`lift_x(x)`).
pub fn lift_x_even(xonly: &[u8; 32]) -> MpcResult<ProjectivePoint> {
    let mut sec1 = [0u8; 33];
    sec1[0] = 0x02;
    sec1[1..33].copy_from_slice(xonly);
    let pt = Secp256k1::point_from_bytes(&sec1)?;
    if pt == ProjectivePoint::IDENTITY {
        return Err(MpcError::Encoding(
            "x-only key lifted to point at infinity".into(),
        ));
    }
    Ok(pt)
}

/// BIP-341 Taproot tweaking policy for Domain 3 derivation and signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum TaprootTweakMode {
    /// Standard BIP-341 key-path-only spend (`t = tagged_hash("TapTweak", internal_x)`).
    #[default]
    KeyPathOnly,
    /// BIP-341 key-path spend committing to a 32-byte Tapscript Merkle root
    /// (`t = tagged_hash("TapTweak", internal_x || merkle_root)`).
    ScriptTree {
        /// 32-byte Tapscript Merkle root.
        merkle_root: [u8; 32],
    },
    /// Raw BIP-340 Schnorr directly on the domain-isolated internal x-only key (no BIP-341 tweak).
    Untweaked,
}

/// Complete BIP-340 / BIP-341 derived Taproot key bundle & Bech32m addresses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivedTaprootKey {
    /// 32-byte x-only internal public key `x(P_even)` before BIP-341 `TapTweak`.
    pub internal_xonly: [u8; 32],
    /// 32-byte x-only output public key `x(Q)` (BIP-340 verifying key & Taproot witness program).
    pub output_xonly: [u8; 32],
    /// Parity of the tweaked output point `Q = P_even + t*G` (`true` iff `y(Q)` is odd).
    pub output_y_is_odd: bool,
    /// BIP-341 `TapTweak` 32-byte scalar when tweaked (`None` for [`TaprootTweakMode::Untweaked`]).
    pub taptweak_bytes: Option<[u8; 32]>,
    /// Applied tweaking policy.
    pub mode: TaprootTweakMode,
    /// Mainnet Bech32m Taproot address (`bc1p...`).
    pub mainnet_address: String,
    /// Testnet/Signet Bech32m Taproot address (`tb1p...`).
    pub testnet_address: String,
    /// 34-byte BIP-341 SegWit v1 `scriptPubKey` (`0x51 0x20 || output_xonly`).
    pub script_pubkey: Vec<u8>,
}

/// Applies BIP-341 `TapTweak` to a 32-byte x-only internal public key (and optional 32-byte
/// Tapscript Merkle root), returning `(output_xonly, output_y_is_odd, taptweak_bytes)`.
///
/// Fails closed per BIP-341 if `internal_xonly` does not lift to a valid curve point, if the
/// `TapTweak` hash is `>= n`, or if `P_even + t*G` is the point at infinity.
pub fn apply_bip341_taptweak(
    internal_xonly: &[u8; 32],
    merkle_root: Option<&[u8; 32]>,
) -> MpcResult<([u8; 32], bool, [u8; 32])> {
    let p_even = lift_x_even(internal_xonly)?;
    let tweak_bytes = match merkle_root {
        Some(root) => bip340_tagged_hash("TapTweak", &[internal_xonly, root]),
        None => bip340_tagged_hash("TapTweak", &[internal_xonly]),
    };
    // BIP-341 requires strictly `t < n` (non-reduced canonical scalar).
    let t_scalar = Secp256k1::scalar_from_bytes(&tweak_bytes)
        .map_err(|_| MpcError::Protocol("BIP-341 TapTweak hash >= curve order n".into()))?;
    let q_raw = p_even + Secp256k1::mul_base(&t_scalar);
    let (q_x, q_odd) = point_xonly_and_parity(&q_raw)?;
    Ok((q_x, q_odd, tweak_bytes))
}

struct EffectiveKeyTransform {
    /// Sign multiplier applied to root secret share `s_i` (`+1` or `-1`).
    sign_key: Scalar,
    /// Additive scalar offset so `s_eff_i = sign_key * s_i + total_offset` reconstructs `d_eff`.
    total_offset: Scalar,
    /// Public Taproot derivation metadata.
    derived: DerivedTaprootKey,
}

fn compute_effective_taproot_key(
    root_pk: &ProjectivePoint,
    kdf_tweak: &[u8; 32],
    mode: TaprootTweakMode,
) -> MpcResult<EffectiveKeyTransform> {
    let eps = secp256k1_tweak_scalar(kdf_tweak);
    let p_int = derive_secp256k1_child_pk(root_pk, kdf_tweak);
    let (internal_xonly, p_int_odd) = point_xonly_and_parity(&p_int)?;
    let sigma_1 = if p_int_odd { -Scalar::ONE } else { Scalar::ONE };
    let p_even = if p_int_odd { -p_int } else { p_int };

    let (t_scalar, taptweak_bytes, q_raw) = match mode {
        TaprootTweakMode::Untweaked => (Scalar::ZERO, None, p_even),
        TaprootTweakMode::KeyPathOnly => {
            let tb = bip340_tagged_hash("TapTweak", &[&internal_xonly]);
            let ts = Secp256k1::scalar_from_bytes(&tb)
                .map_err(|_| MpcError::Protocol("BIP-341 TapTweak hash >= curve order n".into()))?;
            (ts, Some(tb), p_even + Secp256k1::mul_base(&ts))
        }
        TaprootTweakMode::ScriptTree { merkle_root } => {
            let tb = bip340_tagged_hash("TapTweak", &[&internal_xonly, &merkle_root]);
            let ts = Secp256k1::scalar_from_bytes(&tb)
                .map_err(|_| MpcError::Protocol("BIP-341 TapTweak hash >= curve order n".into()))?;
            (ts, Some(tb), p_even + Secp256k1::mul_base(&ts))
        }
    };

    let (output_xonly, output_y_is_odd) = point_xonly_and_parity(&q_raw)?;
    let sigma_2 = if output_y_is_odd {
        -Scalar::ONE
    } else {
        Scalar::ONE
    };

    // d_eff = sigma_2 * (sigma_1 * (x + eps) + t)
    //       = (sigma_1 * sigma_2) * x + ((sigma_1 * sigma_2) * eps + sigma_2 * t)
    let sign_key = sigma_1 * sigma_2;
    let total_offset = sign_key * eps + sigma_2 * t_scalar;

    let derived = DerivedTaprootKey {
        internal_xonly,
        output_xonly,
        output_y_is_odd,
        taptweak_bytes,
        mode,
        mainnet_address: taproot_mainnet_address(&output_xonly),
        testnet_address: taproot_testnet_address(&output_xonly),
        script_pubkey: taproot_script_pubkey(&output_xonly).to_vec(),
    };
    Ok(EffectiveKeyTransform {
        sign_key,
        total_offset,
        derived,
    })
}

/// Derives the complete BIP-340 / BIP-341 Taproot public key and Bech32m addresses from the shared
/// `secp256k1` root public key and domain-isolated `kdf_tweak`.
pub fn derive_taproot_key(
    root_pk: &ProjectivePoint,
    kdf_tweak: &[u8; 32],
    mode: TaprootTweakMode,
) -> MpcResult<DerivedTaprootKey> {
    Ok(compute_effective_taproot_key(root_pk, kdf_tweak, mode)?.derived)
}

/// Round 1 public nonce commitments broadcast by a BIP-340 FROST signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrostSecp256k1Commitment {
    /// Signer participant ID (`1..=n`).
    pub participant_id: u16,
    /// Hiding commitment `D_i = d_i * G`.
    pub hiding: ProjectivePoint,
    /// Binding commitment `E_i = e_i * G`.
    pub binding: ProjectivePoint,
}

/// Single-use secret nonce state kept by a BIP-340 FROST signer between Round 1 and Round 2.
///
/// Consumed **by value** in [`frost_bip340_round2_sign_share`] and zeroed on `Drop` so a nonce
/// pair `(d_i, e_i)` can never be reused across two signing sessions.
pub struct FrostSecp256k1NonceState {
    participant_id: u16,
    hiding_nonce: Scalar,
    binding_nonce: Scalar,
    commitment: FrostSecp256k1Commitment,
}

impl Drop for FrostSecp256k1NonceState {
    fn drop(&mut self) {
        self.hiding_nonce.zeroize();
        self.binding_nonce.zeroize();
    }
}

impl fmt::Debug for FrostSecp256k1NonceState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrostSecp256k1NonceState")
            .field("participant_id", &self.participant_id)
            .field("nonces", &"<redacted>")
            .finish()
    }
}

/// Round 2 signature share `z_i` produced by a BIP-340 FROST signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrostSecp256k1SignatureShare {
    /// Signer participant ID (`1..=n`).
    pub participant_id: u16,
    /// Signature share `z_i = sigma_R * (d_i + rho_i * e_i) + lambda_i * s_eff_i * c`.
    pub z_share: Scalar,
}

/// Standard 64-byte BIP-340 Schnorr signature (`r_x(32) || s(32)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrostBip340Signature {
    /// Raw 64-byte BIP-340 signature (`r_x || s`).
    pub bytes: Vec<u8>,
}

impl FrostBip340Signature {
    /// Returns the fixed 64-byte BIP-340 signature array.
    pub fn to_array(&self) -> MpcResult<[u8; 64]> {
        self.bytes
            .as_slice()
            .try_into()
            .map_err(|_| MpcError::Encoding("BIP-340 signature must be 64 bytes".into()))
    }

    /// Independently verifies this 64-byte BIP-340 signature against `output_xonly_32` and
    /// `message` using `antelope_crypto::verify_schnorr_bip340` (`k256::schnorr::VerifyingKey::verify_raw`).
    pub fn verify_against(&self, output_xonly_32: &[u8; 32], message: &[u8]) -> MpcResult<()> {
        let sig_arr = self.to_array()?;
        let ok = verify_schnorr_bip340(output_xonly_32, message, &sig_arr)
            .map_err(|e| MpcError::Verification(format!("BIP-340 verification error: {e}")))?;
        if !ok {
            return Err(MpcError::Verification(
                "BIP-340 Schnorr verification returned false".into(),
            ));
        }
        Ok(())
    }
}

fn validate_and_sort_commitments(
    commitments: &[FrostSecp256k1Commitment],
    threshold: u16,
    participants: &[u16],
) -> MpcResult<(Vec<FrostSecp256k1Commitment>, Vec<u16>)> {
    let mut sorted = commitments.to_vec();
    sorted.sort_by_key(|c| c.participant_id);
    let ids: Vec<u16> = sorted.iter().map(|c| c.participant_id).collect();
    validate_signer_set(&ids, threshold, participants)?;
    for c in &sorted {
        if c.hiding == ProjectivePoint::IDENTITY || c.binding == ProjectivePoint::IDENTITY {
            return Err(MpcError::Misbehavior {
                participant: c.participant_id,
                reason: "identity BIP-340 FROST nonce commitment".into(),
            });
        }
    }
    Ok((sorted, ids))
}

fn encode_commitment_list(sorted: &[FrostSecp256k1Commitment]) -> Vec<u8> {
    let mut out = Vec::with_capacity(sorted.len() * (32 + 33 + 33));
    for c in sorted {
        out.extend_from_slice(&id_scalar_be(c.participant_id));
        out.extend_from_slice(&Secp256k1::point_to_bytes(&c.hiding));
        out.extend_from_slice(&Secp256k1::point_to_bytes(&c.binding));
    }
    out
}

struct GroupCommitmentEval {
    rhos: BTreeMap<u16, Scalar>,
    r_xonly: [u8; 32],
    sigma_r: Scalar,
    challenge: Scalar,
}

fn compute_binding_factors_and_bip340_challenge(
    output_xonly: &[u8; 32],
    message: &[u8],
    sorted_commitments: &[FrostSecp256k1Commitment],
) -> MpcResult<GroupCommitmentEval> {
    let msg_hash = h4_msg(message);
    let com_hash = h5_com(&encode_commitment_list(sorted_commitments));

    let mut rhos = BTreeMap::new();
    let mut group_r = ProjectivePoint::IDENTITY;
    for c in sorted_commitments {
        let id_bytes = id_scalar_be(c.participant_id);
        let rho = h1_rho(&[output_xonly, &msg_hash, &com_hash, &id_bytes]);
        group_r += c.hiding + c.binding * rho;
        rhos.insert(c.participant_id, rho);
    }

    let (r_xonly, r_y_is_odd) = point_xonly_and_parity(&group_r)?;
    let sigma_r = if r_y_is_odd {
        -Scalar::ONE
    } else {
        Scalar::ONE
    };
    // Exact BIP-340 challenge: e = int(tagged_hash("BIP0340/challenge", bytes(R) || bytes(P) || m)) mod n.
    let challenge_bytes =
        bip340_tagged_hash("BIP0340/challenge", &[&r_xonly, output_xonly, message]);
    let challenge = scalar_from_hash_mod_n(&challenge_bytes);

    Ok(GroupCommitmentEval {
        rhos,
        r_xonly,
        sigma_r,
        challenge,
    })
}

/// Derives a hedged single-use nonce scalar using BIP-340 `BIP0340/aux` and `BIP0340/nonce`
/// tagged hashes mixed with fresh OS randomness and the signer's secret share.
fn bip340_hedged_nonce(
    sk_bytes: &[u8; 32],
    pk_xonly: &[u8; 32],
    aux_rand: &[u8; 32],
    label: &[u8],
) -> Scalar {
    let mut aux_hash = bip340_tagged_hash("BIP0340/aux", &[aux_rand]);
    let mut masked_sk = [0u8; 32];
    for i in 0..32 {
        masked_sk[i] = sk_bytes[i] ^ aux_hash[i];
    }
    let mut nonce_digest = bip340_tagged_hash(
        "BIP0340/nonce",
        &[&masked_sk, pk_xonly, FROST_BIP340_CONTEXT, label],
    );
    let k = scalar_from_hash_mod_n(&nonce_digest);
    aux_hash.zeroize();
    masked_sk.zeroize();
    nonce_digest.zeroize();
    k
}

/// BIP-340 FROST Round 1: generates a fresh single-use `(hiding, binding)` nonce pair via
/// `BIP0340/aux` & `BIP0340/nonce` hedged with OS CSPRNG entropy.
pub fn frost_bip340_round1_commit(
    key_share: &KeyShare<Secp256k1>,
) -> MpcResult<(FrostSecp256k1NonceState, FrostSecp256k1Commitment)> {
    let mut sk_bytes: [u8; 32] = key_share.secret_share().to_bytes().into();
    let (pk_xonly, _) = point_xonly_and_parity(&key_share.group_public_key)?;
    let mut aux_d = [0u8; 32];
    let mut aux_e = [0u8; 32];
    getrandom::fill(&mut aux_d).map_err(|e| MpcError::Rng(e.to_string()))?;
    getrandom::fill(&mut aux_e).map_err(|e| MpcError::Rng(e.to_string()))?;

    let d_i = bip340_hedged_nonce(&sk_bytes, &pk_xonly, &aux_d, b"hiding");
    let e_i = bip340_hedged_nonce(&sk_bytes, &pk_xonly, &aux_e, b"binding");
    sk_bytes.zeroize();
    aux_d.zeroize();
    aux_e.zeroize();

    if d_i == Scalar::ZERO || e_i == Scalar::ZERO {
        return Err(MpcError::Protocol(
            "degenerate zero BIP-340 FROST nonce; retry".into(),
        ));
    }
    let commitment = FrostSecp256k1Commitment {
        participant_id: key_share.participant_id,
        hiding: Secp256k1::mul_base(&d_i),
        binding: Secp256k1::mul_base(&e_i),
    };
    let state = FrostSecp256k1NonceState {
        participant_id: key_share.participant_id,
        hiding_nonce: d_i,
        binding_nonce: e_i,
        commitment: commitment.clone(),
    };
    Ok((state, commitment))
}

/// BIP-340 FROST Round 2: produces signer's share `z_i` for `(message, kdf_tweak, mode)`,
/// consuming `nonce_state` by value so nonces can never be reused.
pub fn frost_bip340_round2_sign_share(
    key_share: &KeyShare<Secp256k1>,
    nonce_state: FrostSecp256k1NonceState,
    commitments: &[FrostSecp256k1Commitment],
    message: &[u8],
    kdf_tweak: &[u8; 32],
    mode: TaprootTweakMode,
) -> MpcResult<FrostSecp256k1SignatureShare> {
    if nonce_state.participant_id != key_share.participant_id {
        return Err(MpcError::InvalidParameters(
            "BIP-340 FROST nonce state belongs to a different participant".into(),
        ));
    }
    let (sorted, ids) =
        validate_and_sort_commitments(commitments, key_share.threshold, &key_share.participants)?;
    let own_com = sorted
        .iter()
        .find(|c| c.participant_id == key_share.participant_id)
        .ok_or_else(|| MpcError::InvalidParameters("signer missing from commitment list".into()))?;
    if own_com != &nonce_state.commitment {
        return Err(MpcError::Protocol(
            "signer's commitment in list does not match local nonce state".into(),
        ));
    }

    let eff = compute_effective_taproot_key(&key_share.group_public_key, kdf_tweak, mode)?;
    let eval =
        compute_binding_factors_and_bip340_challenge(&eff.derived.output_xonly, message, &sorted)?;
    let rho_i = eval.rhos[&key_share.participant_id];
    let lambda_i = lagrange_at_zero::<Secp256k1>(key_share.participant_id, &ids)?;

    let mut s_eff_i = eff.sign_key * key_share.secret_share() + eff.total_offset;
    let mut k_eff_i = eval.sigma_r * (nonce_state.hiding_nonce + nonce_state.binding_nonce * rho_i);
    let z_i = k_eff_i + lambda_i * s_eff_i * eval.challenge;
    s_eff_i.zeroize();
    k_eff_i.zeroize();

    Ok(FrostSecp256k1SignatureShare {
        participant_id: key_share.participant_id,
        z_share: z_i,
    })
}

/// Verifies every individual BIP-340 FROST signature share against the effective even-Y tweaked
/// public share `Y_eff_i = sign_key * Y_i + total_offset * G`, aggregates `(r_x, sum z_i)`, and
/// fail-closed verifies the resulting 64-byte signature via [`verify_schnorr_bip340`].
#[allow(clippy::too_many_arguments)]
pub fn frost_bip340_aggregate_and_verify(
    root_pk: &ProjectivePoint,
    public_key_shares: &BTreeMap<u16, ProjectivePoint>,
    threshold: u16,
    participants: &[u16],
    commitments: &[FrostSecp256k1Commitment],
    shares: &[FrostSecp256k1SignatureShare],
    message: &[u8],
    kdf_tweak: &[u8; 32],
    mode: TaprootTweakMode,
) -> MpcResult<(FrostBip340Signature, DerivedTaprootKey)> {
    let (sorted, ids) = validate_and_sort_commitments(commitments, threshold, participants)?;
    if shares.len() != sorted.len() {
        return Err(MpcError::Protocol(format!(
            "expected {} BIP-340 FROST signature shares, got {}",
            sorted.len(),
            shares.len()
        )));
    }

    let eff = compute_effective_taproot_key(root_pk, kdf_tweak, mode)?;
    let eval =
        compute_binding_factors_and_bip340_challenge(&eff.derived.output_xonly, message, &sorted)?;
    let offset_point = Secp256k1::mul_base(&eff.total_offset);

    let com_map: BTreeMap<u16, &FrostSecp256k1Commitment> =
        sorted.iter().map(|c| (c.participant_id, c)).collect();

    let mut seen = BTreeMap::new();
    let mut z_total = Scalar::ZERO;
    for sh in shares {
        let id = sh.participant_id;
        let com = com_map.get(&id).ok_or(MpcError::Misbehavior {
            participant: id,
            reason: "BIP-340 signature share from non-committed participant".into(),
        })?;
        if seen.insert(id, ()).is_some() {
            return Err(MpcError::Misbehavior {
                participant: id,
                reason: "duplicate BIP-340 FROST signature share".into(),
            });
        }
        let pk_i = public_key_shares.get(&id).ok_or_else(|| {
            MpcError::InvalidParameters(format!("missing public key share for {id}"))
        })?;
        let rho_i = eval.rhos[&id];
        let lambda_i = lagrange_at_zero::<Secp256k1>(id, &ids)?;
        let r_i_eff = (com.hiding + com.binding * rho_i) * eval.sigma_r;
        let y_i_eff = *pk_i * eff.sign_key + offset_point;
        // Per-share BIP-340 verification: z_i * G == sigma_R * R_i + (c * lambda_i) * Y_eff_i.
        if Secp256k1::mul_base(&sh.z_share) != r_i_eff + y_i_eff * (eval.challenge * lambda_i) {
            return Err(MpcError::Misbehavior {
                participant: id,
                reason: "invalid BIP-340 FROST signature share".into(),
            });
        }
        z_total += sh.z_share;
    }

    if z_total == Scalar::ZERO {
        return Err(MpcError::Protocol(
            "degenerate zero BIP-340 aggregated scalar s; retry".into(),
        ));
    }

    let mut sig_bytes = Vec::with_capacity(64);
    sig_bytes.extend_from_slice(&eval.r_xonly);
    sig_bytes.extend_from_slice(&z_total.to_bytes());
    let sig = FrostBip340Signature { bytes: sig_bytes };

    sig.verify_against(&eff.derived.output_xonly, message)?;
    Ok((sig, eff.derived))
}

/// Convenience helper running the full 2-round BIP-340 Taproot FROST signing ceremony.
pub fn sign_frost_bip340(
    key_shares: &BTreeMap<u16, KeyShare<Secp256k1>>,
    signers: &[u16],
    message: &[u8],
    kdf_tweak: &[u8; 32],
    mode: TaprootTweakMode,
) -> MpcResult<(FrostBip340Signature, DerivedTaprootKey)> {
    if signers.is_empty() {
        return Err(MpcError::InvalidParameters("empty signer set".into()));
    }
    let first = key_shares
        .get(&signers[0])
        .ok_or_else(|| MpcError::InvalidParameters("missing key share".into()))?;

    let mut states = Vec::with_capacity(signers.len());
    let mut commitments = Vec::with_capacity(signers.len());
    for &id in signers {
        let ks = key_shares
            .get(&id)
            .ok_or_else(|| MpcError::InvalidParameters(format!("missing key share {id}")))?;
        let (st, com) = frost_bip340_round1_commit(ks)?;
        states.push((id, st));
        commitments.push(com);
    }

    let mut sig_shares = Vec::with_capacity(signers.len());
    for (id, st) in states {
        let ks = &key_shares[&id];
        sig_shares.push(frost_bip340_round2_sign_share(
            ks,
            st,
            &commitments,
            message,
            kdf_tweak,
            mode,
        )?);
    }

    frost_bip340_aggregate_and_verify(
        &first.group_public_key,
        &first.public_key_shares,
        first.threshold,
        &first.participants,
        &commitments,
        &sig_shares,
        message,
        kdf_tweak,
        mode,
    )
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use antelope_primitives::{Checksum256, Name};

    use super::*;
    use crate::dkg::{proactive_refresh, reshare_shares, run_pedersen_dkg};
    use crate::kdf::derive_taproot_tweak;

    #[test]
    fn bip341_official_taptweak_and_bech32m_wallet_vectors() {
        // Official BIP-341 wallet test vector #1 (key-path-only, no script tree):
        // https://github.com/bitcoin/bips/blob/master/bip-0341/wallet-test-vectors.json
        let internal_1: [u8; 32] =
            hex::decode("d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d")
                .unwrap()
                .try_into()
                .unwrap();
        let (out_1, odd_1, tweak_1) = apply_bip341_taptweak(&internal_1, None).unwrap();
        assert_eq!(
            hex::encode(tweak_1),
            "b86e7be8f39bab32a6f2c0443abbc210f0edac0e2c53d501b36b64437d9c6c70"
        );
        assert_eq!(
            hex::encode(out_1),
            "53a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343"
        );
        // Official BIP-341 vector #1 has odd output Y parity (0x0353a1f6e4...).
        assert!(odd_1);
        assert_eq!(
            taproot_mainnet_address(&out_1),
            "bc1p2wsldez5mud2yam29q22wgfh9439spgduvct83k3pm50fcxa5dps59h4z5"
        );

        // Official BIP-341 wallet test vector #2 (script tree with non-empty merkle_root):
        let internal_2: [u8; 32] =
            hex::decode("187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27")
                .unwrap()
                .try_into()
                .unwrap();
        let merkle_2: [u8; 32] =
            hex::decode("5b75adecf53548f3ec6ad7d78383bf84cc57b55a3127c72b9a2481752dd88b21")
                .unwrap()
                .try_into()
                .unwrap();
        let (out_2, odd_2, tweak_2) = apply_bip341_taptweak(&internal_2, Some(&merkle_2)).unwrap();
        assert_eq!(
            hex::encode(tweak_2),
            "cbd8679ba636c1110ea247542cfbd964131a6be84f873f7f3b62a777528ed001"
        );
        assert_eq!(
            hex::encode(out_2),
            "147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3"
        );
        // Official BIP-341 vector #2 also has odd output Y parity (0x03147c9c57...).
        assert!(odd_2);
        assert_eq!(
            taproot_mainnet_address(&out_2),
            "bc1pz37fc4cn9ah8anwm4xqqhvxygjf9rjf2resrw8h8w4tmvcs0863sa2e586"
        );

        // Official BIP-340 vector #0 (secret key = 3 -> x-only pubkey F9308A01...):
        // split secret = 3 into 2-of-3 Shamir shares and threshold-sign message 0x00..00!
        let sk3 = Scalar::from(3u64);
        let shares = crate::dkg::dealer_split::<Secp256k1>(sk3, 2, &[1, 2, 3], 0).unwrap();
        let map: BTreeMap<u16, _> = shares.into_iter().map(|s| (s.participant_id, s)).collect();
        let (sig, derived) = sign_frost_bip340(
            &map,
            &[1, 3],
            &[0u8; 32],
            &[0u8; 32],
            TaprootTweakMode::Untweaked,
        )
        .unwrap();
        assert_eq!(
            hex::encode(derived.output_xonly).to_ascii_uppercase(),
            "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9"
        );
        sig.verify_against(&derived.output_xonly, &[0u8; 32])
            .unwrap();
    }

    #[test]
    fn frost_bip340_signs_all_subsets_modes_parities_reshare_and_catches_cheaters() {
        let p3 = [1u16, 2, 3];
        let shares_2of3 = run_pedersen_dkg::<Secp256k1>(2, &p3, 0).unwrap();
        let map_2of3: BTreeMap<u16, _> = shares_2of3
            .iter()
            .cloned()
            .map(|s| (s.participant_id, s))
            .collect();

        let chain_id = Checksum256([0x42; 32]);
        let alice = Name::from_str("alice").unwrap();
        let msg = [0x9du8; 32]; // 32-byte Taproot sighash

        // Exercise multiple paths so we deterministically hit BOTH even and odd y on P_int,
        // Q_raw, and R across all 3 TaprootTweakMode variants and every 2-of-3 subset!
        let mut saw_p_odd = false;
        let mut saw_p_even = false;
        let mut saw_q_odd = false;
        let mut saw_q_even = false;

        for idx in 0..16 {
            let path = format!("btc/taproot/{idx}");
            let tweak = derive_taproot_tweak(&chain_id, alice, &path);
            let (_, p_odd) = point_xonly_and_parity(&derive_secp256k1_child_pk(
                &shares_2of3[0].group_public_key,
                &tweak,
            ))
            .unwrap();
            if p_odd {
                saw_p_odd = true;
            } else {
                saw_p_even = true;
            }
            let derived_kp = derive_taproot_key(
                &shares_2of3[0].group_public_key,
                &tweak,
                TaprootTweakMode::KeyPathOnly,
            )
            .unwrap();
            if derived_kp.output_y_is_odd {
                saw_q_odd = true;
            } else {
                saw_q_even = true;
            }

            // Test every 2-of-3 subset for KeyPathOnly on first 4 paths, plus ScriptTree & Untweaked.
            if idx < 4 {
                for mode in [
                    TaprootTweakMode::KeyPathOnly,
                    TaprootTweakMode::ScriptTree {
                        merkle_root: [0x55; 32],
                    },
                    TaprootTweakMode::Untweaked,
                ] {
                    let expected_key =
                        derive_taproot_key(&shares_2of3[0].group_public_key, &tweak, mode).unwrap();
                    assert!(expected_key.mainnet_address.starts_with("bc1p"));
                    assert!(expected_key.testnet_address.starts_with("tb1p"));
                    for subset in [&[1u16, 2][..], &[1, 3][..], &[2, 3][..]] {
                        let (sig, derived) =
                            sign_frost_bip340(&map_2of3, subset, &msg, &tweak, mode).unwrap();
                        assert_eq!(derived, expected_key);
                        sig.verify_against(&derived.output_xonly, &msg).unwrap();
                        // Wrong message fails verification.
                        let mut bad_msg = msg;
                        bad_msg[0] ^= 1;
                        assert!(sig.verify_against(&derived.output_xonly, &bad_msg).is_err());
                    }
                }
            }
        }
        assert!(
            saw_p_odd && saw_p_even && saw_q_odd && saw_q_even,
            "16 paths must cover both even and odd Y parities on internal and tweaked keys"
        );

        // Cheating participant in Round 2 is caught and blamed by participant_id!
        let tweak = derive_taproot_tweak(&chain_id, alice, "btc/0");
        let (st1, c1) = frost_bip340_round1_commit(&map_2of3[&1]).unwrap();
        let (st2, c2) = frost_bip340_round1_commit(&map_2of3[&2]).unwrap();
        let coms = vec![c1, c2];
        let s1 = frost_bip340_round2_sign_share(
            &map_2of3[&1],
            st1,
            &coms,
            &msg,
            &tweak,
            TaprootTweakMode::KeyPathOnly,
        )
        .unwrap();
        let mut s2 = frost_bip340_round2_sign_share(
            &map_2of3[&2],
            st2,
            &coms,
            &msg,
            &tweak,
            TaprootTweakMode::KeyPathOnly,
        )
        .unwrap();
        s2.z_share += Scalar::ONE;
        let err = frost_bip340_aggregate_and_verify(
            &shares_2of3[0].group_public_key,
            &shares_2of3[0].public_key_shares,
            2,
            &p3,
            &coms,
            &[s1, s2],
            &msg,
            &tweak,
            TaprootTweakMode::KeyPathOnly,
        )
        .unwrap_err();
        assert!(matches!(err, MpcError::Misbehavior { participant: 2, .. }));

        // Proactive refresh AND dynamic reshare 2-of-3 -> 3-of-5 preserve exact bc1p/tb1p address
        // and sign validly across 3-of-5 subsets (including brand-new operators 4 & 5)!
        let orig_key = derive_taproot_key(
            &shares_2of3[0].group_public_key,
            &tweak,
            TaprootTweakMode::KeyPathOnly,
        )
        .unwrap();

        let refreshed = proactive_refresh(&shares_2of3, 2).unwrap();
        let ref_map: BTreeMap<u16, _> = refreshed
            .iter()
            .cloned()
            .map(|s| (s.participant_id, s))
            .collect();
        let (sig_ref, key_ref) = sign_frost_bip340(
            &ref_map,
            &[2, 3],
            &msg,
            &tweak,
            TaprootTweakMode::KeyPathOnly,
        )
        .unwrap();
        assert_eq!(key_ref, orig_key);
        sig_ref
            .verify_against(&orig_key.output_xonly, &msg)
            .unwrap();

        let reshared = reshare_shares(&refreshed, 3, &[1, 2, 3, 4, 5]).unwrap();
        let res_map: BTreeMap<u16, _> = reshared
            .into_iter()
            .map(|s| (s.participant_id, s))
            .collect();
        for subset in [&[1u16, 4, 5][..], &[2, 4, 5][..], &[3, 4, 5][..]] {
            let (sig_new, key_new) = sign_frost_bip340(
                &res_map,
                subset,
                &msg,
                &tweak,
                TaprootTweakMode::KeyPathOnly,
            )
            .unwrap();
            assert_eq!(key_new.mainnet_address, orig_key.mainnet_address);
            assert_eq!(key_new.testnet_address, orig_key.testnet_address);
            assert_eq!(key_new.output_xonly, orig_key.output_xonly);
            sig_new
                .verify_against(&orig_key.output_xonly, &msg)
                .unwrap();
        }
    }
}

//! Domain 0: Presignature-free 3-round `t-of-n` threshold `secp256k1` ECDSA.
//!
//! Implements NEAR's late-2026 Cait-Sith pivot (`docs/research/near-mpc-integration.md` §1.2):
//! - **Offline phase (message- and tweak-independent):** Generates Shamir/Feldman-shared
//!   multiplicative Beaver triples `(a, b, c)` (`c = a * b mod n`) via interactive 1-out-of-16
//!   Chou-Orlandi Oblivious Transfer (Gilboa MtA) + SPDZ/Cait-Sith Beaver sacrifice verification.
//!   **No presignatures are ever computed or stored.**
//! - **Online phase (3 rounds, after `(msg_hash, tweak)` arrives):**
//!   - **Round 1:** Fresh on-demand nonce shares `(k_i, γ_i)` are sampled per signing session;
//!     participants commit `SHA3-256(session || i || γ_i * G || salt_i)` and exchange Beaver mask
//!     differences `(d1_i, e1_i, d2_i, e2_i)` consuming two offline triples.
//!   - **Round 2:** Participants open `(γ_i * G, salt_i)` and broadcast additive shares `δ_i` of
//!     `δ = k · γ` while keeping additive shares `σ_i` of `σ = k · (x + ε)` strictly private.
//!   - **Round 3:** Participants verify Round 1 nonce commitments, derive `R = δ⁻¹ · (γ · G) = k⁻¹ · G`,
//!     extract `r = R.x mod n`, and emit signature shares `s_i = k_i · z + r · σ_i`.
//! - **Combine & Verify:** Sums `s = Σ s_i`, enforces canonical low-S (`s <= n / 2`, flipping `v`
//!   when negated), and fail-closed verifies against both `k256` and `antelope_crypto::recover_k1`.

use std::collections::BTreeMap;
use std::fmt;

use antelope_crypto::{CanonicalCheckMode, is_canonical_k1, recover_k1};
use antelope_primitives::Checksum256;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::point::AffineCoordinates;
use k256::elliptic_curve::scalar::IsHigh;
use k256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroize;

use crate::curve::{MpcCurve, Secp256k1, lagrange_at_zero, sum_points, validate_signer_set};
use crate::dkg::{KeyShare, eval_commitments, eval_polynomial, validate_committee};
use crate::error::{MpcError, MpcResult};
use crate::kdf::{derive_secp256k1_child_pk, secp256k1_tweak_scalar};

const OT_MASK_DST: &[u8] = b"antelope-mpc/ot-mta-16/v1";
const TRIPLE_ID_DST: &[u8] = b"antelope-mpc/triple-id/v1";
const TRIPLE_SACRIFICE_DST: &[u8] = b"antelope-mpc/beaver-sacrifice/v1";
const ECDSA_R1_COMMIT_DST: &[u8] = b"antelope-mpc/ecdsa-r1-commit/v1";

/// Upper bound on full signing attempts made to obtain an EOSIO-canonical Domain 0 signature.
///
/// About half of all low-S signatures are EOSIO-canonical, so 16 independent attempts all
/// failing has probability on the order of `2^-16`.
pub const MAX_EOSIO_CANONICAL_ATTEMPTS: usize = 16;

/// Big-endian secp256k1 subgroup order `n` used to detect `R.x >= n` (`recid |= 2`).
const SECP256K1_ORDER_BE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// A single participant's **non-cloneable**, single-use share of a verified offline Beaver triple
/// `(a, b, c)` where `c = a * b mod n`.
///
/// Deliberately does **not** implement `Clone` and is consumed **by value** during online signing
/// so a triple can never be reused or self-paired (`triple1 == triple2`), preventing key recovery.
#[derive(PartialEq, Eq)]
pub struct BeaverTripleShare {
    /// Deterministic commitment digest uniquely identifying this triple across all participants.
    pub triple_id: [u8; 32],
    /// Participant ID (`1..=n`).
    pub participant_id: u16,
    /// Threshold `t`.
    pub threshold: u16,
    /// Ordered committee IDs.
    pub participants: Vec<u16>,
    /// Public Feldman commitment `A = a * G`.
    pub a_pub: ProjectivePoint,
    /// Public Feldman commitment `B = b * G`.
    pub b_pub: ProjectivePoint,
    /// Public Feldman commitment `C = c * G`.
    pub c_pub: ProjectivePoint,
    /// Per-participant public share commitments `A_j = a_j * G` (enables active R2 abort checks).
    pub a_pub_shares: BTreeMap<u16, ProjectivePoint>,
    /// Per-participant public share commitments `B_j = b_j * G` (enables active R2/R3 abort checks).
    pub b_pub_shares: BTreeMap<u16, ProjectivePoint>,
    /// Per-participant public share commitments `C_j = c_j * G`.
    pub c_pub_shares: BTreeMap<u16, ProjectivePoint>,
    a_share: Scalar,
    b_share: Scalar,
    c_share: Scalar,
}

impl BeaverTripleShare {
    /// Constructs a verified [`BeaverTripleShare`] from Feldman-checked components (used by both
    /// local and networked Beaver triple ceremonies).
    #[allow(clippy::too_many_arguments)]
    pub fn new_verified(
        participant_id: u16,
        threshold: u16,
        participants: Vec<u16>,
        a_pub: ProjectivePoint,
        b_pub: ProjectivePoint,
        c_pub: ProjectivePoint,
        a_pub_shares: BTreeMap<u16, ProjectivePoint>,
        b_pub_shares: BTreeMap<u16, ProjectivePoint>,
        c_pub_shares: BTreeMap<u16, ProjectivePoint>,
        a_share: Scalar,
        b_share: Scalar,
        c_share: Scalar,
    ) -> MpcResult<Self> {
        validate_committee(threshold, &participants)?;
        if !participants.contains(&participant_id) {
            return Err(MpcError::InvalidParameters(format!(
                "triple participant {participant_id} not in committee {participants:?}"
            )));
        }
        let exp_a = a_pub_shares
            .get(&participant_id)
            .copied()
            .ok_or_else(|| MpcError::Verification("missing a_pub_share for participant".into()))?;
        let exp_b = b_pub_shares
            .get(&participant_id)
            .copied()
            .ok_or_else(|| MpcError::Verification("missing b_pub_share for participant".into()))?;
        let exp_c = c_pub_shares
            .get(&participant_id)
            .copied()
            .ok_or_else(|| MpcError::Verification("missing c_pub_share for participant".into()))?;
        if Secp256k1::mul_base(&a_share) != exp_a
            || Secp256k1::mul_base(&b_share) != exp_b
            || Secp256k1::mul_base(&c_share) != exp_c
        {
            return Err(MpcError::Verification(
                "Beaver triple secret share does not match Feldman public share commitment".into(),
            ));
        }
        let triple_id = compute_triple_id(&participants, &a_pub, &b_pub, &c_pub);
        Ok(Self {
            triple_id,
            participant_id,
            threshold,
            participants,
            a_pub,
            b_pub,
            c_pub,
            a_pub_shares,
            b_pub_shares,
            c_pub_shares,
            a_share,
            b_share,
            c_share,
        })
    }
}

/// Deterministic 32-byte commitment ID binding a Beaver triple's public points & committee.
#[must_use]
pub fn compute_triple_id(
    participants: &[u16],
    a_pub: &ProjectivePoint,
    b_pub: &ProjectivePoint,
    c_pub: &ProjectivePoint,
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(TRIPLE_ID_DST);
    h.update((participants.len() as u64).to_be_bytes());
    for &id in participants {
        h.update(id.to_be_bytes());
    }
    h.update(Secp256k1::point_to_bytes(a_pub));
    h.update(Secp256k1::point_to_bytes(b_pub));
    h.update(Secp256k1::point_to_bytes(c_pub));
    h.finalize().into()
}

impl Drop for BeaverTripleShare {
    fn drop(&mut self) {
        self.a_share.zeroize();
        self.b_share.zeroize();
        self.c_share.zeroize();
    }
}

impl fmt::Debug for BeaverTripleShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BeaverTripleShare")
            .field("triple_id", &hex::encode(self.triple_id))
            .field("participant_id", &self.participant_id)
            .field("threshold", &self.threshold)
            .field("a_pub", &Secp256k1::point_to_hex(&self.a_pub))
            .field("b_pub", &Secp256k1::point_to_hex(&self.b_pub))
            .field("c_pub", &Secp256k1::point_to_hex(&self.c_pub))
            .field("shares", &"<redacted>")
            .finish()
    }
}

/// Sender setup state for an interactive pairwise 1-out-of-16 Chou-Orlandi OT Gilboa MtA.
pub struct OtSenderState {
    session_tag: Vec<u8>,
    x: Scalar,
    s_ot: Scalar,
    big_u: ProjectivePoint,
}

impl Drop for OtSenderState {
    fn drop(&mut self) {
        self.x.zeroize();
        self.s_ot.zeroize();
    }
}

/// Sender's public Round-1 OT setup point `S = s * G`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtSenderSetup {
    /// Compressed 33-byte `S = s * G`.
    pub big_s_bytes: Vec<u8>,
}

/// Receiver state held between OT query and final decryption.
pub struct OtReceiverState {
    session_tag: Vec<u8>,
    big_s: ProjectivePoint,
    rx_r_scalars: Vec<Scalar>,
    rx_nibbles: [u8; 64],
}

impl Drop for OtReceiverState {
    fn drop(&mut self) {
        for r in &mut self.rx_r_scalars {
            r.zeroize();
        }
        self.rx_nibbles.zeroize();
    }
}

/// Receiver's 64 nibble choice points `R_k = r_k * G + nibble_k * S`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtReceiverQuery {
    /// 64 compressed 33-byte points.
    pub points_bytes: Vec<Vec<u8>>,
}

/// Sender's `64 x 16` masked scalar ciphertexts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtSenderResponse {
    /// 64 rows of 16 32-byte canonical scalars.
    pub ciphertexts: Vec<Vec<Vec<u8>>>,
}

/// Interactive OT Step 1 (Sender): generates `(S, state)` for multiplicand `x`.
pub fn ot_sender_start(
    session_tag: Vec<u8>,
    x: Scalar,
) -> MpcResult<(OtSenderState, OtSenderSetup)> {
    let s_ot = Secp256k1::random_nonzero_scalar()?;
    let big_s = Secp256k1::mul_base(&s_ot);
    let big_u = big_s * s_ot;
    let setup = OtSenderSetup {
        big_s_bytes: Secp256k1::point_to_bytes(&big_s),
    };
    Ok((
        OtSenderState {
            session_tag,
            x,
            s_ot,
            big_u,
        },
        setup,
    ))
}

/// Interactive OT Step 2 (Receiver): decomposes `y` into 64 4-bit nibbles and produces `R_0..R_63`.
pub fn ot_receiver_query(
    session_tag: Vec<u8>,
    setup: &OtSenderSetup,
    y: Scalar,
) -> MpcResult<(OtReceiverState, OtReceiverQuery)> {
    let big_s = Secp256k1::point_from_bytes(&setup.big_s_bytes)?;
    if big_s == ProjectivePoint::IDENTITY {
        return Err(MpcError::Verification(
            "OT sender setup point S cannot be identity".into(),
        ));
    }
    let mut y_bytes = y.to_bytes();
    let mut rx_r_scalars = Vec::with_capacity(64);
    let mut points_bytes = Vec::with_capacity(64);
    let mut rx_nibbles = [0u8; 64];
    for (k, nibble_slot) in rx_nibbles.iter_mut().enumerate() {
        let byte = y_bytes[31 - (k / 2)];
        let v = if k % 2 == 0 {
            byte & 0x0f
        } else {
            (byte >> 4) & 0x0f
        };
        *nibble_slot = v;
        let r_k = Secp256k1::random_nonzero_scalar()?;
        let big_r_k = Secp256k1::mul_base(&r_k) + big_s * Scalar::from(u64::from(v));
        rx_r_scalars.push(r_k);
        points_bytes.push(Secp256k1::point_to_bytes(&big_r_k));
    }
    y_bytes.zeroize();
    Ok((
        OtReceiverState {
            session_tag,
            big_s,
            rx_r_scalars,
            rx_nibbles,
        },
        OtReceiverQuery { points_bytes },
    ))
}

/// Interactive OT Step 3 (Sender): encrypts 16 masked values per nibble and returns `(alpha, resp)`.
pub fn ot_sender_respond(
    state: OtSenderState,
    query: &OtReceiverQuery,
) -> MpcResult<(Scalar, OtSenderResponse)> {
    if query.points_bytes.len() != 64 {
        return Err(MpcError::Protocol(format!(
            "expected 64 OT receiver points, got {}",
            query.points_bytes.len()
        )));
    }
    let radix_step = Scalar::from(16u64);
    let mut radix = Scalar::ONE;
    let mut alpha = Scalar::ZERO;
    let mut ciphertexts = Vec::with_capacity(64);
    for (k, pt_bytes) in query.points_bytes.iter().enumerate() {
        let big_r_k = Secp256k1::point_from_bytes(pt_bytes)?;
        let mut u_k = Secp256k1::random_scalar()?;
        alpha -= u_k * radix;
        let mut pt = big_r_k * state.s_ot;
        let mut row = Vec::with_capacity(16);
        for m in 0..16u64 {
            let key = ot_derive_mask(&state.session_tag, k as u8, &pt);
            let ct = u_k + Scalar::from(m) * state.x + key;
            row.push(Secp256k1::scalar_to_bytes(&ct));
            pt -= state.big_u;
        }
        u_k.zeroize();
        ciphertexts.push(row);
        radix *= radix_step;
    }
    Ok((alpha, OtSenderResponse { ciphertexts }))
}

/// Interactive OT Step 4 (Receiver): decrypts chosen nibbles and returns additive share `beta`.
pub fn ot_receiver_finish(state: OtReceiverState, resp: &OtSenderResponse) -> MpcResult<Scalar> {
    if resp.ciphertexts.len() != 64 {
        return Err(MpcError::Protocol(format!(
            "expected 64 OT ciphertext rows, got {}",
            resp.ciphertexts.len()
        )));
    }
    let radix_step = Scalar::from(16u64);
    let mut radix_rx = Scalar::ONE;
    let mut beta = Scalar::ZERO;
    for k in 0..64 {
        if resp.ciphertexts[k].len() != 16 {
            return Err(MpcError::Protocol(format!(
                "OT ciphertext row {k} must have 16 entries"
            )));
        }
        let v = usize::from(state.rx_nibbles[k]);
        let shared = state.big_s * state.rx_r_scalars[k];
        let key = ot_derive_mask(&state.session_tag, k as u8, &shared);
        let ct_v = Secp256k1::scalar_from_bytes(&resp.ciphertexts[k][v])?;
        let w_k = ct_v - key;
        beta += w_k * radix_rx;
        radix_rx *= radix_step;
    }
    Ok(beta)
}

/// Interactive 1-out-of-16 Chou-Orlandi Simplest-OT + Gilboa MtA for two secp256k1 scalars.
///
/// Sender holds `x`, receiver holds `y`; outputs `(alpha, beta)` with `alpha + beta = x * y mod n`.
/// Processes 64 nibbles (4 bits each) using only 1 sender scalar mul + 15 point subtractions per
/// nibble (64 total scalar muls per side).
fn ot_gilboa_mta(session_tag: &[u8], x: Scalar, y: Scalar) -> MpcResult<(Scalar, Scalar)> {
    let (s_state, setup) = ot_sender_start(session_tag.to_vec(), x)?;
    let (r_state, query) = ot_receiver_query(session_tag.to_vec(), &setup, y)?;
    let (alpha, resp) = ot_sender_respond(s_state, &query)?;
    let beta = ot_receiver_finish(r_state, &resp)?;
    Ok((alpha, beta))
}

fn ot_derive_mask(session_tag: &[u8], nibble_idx: u8, shared_pt: &ProjectivePoint) -> Scalar {
    let pt_bytes = Secp256k1::point_to_bytes(shared_pt);
    Secp256k1::hash_to_scalar(OT_MASK_DST, &[session_tag, &[nibble_idx], &pt_bytes])
}

/// Shamir-shares an additive contribution `secret_i` from each party `i`, verifies every peer's
/// Feldman commitments, and sums into `(shares, combined_commitments)`.
fn additive_to_shamir(
    threshold: u16,
    participants: &[u16],
    additive_secrets: &BTreeMap<u16, Scalar>,
) -> MpcResult<(BTreeMap<u16, Scalar>, Vec<ProjectivePoint>)> {
    let mut all_commits: BTreeMap<u16, Vec<ProjectivePoint>> = BTreeMap::new();
    let mut inbox: BTreeMap<u16, Vec<(u16, Scalar)>> = BTreeMap::new();

    for &sender in participants {
        let s0 = *additive_secrets
            .get(&sender)
            .ok_or_else(|| MpcError::Protocol(format!("missing additive share for {sender}")))?;
        let mut coeffs = Vec::with_capacity(usize::from(threshold));
        coeffs.push(s0);
        for _ in 1..threshold {
            coeffs.push(Secp256k1::random_nonzero_scalar()?);
        }
        let commits: Vec<ProjectivePoint> = coeffs.iter().map(Secp256k1::mul_base).collect();
        all_commits.insert(sender, commits);
        for &recipient in participants {
            let eval = eval_polynomial::<Secp256k1>(&coeffs, recipient);
            inbox.entry(recipient).or_default().push((sender, eval));
        }
        for c in &mut coeffs {
            c.zeroize();
        }
    }

    let mut shares = BTreeMap::new();
    for &recipient in participants {
        let mut total = Scalar::ZERO;
        for (sender, val) in inbox.remove(&recipient).unwrap_or_default() {
            let expected = eval_commitments::<Secp256k1>(&all_commits[&sender], recipient);
            if Secp256k1::mul_base(&val) != expected {
                return Err(MpcError::Misbehavior {
                    participant: sender,
                    reason: "Feldman check failed during Beaver triple sharing".into(),
                });
            }
            total += val;
        }
        shares.insert(recipient, total);
    }

    let combined: Vec<ProjectivePoint> = (0..usize::from(threshold))
        .map(|k| sum_points::<Secp256k1>(participants.iter().map(|id| all_commits[id][k])))
        .collect();
    Ok((shares, combined))
}

/// Interactive offline Beaver triple generation via 1-out-of-16 OT Gilboa MtA + SPDZ sacrifice check.
///
/// Generates a verified `t-of-n` Shamir-shared triple `(a, b, c)` where `c = a * b mod n` and
/// no single party ever sees `a`, `b`, or `c`. Works for any `1 <= t <= n` (including dishonest
/// majority `t == n`).
pub fn generate_beaver_triple(
    threshold: u16,
    participants: &[u16],
) -> MpcResult<BTreeMap<u16, BeaverTripleShare>> {
    validate_committee(threshold, participants)?;
    let mut session = [0u8; 32];
    getrandom::fill(&mut session).map_err(|e| MpcError::Rng(e.to_string()))?;

    // Each participant samples additive contributions to `a`, sacrificial `a'`, and `b`.
    let mut a_add = BTreeMap::new();
    let mut a_prime_add = BTreeMap::new();
    let mut b_add = BTreeMap::new();
    for &id in participants {
        a_add.insert(id, Secp256k1::random_nonzero_scalar()?);
        a_prime_add.insert(id, Secp256k1::random_nonzero_scalar()?);
        b_add.insert(id, Secp256k1::random_nonzero_scalar()?);
    }

    // Compute additive shares of `c = a * b` and `c' = a' * b` via pairwise 1-of-16 OT Gilboa MtA.
    let mut c_add: BTreeMap<u16, Scalar> = participants
        .iter()
        .map(|&id| (id, a_add[&id] * b_add[&id]))
        .collect();
    let mut c_prime_add: BTreeMap<u16, Scalar> = participants
        .iter()
        .map(|&id| (id, a_prime_add[&id] * b_add[&id]))
        .collect();

    for &i in participants {
        for &j in participants {
            if i == j {
                continue;
            }
            let mut tag = Vec::with_capacity(37);
            tag.extend_from_slice(&session);
            tag.push(0);
            tag.extend_from_slice(&i.to_be_bytes());
            tag.extend_from_slice(&j.to_be_bytes());
            let (alpha, beta) = ot_gilboa_mta(&tag, a_add[&i], b_add[&j])?;
            *c_add.get_mut(&i).expect("participant") += alpha;
            *c_add.get_mut(&j).expect("participant") += beta;

            tag[32] = 1;
            let (alpha_p, beta_p) = ot_gilboa_mta(&tag, a_prime_add[&i], b_add[&j])?;
            *c_prime_add.get_mut(&i).expect("participant") += alpha_p;
            *c_prime_add.get_mut(&j).expect("participant") += beta_p;
        }
    }

    let (a_shares, a_commits) = additive_to_shamir(threshold, participants, &a_add)?;
    let (ap_shares, ap_commits) = additive_to_shamir(threshold, participants, &a_prime_add)?;
    let (b_shares, b_commits) = additive_to_shamir(threshold, participants, &b_add)?;
    let (c_shares, c_commits) = additive_to_shamir(threshold, participants, &c_add)?;
    let (_cp_shares, cp_commits) = additive_to_shamir(threshold, participants, &c_prime_add)?;

    // SPDZ / Cait-Sith Beaver sacrifice check: proves c == a * b without leaking a, b, or c.
    let a_pub = a_commits[0];
    let ap_pub = ap_commits[0];
    let b_pub = b_commits[0];
    let c_pub = c_commits[0];
    let cp_pub = cp_commits[0];

    let r_chal = Secp256k1::hash_to_scalar(
        TRIPLE_SACRIFICE_DST,
        &[
            &session,
            &Secp256k1::point_to_bytes(&a_pub),
            &Secp256k1::point_to_bytes(&ap_pub),
            &Secp256k1::point_to_bytes(&b_pub),
            &Secp256k1::point_to_bytes(&c_pub),
            &Secp256k1::point_to_bytes(&cp_pub),
        ],
    );
    let check_set = &participants[..usize::from(threshold)];
    let mut rho = Scalar::ZERO;
    for &id in check_set {
        let lam = lagrange_at_zero::<Secp256k1>(id, check_set)?;
        let rho_i = r_chal * a_shares[&id] + ap_shares[&id];
        rho += lam * rho_i;
    }
    if Secp256k1::mul_base(&rho) != a_pub * r_chal + ap_pub {
        return Err(MpcError::Verification(
            "Beaver triple sacrifice opening inconsistent with commitments".into(),
        ));
    }
    if b_pub * rho != c_pub * r_chal + cp_pub {
        return Err(MpcError::Verification(
            "Beaver triple sacrifice failed: c != a * b".into(),
        ));
    }

    let mut a_pub_shares = BTreeMap::new();
    let mut b_pub_shares = BTreeMap::new();
    let mut c_pub_shares = BTreeMap::new();
    for &id in participants {
        a_pub_shares.insert(id, eval_commitments::<Secp256k1>(&a_commits, id));
        b_pub_shares.insert(id, eval_commitments::<Secp256k1>(&b_commits, id));
        c_pub_shares.insert(id, eval_commitments::<Secp256k1>(&c_commits, id));
    }

    let mut out = BTreeMap::new();
    for &id in participants {
        out.insert(
            id,
            BeaverTripleShare::new_verified(
                id,
                threshold,
                participants.to_vec(),
                a_pub,
                b_pub,
                c_pub,
                a_pub_shares.clone(),
                b_pub_shares.clone(),
                c_pub_shares.clone(),
                a_shares[&id],
                b_shares[&id],
                c_shares[&id],
            )?,
        );
    }
    Ok(out)
}

/// Test-only trusted-dealer Beaver triple (fast, NOT secure: the dealer knows `a`, `b`, `c`).
/// Lets unit tests exercise many full signing attempts without the OT ceremony cost.
#[cfg(test)]
pub(crate) fn dealer_beaver_triple_for_tests(
    threshold: u16,
    participants: &[u16],
) -> MpcResult<BTreeMap<u16, BeaverTripleShare>> {
    let a = Secp256k1::random_nonzero_scalar()?;
    let b = Secp256k1::random_nonzero_scalar()?;
    let split = |secret: Scalar| -> MpcResult<(Vec<ProjectivePoint>, BTreeMap<u16, Scalar>)> {
        let mut coeffs = vec![secret];
        for _ in 1..threshold {
            coeffs.push(Secp256k1::random_nonzero_scalar()?);
        }
        let commits = coeffs.iter().map(Secp256k1::mul_base).collect();
        let shares = participants
            .iter()
            .map(|&id| (id, eval_polynomial::<Secp256k1>(&coeffs, id)))
            .collect();
        Ok((commits, shares))
    };
    let (ac, as_) = split(a)?;
    let (bc, bs) = split(b)?;
    let (cc, cs) = split(a * b)?;
    let pubs = |c: &[ProjectivePoint]| -> BTreeMap<u16, ProjectivePoint> {
        participants
            .iter()
            .map(|&id| (id, eval_commitments::<Secp256k1>(c, id)))
            .collect()
    };
    participants
        .iter()
        .map(|&id| {
            BeaverTripleShare::new_verified(
                id,
                threshold,
                participants.to_vec(),
                ac[0],
                bc[0],
                cc[0],
                pubs(&ac),
                pubs(&bc),
                pubs(&cc),
                as_[&id],
                bs[&id],
                cs[&id],
            )
            .map(|share| (id, share))
        })
        .collect()
}

/// Generates a pair of verified offline Beaver triples (the exact offline material required for
/// one presignature-free 3-round ECDSA signature).
pub fn generate_beaver_triple_pair(
    threshold: u16,
    participants: &[u16],
) -> MpcResult<(
    BTreeMap<u16, BeaverTripleShare>,
    BTreeMap<u16, BeaverTripleShare>,
)> {
    let t1 = generate_beaver_triple(threshold, participants)?;
    let t2 = generate_beaver_triple(threshold, participants)?;
    Ok((t1, t2))
}

/// Round 1 message in presignature-free 3-round threshold ECDSA.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EcdsaRound1Msg {
    /// Sender participant ID.
    pub sender: u16,
    /// Commitment ID of offline Beaver triple #1 (must match across all signers and `!= triple2_id`).
    pub triple1_id: [u8; 32],
    /// Commitment ID of offline Beaver triple #2 (must match across all signers and `!= triple1_id`).
    pub triple2_id: [u8; 32],
    /// `SHA3-256(ECDSA_R1_COMMIT_DST || session || sender || Gamma_i || salt_i)`.
    pub gamma_commitment: [u8; 32],
    /// Masked Beaver difference `k_i - λ_i a_{1,i}`.
    pub d1: Scalar,
    /// Masked Beaver difference `γ_i - λ_i b_{1,i}`.
    pub e1: Scalar,
    /// Masked Beaver difference `k_i - λ_i a_{2,i}`.
    pub d2: Scalar,
    /// Masked Beaver difference `λ_i (x_i + ε) - λ_i b_{2,i}`.
    pub e2: Scalar,
}

/// Round 2 message: decommitment of `Γ_i = γ_i · G` + additive share `δ_i` of `δ = k · γ`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EcdsaRound2Msg {
    /// Sender participant ID.
    pub sender: u16,
    /// Nonce mask point `Γ_i = γ_i · G`.
    pub gamma_point: ProjectivePoint,
    /// Commitment blinding salt.
    pub salt: [u8; 32],
    /// Additive share `δ_i` of `δ = k · γ`.
    pub delta_share: Scalar,
}

/// Round 3 message: additive ECDSA signature share `s_i = k_i · z + r · σ_i`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EcdsaRound3Msg {
    /// Sender participant ID.
    pub sender: u16,
    /// Signature share `s_i`.
    pub s_share: Scalar,
}

/// Canonical low-S recoverable secp256k1 ECDSA signature produced by Domain 0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EcdsaSignature {
    /// Big-endian 32-byte `r`.
    pub r: [u8; 32],
    /// Big-endian 32-byte canonical low-S (`s <= floor(n / 2)`).
    pub s: [u8; 32],
    /// Recovery ID in `0..=3` (`0` or `1` when `R.x < n`).
    pub recovery_id: u8,
}

impl EcdsaSignature {
    /// Encodes as an Antelope 65-byte compact K1 signature `[31 + recovery_id, r(32), s(32)]`
    /// directly accepted by `antelope_crypto::recover_k1` and Spring's `k1_recover` / `recover_key`.
    #[must_use]
    pub fn to_antelope_compact(&self) -> [u8; 65] {
        let mut out = [0u8; 65];
        out[0] = 31 + self.recovery_id;
        out[1..33].copy_from_slice(&self.r);
        out[33..65].copy_from_slice(&self.s);
        out
    }

    /// Encodes as a 65-byte Ethereum recoverable signature `[r(32), s(32), 27 + recovery_id]`.
    #[must_use]
    pub fn to_eth_65(&self) -> [u8; 65] {
        let mut out = [0u8; 65];
        out[0..32].copy_from_slice(&self.r);
        out[32..64].copy_from_slice(&self.s);
        out[64] = 27 + self.recovery_id;
        out
    }

    /// Converts into `k256::ecdsa::{Signature, RecoveryId}`.
    pub fn to_k256(&self) -> MpcResult<(k256::ecdsa::Signature, k256::ecdsa::RecoveryId)> {
        let mut rs = [0u8; 64];
        rs[..32].copy_from_slice(&self.r);
        rs[32..].copy_from_slice(&self.s);
        let sig = k256::ecdsa::Signature::from_slice(&rs)
            .map_err(|e| MpcError::Encoding(format!("k256 signature: {e}")))?;
        let recid = k256::ecdsa::RecoveryId::from_byte(self.recovery_id)
            .ok_or_else(|| MpcError::Encoding("invalid recovery_id".into()))?;
        Ok((sig, recid))
    }

    /// Verifies this signature against `derived_pk_sec1` using BOTH `k256` and `antelope-crypto`.
    pub fn verify_against(&self, derived_pk_sec1: &[u8; 33], msg_hash: &[u8; 32]) -> MpcResult<()> {
        // 1. Verify low-S canonicality.
        let s_scalar = Secp256k1::scalar_from_bytes(&self.s)?;
        if bool::from(s_scalar.is_high()) {
            return Err(MpcError::Verification(
                "ECDSA signature violates low-S canonicality".into(),
            ));
        }
        // 2. Verify with `k256::ecdsa::VerifyingKey::recover_from_prehash`.
        let (ksig, recid) = self.to_k256()?;
        let recovered_k256 =
            k256::ecdsa::VerifyingKey::recover_from_prehash(msg_hash, &ksig, recid)
                .map_err(|e| MpcError::Verification(format!("k256 recovery failed: {e}")))?;
        if recovered_k256.to_sec1_point(true).as_bytes() != derived_pk_sec1 {
            return Err(MpcError::Verification(
                "k256 recovered public key != derived child public key".into(),
            ));
        }
        // 3. Verify with `antelope_crypto::recover_k1` (Spring `k1_recover` / `recover_key` mode).
        let compact = self.to_antelope_compact();
        let recovered_antelope = recover_k1(
            &Checksum256(*msg_hash),
            &compact,
            CanonicalCheckMode::AllowNonCanonicalK1,
        )
        .map_err(|e| MpcError::Verification(format!("antelope_crypto recover_k1 failed: {e}")))?;
        if &recovered_antelope != derived_pk_sec1 {
            return Err(MpcError::Verification(
                "antelope_crypto recovered public key != derived child public key".into(),
            ));
        }
        Ok(())
    }
}

/// Returns `true` iff the low-S `(r, s)` of `sig` passes Spring's native K1 `is_canonical` rule
/// (`antelope_crypto::is_canonical_k1`): both `r` and `s` must be minimal positive DER integers,
/// i.e. a clear top bit and no redundant leading zero byte. Strictly stronger than low-S.
#[must_use]
pub fn is_eosio_canonical(sig: &EcdsaSignature) -> bool {
    is_canonical_k1(&sig.to_antelope_compact())
}

/// Drives a Domain 0 signing loop that optionally insists on an EOSIO-canonical result.
///
/// `attempt(n)` must run one complete signing protocol (fresh session, fresh Beaver triple pair,
/// fresh nonce shares; never material from an earlier attempt) and return a fully verified
/// signature, so `r`, `s` and the recovery id all come from that attempt alone. With
/// `eosio_canonical == false` exactly one attempt runs and its output is returned unchanged.
/// Otherwise attempts repeat until one passes [`is_eosio_canonical`], failing closed after
/// [`MAX_EOSIO_CANONICAL_ATTEMPTS`]. Protocol errors abort immediately (they are not retried).
pub fn sign_until_eosio_canonical<F>(eosio_canonical: bool, attempt: F) -> MpcResult<EcdsaSignature>
where
    F: FnMut(usize) -> MpcResult<EcdsaSignature>,
{
    retry_signing(
        eosio_canonical,
        MAX_EOSIO_CANONICAL_ATTEMPTS,
        is_eosio_canonical,
        attempt,
    )
}

/// Generic form of [`sign_until_eosio_canonical`] with an injectable acceptance predicate (used
/// by tests to force the non-canonical path deterministically).
pub(crate) fn retry_signing<F, P>(
    enforce: bool,
    max_attempts: usize,
    accept: P,
    mut attempt: F,
) -> MpcResult<EcdsaSignature>
where
    F: FnMut(usize) -> MpcResult<EcdsaSignature>,
    P: Fn(&EcdsaSignature) -> bool,
{
    if !enforce {
        return attempt(0);
    }
    for n in 0..max_attempts {
        let sig = attempt(n)?;
        if accept(&sig) {
            return Ok(sig);
        }
    }
    Err(MpcError::Protocol(format!(
        "no EOSIO-canonical ECDSA signature after {max_attempts} attempts with fresh Beaver triples; retry the request"
    )))
}

fn gamma_commit_hash(
    session: &[u8; 32],
    sender: u16,
    gamma_pt: &ProjectivePoint,
    salt: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(ECDSA_R1_COMMIT_DST);
    h.update(session);
    h.update(sender.to_be_bytes());
    h.update(Secp256k1::point_to_bytes(gamma_pt));
    h.update(salt);
    h.finalize().into()
}

/// Signer state held between Online Round 1 and Round 2 (single-use; zeroed on drop).
pub struct EcdsaRound1State {
    participant_id: u16,
    signers: Vec<u16>,
    session_id: [u8; 32],
    triple1_id: [u8; 32],
    triple2_id: [u8; 32],
    msg_scalar: Scalar,
    k_share: Scalar,
    gamma_point: ProjectivePoint,
    salt: [u8; 32],
    a1_hat: Scalar,
    b1_hat: Scalar,
    c1_hat: Scalar,
    a2_hat: Scalar,
    b2_hat: Scalar,
    c2_hat: Scalar,
    a1_pub_shares: BTreeMap<u16, ProjectivePoint>,
    b1_pub_shares: BTreeMap<u16, ProjectivePoint>,
    a2_pub_shares: BTreeMap<u16, ProjectivePoint>,
    b2_pub_shares: BTreeMap<u16, ProjectivePoint>,
    public_key_shares: BTreeMap<u16, ProjectivePoint>,
    eps_point: ProjectivePoint,
}

impl Drop for EcdsaRound1State {
    fn drop(&mut self) {
        self.k_share.zeroize();
        self.salt.zeroize();
        self.a1_hat.zeroize();
        self.b1_hat.zeroize();
        self.c1_hat.zeroize();
        self.a2_hat.zeroize();
        self.b2_hat.zeroize();
        self.c2_hat.zeroize();
    }
}

/// Signer state held between Online Round 2 and Round 3 (single-use; zeroed on drop).
pub struct EcdsaRound2State {
    participant_id: u16,
    signers: Vec<u16>,
    session_id: [u8; 32],
    msg_scalar: Scalar,
    k_share: Scalar,
    sigma_share: Scalar,
    r1_commitments: BTreeMap<u16, [u8; 32]>,
    r1_e1: BTreeMap<u16, Scalar>,
    b1_pub_shares: BTreeMap<u16, ProjectivePoint>,
}

impl Drop for EcdsaRound2State {
    fn drop(&mut self) {
        self.k_share.zeroize();
        self.sigma_share.zeroize();
    }
}

/// Output of Round 3 (`r`, `recovery_id`, and `s_share`) plus combined signature helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcdsaRound3Output {
    /// Broadcast message `s_i`.
    pub msg: EcdsaRound3Msg,
    /// Agreed nonce `R = k⁻¹ · G` x-coordinate `r = R.x mod n`.
    pub r_bytes: [u8; 32],
    /// Pre-normalization recovery ID (`y_is_odd | (x_reduced << 1)`).
    pub raw_recovery_id: u8,
}

/// Online Round 1: samples fresh online nonce shares `(k_i, γ_i)`, consumes two offline Beaver
/// triples by value, and outputs `(EcdsaRound1State, EcdsaRound1Msg)`.
pub fn ecdsa_sign_round1(
    key_share: &KeyShare<Secp256k1>,
    triple1: BeaverTripleShare,
    triple2: BeaverTripleShare,
    signers: &[u16],
    session_id: [u8; 32],
    msg_hash: &[u8; 32],
    tweak: &[u8; 32],
) -> MpcResult<(EcdsaRound1State, EcdsaRound1Msg)> {
    validate_signer_set(signers, key_share.threshold, &key_share.participants)?;
    let id = key_share.participant_id;
    if !signers.contains(&id) {
        return Err(MpcError::InvalidParameters(format!(
            "participant {id} is not in signer set {signers:?}"
        )));
    }
    if triple1.participant_id != id || triple2.participant_id != id {
        return Err(MpcError::InvalidParameters(
            "Beaver triple participant_id mismatch".into(),
        ));
    }
    if triple1.threshold != key_share.threshold || triple2.threshold != key_share.threshold {
        return Err(MpcError::InvalidParameters(
            "Beaver triple threshold mismatch".into(),
        ));
    }
    if triple1.participants != key_share.participants
        || triple2.participants != key_share.participants
    {
        return Err(MpcError::InvalidParameters(
            "Beaver triple committee mismatch".into(),
        ));
    }
    if triple1.triple_id == triple2.triple_id || triple1.a_pub == triple2.a_pub {
        return Err(MpcError::Protocol(
            "refusing to reuse identical Beaver triple for both ECDSA multiplications".into(),
        ));
    }

    let lam = lagrange_at_zero::<Secp256k1>(id, signers)?;
    let eps = secp256k1_tweak_scalar(tweak);
    let eps_point = Secp256k1::mul_base(&eps);
    // Additive share of `x' = x + ε` (since Σ λ_i = 1, Σ λ_i (x_i + ε) = x + ε).
    let mut x_prime_hat = lam * (key_share.secret_share() + eps);

    let a1_hat = lam * triple1.a_share;
    let b1_hat = lam * triple1.b_share;
    let c1_hat = lam * triple1.c_share;
    let a2_hat = lam * triple2.a_share;
    let b2_hat = lam * triple2.b_share;
    let c2_hat = lam * triple2.c_share;

    let k_share = Secp256k1::random_nonzero_scalar()?;
    let mut gamma_share = Secp256k1::random_nonzero_scalar()?;
    let gamma_point = Secp256k1::mul_base(&gamma_share);
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(|e| MpcError::Rng(e.to_string()))?;

    let gamma_commitment = gamma_commit_hash(&session_id, id, &gamma_point, &salt);
    let d1 = k_share - a1_hat;
    let e1 = gamma_share - b1_hat;
    let d2 = k_share - a2_hat;
    let e2 = x_prime_hat - b2_hat;
    gamma_share.zeroize();
    x_prime_hat.zeroize();

    let msg_scalar = <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(*msg_hash));
    let triple1_id = triple1.triple_id;
    let triple2_id = triple2.triple_id;
    let state = EcdsaRound1State {
        participant_id: id,
        signers: signers.to_vec(),
        session_id,
        triple1_id,
        triple2_id,
        msg_scalar,
        k_share,
        gamma_point,
        salt,
        a1_hat,
        b1_hat,
        c1_hat,
        a2_hat,
        b2_hat,
        c2_hat,
        a1_pub_shares: triple1.a_pub_shares.clone(),
        b1_pub_shares: triple1.b_pub_shares.clone(),
        a2_pub_shares: triple2.a_pub_shares.clone(),
        b2_pub_shares: triple2.b_pub_shares.clone(),
        public_key_shares: key_share.public_key_shares.clone(),
        eps_point,
    };
    let msg = EcdsaRound1Msg {
        sender: id,
        triple1_id,
        triple2_id,
        gamma_commitment,
        d1,
        e1,
        d2,
        e2,
    };
    Ok((state, msg))
}

/// Online Round 2: actively verifies every peer's Round-1 Beaver mask consistency (`k1 == k2` and
/// honest `x_j + ε` commitment), computes private `σ_i` of `k · x'`, and opens `(Γ_i, salt_i, δ_i)`.
/// Consumes `state` by value.
pub fn ecdsa_sign_round2(
    state: EcdsaRound1State,
    round1_msgs: &[EcdsaRound1Msg],
) -> MpcResult<(EcdsaRound2State, EcdsaRound2Msg)> {
    if round1_msgs.len() != state.signers.len() {
        return Err(MpcError::Protocol(format!(
            "expected {} round-1 messages, got {}",
            state.signers.len(),
            round1_msgs.len()
        )));
    }
    let mut r1_commitments = BTreeMap::new();
    let mut r1_e1 = BTreeMap::new();
    let mut d1 = Scalar::ZERO;
    let mut e1 = Scalar::ZERO;
    let mut d2 = Scalar::ZERO;
    let mut e2 = Scalar::ZERO;

    for m in round1_msgs {
        if !state.signers.contains(&m.sender) {
            return Err(MpcError::Misbehavior {
                participant: m.sender,
                reason: "unknown signer in ECDSA round 1".into(),
            });
        }
        if r1_commitments
            .insert(m.sender, m.gamma_commitment)
            .is_some()
        {
            return Err(MpcError::Misbehavior {
                participant: m.sender,
                reason: "duplicate ECDSA round-1 message".into(),
            });
        }
        if m.triple1_id != state.triple1_id || m.triple2_id != state.triple2_id {
            return Err(MpcError::Misbehavior {
                participant: m.sender,
                reason: "ECDSA round-1 Beaver triple_id mismatch".into(),
            });
        }
        let lam_j = lagrange_at_zero::<Secp256k1>(m.sender, &state.signers)?;
        // Active check 1: verify peer used the exact same nonce share `k_j` across both triples:
        // d1_j - d2_j = λ_j * (a2_j - a1_j) => (d1_j - d2_j)*G == (A2_j - A1_j) * λ_j.
        let a1_j = state.a1_pub_shares[&m.sender];
        let a2_j = state.a2_pub_shares[&m.sender];
        if Secp256k1::mul_base(&(m.d1 - m.d2)) != (a2_j - a1_j) * lam_j {
            return Err(MpcError::Misbehavior {
                participant: m.sender,
                reason: "ECDSA round-1 d1/d2 inconsistent with triple commitments (k1 != k2)"
                    .into(),
            });
        }
        // Active check 2: verify peer multiplied with its real Feldman-committed key share `x_j + ε`:
        // e2_j * G + λ_j * B2_j == λ_j * (Y_j + ε * G).
        let b2_j = state.b2_pub_shares[&m.sender];
        let y_j = state.public_key_shares[&m.sender];
        if Secp256k1::mul_base(&m.e2) + b2_j * lam_j != (y_j + state.eps_point) * lam_j {
            return Err(MpcError::Misbehavior {
                participant: m.sender,
                reason: "ECDSA round-1 e2 inconsistent with Feldman public key share".into(),
            });
        }
        r1_e1.insert(m.sender, m.e1);
        d1 += m.d1;
        e1 += m.e1;
        d2 += m.d2;
        e2 += m.e2;
    }

    let is_leader = state.participant_id == state.signers[0];
    let delta_share = state.c1_hat
        + d1 * state.b1_hat
        + e1 * state.a1_hat
        + if is_leader { d1 * e1 } else { Scalar::ZERO };
    let sigma_share = state.c2_hat
        + d2 * state.b2_hat
        + e2 * state.a2_hat
        + if is_leader { d2 * e2 } else { Scalar::ZERO };

    let next_state = EcdsaRound2State {
        participant_id: state.participant_id,
        signers: state.signers.clone(),
        session_id: state.session_id,
        msg_scalar: state.msg_scalar,
        k_share: state.k_share,
        sigma_share,
        r1_commitments,
        r1_e1,
        b1_pub_shares: state.b1_pub_shares.clone(),
    };
    let msg = EcdsaRound2Msg {
        sender: state.participant_id,
        gamma_point: state.gamma_point,
        salt: state.salt,
        delta_share,
    };
    Ok((next_state, msg))
}

/// Online Round 3: actively verifies Round-1 nonce commitments, non-identity `Γ_j`, and
/// `Γ_j == e1_j·G + λ_j·B1_j`, computes `R = δ⁻¹ · Γ`, enforces `R.x < n` (`recovery_id ∈ {0, 1}`),
/// and emits `s_i`. Consumes `state` by value.
pub fn ecdsa_sign_round3(
    state: EcdsaRound2State,
    round2_msgs: &[EcdsaRound2Msg],
) -> MpcResult<EcdsaRound3Output> {
    if round2_msgs.len() != state.signers.len() {
        return Err(MpcError::Protocol(format!(
            "expected {} round-2 messages, got {}",
            state.signers.len(),
            round2_msgs.len()
        )));
    }
    let mut seen = BTreeMap::new();
    let mut big_gamma = ProjectivePoint::IDENTITY;
    let mut delta = Scalar::ZERO;
    for m in round2_msgs {
        if !state.signers.contains(&m.sender) {
            return Err(MpcError::Misbehavior {
                participant: m.sender,
                reason: "unknown signer in ECDSA round 2".into(),
            });
        }
        if seen.insert(m.sender, ()).is_some() {
            return Err(MpcError::Misbehavior {
                participant: m.sender,
                reason: "duplicate ECDSA round-2 message".into(),
            });
        }
        if m.gamma_point == ProjectivePoint::IDENTITY {
            return Err(MpcError::Misbehavior {
                participant: m.sender,
                reason: "ECDSA round-2 Gamma point cannot be identity".into(),
            });
        }
        let expected_com = state.r1_commitments[&m.sender];
        let actual_com = gamma_commit_hash(&state.session_id, m.sender, &m.gamma_point, &m.salt);
        if actual_com != expected_com {
            return Err(MpcError::Misbehavior {
                participant: m.sender,
                reason: "ECDSA round-2 Gamma opening failed commitment check".into(),
            });
        }
        // Active check 3: verify opened `Γ_j = γ_j * G` matches Round-1 `e1_j = γ_j - λ_j * b1_j`.
        let lam_j = lagrange_at_zero::<Secp256k1>(m.sender, &state.signers)?;
        let expected_gamma =
            Secp256k1::mul_base(&state.r1_e1[&m.sender]) + state.b1_pub_shares[&m.sender] * lam_j;
        if m.gamma_point != expected_gamma {
            return Err(MpcError::Misbehavior {
                participant: m.sender,
                reason: "ECDSA round-2 Gamma inconsistent with round-1 e1 and triple commitment"
                    .into(),
            });
        }
        big_gamma += m.gamma_point;
        delta += m.delta_share;
    }

    let delta_inv = Secp256k1::scalar_invert(&delta)
        .ok_or_else(|| MpcError::Protocol("degenerate delta == 0; retry signing".into()))?;
    let big_r = big_gamma * delta_inv;
    if big_r == ProjectivePoint::IDENTITY {
        return Err(MpcError::Protocol(
            "degenerate R == O; retry signing".into(),
        ));
    }
    let r_aff = AffinePoint::from(big_r);
    let r_x_fb = r_aff.x();
    let mut r_x_bytes = [0u8; 32];
    r_x_bytes.copy_from_slice(&r_x_fb);
    if r_x_bytes >= SECP256K1_ORDER_BE {
        return Err(MpcError::Protocol(
            "degenerate R.x >= n (non-Ethereum recovery_id); retry signing".into(),
        ));
    }
    let r_scalar = <Scalar as Reduce<FieldBytes>>::reduce(&r_x_fb);
    if r_scalar == Scalar::ZERO {
        return Err(MpcError::Protocol(
            "degenerate r == 0; retry signing".into(),
        ));
    }
    let y_is_odd: bool = r_aff.y_is_odd().into();
    let raw_recovery_id = u8::from(y_is_odd);

    let s_share = state.k_share * state.msg_scalar + r_scalar * state.sigma_share;
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&r_scalar.to_bytes());

    Ok(EcdsaRound3Output {
        msg: EcdsaRound3Msg {
            sender: state.participant_id,
            s_share,
        },
        r_bytes,
        raw_recovery_id,
    })
}

/// Combines Round 3 shares, normalizes to low-S, and fail-closed verifies against both `k256` and
/// `antelope_crypto::recover_k1`.
pub fn ecdsa_combine_and_verify(
    root_pk: &ProjectivePoint,
    tweak: &[u8; 32],
    msg_hash: &[u8; 32],
    signers: &[u16],
    outputs: &[EcdsaRound3Output],
) -> MpcResult<EcdsaSignature> {
    if outputs.len() != signers.len() || outputs.is_empty() {
        return Err(MpcError::Protocol(format!(
            "expected {} round-3 outputs, got {}",
            signers.len(),
            outputs.len()
        )));
    }
    let r_bytes = outputs[0].r_bytes;
    let mut recovery_id = outputs[0].raw_recovery_id;
    let mut seen = BTreeMap::new();
    let mut s_total = Scalar::ZERO;
    for o in outputs {
        if !signers.contains(&o.msg.sender) {
            return Err(MpcError::Misbehavior {
                participant: o.msg.sender,
                reason: "unknown signer in ECDSA round 3".into(),
            });
        }
        if seen.insert(o.msg.sender, ()).is_some() {
            return Err(MpcError::Misbehavior {
                participant: o.msg.sender,
                reason: "duplicate ECDSA round-3 message".into(),
            });
        }
        if o.r_bytes != r_bytes || o.raw_recovery_id != recovery_id {
            return Err(MpcError::Misbehavior {
                participant: o.msg.sender,
                reason: "inconsistent R across ECDSA round-3 outputs".into(),
            });
        }
        s_total += o.msg.s_share;
    }
    if s_total == Scalar::ZERO {
        return Err(MpcError::Protocol(
            "degenerate s == 0; retry signing".into(),
        ));
    }
    // Enforce BIP-62 / EIP-2 low-S (`s <= floor(n / 2)`).
    if bool::from(s_total.is_high()) {
        s_total = -s_total;
        recovery_id ^= 1;
    }
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&s_total.to_bytes());
    let sig = EcdsaSignature {
        r: r_bytes,
        s: s_bytes,
        recovery_id,
    };

    let derived_pk = derive_secp256k1_child_pk(root_pk, tweak);
    let derived_pk_bytes: [u8; 33] = Secp256k1::point_to_bytes(&derived_pk)
        .try_into()
        .map_err(|_| MpcError::Verification("derived public key is identity".into()))?;
    sig.verify_against(&derived_pk_bytes, msg_hash)?;
    Ok(sig)
}

/// Runs the complete presignature-free 3-round threshold ECDSA ceremony for `signers` using two
/// precomputed offline Beaver triples (consumed by value).
pub fn sign_threshold_ecdsa(
    key_shares: &BTreeMap<u16, KeyShare<Secp256k1>>,
    mut triple1: BTreeMap<u16, BeaverTripleShare>,
    mut triple2: BTreeMap<u16, BeaverTripleShare>,
    signers: &[u16],
    msg_hash: &[u8; 32],
    tweak: &[u8; 32],
) -> MpcResult<EcdsaSignature> {
    if signers.is_empty() {
        return Err(MpcError::InvalidParameters("empty signer set".into()));
    }
    let mut session_id = [0u8; 32];
    getrandom::fill(&mut session_id).map_err(|e| MpcError::Rng(e.to_string()))?;

    let first_ks = key_shares
        .get(&signers[0])
        .ok_or_else(|| MpcError::InvalidParameters("missing key share".into()))?;
    let root_pk = first_ks.group_public_key;

    // Online Round 1
    let mut r1_states = Vec::with_capacity(signers.len());
    let mut r1_msgs = Vec::with_capacity(signers.len());
    for &id in signers {
        let ks = key_shares
            .get(&id)
            .ok_or_else(|| MpcError::InvalidParameters(format!("missing key share {id}")))?;
        let t1 = triple1
            .remove(&id)
            .ok_or_else(|| MpcError::InvalidParameters(format!("missing triple1 share {id}")))?;
        let t2 = triple2
            .remove(&id)
            .ok_or_else(|| MpcError::InvalidParameters(format!("missing triple2 share {id}")))?;
        let (st, msg) = ecdsa_sign_round1(ks, t1, t2, signers, session_id, msg_hash, tweak)?;
        r1_states.push(st);
        r1_msgs.push(msg);
    }

    // Online Round 2
    let mut r2_states = Vec::with_capacity(signers.len());
    let mut r2_msgs = Vec::with_capacity(signers.len());
    for st in r1_states {
        let (st2, msg2) = ecdsa_sign_round2(st, &r1_msgs)?;
        r2_states.push(st2);
        r2_msgs.push(msg2);
    }

    // Online Round 3
    let mut r3_outputs = Vec::with_capacity(signers.len());
    for st2 in r2_states {
        r3_outputs.push(ecdsa_sign_round3(st2, &r2_msgs)?);
    }

    ecdsa_combine_and_verify(&root_pk, tweak, msg_hash, signers, &r3_outputs)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::str::FromStr;

    use antelope_primitives::Name;

    use super::*;
    use crate::dkg::{proactive_refresh, run_pedersen_dkg};
    use crate::kdf::derive_tweak;

    #[test]
    fn ot_gilboa_mta_computes_exact_product() {
        let x = Secp256k1::random_nonzero_scalar().unwrap();
        let y = Secp256k1::random_nonzero_scalar().unwrap();
        let (a, b) = ot_gilboa_mta(b"unit-test-mta", x, y).unwrap();
        assert_eq!(a + b, x * y);
    }

    #[test]
    fn presignature_free_3round_ecdsa_verifies_across_all_2of3_subsets_and_after_refresh() {
        let participants = [1u16, 2, 3];
        let shares = run_pedersen_dkg::<Secp256k1>(2, &participants, 0).unwrap();
        let share_map: BTreeMap<u16, _> = shares
            .iter()
            .cloned()
            .map(|s| (s.participant_id, s))
            .collect();

        let chain_id = Checksum256([0x42; 32]);
        let caller = Name::from_str("alice").unwrap();
        let tweak = derive_tweak(&chain_id, caller, "ethereum/0");
        let msg_hash: [u8; 32] = Sha3_256::digest(b"antelope chain signature tx").into();

        for subset in [&[1u16, 2][..], &[1, 3][..], &[2, 3][..]] {
            let (t1, t2) = generate_beaver_triple_pair(2, &participants).unwrap();
            let sig = sign_threshold_ecdsa(&share_map, t1, t2, subset, &msg_hash, &tweak).unwrap();
            let child_pk: [u8; 33] = Secp256k1::point_to_bytes(&derive_secp256k1_child_pk(
                &shares[0].group_public_key,
                &tweak,
            ))
            .try_into()
            .unwrap();
            sig.verify_against(&child_pk, &msg_hash).unwrap();
        }

        // After proactive refresh, refreshed shares sign under the exact same derived public key.
        let refreshed = proactive_refresh(&shares, 2).unwrap();
        let ref_map: BTreeMap<u16, _> = refreshed
            .into_iter()
            .map(|s| (s.participant_id, s))
            .collect();
        let (t1, t2) = generate_beaver_triple_pair(2, &participants).unwrap();
        let sig = sign_threshold_ecdsa(&ref_map, t1, t2, &[2, 3], &msg_hash, &tweak).unwrap();
        let child_pk: [u8; 33] = Secp256k1::point_to_bytes(&derive_secp256k1_child_pk(
            &shares[0].group_public_key,
            &tweak,
        ))
        .try_into()
        .unwrap();
        sig.verify_against(&child_pk, &msg_hash).unwrap();
    }

    #[test]
    fn canonical_retry_uses_fresh_triples_and_is_bounded() {
        let participants = [1u16, 2, 3];
        let shares = run_pedersen_dkg::<Secp256k1>(2, &participants, 0).unwrap();
        let share_map: BTreeMap<u16, _> = shares
            .iter()
            .cloned()
            .map(|s| (s.participant_id, s))
            .collect();
        let tweak = derive_tweak(
            &Checksum256([0x42; 32]),
            Name::from_str("alice").unwrap(),
            "a",
        );
        let msg_hash = [0x77; 32];
        let child_pk: [u8; 33] = Secp256k1::point_to_bytes(&derive_secp256k1_child_pk(
            &shares[0].group_public_key,
            &tweak,
        ))
        .try_into()
        .unwrap();

        let mut used = BTreeSet::new();
        let mut rs = BTreeSet::new();
        let err = retry_signing(
            true,
            4,
            |_| false,
            |_| {
                let (t1, t2) = generate_beaver_triple_pair(2, &participants)?;
                assert!(used.insert(t1[&1].triple_id) && used.insert(t2[&1].triple_id));
                let sig = sign_threshold_ecdsa(&share_map, t1, t2, &[1, 3], &msg_hash, &tweak)?;
                sig.verify_against(&child_pk, &msg_hash)?;
                // A fresh nonce every attempt: R never repeats.
                assert!(rs.insert(sig.r));
                Ok(sig)
            },
        )
        .unwrap_err();
        assert!(matches!(err, MpcError::Protocol(_)));
        assert_eq!(used.len(), 8);
        assert_eq!(rs.len(), 4);

        // `enforce == false` runs exactly one attempt even if the predicate would reject it.
        let mut calls = 0;
        retry_signing(
            false,
            4,
            |_| false,
            |_| {
                calls += 1;
                let (t1, t2) = generate_beaver_triple_pair(2, &participants)?;
                sign_threshold_ecdsa(&share_map, t1, t2, &[1, 2], &msg_hash, &tweak)
            },
        )
        .unwrap();
        assert_eq!(calls, 1);

        // Errors are not retried.
        let mut calls = 0;
        let e = sign_until_eosio_canonical(true, |_| {
            calls += 1;
            Err(MpcError::Protocol("boom".into()))
        })
        .unwrap_err();
        assert_eq!(e, MpcError::Protocol("boom".into()));
        assert_eq!(calls, 1);
    }

    #[test]
    fn eosio_canonical_rule_matches_spring() {
        let mk = |r0: u8, r1: u8, s0: u8, s1: u8| {
            let mut r = [0x11; 32];
            let mut s = [0x11; 32];
            r[0] = r0;
            r[1] = r1;
            s[0] = s0;
            s[1] = s1;
            EcdsaSignature {
                r,
                s,
                recovery_id: 0,
            }
        };
        assert!(is_eosio_canonical(&mk(0x7f, 0x00, 0x7f, 0x00)));
        assert!(is_eosio_canonical(&mk(0x00, 0x80, 0x00, 0x80)));
        assert!(!is_eosio_canonical(&mk(0x80, 0x00, 0x7f, 0x00)));
        assert!(!is_eosio_canonical(&mk(0x7f, 0x00, 0x80, 0x00)));
        assert!(!is_eosio_canonical(&mk(0x00, 0x7f, 0x7f, 0x00)));
        assert!(!is_eosio_canonical(&mk(0x7f, 0x00, 0x00, 0x7f)));
    }
}

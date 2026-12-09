//! `t-of-n` Shamir/Feldman split, dealerless 2-round Pedersen DKG (with Schnorr PoK),
//! and proactive key share refresh (`GHSA-wgq8-vr6r-mqxm` compliant).
//!
//! Generic over [`MpcCurve`] so `Secp256k1`, `Ed25519`, and `Bls12381G2` share the exact
//! same verified polynomial, Feldman commitment, and proactive refresh logic.

use std::collections::BTreeMap;
use std::fmt;

use crate::curve::{MpcCurve, lagrange_at_zero, sum_points};
use crate::error::{MpcError, MpcResult};

/// Maximum committee size supported (`1..=255`).
pub const MAX_COMMITTEE_SIZE: usize = 255;

const DKG_POK_DST: &[u8] = b"antelope-mpc/dkg/pok/v1";
const REFRESH_POK_DST: &[u8] = b"antelope-mpc/refresh/pok/v1";

/// Validates `(threshold, participants)`: `1 <= threshold <= participants.len() <= 255`,
/// all IDs non-zero and strictly ascending.
pub fn validate_committee(threshold: u16, participants: &[u16]) -> MpcResult<()> {
    if participants.is_empty() || participants.len() > MAX_COMMITTEE_SIZE {
        return Err(MpcError::InvalidParameters(format!(
            "committee size {} out of range 1..={MAX_COMMITTEE_SIZE}",
            participants.len()
        )));
    }
    if threshold == 0 || usize::from(threshold) > participants.len() {
        return Err(MpcError::InvalidParameters(format!(
            "threshold {threshold} out of range 1..={}",
            participants.len()
        )));
    }
    for &id in participants {
        if id == 0 {
            return Err(MpcError::InvalidParameters(
                "participant identifier 0 is reserved".into(),
            ));
        }
    }
    for w in participants.windows(2) {
        if w[0] >= w[1] {
            return Err(MpcError::InvalidParameters(format!(
                "participant IDs {participants:?} must be strictly ascending and unique"
            )));
        }
    }
    Ok(())
}

/// Evaluates polynomial `coeffs[0] + coeffs[1]*x + ... + coeffs[d]*x^d` via Horner's method.
pub fn eval_polynomial<C: MpcCurve>(coeffs: &[C::Scalar], x: u16) -> C::Scalar {
    let x_s = C::scalar_from_u64(u64::from(x));
    let mut acc = C::scalar_zero();
    for c in coeffs.iter().rev() {
        acc = acc * x_s + *c;
    }
    acc
}

/// Evaluates Feldman commitments `Σ_{k=0}^{d} C_k * x^k` via Horner's method.
pub fn eval_commitments<C: MpcCurve>(commitments: &[C::Point], x: u16) -> C::Point {
    let x_s = C::scalar_from_u64(u64::from(x));
    let mut acc = C::identity();
    for c in commitments.iter().rev() {
        acc = acc * x_s + *c;
    }
    acc
}

/// Schnorr Proof of Knowledge of a discrete log `a` for public point `A = a * G`.
#[derive(Clone, PartialEq, Eq)]
pub struct SchnorrPok<C: MpcCurve> {
    /// Nonce commitment `R = r * G`.
    pub r_point: C::Point,
    /// Response `z = r + c * a`.
    pub z: C::Scalar,
}

impl<C: MpcCurve> fmt::Debug for SchnorrPok<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SchnorrPok")
            .field("r_point", &C::point_to_hex(&self.r_point))
            .field("z", &C::scalar_to_hex(&self.z))
            .finish()
    }
}

impl<C: MpcCurve> SchnorrPok<C> {
    /// Produces a Schnorr PoK for `secret` bound to `(dst, epoch, sender, public)`.
    pub fn prove(dst: &[u8], epoch: u64, sender: u16, secret: C::Scalar) -> MpcResult<Self> {
        let public = C::mul_base(&secret);
        let mut r = C::random_nonzero_scalar()?;
        let r_point = C::mul_base(&r);
        let c = Self::challenge(dst, epoch, sender, &public, &r_point);
        let z = r + c * secret;
        C::zeroize_scalar(&mut r);
        Ok(Self { r_point, z })
    }

    /// Verifies `z * G == R + c * public`.
    pub fn verify(&self, dst: &[u8], epoch: u64, sender: u16, public: &C::Point) -> bool {
        if *public == C::identity()
            || !C::is_valid_subgroup_point(public)
            || !C::is_valid_subgroup_point(&self.r_point)
        {
            return false;
        }
        let c = Self::challenge(dst, epoch, sender, public, &self.r_point);
        C::mul_base(&self.z) == self.r_point + *public * c
    }

    fn challenge(
        dst: &[u8],
        epoch: u64,
        sender: u16,
        public: &C::Point,
        r_point: &C::Point,
    ) -> C::Scalar {
        let ep = epoch.to_be_bytes();
        let id = sender.to_be_bytes();
        let pub_b = C::point_to_bytes(public);
        let r_b = C::point_to_bytes(r_point);
        C::hash_to_scalar(dst, &[C::KIND.label().as_bytes(), &ep, &id, &pub_b, &r_b])
    }
}

/// A single participant's Feldman-verifiable `t-of-n` threshold key share.
///
/// Secret share scalar is explicitly zeroed on `Drop` and redacted from `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyShare<C: MpcCurve> {
    /// 1-based non-zero Shamir evaluation point.
    pub participant_id: u16,
    /// Minimum participants required to sign (`1 <= threshold <= participants.len()`).
    pub threshold: u16,
    /// Ordered committee participant identifiers.
    pub participants: Vec<u16>,
    /// Key epoch (incremented on every proactive refresh).
    pub epoch: u64,
    /// Combined group public key `C_0 = x * G`.
    pub group_public_key: C::Point,
    /// Feldman VSS commitments `C_0 .. C_{t-1}`.
    pub feldman_commitments: Vec<C::Point>,
    /// Per-participant public key shares `Y_j = f(j) * G`.
    pub public_key_shares: BTreeMap<u16, C::Point>,
    /// Private Shamir share `s_i = f(participant_id)`.
    secret_share: C::Scalar,
}

impl<C: MpcCurve> Drop for KeyShare<C> {
    fn drop(&mut self) {
        C::zeroize_scalar(&mut self.secret_share);
    }
}

impl<C: MpcCurve> fmt::Debug for KeyShare<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyShare")
            .field("curve", &C::KIND)
            .field("participant_id", &self.participant_id)
            .field("threshold", &self.threshold)
            .field("participants", &self.participants)
            .field("epoch", &self.epoch)
            .field("group_public_key", &C::point_to_hex(&self.group_public_key))
            .field("secret_share", &"<redacted>")
            .finish()
    }
}

impl<C: MpcCurve> KeyShare<C> {
    /// Constructs a [`KeyShare`] from verified components (e.g., after loading an encrypted vault)
    /// and immediately runs [`Self::verify_feldman`].
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        participant_id: u16,
        threshold: u16,
        participants: Vec<u16>,
        epoch: u64,
        group_public_key: C::Point,
        feldman_commitments: Vec<C::Point>,
        public_key_shares: BTreeMap<u16, C::Point>,
        secret_share: C::Scalar,
    ) -> MpcResult<Self> {
        let ks = Self {
            participant_id,
            threshold,
            participants,
            epoch,
            group_public_key,
            feldman_commitments,
            public_key_shares,
            secret_share,
        };
        ks.verify_feldman()?;
        Ok(ks)
    }

    /// Returns this participant's private scalar share.
    #[must_use]
    pub const fn secret_share(&self) -> C::Scalar {
        self.secret_share
    }

    /// Looks up participant `id`'s public key share `Y_id = f(id) * G`.
    pub fn public_key_share(&self, id: u16) -> MpcResult<C::Point> {
        self.public_key_shares.get(&id).copied().ok_or_else(|| {
            MpcError::InvalidParameters(format!("unknown participant {id} in key share"))
        })
    }

    /// Verifies Feldman VSS commitments, `C_0 == group_public_key`, own share, and all peer `Y_j`.
    pub fn verify_feldman(&self) -> MpcResult<()> {
        validate_committee(self.threshold, &self.participants)?;
        if !self.participants.contains(&self.participant_id) {
            return Err(MpcError::InvalidParameters(format!(
                "participant_id {} is not in committee {:?}",
                self.participant_id, self.participants
            )));
        }
        if self.feldman_commitments.len() != usize::from(self.threshold) {
            return Err(MpcError::Verification(format!(
                "expected {} Feldman commitments, found {}",
                self.threshold,
                self.feldman_commitments.len()
            )));
        }
        if self.group_public_key == C::identity()
            || !C::is_valid_subgroup_point(&self.group_public_key)
        {
            return Err(MpcError::Verification(
                "group public key must be a valid non-identity subgroup element".into(),
            ));
        }
        for c in &self.feldman_commitments {
            if !C::is_valid_subgroup_point(c) {
                return Err(MpcError::Verification(
                    "Feldman commitment is not in prime-order subgroup".into(),
                ));
            }
        }
        if self.feldman_commitments[0] != self.group_public_key {
            return Err(MpcError::Verification(
                "Feldman commitment C_0 != group_public_key".into(),
            ));
        }
        let expected_own = eval_commitments::<C>(&self.feldman_commitments, self.participant_id);
        if C::mul_base(&self.secret_share) != expected_own {
            return Err(MpcError::Verification(format!(
                "secret share for participant {} does not match Feldman commitments",
                self.participant_id
            )));
        }
        if self.public_key_shares.len() != self.participants.len() {
            return Err(MpcError::Verification(
                "public_key_shares count does not match committee size".into(),
            ));
        }
        for &id in &self.participants {
            let expected = eval_commitments::<C>(&self.feldman_commitments, id);
            let actual = self.public_key_share(id)?;
            if actual != expected {
                return Err(MpcError::Verification(format!(
                    "public key share for participant {id} mismatches Feldman commitments"
                )));
            }
        }
        Ok(())
    }

    /// Reconstructs the master secret from at least `threshold` shares (testing / recovery helper).
    pub fn reconstruct_secret(shares: &[Self]) -> MpcResult<C::Scalar> {
        if shares.is_empty() {
            return Err(MpcError::InvalidParameters("no shares provided".into()));
        }
        let threshold = shares[0].threshold;
        if shares.len() < usize::from(threshold) {
            return Err(MpcError::InvalidParameters(format!(
                "need at least {threshold} shares, got {}",
                shares.len()
            )));
        }
        let ids: Vec<u16> = shares.iter().map(|s| s.participant_id).collect();
        let mut acc = C::scalar_zero();
        for s in shares {
            let lambda = lagrange_at_zero::<C>(s.participant_id, &ids)?;
            acc = acc + lambda * s.secret_share;
        }
        Ok(acc)
    }
}

/// Shamir/Feldman dealer split of an explicit master `secret` into `n` verified `t-of-n` shares.
pub fn dealer_split<C: MpcCurve>(
    secret: C::Scalar,
    threshold: u16,
    participants: &[u16],
    epoch: u64,
) -> MpcResult<Vec<KeyShare<C>>> {
    validate_committee(threshold, participants)?;
    if secret == C::scalar_zero() {
        return Err(MpcError::InvalidParameters(
            "master secret cannot be zero".into(),
        ));
    }
    let mut coeffs = Vec::with_capacity(usize::from(threshold));
    coeffs.push(secret);
    for _ in 1..threshold {
        coeffs.push(C::random_nonzero_scalar()?);
    }
    let commitments: Vec<C::Point> = coeffs.iter().map(|c| C::mul_base(c)).collect();
    let group_public_key = commitments[0];
    let mut pk_shares = BTreeMap::new();
    let mut raw_shares = Vec::with_capacity(participants.len());
    for &id in participants {
        let s_i = eval_polynomial::<C>(&coeffs, id);
        pk_shares.insert(id, C::mul_base(&s_i));
        raw_shares.push((id, s_i));
    }
    for c in &mut coeffs {
        C::zeroize_scalar(c);
    }

    let mut out = Vec::with_capacity(participants.len());
    for (id, s_i) in raw_shares {
        let ks = KeyShare {
            participant_id: id,
            threshold,
            participants: participants.to_vec(),
            epoch,
            group_public_key,
            feldman_commitments: commitments.clone(),
            public_key_shares: pk_shares.clone(),
            secret_share: s_i,
        };
        ks.verify_feldman()?;
        out.push(ks);
    }
    Ok(out)
}

/// Trusted-dealer key generation for `t-of-n` shares.
pub fn dealer_keygen<C: MpcCurve>(
    threshold: u16,
    participants: &[u16],
    epoch: u64,
) -> MpcResult<Vec<KeyShare<C>>> {
    let mut secret = C::random_nonzero_scalar()?;
    let res = dealer_split(secret, threshold, participants, epoch);
    C::zeroize_scalar(&mut secret);
    res
}

/// Round 1 broadcast package in dealerless 2-round Pedersen DKG.
#[derive(Clone, PartialEq, Eq)]
pub struct DkgRound1Package<C: MpcCurve> {
    /// Sender participant ID.
    pub sender: u16,
    /// Feldman commitments `C_{i,0} .. C_{i,t-1}`.
    pub commitments: Vec<C::Point>,
    /// Schnorr Proof of Knowledge of the constant term `a_{i,0}` (prevents rogue-key attacks).
    pub pok: SchnorrPok<C>,
}

/// Round 2 private point-to-point evaluation package sent from `sender` to `recipient`.
#[derive(Clone, PartialEq, Eq)]
pub struct DkgRound2Package<C: MpcCurve> {
    /// Sender participant ID.
    pub sender: u16,
    /// Intended recipient participant ID.
    pub recipient: u16,
    /// Polynomial evaluation `f_sender(recipient)`.
    pub share: C::Scalar,
}

impl<C: MpcCurve> Drop for DkgRound2Package<C> {
    fn drop(&mut self) {
        C::zeroize_scalar(&mut self.share);
    }
}

/// Stateful participant executing dealerless 2-round Pedersen DKG.
pub struct DkgParticipant<C: MpcCurve> {
    participant_id: u16,
    threshold: u16,
    participants: Vec<u16>,
    epoch: u64,
    coeffs: Vec<C::Scalar>,
    commitments: Vec<C::Point>,
    pok: SchnorrPok<C>,
}

impl<C: MpcCurve> Drop for DkgParticipant<C> {
    fn drop(&mut self) {
        for c in &mut self.coeffs {
            C::zeroize_scalar(c);
        }
    }
}

impl<C: MpcCurve> DkgParticipant<C> {
    /// Initializes participant `participant_id` with a fresh degree-`(t-1)` polynomial and PoK.
    pub fn new(
        participant_id: u16,
        threshold: u16,
        participants: Vec<u16>,
        epoch: u64,
    ) -> MpcResult<Self> {
        validate_committee(threshold, &participants)?;
        if !participants.contains(&participant_id) {
            return Err(MpcError::InvalidParameters(format!(
                "participant {participant_id} not in committee {participants:?}"
            )));
        }
        let mut coeffs = Vec::with_capacity(usize::from(threshold));
        for _ in 0..threshold {
            coeffs.push(C::random_nonzero_scalar()?);
        }
        let commitments: Vec<C::Point> = coeffs.iter().map(|c| C::mul_base(c)).collect();
        let pok = SchnorrPok::<C>::prove(DKG_POK_DST, epoch, participant_id, coeffs[0])?;
        Ok(Self {
            participant_id,
            threshold,
            participants,
            epoch,
            coeffs,
            commitments,
            pok,
        })
    }

    /// Round 1 broadcast: Feldman commitments + Schnorr PoK.
    #[must_use]
    pub fn round1_package(&self) -> DkgRound1Package<C> {
        DkgRound1Package {
            sender: self.participant_id,
            commitments: self.commitments.clone(),
            pok: self.pok.clone(),
        }
    }

    /// Verifies all Round 1 broadcasts and produces the private Round 2 shares for each peer.
    pub fn round2_packages(
        &self,
        round1: &[DkgRound1Package<C>],
    ) -> MpcResult<Vec<DkgRound2Package<C>>> {
        verify_dkg_round1(round1, self.threshold, &self.participants, self.epoch)?;
        Ok(self
            .participants
            .iter()
            .map(|&recipient| DkgRound2Package {
                sender: self.participant_id,
                recipient,
                share: eval_polynomial::<C>(&self.coeffs, recipient),
            })
            .collect())
    }

    /// Finalizes DKG after verifying every peer's Round 1 broadcast and Round 2 private share.
    pub fn finalize(
        &self,
        round1: &[DkgRound1Package<C>],
        round2_for_me: &[DkgRound2Package<C>],
    ) -> MpcResult<KeyShare<C>> {
        let r1_map = verify_dkg_round1(round1, self.threshold, &self.participants, self.epoch)?;
        if round2_for_me.len() != self.participants.len() {
            return Err(MpcError::Protocol(format!(
                "expected {} round-2 shares for participant {}, got {}",
                self.participants.len(),
                self.participant_id,
                round2_for_me.len()
            )));
        }

        let mut seen = BTreeMap::new();
        let mut s_total = C::scalar_zero();
        for pkg in round2_for_me {
            if pkg.recipient != self.participant_id {
                return Err(MpcError::Misbehavior {
                    participant: pkg.sender,
                    reason: format!(
                        "delivered share for recipient {} to participant {}",
                        pkg.recipient, self.participant_id
                    ),
                });
            }
            if seen.insert(pkg.sender, ()).is_some() {
                return Err(MpcError::Misbehavior {
                    participant: pkg.sender,
                    reason: "duplicate round-2 share".into(),
                });
            }
            let peer_r1 = r1_map.get(&pkg.sender).ok_or(MpcError::Misbehavior {
                participant: pkg.sender,
                reason: "round-2 share from unknown sender".into(),
            })?;
            let expected = eval_commitments::<C>(&peer_r1.commitments, self.participant_id);
            if C::mul_base(&pkg.share) != expected {
                return Err(MpcError::Misbehavior {
                    participant: pkg.sender,
                    reason: "round-2 share failed Feldman commitment verification".into(),
                });
            }
            s_total = s_total + pkg.share;
        }
        if seen.len() != self.participants.len() {
            return Err(MpcError::Protocol(
                "missing one or more peer round-2 shares".into(),
            ));
        }

        let combined_commitments: Vec<C::Point> = (0..usize::from(self.threshold))
            .map(|k| sum_points::<C>(self.participants.iter().map(|id| r1_map[id].commitments[k])))
            .collect();
        let group_public_key = combined_commitments[0];
        let mut public_key_shares = BTreeMap::new();
        for &id in &self.participants {
            public_key_shares.insert(id, eval_commitments::<C>(&combined_commitments, id));
        }

        let share = KeyShare {
            participant_id: self.participant_id,
            threshold: self.threshold,
            participants: self.participants.clone(),
            epoch: self.epoch,
            group_public_key,
            feldman_commitments: combined_commitments,
            public_key_shares,
            secret_share: s_total,
        };
        share.verify_feldman()?;
        Ok(share)
    }
}

fn verify_dkg_round1<'a, C: MpcCurve>(
    round1: &'a [DkgRound1Package<C>],
    threshold: u16,
    participants: &[u16],
    epoch: u64,
) -> MpcResult<BTreeMap<u16, &'a DkgRound1Package<C>>> {
    if round1.len() != participants.len() {
        return Err(MpcError::Protocol(format!(
            "expected {} round-1 broadcasts, got {}",
            participants.len(),
            round1.len()
        )));
    }
    let mut map = BTreeMap::new();
    for pkg in round1 {
        if !participants.contains(&pkg.sender) {
            return Err(MpcError::Misbehavior {
                participant: pkg.sender,
                reason: "unknown sender in DKG round 1".into(),
            });
        }
        if map.insert(pkg.sender, pkg).is_some() {
            return Err(MpcError::Misbehavior {
                participant: pkg.sender,
                reason: "duplicate DKG round-1 broadcast".into(),
            });
        }
        if pkg.commitments.len() != usize::from(threshold) {
            return Err(MpcError::Misbehavior {
                participant: pkg.sender,
                reason: format!(
                    "expected {threshold} commitments, got {}",
                    pkg.commitments.len()
                ),
            });
        }
        for (idx, pt) in pkg.commitments.iter().enumerate() {
            if !C::is_valid_subgroup_point(pt) {
                return Err(MpcError::Misbehavior {
                    participant: pkg.sender,
                    reason: format!("DKG commitment C_{idx} has small-order/invalid subgroup"),
                });
            }
        }
        if threshold >= 2 && *pkg.commitments.last().expect("threshold >= 2") == C::identity() {
            return Err(MpcError::Misbehavior {
                participant: pkg.sender,
                reason: "DKG highest-degree commitment is identity (degree collapse)".into(),
            });
        }
        if !pkg
            .pok
            .verify(DKG_POK_DST, epoch, pkg.sender, &pkg.commitments[0])
        {
            return Err(MpcError::Misbehavior {
                participant: pkg.sender,
                reason: "invalid Schnorr proof of knowledge on C_0".into(),
            });
        }
    }
    Ok(map)
}

/// Runs the complete dealerless 2-round Pedersen DKG across `participants`.
pub fn run_pedersen_dkg<C: MpcCurve>(
    threshold: u16,
    participants: &[u16],
    epoch: u64,
) -> MpcResult<Vec<KeyShare<C>>> {
    validate_committee(threshold, participants)?;
    let nodes: Vec<DkgParticipant<C>> = participants
        .iter()
        .map(|&id| DkgParticipant::new(id, threshold, participants.to_vec(), epoch))
        .collect::<MpcResult<Vec<_>>>()?;

    let r1: Vec<DkgRound1Package<C>> = nodes.iter().map(DkgParticipant::round1_package).collect();

    let mut inbox: BTreeMap<u16, Vec<DkgRound2Package<C>>> = BTreeMap::new();
    for node in &nodes {
        for pkg in node.round2_packages(&r1)? {
            inbox.entry(pkg.recipient).or_default().push(pkg);
        }
    }

    nodes
        .iter()
        .map(|node| {
            let mine = inbox.remove(&node.participant_id).unwrap_or_default();
            node.finalize(&r1, &mine)
        })
        .collect()
}

/// Round 1 broadcast package for zero-constant-term proactive key share refresh.
#[derive(Clone, PartialEq, Eq)]
pub struct RefreshRound1Package<C: MpcCurve> {
    /// Sender participant ID.
    pub sender: u16,
    /// Feldman commitments `D_{i,0} .. D_{i,t-1}` where `D_{i,0} == identity`.
    pub commitments: Vec<C::Point>,
    /// Schnorr PoK on `D_{i,1}` when `threshold >= 2` (`None` when `threshold == 1`).
    pub pok_degree1: Option<SchnorrPok<C>>,
}

/// Stateful participant executing proactive key share refresh (`epoch -> epoch + 1`).
///
/// Strictly enforces `GHSA-wgq8-vr6r-mqxm`: `new_threshold` MUST equal `old_share.threshold`.
pub struct RefreshParticipant<C: MpcCurve> {
    old_share: KeyShare<C>,
    target_epoch: u64,
    delta_coeffs: Vec<C::Scalar>,
    commitments: Vec<C::Point>,
    pok_degree1: Option<SchnorrPok<C>>,
}

impl<C: MpcCurve> Drop for RefreshParticipant<C> {
    fn drop(&mut self) {
        for c in &mut self.delta_coeffs {
            C::zeroize_scalar(c);
        }
    }
}

impl<C: MpcCurve> RefreshParticipant<C> {
    /// Starts proactive refresh from `old_share`, enforcing `new_threshold == old_share.threshold`.
    pub fn new(old_share: KeyShare<C>, new_threshold: u16) -> MpcResult<Self> {
        if new_threshold != old_share.threshold {
            return Err(MpcError::ThresholdChangeRejected {
                old: old_share.threshold,
                new: new_threshold,
            });
        }
        old_share.verify_feldman()?;
        let target_epoch = old_share
            .epoch
            .checked_add(1)
            .ok_or_else(|| MpcError::Protocol("epoch overflow during proactive refresh".into()))?;

        // Zero-constant-term polynomial: delta(0) = 0 preserves group_public_key verbatim.
        let mut delta_coeffs = Vec::with_capacity(usize::from(old_share.threshold));
        delta_coeffs.push(C::scalar_zero());
        for _ in 1..old_share.threshold {
            delta_coeffs.push(C::random_nonzero_scalar()?);
        }
        let commitments: Vec<C::Point> = delta_coeffs.iter().map(|c| C::mul_base(c)).collect();
        let pok_degree1 = if old_share.threshold >= 2 {
            Some(SchnorrPok::<C>::prove(
                REFRESH_POK_DST,
                target_epoch,
                old_share.participant_id,
                delta_coeffs[1],
            )?)
        } else {
            None
        };
        Ok(Self {
            old_share,
            target_epoch,
            delta_coeffs,
            commitments,
            pok_degree1,
        })
    }

    /// Round 1 zero-polynomial commitment broadcast.
    #[must_use]
    pub fn round1_package(&self) -> RefreshRound1Package<C> {
        RefreshRound1Package {
            sender: self.old_share.participant_id,
            commitments: self.commitments.clone(),
            pok_degree1: self.pok_degree1.clone(),
        }
    }

    /// Verifies Round 1 broadcasts (including `D_{i,0} == identity`) and produces Round 2 deltas.
    pub fn round2_packages(
        &self,
        round1: &[RefreshRound1Package<C>],
    ) -> MpcResult<Vec<DkgRound2Package<C>>> {
        verify_refresh_round1(
            round1,
            self.old_share.threshold,
            &self.old_share.participants,
            self.target_epoch,
        )?;
        Ok(self
            .old_share
            .participants
            .iter()
            .map(|&recipient| DkgRound2Package {
                sender: self.old_share.participant_id,
                recipient,
                share: eval_polynomial::<C>(&self.delta_coeffs, recipient),
            })
            .collect())
    }

    /// Verifies peer deltas against Feldman commitments and returns the refreshed [`KeyShare`].
    pub fn finalize(
        &self,
        round1: &[RefreshRound1Package<C>],
        round2_for_me: &[DkgRound2Package<C>],
    ) -> MpcResult<KeyShare<C>> {
        let r1_map = verify_refresh_round1(
            round1,
            self.old_share.threshold,
            &self.old_share.participants,
            self.target_epoch,
        )?;
        if round2_for_me.len() != self.old_share.participants.len() {
            return Err(MpcError::Protocol(format!(
                "expected {} refresh shares, got {}",
                self.old_share.participants.len(),
                round2_for_me.len()
            )));
        }

        let mut seen = BTreeMap::new();
        let mut new_secret = self.old_share.secret_share();
        for pkg in round2_for_me {
            if pkg.recipient != self.old_share.participant_id {
                return Err(MpcError::Misbehavior {
                    participant: pkg.sender,
                    reason: "misdirected refresh share".into(),
                });
            }
            if seen.insert(pkg.sender, ()).is_some() {
                return Err(MpcError::Misbehavior {
                    participant: pkg.sender,
                    reason: "duplicate refresh share".into(),
                });
            }
            let peer_r1 = r1_map.get(&pkg.sender).ok_or(MpcError::Misbehavior {
                participant: pkg.sender,
                reason: "unknown sender in refresh round 2".into(),
            })?;
            let expected =
                eval_commitments::<C>(&peer_r1.commitments, self.old_share.participant_id);
            if C::mul_base(&pkg.share) != expected {
                return Err(MpcError::Misbehavior {
                    participant: pkg.sender,
                    reason: "refresh share failed Feldman commitment check".into(),
                });
            }
            new_secret = new_secret + pkg.share;
        }

        let mut new_commitments = Vec::with_capacity(usize::from(self.old_share.threshold));
        for k in 0..usize::from(self.old_share.threshold) {
            let delta_k = sum_points::<C>(
                self.old_share
                    .participants
                    .iter()
                    .map(|id| r1_map[id].commitments[k]),
            );
            new_commitments.push(self.old_share.feldman_commitments[k] + delta_k);
        }

        // Invariant: proactive refresh MUST preserve the group public key bit-for-bit.
        if new_commitments[0] != self.old_share.group_public_key {
            return Err(MpcError::Verification(
                "proactive refresh mutated group_public_key".into(),
            ));
        }

        let mut new_pk_shares = BTreeMap::new();
        for &id in &self.old_share.participants {
            new_pk_shares.insert(id, eval_commitments::<C>(&new_commitments, id));
        }

        let refreshed = KeyShare {
            participant_id: self.old_share.participant_id,
            threshold: self.old_share.threshold,
            participants: self.old_share.participants.clone(),
            epoch: self.target_epoch,
            group_public_key: self.old_share.group_public_key,
            feldman_commitments: new_commitments,
            public_key_shares: new_pk_shares,
            secret_share: new_secret,
        };
        refreshed.verify_feldman()?;
        Ok(refreshed)
    }
}

fn verify_refresh_round1<'a, C: MpcCurve>(
    round1: &'a [RefreshRound1Package<C>],
    threshold: u16,
    participants: &[u16],
    target_epoch: u64,
) -> MpcResult<BTreeMap<u16, &'a RefreshRound1Package<C>>> {
    if round1.len() != participants.len() {
        return Err(MpcError::Protocol(format!(
            "expected {} refresh round-1 broadcasts, got {}",
            participants.len(),
            round1.len()
        )));
    }
    let mut map = BTreeMap::new();
    for pkg in round1 {
        if !participants.contains(&pkg.sender) {
            return Err(MpcError::Misbehavior {
                participant: pkg.sender,
                reason: "unknown sender in refresh round 1".into(),
            });
        }
        if map.insert(pkg.sender, pkg).is_some() {
            return Err(MpcError::Misbehavior {
                participant: pkg.sender,
                reason: "duplicate refresh round-1 broadcast".into(),
            });
        }
        if pkg.commitments.len() != usize::from(threshold) {
            return Err(MpcError::Misbehavior {
                participant: pkg.sender,
                reason: "refresh commitment length != threshold".into(),
            });
        }
        // Crucial proactive-refresh invariant: constant term MUST be zero (`D_{i,0} == O`).
        if pkg.commitments[0] != C::identity() {
            return Err(MpcError::Misbehavior {
                participant: pkg.sender,
                reason: "refresh constant commitment D_0 is non-zero".into(),
            });
        }
        for (idx, pt) in pkg.commitments.iter().enumerate().skip(1) {
            if !C::is_valid_subgroup_point(pt) {
                return Err(MpcError::Misbehavior {
                    participant: pkg.sender,
                    reason: format!("refresh commitment D_{idx} has small-order/invalid subgroup"),
                });
            }
        }
        if threshold >= 2 {
            if *pkg.commitments.last().expect("threshold >= 2") == C::identity() {
                return Err(MpcError::Misbehavior {
                    participant: pkg.sender,
                    reason: "refresh highest-degree commitment is identity".into(),
                });
            }
            let pok = pkg.pok_degree1.as_ref().ok_or(MpcError::Misbehavior {
                participant: pkg.sender,
                reason: "missing degree-1 PoK in refresh round 1".into(),
            })?;
            if !pok.verify(
                REFRESH_POK_DST,
                target_epoch,
                pkg.sender,
                &pkg.commitments[1],
            ) {
                return Err(MpcError::Misbehavior {
                    participant: pkg.sender,
                    reason: "invalid degree-1 PoK in refresh round 1".into(),
                });
            }
        }
    }
    Ok(map)
}

/// Runs a full committee proactive key share refresh, strictly enforcing
/// `new_threshold == old_threshold` (`GHSA-wgq8-vr6r-mqxm`).
pub fn proactive_refresh<C: MpcCurve>(
    old_shares: &[KeyShare<C>],
    new_threshold: u16,
) -> MpcResult<Vec<KeyShare<C>>> {
    if old_shares.is_empty() {
        return Err(MpcError::InvalidParameters("empty share list".into()));
    }
    let expected_group_pk = old_shares[0].group_public_key;
    let expected_threshold = old_shares[0].threshold;
    let expected_epoch = old_shares[0].epoch;
    if new_threshold != expected_threshold {
        return Err(MpcError::ThresholdChangeRejected {
            old: expected_threshold,
            new: new_threshold,
        });
    }
    if old_shares.len() != old_shares[0].participants.len() {
        return Err(MpcError::InvalidParameters(
            "proactive refresh requires all committee participants".into(),
        ));
    }
    for s in old_shares {
        if s.group_public_key != expected_group_pk
            || s.threshold != expected_threshold
            || s.epoch != expected_epoch
        {
            return Err(MpcError::InvalidParameters(
                "inconsistent committee metadata across shares".into(),
            ));
        }
    }

    let nodes: Vec<RefreshParticipant<C>> = old_shares
        .iter()
        .cloned()
        .map(|s| RefreshParticipant::new(s, new_threshold))
        .collect::<MpcResult<Vec<_>>>()?;

    let r1: Vec<RefreshRound1Package<C>> = nodes
        .iter()
        .map(RefreshParticipant::round1_package)
        .collect();

    let mut inbox: BTreeMap<u16, Vec<DkgRound2Package<C>>> = BTreeMap::new();
    for node in &nodes {
        for pkg in node.round2_packages(&r1)? {
            inbox.entry(pkg.recipient).or_default().push(pkg);
        }
    }

    nodes
        .iter()
        .map(|node| {
            let mine = inbox
                .remove(&node.old_share.participant_id)
                .unwrap_or_default();
            node.finalize(&r1, &mine)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::curve::{Bls12381G2, Ed25519, Secp256k1};

    fn test_dkg_and_refresh_for<C: MpcCurve>() {
        let participants = [1u16, 2, 3];
        let shares = run_pedersen_dkg::<C>(2, &participants, 0).unwrap();
        assert_eq!(shares.len(), 3);
        let pk = shares[0].group_public_key;
        let sk12 = KeyShare::reconstruct_secret(&[shares[0].clone(), shares[1].clone()]).unwrap();
        let sk13 = KeyShare::reconstruct_secret(&[shares[0].clone(), shares[2].clone()]).unwrap();
        let sk23 = KeyShare::reconstruct_secret(&[shares[1].clone(), shares[2].clone()]).unwrap();
        assert!(sk12 == sk13 && sk13 == sk23);
        assert_eq!(C::mul_base(&sk12), pk);

        // GHSA-wgq8-vr6r-mqxm: changing threshold during refresh MUST fail!
        let err = proactive_refresh(&shares, 3).unwrap_err();
        assert_eq!(err, MpcError::ThresholdChangeRejected { old: 2, new: 3 });
        let err_down = proactive_refresh(&shares, 1).unwrap_err();
        assert_eq!(
            err_down,
            MpcError::ThresholdChangeRejected { old: 2, new: 1 }
        );

        // Refresh with matching threshold preserves group_public_key & master secret, mutates shares.
        let refreshed = proactive_refresh(&shares, 2).unwrap();
        assert_eq!(refreshed[0].epoch, 1);
        assert_eq!(refreshed[0].group_public_key, pk);
        for (old, new) in shares.iter().zip(refreshed.iter()) {
            assert!(old.secret_share() != new.secret_share());
        }
        let r_sk =
            KeyShare::reconstruct_secret(&[refreshed[1].clone(), refreshed[2].clone()]).unwrap();
        assert!(r_sk == sk12);
        // Mixing old epoch + new epoch shares MUST NOT reconstruct the master secret!
        let mixed =
            KeyShare::reconstruct_secret(&[shares[0].clone(), refreshed[1].clone()]).unwrap();
        assert!(mixed != sk12);
    }

    #[test]
    fn pedersen_dkg_and_refresh_all_three_curves() {
        test_dkg_and_refresh_for::<Secp256k1>();
        test_dkg_and_refresh_for::<Ed25519>();
        test_dkg_and_refresh_for::<Bls12381G2>();
    }

    #[test]
    fn dealer_split_recovers_exact_secret() {
        let sk = Secp256k1::random_nonzero_scalar().unwrap();
        let shares = dealer_split::<Secp256k1>(sk, 2, &[1, 2, 3], 7).unwrap();
        let rec = KeyShare::reconstruct_secret(&[shares[0].clone(), shares[2].clone()]).unwrap();
        assert!(rec == sk);
    }

    #[test]
    fn cheating_dkg_participant_detected() {
        let participants = vec![1u16, 2, 3];
        let nodes: Vec<DkgParticipant<Secp256k1>> = participants
            .iter()
            .map(|&id| DkgParticipant::new(id, 2, participants.clone(), 0).unwrap())
            .collect();
        let r1: Vec<_> = nodes.iter().map(DkgParticipant::round1_package).collect();
        let mut inbox: BTreeMap<u16, Vec<_>> = BTreeMap::new();
        for node in &nodes {
            for pkg in node.round2_packages(&r1).unwrap() {
                inbox.entry(pkg.recipient).or_default().push(pkg);
            }
        }
        // Corrupt share sent from participant 2 to participant 1.
        let p1_inbox = inbox.get_mut(&1).unwrap();
        for pkg in p1_inbox.iter_mut() {
            if pkg.sender == 2 {
                pkg.share += Secp256k1::scalar_one();
            }
        }
        let err = nodes[0].finalize(&r1, p1_inbox).unwrap_err();
        assert!(matches!(err, MpcError::Misbehavior { participant: 2, .. }));
    }
}

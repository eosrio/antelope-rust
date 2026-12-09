//! Multi-node [`MpcCoordinator`] and pure-std HTTP+JSON status / off-chain signature fetch
//! service (Mode 2 wallet/solver fast path + Mode 1 light-client verified signing).

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use antelope_light_wasm::verifier::LightClientStatus;
use antelope_primitives::{Checksum256, Name};
use serde::{Deserialize, Serialize};

use crate::ckd_bls::{
    CkdEncryptedOutput, CkdPublicBlindingKey, CkdWireOutput, g1_to_spring_le, run_threshold_ckd,
};
use crate::curve::{Bls12381G2, CurveKind, Ed25519, MpcCurve, Secp256k1, validate_signer_set};
use crate::dkg::{
    KeyShare, proactive_refresh, reshare_shares, run_pedersen_dkg, validate_committee,
};
use crate::ecdsa_threshold::{
    BeaverTripleShare, EcdsaSignature, MAX_EOSIO_CANONICAL_ATTEMPTS, generate_beaver_triple_pair,
    is_eosio_canonical, retry_signing, sign_threshold_ecdsa,
};
use crate::error::{MpcError, MpcResult};
use crate::frost_bip340::{
    DerivedTaprootKey, FrostBip340Signature, TaprootTweakMode, derive_taproot_key,
    sign_frost_bip340,
};
use crate::frost_ed25519::{FrostEd25519Signature, sign_frost_ed25519};
use crate::kdf::{
    ckd_hash_to_g1, derive_app_id, derive_ed25519_child_pk, derive_secp256k1_child_pk,
    derive_taproot_tweak, derive_tweak,
};
use crate::observer::{SavannaMpcObserver, SignRequestProofEnvelope};

/// Domain 0: Presignature-free 3-round threshold `secp256k1` ECDSA.
pub const DOMAIN_ECDSA_SECP256K1: u64 = 0;
/// Domain 1: RFC 9591 2-round threshold `Ed25519` FROST.
pub const DOMAIN_FROST_ED25519: u64 = 1;
/// Domain 2: 1-round threshold `BLS12-381` publicly verifiable Confidential Key Derivation.
pub const DOMAIN_CKD_BLS12381: u64 = 2;
/// Domain 3: Native Bitcoin Taproot (BIP-340 Schnorr / FROST on `secp256k1` + BIP-341 TapTweak).
pub const DOMAIN_TAPROOT_BIP340: u64 = 3;
/// Maximum cached Mode 2 responses kept in RAM (FIFO eviction prevents unbounded growth).
pub const MAX_CACHED_RESPONSES: usize = 4096;

/// Summary of one configured signing/CKD domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainStatus {
    /// Numeric domain ID (`0`, `1`, `2`).
    pub domain_id: u64,
    /// Elliptic curve.
    pub curve: CurveKind,
    /// Protocol purpose (`sign` or `ckd`).
    pub purpose: String,
    /// Reconstruction threshold `t`.
    pub threshold: u16,
    /// Current key epoch.
    pub epoch: u64,
    /// Compressed root group public key (hex).
    pub root_public_key_hex: String,
}

/// JSON status returned by `GET /v1/mpc/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoordinatorStatus {
    /// Pinned Antelope chain ID (hex).
    pub chain_id: String,
    /// Current key epoch across all domains.
    pub epoch: u64,
    /// Threshold `t`.
    pub threshold: u16,
    /// Committee participant IDs (`1..=n`).
    pub participants: Vec<u16>,
    /// Active signing/CKD domains.
    pub domains: Vec<DomainStatus>,
    /// Offline verified Beaver triple pairs ready for Domain 0 ECDSA signing (zero presignatures).
    pub beaver_triple_pairs_available: usize,
    /// Number of completed signing/CKD responses cached for Mode 2 off-chain fetch.
    pub cached_responses: usize,
    /// Embedded Savanna light-client observer status, if attached.
    pub observer: Option<LightClientStatus>,
}

/// Domain-tagged threshold cryptographic output cached for Mode 2 fetch or on-chain `respond`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ThresholdOutput {
    /// Domain 0 low-S recoverable secp256k1 ECDSA signature + Antelope compact & ETH encodings.
    EcdsaSecp256k1 {
        /// Structured low-S `(r, s, recovery_id)` signature.
        signature: EcdsaSignature,
        /// 65-byte Antelope compact K1 signature hex (`[31+v, r, s]`).
        antelope_compact_hex: String,
        /// 65-byte Ethereum recoverable signature hex (`[r, s, 27+v]`).
        eth_65_hex: String,
    },
    /// Domain 1 standard 64-byte RFC 8032 Ed25519 signature.
    FrostEd25519 {
        /// Structured 64-byte signature.
        signature: FrostEd25519Signature,
        /// 64-byte signature hex.
        signature_hex: String,
    },
    /// Domain 2 publicly verifiable blinded BLS12-381 CKD output `(Y, C)`.
    CkdBls12381 {
        /// IETF compressed + Spring `BLS_PRIMITIVES2` LE wire output.
        output: CkdWireOutput,
    },
    /// Domain 3 native Bitcoin Taproot 64-byte BIP-340 Schnorr signature (`r_x || s`).
    TaprootBip340 {
        /// Structured 64-byte BIP-340 signature.
        signature: FrostBip340Signature,
        /// 64-byte BIP-340 signature hex (`r_x || s`).
        signature_hex: String,
        /// 32-byte x-only internal public key hex before BIP-341 `TapTweak`.
        internal_public_key_hex: String,
        /// 32-byte x-only tweaked output public key hex (BIP-340 verification key).
        output_public_key_hex: String,
        /// Mainnet Bech32m Taproot address (`bc1p...`).
        taproot_address_mainnet: String,
        /// Testnet/Signet Bech32m Taproot address (`tb1p...`).
        taproot_address_testnet: String,
    },
}

/// Complete response record emitted after threshold signing / CKD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedResponse {
    /// Stable lookup key (`<block_num>:<global_sequence>` for observed requests, or `direct:<n>`).
    pub request_key: String,
    /// Pinned chain ID.
    pub chain_id: String,
    /// Domain ID (`0`, `1`, `2`).
    pub domain_id: u64,
    /// Committee epoch at signing time.
    pub epoch: u64,
    /// Active signer subset `S` (`|S| >= t`).
    pub signers: Vec<u16>,
    /// Requesting Antelope account.
    pub caller: String,
    /// Derivation path.
    pub path: String,
    /// Derived child public key hex (compressed SEC1 / Ed25519 / Spring LE G1 hash point for CKD).
    pub derived_public_key_hex: String,
    /// Deterministic tweak (Domains 0 & 1) or `app_id` (Domain 2), 32-byte hex.
    pub derivation_digest_hex: String,
    /// Cryptographic output.
    pub output: ThresholdOutput,
}

/// Derived public key query response (`GET /v1/mpc/public_key`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivedPublicKeyResponse {
    /// Pinned chain ID.
    pub chain_id: String,
    /// Domain ID.
    pub domain_id: u64,
    /// Curve kind.
    pub curve: CurveKind,
    /// Caller account.
    pub caller: String,
    /// Derivation path.
    pub path: String,
    /// 32-byte SHA3-256 tweak or `app_id` hex.
    pub derivation_digest_hex: String,
    /// Derived child public key hex.
    pub derived_public_key_hex: String,
}

/// Per-request options for Domain 0 ECDSA signing.
///
/// `Default` keeps the generic (EVM / Bitcoin) behaviour: one signing attempt, low-S output.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EcdsaSignOptions {
    /// Require the signature to pass Spring's native K1 `is_canonical` rule (needed when the
    /// signature authorizes a native Antelope transaction). Non-canonical results are discarded
    /// and the whole protocol re-run with a fresh Beaver triple pair and fresh nonces, at most
    /// [`MAX_EOSIO_CANONICAL_ATTEMPTS`] times.
    ///
    /// The flag is deliberately NOT part of the on-chain `sign` request binding: every candidate
    /// is a valid signature by the same derived key over the same finalized `payload_hash`, so
    /// the flag only selects which valid signature is returned and never widens what the
    /// requester authorized. Relayers set it in the HTTP body for Antelope targets.
    #[serde(default)]
    pub eosio_canonical: bool,
}

/// Multi-node in-process MPC committee coordinator managing all 3 domains, offline Beaver triple
/// pools, proactive refresh, an optional embedded [`SavannaMpcObserver`], and Mode 2 response cache.
pub struct MpcCoordinator {
    chain_id: Checksum256,
    threshold: u16,
    participants: Vec<u16>,
    epoch: u64,
    ecdsa_shares: BTreeMap<u16, KeyShare<Secp256k1>>,
    ed25519_shares: BTreeMap<u16, KeyShare<Ed25519>>,
    bls_shares: BTreeMap<u16, KeyShare<Bls12381G2>>,
    beaver_pool: VecDeque<(
        BTreeMap<u16, BeaverTripleShare>,
        BTreeMap<u16, BeaverTripleShare>,
    )>,
    observer: Option<SavannaMpcObserver>,
    responses: BTreeMap<String, SignedResponse>,
    response_order: VecDeque<String>,
    direct_counter: u64,
}

impl MpcCoordinator {
    /// Bootstraps a fresh `t-of-n` committee across all 3 domains via dealerless 2-round Pedersen
    /// DKG and precomputes `initial_triple_pairs` offline Beaver triple pairs.
    pub fn bootstrap_dkg(
        chain_id: Checksum256,
        threshold: u16,
        total_nodes: u16,
        initial_triple_pairs: usize,
    ) -> MpcResult<Self> {
        let participants: Vec<u16> = (1..=total_nodes).collect();
        validate_committee(threshold, &participants)?;

        let ecdsa_shares: BTreeMap<u16, _> =
            run_pedersen_dkg::<Secp256k1>(threshold, &participants, 0)?
                .into_iter()
                .map(|s| (s.participant_id, s))
                .collect();
        let ed25519_shares: BTreeMap<u16, _> =
            run_pedersen_dkg::<Ed25519>(threshold, &participants, 0)?
                .into_iter()
                .map(|s| (s.participant_id, s))
                .collect();
        let bls_shares: BTreeMap<u16, _> =
            run_pedersen_dkg::<Bls12381G2>(threshold, &participants, 0)?
                .into_iter()
                .map(|s| (s.participant_id, s))
                .collect();

        let mut coord = Self {
            chain_id,
            threshold,
            participants,
            epoch: 0,
            ecdsa_shares,
            ed25519_shares,
            bls_shares,
            beaver_pool: VecDeque::new(),
            observer: None,
            responses: BTreeMap::new(),
            response_order: VecDeque::new(),
            direct_counter: 0,
        };
        if initial_triple_pairs > 0 {
            coord.replenish_beaver_triples(initial_triple_pairs)?;
        }
        Ok(coord)
    }

    /// Attaches a [`SavannaMpcObserver`] for trustless finalized action-proof verification.
    pub fn attach_observer(&mut self, observer: SavannaMpcObserver) -> MpcResult<()> {
        if observer.config().chain_id != self.chain_id {
            return Err(MpcError::Observer(format!(
                "observer chain_id {} != coordinator chain_id {}",
                observer.config().chain_id,
                self.chain_id
            )));
        }
        self.observer = Some(observer);
        Ok(())
    }

    /// Mutable access to the attached [`SavannaMpcObserver`] (e.g., to apply verified headers).
    pub fn observer_mut(&mut self) -> Option<&mut SavannaMpcObserver> {
        self.observer.as_mut()
    }

    /// Generates and queues `pairs` verified offline Beaver triple pairs for Domain 0 ECDSA.
    pub fn replenish_beaver_triples(&mut self, pairs: usize) -> MpcResult<usize> {
        for _ in 0..pairs {
            let pair = generate_beaver_triple_pair(self.threshold, &self.participants)?;
            self.beaver_pool.push_back(pair);
        }
        Ok(self.beaver_pool.len())
    }

    /// Runs proactive key share refresh across all 3 domains, strictly enforcing
    /// `new_threshold == old_threshold` (`GHSA-wgq8-vr6r-mqxm`).
    pub fn proactive_refresh_all(&mut self, new_threshold: u16) -> MpcResult<u64> {
        if new_threshold != self.threshold {
            return Err(MpcError::ThresholdChangeRejected {
                old: self.threshold,
                new: new_threshold,
            });
        }
        let ecdsa_old: Vec<_> = self.ecdsa_shares.values().cloned().collect();
        let ed_old: Vec<_> = self.ed25519_shares.values().cloned().collect();
        let bls_old: Vec<_> = self.bls_shares.values().cloned().collect();

        let ecdsa_new = proactive_refresh(&ecdsa_old, new_threshold)?;
        let ed_new = proactive_refresh(&ed_old, new_threshold)?;
        let bls_new = proactive_refresh(&bls_old, new_threshold)?;

        self.ecdsa_shares = ecdsa_new
            .into_iter()
            .map(|s| (s.participant_id, s))
            .collect();
        self.ed25519_shares = ed_new.into_iter().map(|s| (s.participant_id, s)).collect();
        self.bls_shares = bls_new.into_iter().map(|s| (s.participant_id, s)).collect();
        self.epoch += 1;
        Ok(self.epoch)
    }

    /// Runs verifiable dynamic committee resharing `(t_old, old_participants) -> (new_threshold,
    /// new_participants)` across all 3 domains using `dealers` (`|dealers| >= old_threshold`),
    /// preserving all three group root public keys bit-for-bit, bumping `epoch`, and clearing
    /// stale Beaver triples tied to the previous committee.
    pub fn reshare_all(
        &mut self,
        dealers: &[u16],
        new_threshold: u16,
        new_participants: &[u16],
    ) -> MpcResult<u64> {
        validate_signer_set(dealers, self.threshold, &self.participants)?;
        validate_committee(new_threshold, new_participants)?;

        let orig_ecdsa = self.ecdsa_root_pk();
        let orig_ed = self.ed25519_root_pk();
        let orig_bls = self.bls_root_pk();

        let ecdsa_old: Vec<_> = dealers
            .iter()
            .map(|id| {
                self.ecdsa_shares
                    .get(id)
                    .cloned()
                    .ok_or_else(|| MpcError::InvalidParameters(format!("missing ecdsa share {id}")))
            })
            .collect::<MpcResult<Vec<_>>>()?;
        let ed_old: Vec<_> = dealers
            .iter()
            .map(|id| {
                self.ed25519_shares.get(id).cloned().ok_or_else(|| {
                    MpcError::InvalidParameters(format!("missing ed25519 share {id}"))
                })
            })
            .collect::<MpcResult<Vec<_>>>()?;
        let bls_old: Vec<_> = dealers
            .iter()
            .map(|id| {
                self.bls_shares
                    .get(id)
                    .cloned()
                    .ok_or_else(|| MpcError::InvalidParameters(format!("missing bls share {id}")))
            })
            .collect::<MpcResult<Vec<_>>>()?;

        let ecdsa_new = reshare_shares(&ecdsa_old, new_threshold, new_participants)?;
        let ed_new = reshare_shares(&ed_old, new_threshold, new_participants)?;
        let bls_new = reshare_shares(&bls_old, new_threshold, new_participants)?;

        if ecdsa_new[0].group_public_key != orig_ecdsa
            || ed_new[0].group_public_key != orig_ed
            || bls_new[0].group_public_key != orig_bls
        {
            return Err(MpcError::Verification(
                "dynamic reshare mutated a group root public key".into(),
            ));
        }

        let next_epoch = ecdsa_new[0].epoch;
        self.ecdsa_shares = ecdsa_new
            .into_iter()
            .map(|s| (s.participant_id, s))
            .collect();
        self.ed25519_shares = ed_new.into_iter().map(|s| (s.participant_id, s)).collect();
        self.bls_shares = bls_new.into_iter().map(|s| (s.participant_id, s)).collect();
        self.threshold = new_threshold;
        self.participants = new_participants.to_vec();
        self.epoch = next_epoch;
        self.beaver_pool.clear();
        Ok(self.epoch)
    }

    /// Root group public key for Domain 0 (`Secp256k1`).
    #[must_use]
    pub fn ecdsa_root_pk(&self) -> k256::ProjectivePoint {
        self.ecdsa_shares[&self.participants[0]].group_public_key
    }

    /// Root group public key for Domain 1 (`Ed25519`).
    #[must_use]
    pub fn ed25519_root_pk(&self) -> curve25519_dalek::edwards::EdwardsPoint {
        self.ed25519_shares[&self.participants[0]].group_public_key
    }

    /// Root group public key for Domain 2 (`Bls12381G2`).
    #[must_use]
    pub fn bls_root_pk(&self) -> bls12_381::G2Projective {
        self.bls_shares[&self.participants[0]].group_public_key
    }

    /// Default active signer subset (`1..=threshold`).
    #[must_use]
    pub fn default_signers(&self) -> Vec<u16> {
        self.participants[..usize::from(self.threshold)].to_vec()
    }

    /// Derives the caller-isolated child public key (or CKD target G1 hash point) for a domain.
    pub fn derive_public_key(
        &self,
        domain_id: u64,
        caller: Name,
        path: &str,
    ) -> MpcResult<DerivedPublicKeyResponse> {
        match domain_id {
            DOMAIN_ECDSA_SECP256K1 => {
                let tweak = derive_tweak(&self.chain_id, caller, path);
                let pk = derive_secp256k1_child_pk(&self.ecdsa_root_pk(), &tweak);
                Ok(DerivedPublicKeyResponse {
                    chain_id: self.chain_id.to_string(),
                    domain_id,
                    curve: CurveKind::Secp256k1,
                    caller: caller.to_string(),
                    path: path.to_owned(),
                    derivation_digest_hex: hex::encode(tweak),
                    derived_public_key_hex: Secp256k1::point_to_hex(&pk),
                })
            }
            DOMAIN_FROST_ED25519 => {
                let tweak = derive_tweak(&self.chain_id, caller, path);
                let pk = derive_ed25519_child_pk(&self.ed25519_root_pk(), &tweak);
                Ok(DerivedPublicKeyResponse {
                    chain_id: self.chain_id.to_string(),
                    domain_id,
                    curve: CurveKind::Ed25519,
                    caller: caller.to_string(),
                    path: path.to_owned(),
                    derivation_digest_hex: hex::encode(tweak),
                    derived_public_key_hex: Ed25519::point_to_hex(&pk),
                })
            }
            DOMAIN_CKD_BLS12381 => {
                let app_id = derive_app_id(&self.chain_id, caller, path);
                let h_app = ckd_hash_to_g1(&self.bls_root_pk(), &app_id);
                Ok(DerivedPublicKeyResponse {
                    chain_id: self.chain_id.to_string(),
                    domain_id,
                    curve: CurveKind::Bls12381,
                    caller: caller.to_string(),
                    path: path.to_owned(),
                    derivation_digest_hex: hex::encode(app_id),
                    derived_public_key_hex: hex::encode(g1_to_spring_le(&h_app)),
                })
            }
            DOMAIN_TAPROOT_BIP340 => {
                let tweak = derive_taproot_tweak(&self.chain_id, caller, path);
                let derived = derive_taproot_key(
                    &self.ecdsa_root_pk(),
                    &tweak,
                    TaprootTweakMode::KeyPathOnly,
                )?;
                Ok(DerivedPublicKeyResponse {
                    chain_id: self.chain_id.to_string(),
                    domain_id,
                    curve: CurveKind::Secp256k1,
                    caller: caller.to_string(),
                    path: path.to_owned(),
                    derivation_digest_hex: hex::encode(tweak),
                    derived_public_key_hex: hex::encode(derived.output_xonly),
                })
            }
            _ => Err(MpcError::InvalidParameters(format!(
                "unknown domain_id {domain_id}"
            ))),
        }
    }

    /// Derives the complete Domain 3 Taproot key & Bech32m addresses (`bc1p...` / `tb1p...`)
    /// under an explicit [`TaprootTweakMode`].
    pub fn derive_taproot_public_key(
        &self,
        caller: Name,
        path: &str,
        mode: TaprootTweakMode,
    ) -> MpcResult<DerivedTaprootKey> {
        let tweak = derive_taproot_tweak(&self.chain_id, caller, path);
        derive_taproot_key(&self.ecdsa_root_pk(), &tweak, mode)
    }

    /// Runs Domain 0 presignature-free 3-round ECDSA signing for `signers`.
    pub fn sign_ecdsa(
        &mut self,
        signers: &[u16],
        caller: Name,
        path: &str,
        msg_hash: &[u8; 32],
        request_key: Option<String>,
    ) -> MpcResult<(EcdsaSignature, SignedResponse)> {
        self.sign_ecdsa_with_options(
            signers,
            caller,
            path,
            msg_hash,
            request_key,
            EcdsaSignOptions::default(),
        )
    }

    /// [`Self::sign_ecdsa`] with explicit [`EcdsaSignOptions`] (e.g. EOSIO-canonical output).
    pub fn sign_ecdsa_with_options(
        &mut self,
        signers: &[u16],
        caller: Name,
        path: &str,
        msg_hash: &[u8; 32],
        request_key: Option<String>,
        options: EcdsaSignOptions,
    ) -> MpcResult<(EcdsaSignature, SignedResponse)> {
        self.sign_ecdsa_inner(
            signers,
            caller,
            path,
            msg_hash,
            request_key,
            options.eosio_canonical,
            MAX_EOSIO_CANONICAL_ATTEMPTS,
            &is_eosio_canonical,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_ecdsa_inner(
        &mut self,
        signers: &[u16],
        caller: Name,
        path: &str,
        msg_hash: &[u8; 32],
        request_key: Option<String>,
        eosio_canonical: bool,
        max_attempts: usize,
        accept: &dyn Fn(&EcdsaSignature) -> bool,
    ) -> MpcResult<(EcdsaSignature, SignedResponse)> {
        let tweak = derive_tweak(&self.chain_id, caller, path);
        let sig = retry_signing(eosio_canonical, max_attempts, accept, |_| {
            // Every attempt takes a never-used triple pair (moved out of the pool / freshly
            // generated) and `sign_threshold_ecdsa` samples fresh nonces and a fresh session.
            let (t1, t2) = match self.beaver_pool.pop_front() {
                Some(pair) => pair,
                None => generate_beaver_triple_pair(self.threshold, &self.participants)?,
            };
            sign_threshold_ecdsa(&self.ecdsa_shares, t1, t2, signers, msg_hash, &tweak)
        })?;
        let derived_pk = derive_secp256k1_child_pk(&self.ecdsa_root_pk(), &tweak);
        let key = self.resolve_request_key(request_key);
        let resp = SignedResponse {
            request_key: key.clone(),
            chain_id: self.chain_id.to_string(),
            domain_id: DOMAIN_ECDSA_SECP256K1,
            epoch: self.epoch,
            signers: signers.to_vec(),
            caller: caller.to_string(),
            path: path.to_owned(),
            derived_public_key_hex: Secp256k1::point_to_hex(&derived_pk),
            derivation_digest_hex: hex::encode(tweak),
            output: ThresholdOutput::EcdsaSecp256k1 {
                antelope_compact_hex: hex::encode(sig.to_antelope_compact()),
                eth_65_hex: hex::encode(sig.to_eth_65()),
                signature: sig.clone(),
            },
        };
        self.cache_response(key, resp.clone());
        Ok((sig, resp))
    }

    /// Runs Domain 1 RFC 9591 FROST 2-round Ed25519 signing for `signers`.
    pub fn sign_frost_ed25519(
        &mut self,
        signers: &[u16],
        caller: Name,
        path: &str,
        message: &[u8],
        request_key: Option<String>,
    ) -> MpcResult<(FrostEd25519Signature, SignedResponse)> {
        let tweak = derive_tweak(&self.chain_id, caller, path);
        let sig = sign_frost_ed25519(&self.ed25519_shares, signers, message, &tweak)?;
        let derived_pk = derive_ed25519_child_pk(&self.ed25519_root_pk(), &tweak);
        let key = self.resolve_request_key(request_key);
        let resp = SignedResponse {
            request_key: key.clone(),
            chain_id: self.chain_id.to_string(),
            domain_id: DOMAIN_FROST_ED25519,
            epoch: self.epoch,
            signers: signers.to_vec(),
            caller: caller.to_string(),
            path: path.to_owned(),
            derived_public_key_hex: Ed25519::point_to_hex(&derived_pk),
            derivation_digest_hex: hex::encode(tweak),
            output: ThresholdOutput::FrostEd25519 {
                signature_hex: hex::encode(&sig.bytes),
                signature: sig.clone(),
            },
        };
        self.cache_response(key, resp.clone());
        Ok((sig, resp))
    }

    /// Runs Domain 2 1-round BLS12-381 publicly verifiable CKD for `signers`.
    pub fn derive_ckd(
        &mut self,
        signers: &[u16],
        caller: Name,
        path: &str,
        caller_key: &CkdPublicBlindingKey,
        request_key: Option<String>,
    ) -> MpcResult<(CkdEncryptedOutput, SignedResponse)> {
        let app_id = derive_app_id(&self.chain_id, caller, path);
        let enc = run_threshold_ckd(&self.bls_shares, signers, &app_id, caller_key)?;
        let h_app = ckd_hash_to_g1(&self.bls_root_pk(), &app_id);
        let key = self.resolve_request_key(request_key);
        let resp = SignedResponse {
            request_key: key.clone(),
            chain_id: self.chain_id.to_string(),
            domain_id: DOMAIN_CKD_BLS12381,
            epoch: self.epoch,
            signers: signers.to_vec(),
            caller: caller.to_string(),
            path: path.to_owned(),
            derived_public_key_hex: hex::encode(g1_to_spring_le(&h_app)),
            derivation_digest_hex: hex::encode(app_id),
            output: ThresholdOutput::CkdBls12381 {
                output: enc.to_wire(),
            },
        };
        self.cache_response(key, resp.clone());
        Ok((enc, resp))
    }

    /// Runs Domain 3 2-round Bitcoin Taproot BIP-340 FROST signing (`secp256k1`) for `signers`.
    pub fn sign_taproot_bip340(
        &mut self,
        signers: &[u16],
        caller: Name,
        path: &str,
        message: &[u8],
        mode: TaprootTweakMode,
        request_key: Option<String>,
    ) -> MpcResult<(FrostBip340Signature, SignedResponse)> {
        let tweak = derive_taproot_tweak(&self.chain_id, caller, path);
        let (sig, derived) = sign_frost_bip340(&self.ecdsa_shares, signers, message, &tweak, mode)?;
        let key = self.resolve_request_key(request_key);
        let output_pk_hex = hex::encode(derived.output_xonly);
        let resp = SignedResponse {
            request_key: key.clone(),
            chain_id: self.chain_id.to_string(),
            domain_id: DOMAIN_TAPROOT_BIP340,
            epoch: self.epoch,
            signers: signers.to_vec(),
            caller: caller.to_string(),
            path: path.to_owned(),
            derived_public_key_hex: output_pk_hex.clone(),
            derivation_digest_hex: hex::encode(tweak),
            output: ThresholdOutput::TaprootBip340 {
                signature_hex: hex::encode(&sig.bytes),
                signature: sig.clone(),
                internal_public_key_hex: hex::encode(derived.internal_xonly),
                output_public_key_hex: output_pk_hex,
                taproot_address_mainnet: derived.mainnet_address,
                taproot_address_testnet: derived.testnet_address,
            },
        };
        self.cache_response(key, resp.clone());
        Ok((sig, resp))
    }

    /// Verifies a finalized `mpc.signer::sign` proof via the embedded [`SavannaMpcObserver`] and
    /// immediately executes threshold signing for the requested domain.
    ///
    /// Atomic with respect to replay protection: `(block_num, global_sequence)` is only marked
    /// observed **after** domain validation and threshold signing succeed, so transient failures
    /// or missing CKD blinding keys never permanently burn a replay slot.
    pub fn observe_and_sign(
        &mut self,
        signers: &[u16],
        envelope: &SignRequestProofEnvelope,
        ckd_caller_key: Option<&CkdPublicBlindingKey>,
    ) -> MpcResult<SignedResponse> {
        self.observe_and_sign_with_options(
            signers,
            envelope,
            ckd_caller_key,
            EcdsaSignOptions::default(),
        )
    }

    /// [`Self::observe_and_sign`] with Domain 0 [`EcdsaSignOptions`] (ignored by Domains 1 & 2).
    ///
    /// `ecdsa_options` comes from the relayer, not from the finalized request: see
    /// [`EcdsaSignOptions::eosio_canonical`] for why that is safe. The replay slot is burned once,
    /// after the (possibly retried) signing succeeded.
    pub fn observe_and_sign_with_options(
        &mut self,
        signers: &[u16],
        envelope: &SignRequestProofEnvelope,
        ckd_caller_key: Option<&CkdPublicBlindingKey>,
        ecdsa_options: EcdsaSignOptions,
    ) -> MpcResult<SignedResponse> {
        let verified = {
            let obs = self.observer.as_ref().ok_or_else(|| {
                MpcError::Observer("no SavannaMpcObserver attached to coordinator".into())
            })?;
            obs.verify_sign_request(envelope)?
        };
        let req_key = format!("{}:{}", verified.block_num, verified.global_sequence);
        let resp = match verified.payload.domain_id {
            DOMAIN_ECDSA_SECP256K1 => {
                let (_, resp) = self.sign_ecdsa_with_options(
                    signers,
                    verified.payload.caller,
                    &verified.payload.path,
                    verified.payload.payload_hash.as_bytes(),
                    Some(req_key),
                    ecdsa_options,
                )?;
                resp
            }
            DOMAIN_FROST_ED25519 => {
                let (_, resp) = self.sign_frost_ed25519(
                    signers,
                    verified.payload.caller,
                    &verified.payload.path,
                    verified.payload.payload_hash.as_bytes(),
                    Some(req_key),
                )?;
                resp
            }
            DOMAIN_CKD_BLS12381 => {
                let ckd_key = ckd_caller_key.ok_or_else(|| {
                    MpcError::InvalidParameters(
                        "Domain 2 CKD requires caller ephemeral CkdPublicBlindingKey".into(),
                    )
                })?;
                // PRR-017: the finalized request must commit to the key we encrypt to.
                ckd_key.verify_request_binding(verified.payload.payload_hash.as_bytes())?;
                let (_, resp) = self.derive_ckd(
                    signers,
                    verified.payload.caller,
                    &verified.payload.path,
                    ckd_key,
                    Some(req_key),
                )?;
                resp
            }
            DOMAIN_TAPROOT_BIP340 => {
                let (_, resp) = self.sign_taproot_bip340(
                    signers,
                    verified.payload.caller,
                    &verified.payload.path,
                    verified.payload.payload_hash.as_bytes(),
                    TaprootTweakMode::KeyPathOnly,
                    Some(req_key),
                )?;
                resp
            }
            other => {
                return Err(MpcError::InvalidParameters(format!(
                    "unsupported domain_id {other} in verified sign request"
                )));
            }
        };
        if let Some(obs) = self.observer.as_mut() {
            obs.mark_request_observed(verified.block_num, verified.global_sequence)?;
        }
        Ok(resp)
    }

    /// Looks up a cached signature/CKD response by `request_key` (Mode 2 off-chain fetch).
    #[must_use]
    pub fn get_response(&self, request_key: &str) -> Option<&SignedResponse> {
        self.responses.get(request_key)
    }

    /// Returns a JSON-serializable snapshot of coordinator & observer state.
    #[must_use]
    pub fn status(&self) -> CoordinatorStatus {
        CoordinatorStatus {
            chain_id: self.chain_id.to_string(),
            epoch: self.epoch,
            threshold: self.threshold,
            participants: self.participants.clone(),
            domains: vec![
                DomainStatus {
                    domain_id: DOMAIN_ECDSA_SECP256K1,
                    curve: CurveKind::Secp256k1,
                    purpose: "sign".into(),
                    threshold: self.threshold,
                    epoch: self.epoch,
                    root_public_key_hex: Secp256k1::point_to_hex(&self.ecdsa_root_pk()),
                },
                DomainStatus {
                    domain_id: DOMAIN_FROST_ED25519,
                    curve: CurveKind::Ed25519,
                    purpose: "sign".into(),
                    threshold: self.threshold,
                    epoch: self.epoch,
                    root_public_key_hex: Ed25519::point_to_hex(&self.ed25519_root_pk()),
                },
                DomainStatus {
                    domain_id: DOMAIN_CKD_BLS12381,
                    curve: CurveKind::Bls12381,
                    purpose: "ckd".into(),
                    threshold: self.threshold,
                    epoch: self.epoch,
                    root_public_key_hex: Bls12381G2::point_to_hex(&self.bls_root_pk()),
                },
                DomainStatus {
                    domain_id: DOMAIN_TAPROOT_BIP340,
                    curve: CurveKind::Secp256k1,
                    purpose: "taproot_bip340".into(),
                    threshold: self.threshold,
                    epoch: self.epoch,
                    root_public_key_hex: Secp256k1::point_to_hex(&self.ecdsa_root_pk()),
                },
            ],
            beaver_triple_pairs_available: self.beaver_pool.len(),
            cached_responses: self.responses.len(),
            observer: self.observer.as_ref().map(SavannaMpcObserver::status),
        }
    }

    fn cache_response(&mut self, key: String, resp: SignedResponse) {
        if !self.responses.contains_key(&key) {
            if self.response_order.len() >= MAX_CACHED_RESPONSES
                && let Some(evicted) = self.response_order.pop_front()
            {
                self.responses.remove(&evicted);
            }
            self.response_order.push_back(key.clone());
        }
        self.responses.insert(key, resp);
    }

    fn resolve_request_key(&mut self, provided: Option<String>) -> String {
        match provided {
            Some(k) => k,
            None => {
                self.direct_counter += 1;
                format!("direct:{}", self.direct_counter)
            }
        }
    }
}

/// Running handle for the companion HTTP+JSON status / signature fetch server.
pub struct MpcHttpServer {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl MpcHttpServer {
    /// Starts the HTTP+JSON server on `bind_addr` (pass `"127.0.0.1:0"` for ephemeral port).
    pub fn start(bind_addr: &str, coordinator: Arc<Mutex<MpcCoordinator>>) -> MpcResult<Self> {
        let listener = TcpListener::bind(bind_addr)
            .map_err(|e| MpcError::Protocol(format!("bind {bind_addr} failed: {e}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| MpcError::Protocol(e.to_string()))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| MpcError::Protocol(e.to_string()))?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        let coord = Arc::clone(&coordinator);
                        let _ = thread::spawn(move || {
                            let _ = handle_http_connection(stream, &coord);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            local_addr,
            stop,
            join: Some(join),
        })
    }

    /// Actual bound socket address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Gracefully stops the listener thread.
    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for MpcHttpServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn handle_http_connection(
    mut stream: TcpStream,
    coordinator: &Arc<Mutex<MpcCoordinator>>,
) -> MpcResult<()> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let (method, target, body) = match read_http_request(&mut stream) {
        Ok(req) => req,
        Err(msg) => {
            write_json_response(&mut stream, 400, &serde_json::json!({ "error": msg }))?;
            return Ok(());
        }
    };

    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
    let (status, payload) = match (method.as_str(), path) {
        ("GET", "/v1/mpc/status") => match coordinator.lock() {
            Ok(guard) => (
                200,
                serde_json::to_value(guard.status()).expect("status json"),
            ),
            Err(_) => (
                500,
                serde_json::json!({ "error": "coordinator lock poisoned" }),
            ),
        },
        ("GET", "/v1/mpc/public_key") | ("GET", "/v1/mpc/derive") => {
            handle_public_key_query(coordinator, query)
        }
        ("GET", p) if p.starts_with("/v1/mpc/signature/") => {
            let raw_key = &p["/v1/mpc/signature/".len()..];
            let key = match percent_decode(raw_key) {
                Ok(k) => k,
                Err(msg) => {
                    write_json_response(&mut stream, 400, &serde_json::json!({ "error": msg }))?;
                    return Ok(());
                }
            };
            match coordinator.lock() {
                Ok(guard) => match guard.get_response(&key) {
                    Some(resp) => (200, serde_json::to_value(resp).expect("resp json")),
                    None => (
                        404,
                        serde_json::json!({ "error": format!("signature not found for key '{key}'") }),
                    ),
                },
                Err(_) => (
                    500,
                    serde_json::json!({ "error": "coordinator lock poisoned" }),
                ),
            }
        }
        ("POST", "/v1/mpc/observe_and_sign") => handle_observe_and_sign(coordinator, &body),
        ("POST", "/v1/mpc/refresh") => handle_refresh(coordinator, &body),
        ("POST", "/v1/mpc/reshare") => handle_reshare(coordinator, &body),
        _ => (
            404,
            serde_json::json!({ "error": format!("unknown route {method} {path}") }),
        ),
    };
    write_json_response(&mut stream, status, &payload)
}

fn handle_public_key_query(
    coordinator: &Arc<Mutex<MpcCoordinator>>,
    query: &str,
) -> (u16, serde_json::Value) {
    let params = match parse_query(query) {
        Ok(p) => p,
        Err(msg) => return (400, serde_json::json!({ "error": msg })),
    };
    let domain_id: u64 = match params.get("domain_id").and_then(|s| s.parse().ok()) {
        Some(v) => v,
        None => {
            return (
                400,
                serde_json::json!({ "error": "missing or invalid query param 'domain_id'" }),
            );
        }
    };
    let caller = match params.get("caller").and_then(|s| Name::from_str(s).ok()) {
        Some(n) => n,
        None => {
            return (
                400,
                serde_json::json!({ "error": "missing or invalid Antelope Name 'caller'" }),
            );
        }
    };
    let path = params.get("path").map(String::as_str).unwrap_or("");
    let guard = match coordinator.lock() {
        Ok(g) => g,
        Err(_) => {
            return (
                500,
                serde_json::json!({ "error": "coordinator lock poisoned" }),
            );
        }
    };
    if domain_id == DOMAIN_TAPROOT_BIP340 {
        let mode = match parse_taproot_query_mode(&params) {
            Ok(m) => m,
            Err(e) => return (400, serde_json::json!({ "error": e })),
        };
        let tweak = derive_taproot_tweak(&guard.chain_id, caller, path);
        return match guard.derive_taproot_public_key(caller, path, mode) {
            Ok(derived) => (
                200,
                serde_json::json!({
                    "chain_id": guard.chain_id.to_string(),
                    "domain_id": domain_id,
                    "curve": CurveKind::Secp256k1,
                    "caller": caller.to_string(),
                    "path": path,
                    "derivation_digest_hex": hex::encode(tweak),
                    "derived_public_key_hex": hex::encode(derived.output_xonly),
                    "internal_public_key_hex": hex::encode(derived.internal_xonly),
                    "output_y_is_odd": derived.output_y_is_odd,
                    "taproot_address_mainnet": derived.mainnet_address,
                    "taproot_address_testnet": derived.testnet_address,
                    "taproot_script_pubkey_hex": hex::encode(&derived.script_pubkey),
                }),
            ),
            Err(e) => (400, serde_json::json!({ "error": e.to_string() })),
        };
    }
    match guard.derive_public_key(domain_id, caller, path) {
        Ok(res) => (200, serde_json::to_value(res).expect("pk json")),
        Err(e) => (400, serde_json::json!({ "error": e.to_string() })),
    }
}

pub(crate) fn parse_taproot_query_mode(
    params: &BTreeMap<String, String>,
) -> Result<TaprootTweakMode, String> {
    let untweaked = params
        .get("untweaked")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    if let Some(mr_hex) = params.get("merkle_root_hex").filter(|s| !s.is_empty()) {
        if untweaked {
            return Err("cannot set both untweaked=true and merkle_root_hex".into());
        }
        let raw = hex::decode(mr_hex).map_err(|e| format!("invalid merkle_root_hex: {e}"))?;
        let merkle_root: [u8; 32] = raw
            .try_into()
            .map_err(|_| "merkle_root_hex must decode to 32 bytes".to_owned())?;
        Ok(TaprootTweakMode::ScriptTree { merkle_root })
    } else if untweaked {
        Ok(TaprootTweakMode::Untweaked)
    } else {
        Ok(TaprootTweakMode::KeyPathOnly)
    }
}

#[derive(Deserialize)]
struct ObserveAndSignHttpWrapper {
    envelope: SignRequestProofEnvelope,
    #[serde(default)]
    ckd_a_g1_hex: Option<String>,
    #[serde(default)]
    ckd_a_g2_hex: Option<String>,
    /// Domain 0 only: require an EOSIO-canonical signature (default `false`).
    #[serde(default)]
    eosio_canonical: bool,
}

fn handle_observe_and_sign(
    coordinator: &Arc<Mutex<MpcCoordinator>>,
    body: &[u8],
) -> (u16, serde_json::Value) {
    let (envelope, ckd_key, ecdsa_options) = if let Ok(wrapper) =
        serde_json::from_slice::<ObserveAndSignHttpWrapper>(body)
    {
        let ecdsa_options = EcdsaSignOptions {
            eosio_canonical: wrapper.eosio_canonical,
        };
        let key = match (wrapper.ckd_a_g1_hex, wrapper.ckd_a_g2_hex) {
            (Some(g1_hex), Some(g2_hex)) => {
                let g1_bytes = match hex::decode(&g1_hex) {
                    Ok(b) if b.len() == 48 => b,
                    _ => {
                        return (
                            400,
                            serde_json::json!({ "error": "invalid ckd_a_g1_hex (expected 48-byte compressed G1 hex)" }),
                        );
                    }
                };
                let g1_arr: [u8; 48] = g1_bytes.try_into().expect("48 bytes");
                let g1_aff: Option<bls12_381::G1Affine> =
                    Option::from(bls12_381::G1Affine::from_compressed(&g1_arr));
                let a_g1 = match g1_aff {
                    Some(a) => bls12_381::G1Projective::from(a),
                    None => {
                        return (
                            400,
                            serde_json::json!({ "error": "invalid BLS12-381 G1 point" }),
                        );
                    }
                };
                let a_g2 = match Bls12381G2::point_from_hex(&g2_hex) {
                    Ok(p) => p,
                    Err(e) => {
                        return (
                            400,
                            serde_json::json!({ "error": format!("invalid ckd_a_g2_hex: {e}") }),
                        );
                    }
                };
                Some(CkdPublicBlindingKey { a_g1, a_g2 })
            }
            (None, None) => None,
            _ => {
                return (
                    400,
                    serde_json::json!({ "error": "both ckd_a_g1_hex and ckd_a_g2_hex must be provided together" }),
                );
            }
        };
        (wrapper.envelope, key, ecdsa_options)
    } else {
        match serde_json::from_slice::<SignRequestProofEnvelope>(body) {
            Ok(env) => (env, None, EcdsaSignOptions::default()),
            Err(e) => {
                return (
                    400,
                    serde_json::json!({ "error": format!("invalid SignRequestProofEnvelope JSON: {e}") }),
                );
            }
        }
    };
    let mut guard = match coordinator.lock() {
        Ok(g) => g,
        Err(_) => {
            return (
                500,
                serde_json::json!({ "error": "coordinator lock poisoned" }),
            );
        }
    };
    let signers = guard.default_signers();
    match guard.observe_and_sign_with_options(&signers, &envelope, ckd_key.as_ref(), ecdsa_options)
    {
        Ok(resp) => (200, serde_json::to_value(resp).expect("resp json")),
        Err(e) => (400, serde_json::json!({ "error": e.to_string() })),
    }
}

#[derive(Deserialize)]
struct RefreshRequest {
    new_threshold: u16,
}

fn handle_refresh(
    coordinator: &Arc<Mutex<MpcCoordinator>>,
    body: &[u8],
) -> (u16, serde_json::Value) {
    let req: RefreshRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => {
            return (
                400,
                serde_json::json!({ "error": format!("invalid refresh JSON: {e}") }),
            );
        }
    };
    let mut guard = match coordinator.lock() {
        Ok(g) => g,
        Err(_) => {
            return (
                500,
                serde_json::json!({ "error": "coordinator lock poisoned" }),
            );
        }
    };
    match guard.proactive_refresh_all(req.new_threshold) {
        Ok(epoch) => (
            200,
            serde_json::json!({ "refreshed": true, "epoch": epoch }),
        ),
        Err(e) => (400, serde_json::json!({ "error": e.to_string() })),
    }
}

#[derive(Deserialize)]
struct ReshareHttpRequest {
    expected_epoch: u64,
    new_threshold: u16,
    new_participants: Vec<u16>,
    #[serde(default)]
    dealers: Option<Vec<u16>>,
    #[serde(default)]
    confirm: bool,
}

fn handle_reshare(
    coordinator: &Arc<Mutex<MpcCoordinator>>,
    body: &[u8],
) -> (u16, serde_json::Value) {
    let req: ReshareHttpRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => {
            return (
                400,
                serde_json::json!({ "error": format!("invalid reshare JSON: {e}") }),
            );
        }
    };
    if !req.confirm {
        return (
            400,
            serde_json::json!({ "error": "reshare requires explicit confirmation (\"confirm\": true)" }),
        );
    }
    let mut guard = match coordinator.lock() {
        Ok(g) => g,
        Err(_) => {
            return (
                500,
                serde_json::json!({ "error": "coordinator lock poisoned" }),
            );
        }
    };
    if guard.epoch != req.expected_epoch {
        return (
            400,
            serde_json::json!({
                "error": format!(
                    "reshare epoch guard failed: expected_epoch {} != current epoch {}",
                    req.expected_epoch, guard.epoch
                )
            }),
        );
    }
    let dealers = req.dealers.unwrap_or_else(|| guard.participants.clone());
    match guard.reshare_all(&dealers, req.new_threshold, &req.new_participants) {
        Ok(epoch) => (
            200,
            serde_json::json!({
                "reshared": true,
                "epoch": epoch,
                "threshold": guard.threshold,
                "participants": guard.participants,
                "domains": {
                    "0_secp256k1": Secp256k1::point_to_hex(&guard.ecdsa_root_pk()),
                    "1_ed25519": Ed25519::point_to_hex(&guard.ed25519_root_pk()),
                    "2_bls12381_g2": Bls12381G2::point_to_hex(&guard.bls_root_pk()),
                }
            }),
        ),
        Err(e) => (400, serde_json::json!({ "error": e.to_string() })),
    }
}

/// Strictly decodes RFC 3986 percent-encoded URL components (`%2F` -> `/`, `%3A` -> `:`).
pub(crate) fn percent_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("truncated percent-encoding in URL".into());
            }
            let hi = (bytes[i + 1] as char)
                .to_digit(16)
                .ok_or_else(|| "invalid hex digit in percent-encoding".to_owned())?;
            let lo = (bytes[i + 2] as char)
                .to_digit(16)
                .ok_or_else(|| "invalid hex digit in percent-encoding".to_owned())?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "non-UTF-8 percent-encoded URL component".into())
}

fn parse_query(query: &str) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k)?, percent_decode(v)?);
        }
    }
    Ok(map)
}

fn read_http_request(stream: &mut TcpStream) -> Result<(String, String, Vec<u8>), String> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF reading HTTP headers".into());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return Err("HTTP headers exceed 64 KiB limit".into());
        }
    };
    let head = std::str::from_utf8(&buf[..header_end]).map_err(|_| "non-UTF-8 HTTP headers")?;
    let mut lines = head.lines();
    let request_line = lines.next().ok_or("empty HTTP request line")?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or("missing HTTP method")?.to_owned();
    let target = parts.next().ok_or("missing HTTP target")?.to_owned();

    let mut content_length: usize = 0;
    for line in lines {
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            content_length = value
                .trim()
                .parse()
                .map_err(|_| "invalid Content-Length header")?;
        }
    }
    if content_length > 4 * 1024 * 1024 {
        return Err("HTTP body exceeds 4 MiB limit".into());
    }
    let body_start = header_end + 4;
    let mut body = buf[body_start..].to_vec();
    while body.len() < content_length {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("read body: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF reading HTTP body".into());
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    Ok((method, target, body))
}

fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    value: &serde_json::Value,
) -> MpcResult<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        _ => "Error",
    };
    let body = serde_json::to_string(value).map_err(|e| MpcError::Encoding(e.to_string()))?;
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(resp.as_bytes())
        .map_err(|e| MpcError::Protocol(format!("HTTP write failed: {e}")))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use antelope_crypto::{CanonicalCheckMode, recover_k1};

    use super::*;
    use crate::ecdsa_threshold::dealer_beaver_triple_for_tests;

    /// Coordinator whose pool holds `pairs` cheap dealer triple pairs (the OT ceremony is
    /// covered elsewhere; here only the retry / consumption logic is under test).
    fn coordinator(pairs: usize) -> MpcCoordinator {
        let mut coord = MpcCoordinator::bootstrap_dkg(Checksum256([0x5a; 32]), 2, 3, 0).unwrap();
        for _ in 0..pairs {
            let t1 = dealer_beaver_triple_for_tests(2, &coord.participants).unwrap();
            let t2 = dealer_beaver_triple_for_tests(2, &coord.participants).unwrap();
            coord.beaver_pool.push_back((t1, t2));
        }
        coord
    }

    fn pool_triple_ids(coord: &MpcCoordinator) -> Vec<[u8; 32]> {
        coord
            .beaver_pool
            .iter()
            .flat_map(|(t1, t2)| [t1[&1].triple_id, t2[&1].triple_id])
            .collect()
    }

    fn child_pk(coord: &MpcCoordinator, caller: Name, path: &str) -> [u8; 33] {
        let tweak = derive_tweak(&coord.chain_id, caller, path);
        Secp256k1::point_to_bytes(&derive_secp256k1_child_pk(&coord.ecdsa_root_pk(), &tweak))
            .try_into()
            .unwrap()
    }

    #[test]
    fn eosio_canonical_signatures_are_all_canonical_and_verify() {
        // ~2 attempts per signature on average; an empty pool falls back to OT generation.
        let mut coord = coordinator(160);
        let caller = Name::from_str("alice").unwrap();
        let path = "antelope/0";
        let pk = child_pk(&coord, caller, path);
        let opts = EcdsaSignOptions {
            eosio_canonical: true,
        };
        for i in 0u8..32 {
            let msg_hash = [i; 32];
            let (sig, resp) = coord
                .sign_ecdsa_with_options(&[1, 2], caller, path, &msg_hash, None, opts)
                .unwrap();
            assert!(
                is_eosio_canonical(&sig),
                "attempt {i} returned non-canonical"
            );
            sig.verify_against(&pk, &msg_hash).unwrap();
            // Spring's strict mode (native transaction signatures) accepts it.
            let compact = sig.to_antelope_compact();
            let rec = recover_k1(
                &Checksum256(msg_hash),
                &compact,
                CanonicalCheckMode::EnforceCanonical,
            )
            .unwrap();
            assert_eq!(rec, pk);
            assert_eq!(resp.domain_id, DOMAIN_ECDSA_SECP256K1);
            match resp.output {
                ThresholdOutput::EcdsaSecp256k1 {
                    antelope_compact_hex,
                    ..
                } => assert_eq!(antelope_compact_hex, hex::encode(compact)),
                other => panic!("unexpected output {other:?}"),
            }
        }
    }

    #[test]
    fn default_options_keep_single_attempt_low_s_output() {
        let mut coord = coordinator(3);
        let caller = Name::from_str("bob").unwrap();
        let path = "ethereum/0";
        let pk = child_pk(&coord, caller, path);
        let msg_hash = [0x11; 32];
        let (sig, resp) = coord
            .sign_ecdsa(&[1, 3], caller, path, &msg_hash, None)
            .unwrap();
        // Exactly one triple pair consumed, no retry.
        assert_eq!(coord.status().beaver_triple_pairs_available, 2);
        sig.verify_against(&pk, &msg_hash).unwrap();
        let json = serde_json::to_value(&resp).unwrap();
        let out = json["output"].as_object().unwrap();
        let mut keys: Vec<&str> = out.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["antelope_compact_hex", "eth_65_hex", "kind", "signature"]
        );
        assert_eq!(out["kind"], "ecdsa_secp256k1");
        assert_eq!(
            out["antelope_compact_hex"],
            hex::encode(sig.to_antelope_compact())
        );
        assert_eq!(out["eth_65_hex"], hex::encode(sig.to_eth_65()));
        assert_eq!(resp.domain_id, DOMAIN_ECDSA_SECP256K1);
        // Explicit `false` behaves identically to the legacy entry point.
        let (sig2, _) = coord
            .sign_ecdsa_with_options(
                &[1, 3],
                caller,
                path,
                &msg_hash,
                None,
                EcdsaSignOptions::default(),
            )
            .unwrap();
        assert_eq!(coord.status().beaver_triple_pairs_available, 1);
        sig2.verify_against(&pk, &msg_hash).unwrap();
        // Requests without the field deserialize to the default.
        let parsed: EcdsaSignOptions = serde_json::from_str("{}").unwrap();
        assert!(!parsed.eosio_canonical);
    }

    #[test]
    fn forced_noncanonical_retries_consume_fresh_triples_then_fail_closed() {
        let pairs = MAX_EOSIO_CANONICAL_ATTEMPTS + 2;
        let mut coord = coordinator(pairs);
        let before = pool_triple_ids(&coord);
        assert_eq!(before.iter().collect::<BTreeSet<_>>().len(), 2 * pairs);
        let caller = Name::from_str("carol").unwrap();
        let reject_all = |_: &EcdsaSignature| false;
        let err = coord
            .sign_ecdsa_inner(
                &[2, 3],
                caller,
                "antelope/0",
                &[0x22; 32],
                None,
                true,
                MAX_EOSIO_CANONICAL_ATTEMPTS,
                &reject_all,
            )
            .unwrap_err();
        assert!(err.to_string().contains("EOSIO-canonical"), "{err}");
        // Each attempt took its own never-used pair from the front of the pool.
        let after = pool_triple_ids(&coord);
        assert_eq!(after, before[2 * MAX_EOSIO_CANONICAL_ATTEMPTS..]);
        assert_eq!(coord.status().cached_responses, 0);

        // Rejecting the first attempts still yields a verified signature from a later, fresh one.
        let mut coord = coordinator(4);
        let pk = child_pk(&coord, caller, "antelope/0");
        let seen = std::cell::Cell::new(0usize);
        let reject_first_two = |_: &EcdsaSignature| {
            seen.set(seen.get() + 1);
            seen.get() > 2
        };
        let (sig, _) = coord
            .sign_ecdsa_inner(
                &[2, 3],
                caller,
                "antelope/0",
                &[0x33; 32],
                None,
                true,
                MAX_EOSIO_CANONICAL_ATTEMPTS,
                &reject_first_two,
            )
            .unwrap();
        assert_eq!(seen.get(), 3);
        assert_eq!(coord.status().beaver_triple_pairs_available, 1);
        sig.verify_against(&pk, &[0x33; 32]).unwrap();
    }
}

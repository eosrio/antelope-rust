//! Multi-process networked MPC committee node (`MpcNetNode`) running real distributed Pedersen
//! DKG, proactive refresh, pairwise 1-of-16 OT Beaver triple generation, 3-round ECDSA, 2-round
//! FROST Ed25519, and 1-round BLS12-381 CKD over mutually authenticated, forward-secret encrypted
//! TCP ([`crate::peer_transport`]) with encrypted share vaults ([`crate::keystore`]).
//!
//! Security invariants:
//! - Secret shares, DKG polynomials, OT inputs, and signing nonces NEVER leave their owning OS
//!   process except as point-to-point encrypted Feldman evaluations delivered directly between
//!   authenticated peers.
//! - Every signing peer independently verifies any [`SignRequestProofEnvelope`] in its own
//!   embedded [`SavannaMpcObserver`] before emitting a single threshold signing share; for
//!   Domain 2 CKD the finalized `payload_hash` must commit to the caller's blinding key.
//! - Round messages relayed by a coordinator (DKG / refresh round 1, triple commitments and
//!   sacrifice openings) are signed with each sender's pinned `AMPC01` identity key, and an
//!   echo-broadcast round (every participant signs the digest of the full relayed transcript)
//!   must agree committee-wide before any share is released or any state is committed.
//! - Key epochs switch by two-phase commit: DKG / refresh stage the new shares next to the
//!   committed vault, and every participant commits only with a certificate of all `n` signed
//!   prepare acknowledgements. A staged epoch survives restarts and is resolved deterministically
//!   with the committee. Only one key ceremony runs per node at a time, and signers must all hold
//!   the coordinator's exact key epoch.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use antelope_crypto::{MeshIdentityPublic, MeshIdentitySecret};
use antelope_light_wasm::verifier::LightClientStatus;
use antelope_primitives::{Checksum256, Name, TimingSpec};
use k256::{ProjectivePoint as K1Point, Scalar as K1Scalar};
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use zeroize::Zeroize;

use crate::ckd_bls::{
    CkdEncryptedOutput, CkdPartialResponse, CkdPublicBlindingKey, ckd_combine_and_verify,
    ckd_partial_eval, g1_to_spring_le,
};
use crate::cross_chain::{ed25519_to_solana_address, eth_address_eip55, secp256k1_to_eth_address};
use crate::curve::{
    Bls12381G2, CurveKind, Ed25519, MpcCurve, Secp256k1, lagrange_at_zero, sum_points,
};
use crate::dkg::{
    DkgParticipant, DkgRound1Package, DkgRound2Package, KeyShare, RefreshParticipant,
    RefreshRound1Package, ReshareDealer, ReshareParams, ReshareRecipient, ReshareRound1Package,
    ReshareRound2Package, SchnorrPok, eval_commitments, eval_polynomial, validate_committee,
    verify_reshare_round1,
};
use crate::ecdsa_threshold::{
    BeaverTripleShare, EcdsaRound1Msg, EcdsaRound1State, EcdsaRound2Msg, EcdsaRound2State,
    EcdsaRound3Msg, EcdsaRound3Output, EcdsaSignature, MAX_EOSIO_CANONICAL_ATTEMPTS,
    OtReceiverQuery, OtReceiverState, OtSenderResponse, OtSenderSetup, ecdsa_combine_and_verify,
    ecdsa_sign_round1, ecdsa_sign_round2, ecdsa_sign_round3, is_eosio_canonical,
    ot_receiver_finish, ot_receiver_query, ot_sender_respond, ot_sender_start,
    sign_until_eosio_canonical,
};
use crate::error::{MpcError, MpcResult};
use crate::frost_bip340::{
    FrostSecp256k1Commitment, FrostSecp256k1NonceState, FrostSecp256k1SignatureShare,
    TaprootTweakMode, derive_taproot_key, frost_bip340_aggregate_and_verify,
    frost_bip340_round1_commit, frost_bip340_round2_sign_share,
};
use crate::frost_ed25519::{
    FrostNonceState, FrostRound1Commitment, FrostSignatureShare, frost_aggregate_and_verify,
    frost_round1_commit, frost_round2_sign_share,
};
use crate::kdf::{
    ckd_hash_to_g1, derive_app_id, derive_ed25519_child_pk, derive_secp256k1_child_pk,
    derive_taproot_tweak, derive_tweak,
};
pub use crate::keystore::PeerEntry;
use crate::keystore::{
    NodeKeyBundle, load_encrypted_vault, save_encrypted_vault, secure_wipe_vault_file,
};
use crate::observer::{ObserverConfig, SavannaMpcObserver, SignRequestProofEnvelope, TrustAnchor};
use crate::peer_transport::{
    EncryptedPeerStream, PEER_CONNECT_TIMEOUT, PEER_PROBE_CONNECT_TIMEOUT,
};

/// Duration to skip retrying a recently unreachable peer during high-frequency block sync fan-out.
///
/// Liveness discovery (`/v1/mpc/status` and signing quorum selection) still probes all configured
/// peers in parallel with [`PEER_PROBE_CONNECT_TIMEOUT`] so restarted peers rejoin immediately.
const DEAD_PEER_BACKOFF: Duration = Duration::from_secs(5);
use crate::service::{
    DOMAIN_CKD_BLS12381, DOMAIN_ECDSA_SECP256K1, DOMAIN_FROST_ED25519, DOMAIN_TAPROOT_BIP340,
    DomainStatus, MAX_CACHED_RESPONSES, SignedResponse, ThresholdOutput, parse_taproot_query_mode,
    percent_decode,
};

const TRIPLE_SACRIFICE_DST: &[u8] = b"antelope-mpc/beaver-sacrifice/v1";
/// Domain separator for committee-member identity signatures over relayed round messages, echo
/// digests, and epoch prepare acknowledgements.
const ROUND_SIG_DST: &[u8] = b"antelope-mpc/round-sig/v1";
/// Domain separator for echo-broadcast transcript digests.
const TRANSCRIPT_DST: &[u8] = b"antelope-mpc/echo-transcript/v1";
/// Domain separator for committee-wide key-bundle fingerprints.
const KEY_FINGERPRINT_DST: &[u8] = b"antelope-mpc/key-fingerprint/v1";
/// Signed round kinds (bound into every round signature and transcript digest).
const KIND_DKG_R1: &str = "dkg-r1";
const KIND_REFRESH_R1: &str = "refresh-r1";
const KIND_RESHARE_R1: &str = "reshare-r1";
const KIND_TRIPLE_COMMITS: &str = "triple-commits";
const KIND_TRIPLE_RHO: &str = "triple-rho";
const KIND_EPOCH_PREPARE: &str = "epoch-prepare";
/// An in-progress DKG/refresh session younger than this blocks every other key ceremony on the
/// node; older (abandoned) sessions are discarded on the next admission.
const CEREMONY_SESSION_TTL: Duration = Duration::from_secs(300);
/// A staged (prepared) epoch that has not been committed after this long is resolved by asking
/// the committee (immediately after a restart or a coordinator abort).
const PENDING_RESOLVE_GRACE: Duration = Duration::from_secs(20);
/// Minimum spacing between two committee resolution attempts for a staged epoch.
const PENDING_RESOLVE_RETRY: Duration = Duration::from_secs(2);

/// Default per-RPC peer socket I/O timeout in seconds for standard operations (`60 s`).
pub const DEFAULT_PEER_IO_TIMEOUT_SECS: u64 = 60;
/// Default per-RPC peer socket I/O timeout in seconds for heavy interactive ceremonies
/// (`dkg`, `triples`, `refresh`, `reshare`) across high-latency WAN links (`300 s`).
pub const DEFAULT_CEREMONY_IO_TIMEOUT_SECS: u64 = 300;
/// Minimum accepted length of the HTTP admin bearer token.
pub const MIN_ADMIN_TOKEN_LEN: usize = 32;
/// Environment variable consulted when `admin_token` is empty in the node config.
pub const ADMIN_TOKEN_ENV: &str = "ANTELOPE_MPC_ADMIN_TOKEN";
/// How long a `POST /v1/mpc/rekey/arm` authorization stays valid.
const REKEY_ARM_TTL: Duration = Duration::from_secs(600);

// ===============================================================================================
// Node configuration (TOML) & dynamic reshare plans
// ===============================================================================================

/// Pinned group root public keys across all 3 active domains, used to verify root-key continuity
/// during dynamic committee resharing (required when arming brand-new joining operators).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReshareRootKeys {
    /// Domain 0 secp256k1 compressed SEC1 root public key (33-byte hex).
    #[serde(rename = "0_secp256k1")]
    pub ecdsa_hex: String,
    /// Domain 1 Ed25519 compressed root public key (32-byte hex).
    #[serde(rename = "1_ed25519")]
    pub ed25519_hex: String,
    /// Domain 2 BLS12-381 G2 compressed root public key (96-byte hex).
    #[serde(rename = "2_bls12381_g2")]
    pub bls_hex: String,
}

/// Shared TOML / JSON dynamic committee reshare plan consumed by `POST /v1/mpc/reshare/arm`,
/// `POST /v1/mpc/reshare`, and the `antelope-mpc reshare-arm` / `reshare-exec` CLI commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResharePlan {
    /// Target key epoch (`old_epoch + 1`; prevents replay across epochs).
    pub target_epoch: u64,
    /// Old committee reconstruction threshold `t_old` (required for brand-new joining nodes that
    /// hold no vault yet; verified against the local vault when provided on existing nodes).
    #[serde(default)]
    pub old_threshold: Option<u16>,
    /// Qualifying subset of old committee participants dealing sub-shares (`|dealers| >= t_old`).
    pub dealers: Vec<u16>,
    /// New committee reconstruction threshold `t_new`.
    pub new_threshold: u16,
    /// Full new committee peer directory (`participant_id`, `addr`, `public_key`).
    pub new_peers: Vec<PeerEntry>,
    /// Optional old committee peer directory (allows brand-new joining nodes to authenticate
    /// departing dealers not present in `new_peers`).
    #[serde(default)]
    pub old_peers: Vec<PeerEntry>,
    /// Pinned invariant root public keys (required for brand-new joining nodes; verified against
    /// the local vault on existing nodes when supplied).
    #[serde(default)]
    pub expected_root_keys: Option<ReshareRootKeys>,
    /// Explicit confirmation guard; MUST be `true` for arm or execute to proceed.
    #[serde(default)]
    pub confirm: bool,
}

/// Complete configuration for one independent OS-process MPC node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetNodeConfig {
    /// This node's 1-based committee participant ID.
    pub participant_id: u16,
    /// Reconstruction threshold `t` (`1 <= t <= peers.len()`).
    pub threshold: u16,
    /// Cluster identifier bound into every P2P handshake transcript.
    pub cluster_id: String,
    /// Pinned 64-hex Antelope `chain_id`.
    pub chain_id: String,
    /// On-chain MPC signer contract account (default `"mpc.signer"`).
    #[serde(default = "default_contract")]
    pub mpc_contract: String,
    /// Block interval in milliseconds (`500` standard Antelope, `200` Alcor Testnet).
    #[serde(default = "default_timing_ms")]
    pub block_interval_ms: u32,
    /// Require `OnChainSignReceipt` inside `envelope.return_value` when verifying proofs.
    #[serde(default)]
    pub require_sign_receipt: bool,
    /// Allow `POST /v1/mpc/sign` direct signing without a finalized `SavannaActionProof`
    /// (for devnet/testing only; set `false` in production).
    #[serde(default)]
    pub allow_direct_sign: bool,
    /// P2P TCP listen address (`host:port`).
    pub p2p_listen: String,
    /// HTTP control/query API listen address (`host:port`).
    pub http_listen: String,
    /// This node's static Ed25519 identity secret (`ed25519-priv:<64-hex>`).
    pub identity_secret: String,
    /// Path to this node's `ChaCha20-Poly1305` encrypted key-share vault file.
    pub vault_path: String,
    /// Passphrase for encrypting/decrypting `vault_path` (falls back to
    /// `ANTELOPE_MPC_VAULT_PASSPHRASE` env var if empty).
    #[serde(default)]
    pub vault_passphrase: String,
    /// Optional `antelope-node` HTTP RPC URL for Savanna light-client bootstrap & block header
    /// sync. Always requires a pinned [`Self::trust_anchor`]. When `bootstrap_json_path` is also
    /// configured and exists on disk, initial bootstrap loads from that local file (strictly
    /// verified against `trust_anchor`) while `antelope_rpc_url` continues to serve subsequent
    /// block header catch-up.
    #[serde(default)]
    pub antelope_rpc_url: Option<String>,
    /// Optional local bootstrap JSON file path (used offline or alongside `antelope_rpc_url` so
    /// late-starting committee members can bootstrap from a shared older `[trust_anchor]` even
    /// after the RPC node's `LightProofCache` has rolled past `trust_anchor.block_num`). Must
    /// contain a `chain_id`, and is strictly verified against `trust_anchor` whenever set.
    #[serde(default)]
    pub bootstrap_json_path: Option<String>,
    /// Where the verified light-client head is persisted and resumed from on restart
    /// (defaults to `<vault_path>.observer.json`).
    #[serde(default)]
    pub observer_state_path: Option<String>,
    /// Bearer token required (`Authorization: Bearer <token>`) by every mutating HTTP route
    /// (`dkg`, `rekey/arm`, `refresh`, `triples`, `sync_block`, `sign`, and `observe_and_sign`
    /// unless `public_observe_and_sign`). At least [`MIN_ADMIN_TOKEN_LEN`] characters; falls back to
    /// the `ANTELOPE_MPC_ADMIN_TOKEN` env var if empty.
    #[serde(default)]
    pub admin_token: String,
    /// Devnet-only escape hatch: allow mutating HTTP routes WITHOUT a token. Only honoured when
    /// `http_listen` is bound to a loopback address; startup fails otherwise.
    #[serde(default)]
    pub insecure_unauthenticated_admin: bool,
    /// Expose `POST /v1/mpc/observe_and_sign` without the admin token so untrusted relayers can
    /// submit finalized `SavannaActionProof` envelopes (every peer verifies the proof itself).
    #[serde(default)]
    pub public_observe_and_sign: bool,
    /// Pinned light-client trust anchor. Required whenever `antelope_rpc_url` is set (even if
    /// `bootstrap_json_path` is also configured); when set together with `bootstrap_json_path`,
    /// the local file must strictly match it too.
    #[serde(default)]
    pub trust_anchor: Option<TrustAnchor>,
    /// Per-RPC peer socket read/write timeout in seconds for standard operations (default `60`).
    #[serde(default = "default_peer_io_timeout_secs")]
    pub peer_io_timeout_secs: u64,
    /// Per-RPC peer socket read/write timeout in seconds for heavy interactive ceremonies
    /// (`dkg`, `triples`, `refresh`, `reshare`; default `300`).
    #[serde(default = "default_ceremony_io_timeout_secs")]
    pub ceremony_io_timeout_secs: u64,
    /// Full committee peer directory (must include all `n` participants in ascending ID order).
    pub peers: Vec<PeerEntry>,
}

fn default_contract() -> String {
    "mpc.signer".into()
}

const fn default_timing_ms() -> u32 {
    500
}

const fn default_peer_io_timeout_secs() -> u64 {
    DEFAULT_PEER_IO_TIMEOUT_SECS
}

const fn default_ceremony_io_timeout_secs() -> u64 {
    DEFAULT_CEREMONY_IO_TIMEOUT_SECS
}

impl NetNodeConfig {
    /// Effective socket read/write timeout for standard peer RPCs (clamped to `>= 1 s`).
    #[must_use]
    pub fn peer_io_timeout(&self) -> Duration {
        Duration::from_secs(self.peer_io_timeout_secs.max(1))
    }

    /// Effective socket read/write timeout for heavy interactive ceremonies (`dkg`, `triples`,
    /// `refresh`, `reshare`), clamped to at least [`Self::peer_io_timeout`].
    #[must_use]
    pub fn ceremony_io_timeout(&self) -> Duration {
        Duration::from_secs(
            self.ceremony_io_timeout_secs
                .max(self.peer_io_timeout_secs)
                .max(1),
        )
    }
    fn resolve_passphrase(&self) -> MpcResult<String> {
        if !self.vault_passphrase.is_empty() {
            return Ok(self.vault_passphrase.clone());
        }
        std::env::var("ANTELOPE_MPC_VAULT_PASSPHRASE").map_err(|_| {
            MpcError::InvalidParameters(
                "vault_passphrase missing in config and ANTELOPE_MPC_VAULT_PASSPHRASE unset".into(),
            )
        })
    }

    fn resolve_admin_token(&self) -> MpcResult<Option<String>> {
        let token = if self.admin_token.is_empty() {
            std::env::var(ADMIN_TOKEN_ENV).unwrap_or_default()
        } else {
            self.admin_token.clone()
        };
        if token.is_empty() {
            return Ok(None);
        }
        if token.chars().count() < MIN_ADMIN_TOKEN_LEN {
            return Err(MpcError::InvalidParameters(format!(
                "admin_token must be at least {MIN_ADMIN_TOKEN_LEN} characters"
            )));
        }
        Ok(Some(token))
    }

    fn observer_state_path(&self) -> PathBuf {
        match self.observer_state_path.as_deref() {
            Some(p) if !p.is_empty() => PathBuf::from(p),
            _ => {
                let mut p = self.vault_path.clone();
                p.push_str(".observer.json");
                PathBuf::from(p)
            }
        }
    }

    fn timing_spec(&self) -> TimingSpec {
        if self.block_interval_ms == 200 {
            TimingSpec::ALCOR_200MS
        } else {
            TimingSpec::ANTELOPE_500MS
        }
    }
}

// ===============================================================================================
// Serializable wire DTOs for P2P protocol messages
// ===============================================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WirePok {
    r_hex: String,
    z_hex: String,
}

impl WirePok {
    fn from_pok<C: MpcCurve>(p: &SchnorrPok<C>) -> Self {
        Self {
            r_hex: C::point_to_hex(&p.r_point),
            z_hex: C::scalar_to_hex(&p.z),
        }
    }

    fn to_pok<C: MpcCurve>(&self) -> MpcResult<SchnorrPok<C>> {
        Ok(SchnorrPok {
            r_point: C::point_from_hex(&self.r_hex)?,
            z: C::scalar_from_hex(&self.z_hex)?,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireDkgR1Single {
    sender: u16,
    commitments_hex: Vec<String>,
    pok: WirePok,
}

impl WireDkgR1Single {
    fn from_pkg<C: MpcCurve>(p: &DkgRound1Package<C>) -> Self {
        Self {
            sender: p.sender,
            commitments_hex: p.commitments.iter().map(C::point_to_hex).collect(),
            pok: WirePok::from_pok(&p.pok),
        }
    }

    fn to_pkg<C: MpcCurve>(&self) -> MpcResult<DkgRound1Package<C>> {
        Ok(DkgRound1Package {
            sender: self.sender,
            commitments: self
                .commitments_hex
                .iter()
                .map(|h| C::point_from_hex(h))
                .collect::<MpcResult<Vec<_>>>()?,
            pok: self.pok.to_pok()?,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireDkgR1Triple {
    sender: u16,
    ecdsa: WireDkgR1Single,
    ed25519: WireDkgR1Single,
    bls: WireDkgR1Single,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireRefreshR1Single {
    sender: u16,
    commitments_hex: Vec<String>,
    pok_degree1: Option<WirePok>,
}

impl WireRefreshR1Single {
    fn from_pkg<C: MpcCurve>(p: &RefreshRound1Package<C>) -> Self {
        Self {
            sender: p.sender,
            commitments_hex: p.commitments.iter().map(C::point_to_hex).collect(),
            pok_degree1: p.pok_degree1.as_ref().map(WirePok::from_pok),
        }
    }

    fn to_pkg<C: MpcCurve>(&self) -> MpcResult<RefreshRound1Package<C>> {
        Ok(RefreshRound1Package {
            sender: self.sender,
            commitments: self
                .commitments_hex
                .iter()
                .map(|h| C::point_from_hex(h))
                .collect::<MpcResult<Vec<_>>>()?,
            pok_degree1: match &self.pok_degree1 {
                Some(w) => Some(w.to_pok()?),
                None => None,
            },
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireRefreshR1Triple {
    sender: u16,
    ecdsa: WireRefreshR1Single,
    ed25519: WireRefreshR1Single,
    bls: WireRefreshR1Single,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireReshareR1Single {
    sender: u16,
    commitments_hex: Vec<String>,
    pok: WirePok,
}

impl WireReshareR1Single {
    fn from_pkg<C: MpcCurve>(p: &ReshareRound1Package<C>) -> Self {
        Self {
            sender: p.sender,
            commitments_hex: p.commitments.iter().map(C::point_to_hex).collect(),
            pok: WirePok::from_pok(&p.pok),
        }
    }

    fn to_pkg<C: MpcCurve>(&self) -> MpcResult<ReshareRound1Package<C>> {
        Ok(ReshareRound1Package {
            sender: self.sender,
            commitments: self
                .commitments_hex
                .iter()
                .map(|h| C::point_from_hex(h))
                .collect::<MpcResult<Vec<_>>>()?,
            pok: self.pok.to_pok()?,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireReshareR1Triple {
    sender: u16,
    ecdsa: WireReshareR1Single,
    ed25519: WireReshareR1Single,
    bls: WireReshareR1Single,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireTripleCommits {
    sender: u16,
    a: Vec<String>,
    ap: Vec<String>,
    b: Vec<String>,
    c: Vec<String>,
    cp: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireEcdsaR1 {
    sender: u16,
    triple1_id_hex: String,
    triple2_id_hex: String,
    gamma_commitment_hex: String,
    d1_hex: String,
    e1_hex: String,
    d2_hex: String,
    e2_hex: String,
}

impl WireEcdsaR1 {
    fn from_msg(m: &EcdsaRound1Msg) -> Self {
        Self {
            sender: m.sender,
            triple1_id_hex: hex::encode(m.triple1_id),
            triple2_id_hex: hex::encode(m.triple2_id),
            gamma_commitment_hex: hex::encode(m.gamma_commitment),
            d1_hex: Secp256k1::scalar_to_hex(&m.d1),
            e1_hex: Secp256k1::scalar_to_hex(&m.e1),
            d2_hex: Secp256k1::scalar_to_hex(&m.d2),
            e2_hex: Secp256k1::scalar_to_hex(&m.e2),
        }
    }

    fn to_msg(&self) -> MpcResult<EcdsaRound1Msg> {
        Ok(EcdsaRound1Msg {
            sender: self.sender,
            triple1_id: decode_hex_32(&self.triple1_id_hex)?,
            triple2_id: decode_hex_32(&self.triple2_id_hex)?,
            gamma_commitment: decode_hex_32(&self.gamma_commitment_hex)?,
            d1: Secp256k1::scalar_from_hex(&self.d1_hex)?,
            e1: Secp256k1::scalar_from_hex(&self.e1_hex)?,
            d2: Secp256k1::scalar_from_hex(&self.d2_hex)?,
            e2: Secp256k1::scalar_from_hex(&self.e2_hex)?,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireEcdsaR2 {
    sender: u16,
    gamma_point_hex: String,
    salt_hex: String,
    delta_share_hex: String,
}

impl WireEcdsaR2 {
    fn from_msg(m: &EcdsaRound2Msg) -> Self {
        Self {
            sender: m.sender,
            gamma_point_hex: Secp256k1::point_to_hex(&m.gamma_point),
            salt_hex: hex::encode(m.salt),
            delta_share_hex: Secp256k1::scalar_to_hex(&m.delta_share),
        }
    }

    fn to_msg(&self) -> MpcResult<EcdsaRound2Msg> {
        Ok(EcdsaRound2Msg {
            sender: self.sender,
            gamma_point: Secp256k1::point_from_hex(&self.gamma_point_hex)?,
            salt: decode_hex_32(&self.salt_hex)?,
            delta_share: Secp256k1::scalar_from_hex(&self.delta_share_hex)?,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireEcdsaR3 {
    sender: u16,
    s_share_hex: String,
    r_hex: String,
    raw_recovery_id: u8,
}

impl WireEcdsaR3 {
    fn from_out(o: &EcdsaRound3Output) -> Self {
        Self {
            sender: o.msg.sender,
            s_share_hex: Secp256k1::scalar_to_hex(&o.msg.s_share),
            r_hex: hex::encode(o.r_bytes),
            raw_recovery_id: o.raw_recovery_id,
        }
    }

    fn to_out(&self) -> MpcResult<EcdsaRound3Output> {
        Ok(EcdsaRound3Output {
            msg: EcdsaRound3Msg {
                sender: self.sender,
                s_share: Secp256k1::scalar_from_hex(&self.s_share_hex)?,
            },
            r_bytes: decode_hex_32(&self.r_hex)?,
            raw_recovery_id: self.raw_recovery_id,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireFrostR1 {
    participant_id: u16,
    hiding_hex: String,
    binding_hex: String,
}

impl WireFrostR1 {
    fn from_com(c: &FrostRound1Commitment) -> Self {
        Self {
            participant_id: c.participant_id,
            hiding_hex: Ed25519::point_to_hex(&c.hiding),
            binding_hex: Ed25519::point_to_hex(&c.binding),
        }
    }

    fn to_com(&self) -> MpcResult<FrostRound1Commitment> {
        Ok(FrostRound1Commitment {
            participant_id: self.participant_id,
            hiding: Ed25519::point_from_hex(&self.hiding_hex)?,
            binding: Ed25519::point_from_hex(&self.binding_hex)?,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireTaprootR1 {
    participant_id: u16,
    hiding_hex: String,
    binding_hex: String,
}

impl WireTaprootR1 {
    fn from_com(c: &FrostSecp256k1Commitment) -> Self {
        Self {
            participant_id: c.participant_id,
            hiding_hex: Secp256k1::point_to_hex(&c.hiding),
            binding_hex: Secp256k1::point_to_hex(&c.binding),
        }
    }

    fn to_com(&self) -> MpcResult<FrostSecp256k1Commitment> {
        Ok(FrostSecp256k1Commitment {
            participant_id: self.participant_id,
            hiding: Secp256k1::point_from_hex(&self.hiding_hex)?,
            binding: Secp256k1::point_from_hex(&self.binding_hex)?,
        })
    }
}

/// A round message signed by its sender's pinned `AMPC01` identity key, so a relaying coordinator
/// can neither forge nor alter it.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignedMsg<T> {
    body: T,
    sig_hex: String,
}

/// Echo-broadcast attestation: `sender` signs the digest of the full relayed round it received.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireEcho {
    sender: u16,
    digest_hex: String,
    sig_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireRho {
    sender: u16,
    rho_i_hex: String,
}

/// Signed "I staged epoch `fingerprint` for session" vote. All `n` of them form the commit
/// certificate that every participant checks before switching to the new epoch.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct WirePrepareAck {
    sender: u16,
    fingerprint_hex: String,
    sig_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WirePrepared {
    ack: WirePrepareAck,
    epoch: u64,
    ecdsa_pk_hex: String,
    ed25519_pk_hex: String,
    bls_pk_hex: String,
}

/// A participant's answer when asked about the outcome of a staged epoch.
#[derive(Debug, Clone, Serialize, Deserialize)]
enum CeremonyVote {
    /// Committed; carries the commit certificate (all `n` prepare acknowledgements).
    Committed { acks: Vec<WirePrepareAck> },
    /// Staged the same epoch and is waiting for the decision.
    Prepared { ack: WirePrepareAck },
    /// Never staged (and now never will stage) this epoch for this session.
    Aborted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireProofGate {
    envelope: SignRequestProofEnvelope,
    #[serde(default)]
    ed25519_message_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum PeerRequest {
    Ping,
    CacheSignedResponse {
        response: Box<SignedResponse>,
        proof_gate: Box<WireProofGate>,
        ckd_key_hex: Option<(String, String)>,
    },
    // Light-client sync
    SyncBlock {
        raw_signed_block_hex: Option<String>,
        block_num: Option<u32>,
    },
    // DKG
    DkgStart {
        session_id: String,
        epoch: u64,
    },
    DkgDistribute {
        session_id: String,
        r1_all: Vec<SignedMsg<WireDkgR1Triple>>,
    },
    DkgEchoConfirm {
        session_id: String,
        echoes: Vec<WireEcho>,
    },
    DeliverDkgShare {
        session_id: String,
        ecdsa_share_hex: String,
        ed25519_share_hex: String,
        bls_share_hex: String,
    },
    DkgFinalize {
        session_id: String,
    },
    // Proactive refresh
    RefreshStart {
        session_id: String,
        new_threshold: u16,
        base_fingerprint_hex: String,
    },
    RefreshDistribute {
        session_id: String,
        r1_all: Vec<SignedMsg<WireRefreshR1Triple>>,
    },
    RefreshEchoConfirm {
        session_id: String,
        echoes: Vec<WireEcho>,
    },
    DeliverRefreshShare {
        session_id: String,
        ecdsa_share_hex: String,
        ed25519_share_hex: String,
        bls_share_hex: String,
    },
    RefreshFinalize {
        session_id: String,
    },
    // Dynamic committee resharing
    ReshareStart {
        session_id: String,
        target_epoch: u64,
        old_threshold: u16,
        old_participants: Vec<u16>,
        dealers: Vec<u16>,
        new_threshold: u16,
        new_peers: Vec<PeerEntry>,
        old_ecdsa_commitments_hex: Vec<String>,
        old_ed25519_commitments_hex: Vec<String>,
        old_bls_commitments_hex: Vec<String>,
    },
    ReshareDistribute {
        session_id: String,
        r1_all: Vec<SignedMsg<WireReshareR1Triple>>,
    },
    ReshareEchoConfirm {
        session_id: String,
        echoes: Vec<WireEcho>,
    },
    DeliverReshareShare {
        session_id: String,
        ecdsa_share_hex: String,
        ed25519_share_hex: String,
        bls_share_hex: String,
    },
    ReshareFinalize {
        session_id: String,
    },
    // Two-phase epoch switch shared by DKG, refresh, and reshare
    CeremonyCommit {
        session_id: String,
        fingerprint_hex: String,
        acks: Vec<WirePrepareAck>,
    },
    CeremonyAbort {
        session_id: String,
    },
    CeremonyStatus {
        session_id: String,
        fingerprint_hex: String,
    },
    // Networked pairwise 1-of-16 OT Beaver triple generation
    TripleInit {
        session_id: String,
    },
    TripleRunOt {
        session_id: String,
    },
    OtQuery {
        session_id: String,
        slot: u8,
        tag_hex: String,
        setup_hex: String,
    },
    OtFinish {
        session_id: String,
        slot: u8,
        ciphertexts_hex: Vec<Vec<String>>,
    },
    TripleShareDistribute {
        session_id: String,
    },
    DeliverTripleEval {
        session_id: String,
        a_hex: String,
        ap_hex: String,
        b_hex: String,
        c_hex: String,
        cp_hex: String,
    },
    TripleSacrificeOpen {
        session_id: String,
        all_commits: Vec<SignedMsg<WireTripleCommits>>,
    },
    TripleCommit {
        session_id: String,
        rho_shares: Vec<SignedMsg<WireRho>>,
        echoes: Vec<WireEcho>,
    },
    // Domain 0 ECDSA 3-round signing
    EcdsaR1 {
        session_id: String,
        key_fingerprint_hex: String,
        signers: Vec<u16>,
        triple1_id_hex: String,
        triple2_id_hex: String,
        caller: String,
        path: String,
        msg_hash_hex: String,
        proof_gate: Option<WireProofGate>,
        /// Coordinator retries until the signature is EOSIO-canonical (Domain 0 option).
        #[serde(default)]
        eosio_canonical: bool,
        /// On an EOSIO-canonical retry of an already-observed proof-gated request: the previous
        /// attempt's valid but non-canonical signature, justifying one more signing share.
        #[serde(default)]
        noncanonical_evidence: Option<EcdsaSignature>,
    },
    EcdsaR2 {
        session_id: String,
        r1_msgs: Vec<WireEcdsaR1>,
    },
    EcdsaR3 {
        session_id: String,
        r2_msgs: Vec<WireEcdsaR2>,
    },
    // Domain 1 FROST Ed25519 2-round signing
    FrostR1 {
        session_id: String,
        key_fingerprint_hex: String,
    },
    FrostR2 {
        session_id: String,
        key_fingerprint_hex: String,
        commitments: Vec<WireFrostR1>,
        caller: String,
        path: String,
        message_hex: String,
        proof_gate: Option<WireProofGate>,
    },
    // Domain 2 BLS12-381 1-round CKD
    CkdEval {
        key_fingerprint_hex: String,
        signers: Vec<u16>,
        caller: String,
        path: String,
        a_g1_hex: String,
        a_g2_hex: String,
        proof_gate: Option<WireProofGate>,
    },
    // Domain 3 Taproot BIP-340 FROST 2-round signing (secp256k1)
    TaprootR1 {
        session_id: String,
        key_fingerprint_hex: String,
    },
    TaprootR2 {
        session_id: String,
        key_fingerprint_hex: String,
        commitments: Vec<WireTaprootR1>,
        caller: String,
        path: String,
        message_hex: String,
        #[serde(default)]
        taproot_tweak: TaprootTweakMode,
        proof_gate: Option<WireProofGate>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum PeerResponse {
    Ack,
    Err(String),
    Pong {
        participant_id: u16,
        has_keys: bool,
        epoch: u64,
        triple_ids_hex: Vec<String>,
        #[serde(default)]
        key_fingerprint_hex: Option<String>,
        #[serde(default)]
        pending_epoch: Option<u64>,
    },
    DkgR1(SignedMsg<WireDkgR1Triple>),
    RefreshR1(SignedMsg<WireRefreshR1Triple>),
    ReshareR1(Option<SignedMsg<WireReshareR1Triple>>),
    Echo(WireEcho),
    Prepared(WirePrepared),
    Committed {
        epoch: u64,
        fingerprint_hex: String,
    },
    Vote(CeremonyVote),
    OtQueryReply {
        points_hex: Vec<String>,
    },
    TripleCommits(SignedMsg<WireTripleCommits>),
    TripleRho {
        rho: SignedMsg<WireRho>,
        echo: WireEcho,
    },
    TripleCommitted {
        triple_id_hex: String,
    },
    EcdsaR1Reply(WireEcdsaR1),
    EcdsaR2Reply(WireEcdsaR2),
    EcdsaR3Reply(WireEcdsaR3),
    FrostR1Reply(WireFrostR1),
    FrostR2Reply {
        participant_id: u16,
        z_share_hex: String,
    },
    CkdEvalReply {
        participant_id: u16,
        big_y_i_hex: String,
        big_c_i_hex: String,
    },
    TaprootR1Reply(WireTaprootR1),
    TaprootR2Reply {
        participant_id: u16,
        z_share_hex: String,
    },
}

// ===============================================================================================
// Local node in-memory protocol session states
// ===============================================================================================

struct DkgSession {
    /// `true` if this session was admitted via a locally armed re-key (keys already existed).
    rekey: bool,
    epoch: u64,
    started: Instant,
    ecdsa: DkgParticipant<Secp256k1>,
    ed25519: DkgParticipant<Ed25519>,
    bls: DkgParticipant<Bls12381G2>,
    r1_all: Option<Vec<SignedMsg<WireDkgR1Triple>>>,
    /// Digest of the relayed round-1 transcript this node echoed (set exactly once).
    transcript: Option<[u8; 32]>,
    /// Every participant's signed echo matched `transcript`; only then are shares released.
    echo_confirmed: bool,
    inbox_ecdsa: Vec<DkgRound2Package<Secp256k1>>,
    inbox_ed25519: Vec<DkgRound2Package<Ed25519>>,
    inbox_bls: Vec<DkgRound2Package<Bls12381G2>>,
}

struct RefreshSession {
    started: Instant,
    /// Fingerprint of the committed key bundle this refresh started from.
    base_fingerprint: [u8; 32],
    ecdsa: RefreshParticipant<Secp256k1>,
    ed25519: RefreshParticipant<Ed25519>,
    bls: RefreshParticipant<Bls12381G2>,
    r1_all: Option<Vec<SignedMsg<WireRefreshR1Triple>>>,
    transcript: Option<[u8; 32]>,
    echo_confirmed: bool,
    inbox_ecdsa: Vec<DkgRound2Package<Secp256k1>>,
    inbox_ed25519: Vec<DkgRound2Package<Ed25519>>,
    inbox_bls: Vec<DkgRound2Package<Bls12381G2>>,
}

/// Active committee membership & pinned `AMPC01` peer directory (updated atomically on reshare
/// commit and restored from the encrypted vault on restart).
#[derive(Debug, Clone)]
struct CommitteeView {
    threshold: u16,
    participants: Vec<u16>,
    peer_entries: Vec<PeerEntry>,
    peer_addrs: BTreeMap<u16, String>,
    peer_pubkeys: BTreeMap<u16, MeshIdentityPublic>,
}

impl CommitteeView {
    fn from_peers(threshold: u16, peers: Vec<PeerEntry>) -> MpcResult<Self> {
        let participants: Vec<u16> = peers.iter().map(|p| p.participant_id).collect();
        validate_committee(threshold, &participants)?;
        let mut peer_addrs = BTreeMap::new();
        let mut peer_pubkeys = BTreeMap::new();
        for p in &peers {
            let pk = MeshIdentityPublic::from_str_hex(&p.public_key).map_err(|e| {
                MpcError::InvalidParameters(format!(
                    "invalid peer {} public_key: {e}",
                    p.participant_id
                ))
            })?;
            peer_addrs.insert(p.participant_id, p.addr.clone());
            peer_pubkeys.insert(p.participant_id, pk);
        }
        Ok(Self {
            threshold,
            participants,
            peer_entries: peers,
            peer_addrs,
            peer_pubkeys,
        })
    }
}

/// One-shot local operator authorization for a dynamic committee reshare (`POST /v1/mpc/reshare/arm`).
struct ReshareArm {
    target_epoch: u64,
    old_threshold: u16,
    dealers: Vec<u16>,
    new_threshold: u16,
    new_peers: Vec<PeerEntry>,
    all_peer_addrs: BTreeMap<u16, String>,
    all_peer_pubkeys: BTreeMap<u16, MeshIdentityPublic>,
    expected_root_k1: K1Point,
    expected_root_ed: curve25519_dalek::edwards::EdwardsPoint,
    expected_root_bls: bls12_381::G2Projective,
    expires_at: Instant,
}

struct ReshareSession {
    started: Instant,
    target_epoch: u64,
    base_fingerprint: Option<[u8; 32]>,
    dealers: Vec<u16>,
    new_participants: Vec<u16>,
    all_participants: Vec<u16>,
    new_threshold: u16,
    new_peers: Vec<PeerEntry>,
    peer_addrs: BTreeMap<u16, String>,
    peer_pubkeys: BTreeMap<u16, MeshIdentityPublic>,
    expected_root_k1: K1Point,
    expected_root_ed: curve25519_dalek::edwards::EdwardsPoint,
    expected_root_bls: bls12_381::G2Projective,
    params_ecdsa: ReshareParams<Secp256k1>,
    params_ed25519: ReshareParams<Ed25519>,
    params_bls: ReshareParams<Bls12381G2>,
    dealer_ecdsa: Option<ReshareDealer<Secp256k1>>,
    dealer_ed25519: Option<ReshareDealer<Ed25519>>,
    dealer_bls: Option<ReshareDealer<Bls12381G2>>,
    recipient_ecdsa: Option<ReshareRecipient<Secp256k1>>,
    recipient_ed25519: Option<ReshareRecipient<Ed25519>>,
    recipient_bls: Option<ReshareRecipient<Bls12381G2>>,
    r1_all: Option<Vec<SignedMsg<WireReshareR1Triple>>>,
    transcript: Option<[u8; 32]>,
    echo_confirmed: bool,
    inbox_ecdsa: Vec<ReshareRound2Package<Secp256k1>>,
    inbox_ed25519: Vec<ReshareRound2Package<Ed25519>>,
    inbox_bls: Vec<ReshareRound2Package<Bls12381G2>>,
}

struct TripleSession {
    a_add: K1Scalar,
    ap_add: K1Scalar,
    b_add: K1Scalar,
    c_add: K1Scalar,
    cp_add: K1Scalar,
    ot_rx: BTreeMap<(u16, u8), OtReceiverState>,
    inbox_evals: BTreeMap<u16, (K1Scalar, K1Scalar, K1Scalar, K1Scalar, K1Scalar)>,
    all_commits: Option<Vec<SignedMsg<WireTripleCommits>>>,
    /// Digest of the relayed commitment round this node echoed (set exactly once).
    transcript: Option<[u8; 32]>,
    a_share: Option<K1Scalar>,
    b_share: Option<K1Scalar>,
    c_share: Option<K1Scalar>,
    a_pub: Option<K1Point>,
    ap_pub: Option<K1Point>,
    b_pub: Option<K1Point>,
    c_pub: Option<K1Point>,
    cp_pub: Option<K1Point>,
    a_pub_shares: BTreeMap<u16, K1Point>,
    b_pub_shares: BTreeMap<u16, K1Point>,
    c_pub_shares: BTreeMap<u16, K1Point>,
    r_chal: Option<K1Scalar>,
}

impl Drop for TripleSession {
    fn drop(&mut self) {
        self.a_add.zeroize();
        self.ap_add.zeroize();
        self.b_add.zeroize();
        self.c_add.zeroize();
        self.cp_add.zeroize();
        for (a, ap, b, c, cp) in self.inbox_evals.values_mut() {
            a.zeroize();
            ap.zeroize();
            b.zeroize();
            c.zeroize();
            cp.zeroize();
        }
        if let Some(s) = &mut self.a_share {
            s.zeroize();
        }
        if let Some(s) = &mut self.b_share {
            s.zeroize();
        }
        if let Some(s) = &mut self.c_share {
            s.zeroize();
        }
    }
}

struct PendingProofMark {
    block_num: u32,
    global_sequence: u64,
}

/// Proof-gate bookkeeping carried through the 3 ECDSA rounds of one signing session.
struct EcdsaSessionGate {
    mark: Option<PendingProofMark>,
    /// The request was already observed; this session is an admitted EOSIO-canonical retry.
    retry: bool,
    eosio_canonical: bool,
}

/// Maximum proof-gated requests tracked for EOSIO-canonical retries (FIFO eviction).
const MAX_CANONICAL_RETRY_RECORDS: usize = 4096;

/// Per-request ledger allowing a bounded number of EOSIO-canonical re-signs of one finalized,
/// already-observed Domain 0 request.
///
/// Peers burn the replay slot when they release their first round-3 share, so a coordinator
/// re-running the protocol for a non-canonical result needs this ledger: each retry must present
/// the previous attempt's full signature, which must use the `r` this peer saw in that attempt,
/// verify under the request's derived key and message, and fail the EOSIO-canonical rule. A
/// coordinator therefore cannot obtain extra signatures once a canonical one was produced, and
/// never more than [`MAX_EOSIO_CANONICAL_ATTEMPTS`] per request.
struct CanonicalRetryRecord {
    /// Signing sessions this peer has admitted for the request (first attempt included).
    attempts: usize,
    /// `r` of the latest completed attempt; `None` while a retry is in flight (one at a time).
    last_r: Option<[u8; 32]>,
}

/// Which key ceremony staged a pending epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum CeremonyKind {
    Dkg,
    Rekey,
    Refresh,
    Reshare,
}

/// A new key epoch staged (prepared) by a DKG, refresh, or reshare but not yet committed. The
/// committed vault and in-memory keys stay untouched until every target participant acknowledged
/// the same epoch.
struct PendingEpoch {
    session_id: String,
    kind: CeremonyKind,
    bundle: NodeKeyBundle,
    fingerprint: [u8; 32],
    staged_at: Instant,
    /// Ask the committee for the outcome now (set after a restart or a coordinator abort).
    resolve_now: bool,
}

/// On-disk marker for a staged epoch (`<vault_path>.pending.json`, no secrets).
#[derive(Debug, Serialize, Deserialize)]
struct PendingMeta {
    session_id: String,
    kind: CeremonyKind,
    epoch: u64,
    fingerprint_hex: String,
}

/// Commit certificate of the last committed epoch (`<vault_path>.commit.json`, no secrets).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CommitRecord {
    session_id: String,
    fingerprint_hex: String,
    acks: Vec<WirePrepareAck>,
}

/// One-shot local operator authorization for a deliberate re-key DKG at `epoch`.
struct RekeyArm {
    epoch: u64,
    expires_at: Instant,
}

/// How mutating HTTP control routes are authorized.
#[derive(Clone)]
enum AdminAuth {
    /// `Authorization: Bearer <token>` required (constant-time compared).
    Token(String),
    /// Explicit devnet opt-in on a loopback-only listener: no token.
    InsecureLoopback,
}

struct NodeState {
    committee: CommitteeView,
    keys: Option<NodeKeyBundle>,
    triples: BTreeMap<[u8; 32], BeaverTripleShare>,
    triple_order: VecDeque<[u8; 32]>,
    responses: BTreeMap<String, SignedResponse>,
    response_order: VecDeque<String>,
    /// In-flight proof-gated `(block_num, global_sequence)` signing ceremonies currently being
    /// coordinated by this node (guarded by [`InFlightGuard`] RAII drop).
    in_flight_requests: BTreeSet<(u32, u64)>,
    direct_counter: u64,
    // Active multi-round protocol sessions
    dkg_sessions: BTreeMap<String, DkgSession>,
    refresh_sessions: BTreeMap<String, RefreshSession>,
    reshare_sessions: BTreeMap<String, ReshareSession>,
    triple_sessions: BTreeMap<String, TripleSession>,
    ecdsa_r1: BTreeMap<String, (EcdsaRound1State, EcdsaSessionGate)>,
    ecdsa_r2: BTreeMap<String, (EcdsaRound2State, EcdsaSessionGate)>,
    /// EOSIO-canonical retry ledger keyed by `(block_num, global_sequence)`.
    canonical_retries: BTreeMap<(u32, u64), CanonicalRetryRecord>,
    canonical_retry_order: VecDeque<(u32, u64)>,
    frost_r1: BTreeMap<String, FrostNonceState>,
    taproot_r1: BTreeMap<String, FrostSecp256k1NonceState>,
    rekey_arm: Option<RekeyArm>,
    reshare_arm: Option<ReshareArm>,
    /// Staged-but-uncommitted key epoch (persisted; survives restarts and lock poisoning).
    pending: Option<PendingEpoch>,
    /// Certificate of the most recent epoch commit.
    last_commit: Option<CommitRecord>,
}

impl NodeState {
    fn new(committee: CommitteeView, keys: Option<NodeKeyBundle>) -> Self {
        Self {
            committee,
            keys,
            triples: BTreeMap::new(),
            triple_order: VecDeque::new(),
            responses: BTreeMap::new(),
            response_order: VecDeque::new(),
            in_flight_requests: BTreeSet::new(),
            direct_counter: 0,
            dkg_sessions: BTreeMap::new(),
            refresh_sessions: BTreeMap::new(),
            reshare_sessions: BTreeMap::new(),
            triple_sessions: BTreeMap::new(),
            ecdsa_r1: BTreeMap::new(),
            ecdsa_r2: BTreeMap::new(),
            canonical_retries: BTreeMap::new(),
            canonical_retry_order: VecDeque::new(),
            frost_r1: BTreeMap::new(),
            taproot_r1: BTreeMap::new(),
            rekey_arm: None,
            reshare_arm: None,
            pending: None,
            last_commit: None,
        }
    }

    /// Drops every in-flight multi-round session (used after recovering a poisoned lock, when a
    /// half-applied protocol step may have left a session inconsistent). Long-lived state (keys,
    /// committee, verified triples, observer, cached responses) is only ever replaced by
    /// whole-value assignment and stays valid.
    fn abort_inflight_sessions(&mut self) {
        self.in_flight_requests.clear();
        self.dkg_sessions.clear();
        self.refresh_sessions.clear();
        self.reshare_sessions.clear();
        self.triple_sessions.clear();
        self.ecdsa_r1.clear();
        self.ecdsa_r2.clear();
        self.frost_r1.clear();
        self.taproot_r1.clear();
        self.rekey_arm = None;
        self.reshare_arm = None;
    }
}

struct NodeContext {
    config: NetNodeConfig,
    chain_id: Checksum256,
    identity_secret: MeshIdentitySecret,
    vault_path: PathBuf,
    vault_passphrase: String,
    observer_state_path: PathBuf,
    admin_auth: AdminAuth,
    peer_backoff: Mutex<BTreeMap<u16, Instant>>,
    /// Serializes the key ceremonies (DKG / re-key / refresh / reshare) this node coordinates.
    ceremony_lock: Mutex<()>,
    /// Core committee, vault, triple, and session state.
    ///
    /// Lock ordering invariant: never acquire `state` while holding `observer` (if both are
    /// acquired simultaneously, always lock `state` first, then `observer`).
    state: Mutex<NodeState>,
    /// Embedded Savanna light-client observer isolated in its own mutex so slow WAN HTTP block
    /// syncs (`SyncBlock`) never stall peer handshakes, `Ping`, OT rounds, or signing RPCs.
    observer: Mutex<Option<SavannaMpcObserver>>,
}

/// RAII guard removing `(block_num, global_sequence)` from `NodeState::in_flight_requests` on
/// normal return, error, or panic.
struct InFlightGuard {
    ctx: Arc<NodeContext>,
    key: (u32, u64),
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        lock_state(&self.ctx).in_flight_requests.remove(&self.key);
    }
}

/// Returns a cloned snapshot of this node's currently committed committee view.
fn committee_snapshot(ctx: &NodeContext) -> CommitteeView {
    lock_state(ctx).committee.clone()
}

/// Removes expired in-flight reshare sessions and expired reshare arms so stalled or crashed
/// ceremonies can never leak uncommitted or departed peers into the `AMPC01` allowlist or
/// endpoint table.
fn prune_expired_reshare_state(st: &mut NodeState) {
    let now = Instant::now();
    if st
        .reshare_arm
        .as_ref()
        .is_some_and(|arm| arm.expires_at <= now)
    {
        st.reshare_arm = None;
    }
    st.reshare_sessions
        .retain(|_, s| s.started.elapsed() < CEREMONY_SESSION_TTL);
}

/// Returns the union of committed committee peer keys and any peer keys authorized by an active,
/// non-expired reshare arm, reshare session, or staged reshare epoch.
fn effective_peer_allowlist(ctx: &NodeContext) -> BTreeMap<u16, MeshIdentityPublic> {
    let mut st = lock_state(ctx);
    prune_expired_reshare_state(&mut st);
    let mut allow = st.committee.peer_pubkeys.clone();
    if let Some(arm) = &st.reshare_arm
        && arm.expires_at > Instant::now()
    {
        for (&id, &pk) in &arm.all_peer_pubkeys {
            allow.entry(id).or_insert(pk);
        }
    }
    for sess in st
        .reshare_sessions
        .values()
        .filter(|s| s.started.elapsed() < CEREMONY_SESSION_TTL)
    {
        for (&id, &pk) in &sess.peer_pubkeys {
            allow.entry(id).or_insert(pk);
        }
    }
    if let Some(p) = &st.pending
        && !p.bundle.committee_peers.is_empty()
        && let Ok(cv) =
            CommitteeView::from_peers(p.bundle.threshold, p.bundle.committee_peers.clone())
    {
        for (&id, &pk) in &cv.peer_pubkeys {
            allow.entry(id).or_insert(pk);
        }
    }
    allow
}

/// Resolves `(addr, pubkey)` for `target_id` across the committed committee and any active,
/// non-expired reshare arm / session / staged epoch.
fn lookup_peer_endpoint(
    ctx: &NodeContext,
    target_id: u16,
) -> MpcResult<(String, MeshIdentityPublic)> {
    let mut st = lock_state(ctx);
    prune_expired_reshare_state(&mut st);
    for sess in st
        .reshare_sessions
        .values()
        .filter(|s| s.started.elapsed() < CEREMONY_SESSION_TTL)
    {
        if let (Some(addr), Some(&pk)) = (
            sess.peer_addrs.get(&target_id),
            sess.peer_pubkeys.get(&target_id),
        ) {
            return Ok((addr.clone(), pk));
        }
    }
    if let Some(arm) = &st.reshare_arm
        && arm.expires_at > Instant::now()
        && let (Some(addr), Some(&pk)) = (
            arm.all_peer_addrs.get(&target_id),
            arm.all_peer_pubkeys.get(&target_id),
        )
    {
        return Ok((addr.clone(), pk));
    }
    if let Some(p) = &st.pending
        && !p.bundle.committee_peers.is_empty()
        && let Ok(cv) =
            CommitteeView::from_peers(p.bundle.threshold, p.bundle.committee_peers.clone())
        && let (Some(addr), Some(&pk)) = (
            cv.peer_addrs.get(&target_id),
            cv.peer_pubkeys.get(&target_id),
        )
    {
        return Ok((addr.clone(), pk));
    }
    let addr = st
        .committee
        .peer_addrs
        .get(&target_id)
        .ok_or_else(|| MpcError::InvalidParameters(format!("unknown peer {target_id}")))?;
    let pk = st
        .committee
        .peer_pubkeys
        .get(&target_id)
        .copied()
        .ok_or_else(|| MpcError::InvalidParameters(format!("missing pubkey for {target_id}")))?;
    Ok((addr.clone(), pk))
}

/// Locks the node state, recovering from a poisoned mutex instead of failing every later request.
///
/// A panic while the lock was held may have left an in-flight protocol session half-updated, so
/// all in-flight sessions are aborted before the guard is handed out.
fn lock_state(ctx: &NodeContext) -> MutexGuard<'_, NodeState> {
    match ctx.state.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            let mut g = poisoned.into_inner();
            g.abort_inflight_sessions();
            ctx.state.clear_poison();
            g
        }
    }
}

/// Locks the embedded Savanna light-client observer, recovering from mutex poisoning cleanly.
fn lock_observer(ctx: &NodeContext) -> MutexGuard<'_, Option<SavannaMpcObserver>> {
    match ctx.observer.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            ctx.observer.clear_poison();
            poisoned.into_inner()
        }
    }
}

/// Fails unless the chosen admin authorization is acceptable for the bound HTTP address.
fn check_admin_exposure(admin_auth: &AdminAuth, http_addr: SocketAddr) -> MpcResult<()> {
    match admin_auth {
        AdminAuth::Token(_) => Ok(()),
        AdminAuth::InsecureLoopback if http_addr.ip().is_loopback() => Ok(()),
        AdminAuth::InsecureLoopback => Err(MpcError::InvalidParameters(format!(
            "refusing to start: insecure_unauthenticated_admin is only allowed when http_listen \
             is a loopback address, but it is bound to {http_addr}. Set admin_token (at least \
             {MIN_ADMIN_TOKEN_LEN} characters) or the {ADMIN_TOKEN_ENV} env var, or bind \
             http_listen to 127.0.0.1"
        ))),
    }
}

/// Validates `config`, loads the vault and light-client observer, and builds the node context
/// (no sockets are bound here).
fn build_context(config: NetNodeConfig, admin_auth: AdminAuth) -> MpcResult<NodeContext> {
    let chain_id = Checksum256::from_str(&config.chain_id)
        .map_err(|e| MpcError::InvalidParameters(format!("invalid chain_id hex: {e}")))?;
    let mut committee = CommitteeView::from_peers(config.threshold, config.peers.clone())?;
    if !committee.participants.contains(&config.participant_id) {
        return Err(MpcError::InvalidParameters(format!(
            "participant_id {} not present in peers list",
            config.participant_id
        )));
    }
    let identity_secret = MeshIdentitySecret::from_str_hex(&config.identity_secret)
        .map_err(|e| MpcError::InvalidParameters(format!("invalid identity_secret: {e}")))?;
    if committee.peer_pubkeys.get(&config.participant_id) != Some(&identity_secret.public_key()) {
        return Err(MpcError::InvalidParameters(
            "local identity_secret does not match self entry in peers table".into(),
        ));
    }

    let vault_path = PathBuf::from(&config.vault_path);
    let vault_passphrase = config.resolve_passphrase()?;
    let keys = if vault_path.exists() {
        Some(load_encrypted_vault(&vault_path, &vault_passphrase)?)
    } else {
        None
    };
    // If an encrypted vault records a reshared committee directory, restore it automatically so
    // restarts survive dynamic membership / threshold changes even before TOML configs are edited.
    if let Some(ref bundle) = keys
        && !bundle.committee_peers.is_empty()
    {
        let mut vault_committee =
            CommitteeView::from_peers(bundle.threshold, bundle.committee_peers.clone())?;
        // If the operator updated TOML addresses for the exact same reshared committee & pubkeys,
        // honour the updated addresses while keeping pinned identity pubkeys intact.
        if committee.participants == vault_committee.participants
            && committee.threshold == vault_committee.threshold
            && committee.peer_pubkeys == vault_committee.peer_pubkeys
        {
            vault_committee = committee;
        }
        committee = vault_committee;
    }
    let last_commit = load_commit_record(&vault_path)?;
    let pending = recover_staged_epoch(&vault_path, &vault_passphrase, keys.as_ref())?;

    let mut obs_cfg = ObserverConfig::default_for_chain(chain_id);
    obs_cfg.contract = Name::from_str(&config.mpc_contract)
        .map_err(|e| MpcError::InvalidParameters(format!("invalid mpc_contract: {e}")))?;
    obs_cfg.timing = config.timing_spec();
    obs_cfg.require_sign_receipt = config.require_sign_receipt;
    let observer_state_path = config.observer_state_path();
    let observer = init_observer(&config, obs_cfg, &observer_state_path)?;
    if let Some(obs) = &observer {
        persist_observer_state(&observer_state_path, obs)?;
    }

    Ok(NodeContext {
        config,
        chain_id,
        identity_secret,
        vault_path,
        vault_passphrase,
        observer_state_path,
        admin_auth,
        peer_backoff: Mutex::new(BTreeMap::new()),
        ceremony_lock: Mutex::new(()),
        state: Mutex::new({
            let mut st = NodeState::new(committee, keys);
            st.pending = pending;
            st.last_commit = last_commit;
            st
        }),
        observer: Mutex::new(observer),
    })
}

/// Bootstraps the embedded light client, in order of preference:
/// 1. previously verified state persisted at `state_path` (never rolled back behind the anchor);
/// 2. the operator-supplied `bootstrap_json_path` when configured and present on disk (strictly
///    checked against `trust_anchor` whenever set, so late-starting committee members can
///    bootstrap from a shared older anchor even after `antelope_rpc_url`'s `LightProofCache` has
///    rolled past `trust_anchor.block_num`, then catch up over RPC);
/// 3. `antelope_rpc_url`, accepted only if it matches the pinned `trust_anchor` (also used as
///    fallback if `bootstrap_json_path` is unset or not present on disk).
fn init_observer(
    config: &NetNodeConfig,
    obs_cfg: ObserverConfig,
    state_path: &Path,
) -> MpcResult<Option<SavannaMpcObserver>> {
    let rpc_url = config.antelope_rpc_url.as_deref().filter(|u| !u.is_empty());
    let boot_path = config
        .bootstrap_json_path
        .as_deref()
        .filter(|p| !p.is_empty());
    let anchor = config.trust_anchor.as_ref();
    if rpc_url.is_some() && anchor.is_none() {
        return Err(MpcError::InvalidParameters(
            "antelope_rpc_url requires a pinned [trust_anchor] (block_num, block_id, \
             finalizer_policy_digest, finality_digest) in the node config; generate it from an \
             independently verified bootstrap with `antelope-mpc trust-anchor --bootstrap-json \
             <file>`"
                .into(),
        ));
    }

    if state_path.exists() {
        let raw = read_bounded_file(state_path)?;
        let obs = SavannaMpcObserver::from_bootstrap_json(obs_cfg, &raw).map_err(|e| {
            MpcError::Observer(format!(
                "persisted observer state {}: {e}",
                state_path.display()
            ))
        })?;
        if let Some(a) = anchor {
            let head = obs.status().head_block_num;
            if head < a.block_num {
                return Err(MpcError::Observer(format!(
                    "persisted observer state head #{head} is older than pinned trust_anchor \
                     #{}; remove {} to re-bootstrap from the anchor",
                    a.block_num,
                    state_path.display()
                )));
            }
        }
        return Ok(Some(obs));
    }
    if let Some(path) = boot_path {
        let p = Path::new(path);
        if p.exists() || rpc_url.is_none() {
            let raw = read_bounded_file(p)?;
            return match anchor {
                Some(a) => SavannaMpcObserver::from_pinned_bootstrap_json(obs_cfg, &raw, a),
                None => SavannaMpcObserver::from_bootstrap_json(obs_cfg, &raw),
            }
            .map(Some);
        }
    }
    if let (Some(url), Some(a)) = (rpc_url, anchor) {
        return SavannaMpcObserver::bootstrap_from_http(obs_cfg, url, a)
            .map(Some)
            .map_err(|e| match boot_path {
                Some(path) => MpcError::Observer(format!(
                    "bootstrap_json_path {path} not found and RPC bootstrap failed: {e}"
                )),
                None => e,
            });
    }
    Ok(None)
}

fn read_bounded_file(path: &Path) -> MpcResult<String> {
    let meta = fs::metadata(path)
        .map_err(|e| MpcError::Observer(format!("stat {}: {e}", path.display())))?;
    if meta.len() > crate::observer::MAX_RPC_RESPONSE_BYTES as u64 {
        return Err(MpcError::Observer(format!(
            "{} exceeds {} bytes",
            path.display(),
            crate::observer::MAX_RPC_RESPONSE_BYTES
        )));
    }
    fs::read_to_string(path)
        .map_err(|e| MpcError::Observer(format!("read {}: {e}", path.display())))
}

/// Atomically persists the verified light-client head so restarts resume from it instead of
/// re-trusting a fresh fetch.
fn persist_observer_state(path: &Path, obs: &SavannaMpcObserver) -> MpcResult<()> {
    let json = obs.export_state_json()?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| MpcError::Observer(format!("create observer state dir: {e}")))?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    {
        let mut f = fs::File::create(&tmp)
            .map_err(|e| MpcError::Observer(format!("create observer state temp: {e}")))?;
        f.write_all(json.as_bytes())
            .map_err(|e| MpcError::Observer(format!("write observer state: {e}")))?;
        f.sync_all()
            .map_err(|e| MpcError::Observer(format!("fsync observer state: {e}")))?;
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        MpcError::Observer(format!("rename observer state: {e}"))
    })
}

/// Copies the current vault to `<vault_path>.epoch-<epoch>` before a re-key replaces it. Never
/// overwrites an existing archive.
fn archive_vault(vault_path: &Path, epoch: u64) -> MpcResult<PathBuf> {
    let mut archive = vault_path.as_os_str().to_owned();
    archive.push(format!(".epoch-{epoch}"));
    let archive = PathBuf::from(archive);
    let bytes = fs::read(vault_path)
        .map_err(|e| MpcError::Protocol(format!("read vault for archival: {e}")))?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&archive)
        .map_err(|e| {
            MpcError::Protocol(format!(
                "refusing to re-key: cannot create vault archive {} ({e})",
                archive.display()
            ))
        })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&archive, fs::Permissions::from_mode(0o600));
    }
    f.write_all(&bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| MpcError::Protocol(format!("write vault archive: {e}")))?;
    Ok(archive)
}

/// Archives the vault before a re-key commit replaces it; a retried commit whose archive already
/// holds exactly the current vault is accepted.
fn archive_vault_for_commit(vault_path: &Path, epoch: u64) -> MpcResult<()> {
    let archive = sibling_path(vault_path, &format!(".epoch-{epoch}"));
    if archive.exists() {
        let current = fs::read(vault_path)
            .map_err(|e| MpcError::Protocol(format!("read vault for archival: {e}")))?;
        let archived = fs::read(&archive)
            .map_err(|e| MpcError::Protocol(format!("read vault archive: {e}")))?;
        if current == archived {
            return Ok(());
        }
    }
    archive_vault(vault_path, epoch).map(|_| ())
}

fn sibling_path(path: &Path, suffix: &str) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(suffix);
    PathBuf::from(p)
}

/// Encrypted vault holding the staged (not yet committed) epoch.
fn pending_vault_path(vault_path: &Path) -> PathBuf {
    sibling_path(vault_path, ".pending")
}

fn pending_meta_path(vault_path: &Path) -> PathBuf {
    sibling_path(vault_path, ".pending.json")
}

fn commit_record_path(vault_path: &Path) -> PathBuf {
    sibling_path(vault_path, ".commit.json")
}

/// Atomically writes `value` as JSON (temp file, fsync, rename).
fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> MpcResult<()> {
    let json = serde_json::to_vec_pretty(value).map_err(|e| MpcError::Encoding(e.to_string()))?;
    let tmp = sibling_path(path, ".tmp");
    {
        let mut f = fs::File::create(&tmp)
            .map_err(|e| MpcError::Protocol(format!("create {}: {e}", tmp.display())))?;
        f.write_all(&json)
            .and_then(|()| f.sync_all())
            .map_err(|e| MpcError::Protocol(format!("write {}: {e}", tmp.display())))?;
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        MpcError::Protocol(format!("rename {}: {e}", path.display()))
    })
}

fn load_commit_record(vault_path: &Path) -> MpcResult<Option<CommitRecord>> {
    let path = commit_record_path(vault_path);
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path)
        .map_err(|e| MpcError::Protocol(format!("read {}: {e}", path.display())))?;
    serde_json::from_str(&raw)
        .map(Some)
        .map_err(|e| MpcError::Encoding(format!("{}: {e}", path.display())))
}

/// Restores a staged epoch after a restart. Deterministic for every crash point of
/// [`stage_pending_epoch`] / [`commit_pending_epoch`]:
/// - staged vault without marker: never acknowledged, discarded;
/// - marker + staged vault: still pending, resolved with the committee on startup;
/// - marker without staged vault: the commit rename already happened, marker is cleaned up.
fn recover_staged_epoch(
    vault_path: &Path,
    passphrase: &str,
    committed: Option<&NodeKeyBundle>,
) -> MpcResult<Option<PendingEpoch>> {
    let meta_path = pending_meta_path(vault_path);
    let staged_path = pending_vault_path(vault_path);
    if !meta_path.exists() {
        if staged_path.exists() {
            fs::remove_file(&staged_path)
                .map_err(|e| MpcError::Protocol(format!("discard unacknowledged stage: {e}")))?;
        }
        return Ok(None);
    }
    let raw = fs::read_to_string(&meta_path)
        .map_err(|e| MpcError::Protocol(format!("read {}: {e}", meta_path.display())))?;
    let meta: PendingMeta = serde_json::from_str(&raw)
        .map_err(|e| MpcError::Encoding(format!("{}: {e}", meta_path.display())))?;
    let fingerprint = decode_hex_32(&meta.fingerprint_hex)?;
    if !staged_path.exists() {
        if committed.map(key_fingerprint) == Some(fingerprint) {
            fs::remove_file(&meta_path)
                .map_err(|e| MpcError::Protocol(format!("remove stale stage marker: {e}")))?;
            return Ok(None);
        }
        return Err(MpcError::Protocol(format!(
            "staged epoch {} (session {}) has a marker but no staged vault, and the committed \
             vault does not hold it; restore {} or remove {} after checking the committee",
            meta.epoch,
            meta.session_id,
            staged_path.display(),
            meta_path.display()
        )));
    }
    let bundle = load_encrypted_vault(&staged_path, passphrase)?;
    if key_fingerprint(&bundle) != fingerprint || bundle.epoch != meta.epoch {
        return Err(MpcError::Protocol(format!(
            "staged vault {} does not match its marker",
            staged_path.display()
        )));
    }
    Ok(Some(PendingEpoch {
        session_id: meta.session_id,
        kind: meta.kind,
        bundle,
        fingerprint,
        staged_at: Instant::now(),
        resolve_now: true,
    }))
}

/// Constant-time bearer-token comparison (both sides hashed first so length is not leaked).
fn admin_token_matches(provided: &str, expected: &str) -> bool {
    let a: [u8; 32] = Sha256::digest(provided.as_bytes()).into();
    let b: [u8; 32] = Sha256::digest(expected.as_bytes()).into();
    let diff = a
        .iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | std::hint::black_box(x ^ y));
    std::hint::black_box(diff) == 0
}

/// Returns `true` if the request carries valid admin authorization for `ctx`.
fn admin_authorized(ctx: &NodeContext, authorization: Option<&str>) -> bool {
    match &ctx.admin_auth {
        AdminAuth::InsecureLoopback => true,
        AdminAuth::Token(expected) => authorization
            .and_then(|h| {
                let (scheme, tok) = h.trim().split_once(' ')?;
                scheme.eq_ignore_ascii_case("bearer").then(|| tok.trim())
            })
            .is_some_and(|tok| admin_token_matches(tok, expected)),
    }
}

/// Public JSON status returned by `GET /v1/mpc/status` on a networked [`MpcNetNode`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetNodeStatus {
    /// This node's committee participant ID.
    pub participant_id: u16,
    /// Cluster identifier.
    pub cluster_id: String,
    /// Pinned Antelope chain ID.
    pub chain_id: String,
    /// Reconstruction threshold `t`.
    pub threshold: u16,
    /// Full committee IDs (`1..=n`).
    pub participants: Vec<u16>,
    /// Whether this node holds a verified threshold key bundle.
    pub has_keys: bool,
    /// Current key epoch (`0` if uninitialized).
    pub epoch: u64,
    /// Active signing/CKD domains.
    pub domains: Vec<DomainStatus>,
    /// Verified single-use Beaver triples stored locally.
    pub beaver_triples_available: usize,
    /// Cached Mode 2 responses.
    pub cached_responses: usize,
    /// Reachable peer IDs (including self).
    pub reachable_peers: Vec<u16>,
    /// Embedded Savanna light-client observer status.
    pub observer: Option<LightClientStatus>,
    /// Key epoch staged by a DKG/refresh but not yet committed (resolved automatically with the
    /// committee; new key ceremonies are refused until then).
    #[serde(default)]
    pub pending_epoch: Option<u64>,
}

/// Running multi-process networked MPC node (P2P encrypted listener + HTTP API listener).
pub struct MpcNetNode {
    p2p_addr: SocketAddr,
    http_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    p2p_thread: Option<JoinHandle<()>>,
    http_thread: Option<JoinHandle<()>>,
    resolver_thread: Option<JoinHandle<()>>,
}

impl MpcNetNode {
    /// Starts the encrypted P2P peer server and HTTP control API for `config`.
    ///
    /// Automatically loads an existing encrypted vault from `config.vault_path` if present and
    /// bootstraps the embedded Savanna light client (persisted state first, then
    /// `config.bootstrap_json_path` when present on disk, then the pinned `trust_anchor` over
    /// `config.antelope_rpc_url`).
    ///
    /// Refuses to start unless mutating HTTP routes are protected by an `admin_token`, or the
    /// operator explicitly opted into `insecure_unauthenticated_admin` on a loopback listener.
    pub fn start(config: NetNodeConfig) -> MpcResult<Self> {
        let admin_auth = match config.resolve_admin_token()? {
            Some(token) => AdminAuth::Token(token),
            None if config.insecure_unauthenticated_admin => AdminAuth::InsecureLoopback,
            None => {
                return Err(MpcError::InvalidParameters(format!(
                    "refusing to start: no admin token configured for the mutating HTTP control \
                     routes on http_listen {}. Set admin_token (at least {MIN_ADMIN_TOKEN_LEN} \
                     characters) in the node config or the {ADMIN_TOKEN_ENV} env var; for a \
                     loopback-only devnet you may instead set insecure_unauthenticated_admin = true",
                    config.http_listen
                )));
            }
        };

        let http_listener = TcpListener::bind(&config.http_listen).map_err(|e| {
            MpcError::Protocol(format!("bind http_listen {}: {e}", config.http_listen))
        })?;
        let http_addr = http_listener
            .local_addr()
            .map_err(|e| MpcError::Protocol(e.to_string()))?;
        check_admin_exposure(&admin_auth, http_addr)?;

        let ctx = Arc::new(build_context(config, admin_auth)?);

        let p2p_listener = TcpListener::bind(&ctx.config.p2p_listen).map_err(|e| {
            MpcError::Protocol(format!("bind p2p_listen {}: {e}", ctx.config.p2p_listen))
        })?;
        let p2p_addr = p2p_listener
            .local_addr()
            .map_err(|e| MpcError::Protocol(e.to_string()))?;
        p2p_listener
            .set_nonblocking(true)
            .map_err(|e| MpcError::Protocol(e.to_string()))?;
        http_listener
            .set_nonblocking(true)
            .map_err(|e| MpcError::Protocol(e.to_string()))?;

        let stop = Arc::new(AtomicBool::new(false));

        // P2P accept thread — always accepts concurrently and spawns a dedicated handler thread
        // per connection so long ceremonies or WAN handshakes never starve subsequent connects.
        let stop_p2p = Arc::clone(&stop);
        let ctx_p2p = Arc::clone(&ctx);
        let p2p_thread = thread::spawn(move || {
            while !stop_p2p.load(Ordering::Relaxed) {
                match p2p_listener.accept() {
                    Ok((stream, _)) => {
                        let c = Arc::clone(&ctx_p2p);
                        let _ = thread::spawn(move || {
                            let _ = handle_peer_conn(stream, &c);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::Interrupted
                                | std::io::ErrorKind::ConnectionAborted
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break,
                }
            }
        });

        // HTTP control/query accept thread
        let stop_http = Arc::clone(&stop);
        let ctx_http = Arc::clone(&ctx);
        let http_thread = thread::spawn(move || {
            while !stop_http.load(Ordering::Relaxed) {
                match http_listener.accept() {
                    Ok((stream, _)) => {
                        let c = Arc::clone(&ctx_http);
                        let _ = thread::spawn(move || {
                            let _ = handle_http_conn(stream, &c);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::Interrupted
                                | std::io::ErrorKind::ConnectionAborted
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break,
                }
            }
        });

        // Staged-epoch resolver: a node holding a prepared-but-uncommitted epoch (after a restart,
        // a coordinator abort, or a coordinator crash) asks the committee for the outcome.
        let stop_res = Arc::clone(&stop);
        let ctx_res = Arc::clone(&ctx);
        let resolver_thread = thread::spawn(move || {
            let mut last_attempt: Option<Instant> = None;
            while !stop_res.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(100));
                let due = lock_state(&ctx_res).pending.as_ref().is_some_and(|p| {
                    p.resolve_now || p.staged_at.elapsed() >= PENDING_RESOLVE_GRACE
                });
                if due && last_attempt.is_none_or(|t| t.elapsed() >= PENDING_RESOLVE_RETRY) {
                    last_attempt = Some(Instant::now());
                    let _ = try_resolve_pending(&ctx_res);
                }
            }
        });

        Ok(Self {
            p2p_addr,
            http_addr,
            stop,
            p2p_thread: Some(p2p_thread),
            http_thread: Some(http_thread),
            resolver_thread: Some(resolver_thread),
        })
    }

    /// Actual bound P2P socket address.
    #[must_use]
    pub const fn p2p_addr(&self) -> SocketAddr {
        self.p2p_addr
    }

    /// Actual bound HTTP socket address.
    #[must_use]
    pub const fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    /// Gracefully stops both listener threads.
    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(j) = self.p2p_thread.take() {
            let _ = j.join();
        }
        if let Some(j) = self.http_thread.take() {
            let _ = j.join();
        }
        if let Some(j) = self.resolver_thread.take() {
            let _ = j.join();
        }
    }
}

impl Drop for MpcNetNode {
    fn drop(&mut self) {
        self.shutdown();
    }
}

// ===============================================================================================
// Peer RPC dispatch (self-shortcut or mutually authenticated encrypted TCP)
// ===============================================================================================

fn peer_in_backoff(ctx: &NodeContext, target_id: u16) -> bool {
    if target_id == ctx.config.participant_id {
        return false;
    }
    let Ok(map) = ctx.peer_backoff.lock() else {
        return false;
    };
    map.get(&target_id)
        .is_some_and(|failed_at| failed_at.elapsed() < DEAD_PEER_BACKOFF)
}

fn note_peer_reachable(ctx: &NodeContext, target_id: u16) {
    if let Ok(mut map) = ctx.peer_backoff.lock() {
        map.remove(&target_id);
    }
}

fn note_peer_unreachable(ctx: &NodeContext, target_id: u16) {
    if target_id != ctx.config.participant_id
        && let Ok(mut map) = ctx.peer_backoff.lock()
    {
        map.insert(target_id, Instant::now());
    }
}

/// Returns `true` iff `req` belongs to a heavy interactive ceremony (`dkg`, `triples`, `refresh`,
/// `reshare`, or two-phase epoch commit) that requires `ceremony_io_timeout_secs` over WAN links.
const fn is_ceremony_rpc(req: &PeerRequest) -> bool {
    matches!(
        req,
        PeerRequest::DkgStart { .. }
            | PeerRequest::DkgDistribute { .. }
            | PeerRequest::DkgEchoConfirm { .. }
            | PeerRequest::DeliverDkgShare { .. }
            | PeerRequest::DkgFinalize { .. }
            | PeerRequest::RefreshStart { .. }
            | PeerRequest::RefreshDistribute { .. }
            | PeerRequest::RefreshEchoConfirm { .. }
            | PeerRequest::DeliverRefreshShare { .. }
            | PeerRequest::RefreshFinalize { .. }
            | PeerRequest::ReshareStart { .. }
            | PeerRequest::ReshareDistribute { .. }
            | PeerRequest::ReshareEchoConfirm { .. }
            | PeerRequest::DeliverReshareShare { .. }
            | PeerRequest::ReshareFinalize { .. }
            | PeerRequest::CeremonyCommit { .. }
            | PeerRequest::CeremonyAbort { .. }
            | PeerRequest::CeremonyStatus { .. }
            | PeerRequest::TripleInit { .. }
            | PeerRequest::TripleRunOt { .. }
            | PeerRequest::OtQuery { .. }
            | PeerRequest::OtFinish { .. }
            | PeerRequest::TripleShareDistribute { .. }
            | PeerRequest::DeliverTripleEval { .. }
            | PeerRequest::TripleSacrificeOpen { .. }
            | PeerRequest::TripleCommit { .. }
    )
}

fn peer_rpc_io_timeout(ctx: &NodeContext, req: &PeerRequest) -> Duration {
    if matches!(req, PeerRequest::CacheSignedResponse { .. }) {
        ctx.config.peer_io_timeout().min(Duration::from_secs(2))
    } else if is_ceremony_rpc(req) {
        ctx.config.ceremony_io_timeout()
    } else {
        ctx.config.peer_io_timeout()
    }
}

fn call_peer(ctx: &Arc<NodeContext>, target_id: u16, req: PeerRequest) -> MpcResult<PeerResponse> {
    call_peer_with_timeout(ctx, target_id, req, PEER_CONNECT_TIMEOUT)
}

fn call_peer_with_timeout(
    ctx: &Arc<NodeContext>,
    target_id: u16,
    req: PeerRequest,
    connect_timeout: Duration,
) -> MpcResult<PeerResponse> {
    if target_id == ctx.config.participant_id {
        return handle_peer_rpc(ctx, target_id, req);
    }
    let (addr, pk) = lookup_peer_endpoint(ctx, target_id)?;
    call_peer_at(ctx, target_id, &addr, &pk, req, connect_timeout)
}

fn call_peer_at(
    ctx: &Arc<NodeContext>,
    target_id: u16,
    addr: &str,
    pk: &MeshIdentityPublic,
    req: PeerRequest,
    connect_timeout: Duration,
) -> MpcResult<PeerResponse> {
    if target_id == ctx.config.participant_id {
        return handle_peer_rpc(ctx, target_id, req);
    }
    let io_timeout = peer_rpc_io_timeout(ctx, &req);
    let mut ch = match EncryptedPeerStream::connect_pq_with_timeouts(
        addr,
        &ctx.config.cluster_id,
        ctx.config.participant_id,
        &ctx.identity_secret,
        target_id,
        pk,
        connect_timeout,
        io_timeout,
    ) {
        Ok(c) => c,
        Err(e) => {
            note_peer_unreachable(ctx, target_id);
            return Err(e);
        }
    };
    note_peer_reachable(ctx, target_id);
    ch.write_json(&req)?;
    let resp: PeerResponse = ch.read_json()?;
    if let PeerResponse::Err(msg) = resp {
        return Err(MpcError::Protocol(format!("peer {target_id}: {msg}")));
    }
    Ok(resp)
}

/// Fans out one RPC per target peer concurrently via scoped threads, preserving `targets` order.
fn call_peers_parallel<F>(
    ctx: &Arc<NodeContext>,
    targets: &[u16],
    connect_timeout: Duration,
    make_req: F,
) -> Vec<(u16, MpcResult<PeerResponse>)>
where
    F: Fn(u16) -> PeerRequest + Sync,
{
    thread::scope(|scope| {
        let handles: Vec<_> = targets
            .iter()
            .map(|&id| {
                let req = make_req(id);
                let c = Arc::clone(ctx);
                let h = scope.spawn(move || call_peer_with_timeout(&c, id, req, connect_timeout));
                (id, h)
            })
            .collect();
        handles
            .into_iter()
            .map(|(id, h)| {
                let res = h
                    .join()
                    .unwrap_or_else(|_| Err(MpcError::Protocol(format!("peer {id} worker panic"))));
                (id, res)
            })
            .collect()
    })
}

/// Fans out one RPC per target peer concurrently using an explicit `(addr, pubkey)` directory
/// (used during dynamic reshare and staged-epoch recovery across committee transitions).
fn call_peers_parallel_with_dir<F>(
    ctx: &Arc<NodeContext>,
    targets: &[u16],
    addrs: &BTreeMap<u16, String>,
    pubkeys: &BTreeMap<u16, MeshIdentityPublic>,
    connect_timeout: Duration,
    make_req: F,
) -> Vec<(u16, MpcResult<PeerResponse>)>
where
    F: Fn(u16) -> PeerRequest + Sync,
{
    thread::scope(|scope| {
        let handles: Vec<_> = targets
            .iter()
            .map(|&id| {
                let req = make_req(id);
                let c = Arc::clone(ctx);
                let ep = addrs.get(&id).cloned().zip(pubkeys.get(&id).copied());
                let h = scope.spawn(move || {
                    if id == c.config.participant_id {
                        return handle_peer_rpc(&c, id, req);
                    }
                    let (addr, pk) = ep.ok_or_else(|| {
                        MpcError::InvalidParameters(format!("missing peer endpoint for {id}"))
                    })?;
                    call_peer_at(&c, id, &addr, &pk, req, connect_timeout)
                });
                (id, h)
            })
            .collect();
        handles
            .into_iter()
            .map(|(id, h)| {
                let res = h
                    .join()
                    .unwrap_or_else(|_| Err(MpcError::Protocol(format!("peer {id} worker panic"))));
                (id, res)
            })
            .collect()
    })
}

/// Calls remote peers in `targets` in parallel first, and only executes the local self-shortcut
/// (`participant_id`) if every remote peer succeeded. Preserves `targets` order in the returned
/// vector.
///
/// Used for final share-releasing signing rounds (`EcdsaR3`, `FrostR2`, `TaprootR2`, `CkdEval`)
/// so a transient WAN timeout on a remote peer never causes this coordinator node to burn its own
/// `seen_requests` replay slot before threshold signing succeeds.
fn call_peers_remote_first<F>(
    ctx: &Arc<NodeContext>,
    targets: &[u16],
    connect_timeout: Duration,
    make_req: F,
) -> MpcResult<Vec<(u16, PeerResponse)>>
where
    F: Fn(u16) -> PeerRequest + Sync,
{
    let my_id = ctx.config.participant_id;
    let remote_targets: Vec<u16> = targets.iter().copied().filter(|&id| id != my_id).collect();
    let remote_replies = call_peers_parallel(ctx, &remote_targets, connect_timeout, &make_req);
    let mut by_id: BTreeMap<u16, PeerResponse> = BTreeMap::new();
    for (id, res) in remote_replies {
        by_id.insert(id, res?);
    }
    if targets.contains(&my_id) {
        let local_resp = handle_peer_rpc(ctx, my_id, make_req(my_id))?;
        by_id.insert(my_id, local_resp);
    }
    let mut ordered = Vec::with_capacity(targets.len());
    for &id in targets {
        let resp = by_id
            .remove(&id)
            .ok_or_else(|| MpcError::Protocol(format!("missing reply from peer {id}")))?;
        ordered.push((id, resp));
    }
    Ok(ordered)
}

fn handle_peer_conn(stream: TcpStream, ctx: &Arc<NodeContext>) -> MpcResult<()> {
    let allowlist = effective_peer_allowlist(ctx);
    let mut ch = EncryptedPeerStream::accept_with_io_timeout(
        stream,
        &ctx.config.cluster_id,
        ctx.config.participant_id,
        &ctx.identity_secret,
        &allowlist,
        ctx.config.peer_io_timeout(),
    )?;
    let req: PeerRequest = ch.read_json()?;
    if is_ceremony_rpc(&req) {
        ch.set_io_timeout(ctx.config.ceremony_io_timeout())?;
    }
    let resp = match handle_peer_rpc(ctx, ch.peer_id, req) {
        Ok(r) => r,
        Err(e) => PeerResponse::Err(e.to_string()),
    };
    ch.write_json(&resp)?;
    Ok(())
}

/// Enforces strict peer-role authorization before dispatching any `AMPC01`-authenticated RPC.
///
/// Uncommitted joining peers temporarily admitted into `effective_peer_allowlist` during a
/// reshare arm or in-flight reshare ceremony are strictly forbidden from invoking committed-
/// committee RPCs (`Dkg*`, `Refresh*`, `Triple*`, `Ot*`, `Ecdsa*`, `Frost*`, `Taproot*`,
/// `CkdEval`, `SyncBlock`), and cannot prematurely consume a key-holding dealer's one-shot arm.
fn authorize_peer_rpc(ctx: &NodeContext, sender_id: u16, req: &PeerRequest) -> MpcResult<()> {
    let mut st = lock_state(ctx);
    prune_expired_reshare_state(&mut st);
    let in_committed = st.committee.participants.contains(&sender_id);
    let in_pending = st.pending.as_ref().is_some_and(|p| {
        pending_committee_keys(&st.committee, p)
            .map(|(participants, _)| participants.contains(&sender_id))
            .unwrap_or(false)
    });
    let deny = |what: &str| {
        Err(MpcError::Protocol(format!(
            "unauthorized peer {sender_id} for {what} (not in authorized committee)"
        )))
    };

    match req {
        PeerRequest::Ping => Ok(()),
        PeerRequest::SyncBlock { .. }
        | PeerRequest::CacheSignedResponse { .. }
        | PeerRequest::DkgStart { .. }
        | PeerRequest::DkgDistribute { .. }
        | PeerRequest::DkgEchoConfirm { .. }
        | PeerRequest::DeliverDkgShare { .. }
        | PeerRequest::DkgFinalize { .. }
        | PeerRequest::RefreshStart { .. }
        | PeerRequest::RefreshDistribute { .. }
        | PeerRequest::RefreshEchoConfirm { .. }
        | PeerRequest::DeliverRefreshShare { .. }
        | PeerRequest::RefreshFinalize { .. }
        | PeerRequest::TripleInit { .. }
        | PeerRequest::TripleRunOt { .. }
        | PeerRequest::OtQuery { .. }
        | PeerRequest::OtFinish { .. }
        | PeerRequest::TripleShareDistribute { .. }
        | PeerRequest::DeliverTripleEval { .. }
        | PeerRequest::TripleSacrificeOpen { .. }
        | PeerRequest::TripleCommit { .. }
        | PeerRequest::EcdsaR1 { .. }
        | PeerRequest::EcdsaR2 { .. }
        | PeerRequest::EcdsaR3 { .. }
        | PeerRequest::FrostR1 { .. }
        | PeerRequest::FrostR2 { .. }
        | PeerRequest::TaprootR1 { .. }
        | PeerRequest::TaprootR2 { .. }
        | PeerRequest::CkdEval { .. } => {
            if in_committed {
                Ok(())
            } else {
                deny("committed-committee RPC")
            }
        }
        PeerRequest::ReshareStart { .. } => {
            if st.keys.is_some() {
                if in_committed {
                    Ok(())
                } else {
                    deny("ReshareStart on key-holding node")
                }
            } else if st.reshare_arm.as_ref().is_some_and(|arm| {
                arm.expires_at > Instant::now() && arm.dealers.contains(&sender_id)
            }) {
                Ok(())
            } else {
                deny("ReshareStart on joining node")
            }
        }
        PeerRequest::ReshareDistribute { session_id, .. }
        | PeerRequest::ReshareEchoConfirm { session_id, .. }
        | PeerRequest::ReshareFinalize { session_id } => {
            if st
                .reshare_sessions
                .get(session_id)
                .is_some_and(|s| s.all_participants.contains(&sender_id))
            {
                Ok(())
            } else {
                deny("Reshare round RPC")
            }
        }
        PeerRequest::DeliverReshareShare { session_id, .. } => {
            if st
                .reshare_sessions
                .get(session_id)
                .is_some_and(|s| s.dealers.contains(&sender_id))
            {
                Ok(())
            } else {
                deny("DeliverReshareShare")
            }
        }
        PeerRequest::CeremonyCommit { session_id, .. } => {
            let in_reshare_session = st
                .reshare_sessions
                .get(session_id)
                .is_some_and(|s| s.all_participants.contains(&sender_id));
            if in_committed || in_reshare_session || in_pending {
                Ok(())
            } else {
                deny("CeremonyCommit")
            }
        }
        PeerRequest::CeremonyAbort { session_id } => {
            let in_reshare_session = st
                .reshare_sessions
                .get(session_id)
                .is_some_and(|s| s.all_participants.contains(&sender_id));
            let in_pending_session = in_pending
                && st
                    .pending
                    .as_ref()
                    .is_some_and(|p| p.session_id == *session_id);
            if in_committed || in_reshare_session || in_pending_session {
                Ok(())
            } else {
                deny("CeremonyAbort")
            }
        }
        PeerRequest::CeremonyStatus { .. } => {
            if in_committed || in_pending {
                Ok(())
            } else {
                deny("CeremonyStatus")
            }
        }
    }
}

fn handle_peer_rpc(
    ctx: &Arc<NodeContext>,
    sender_id: u16,
    req: PeerRequest,
) -> MpcResult<PeerResponse> {
    authorize_peer_rpc(ctx, sender_id, &req)?;
    match req {
        PeerRequest::CacheSignedResponse {
            response,
            proof_gate,
            ckd_key_hex,
        } => {
            accept_peer_cached_response(
                ctx,
                sender_id,
                *response,
                &proof_gate,
                ckd_key_hex.as_ref(),
            )?;
            Ok(PeerResponse::Ack)
        }
        PeerRequest::Ping => {
            let st = lock_state(ctx);
            let triple_ids_hex = st.triple_order.iter().map(hex::encode).collect();
            Ok(PeerResponse::Pong {
                participant_id: ctx.config.participant_id,
                has_keys: st.keys.is_some(),
                epoch: st.keys.as_ref().map_or(0, |k| k.epoch),
                triple_ids_hex,
                key_fingerprint_hex: st.keys.as_ref().map(|k| hex::encode(key_fingerprint(k))),
                pending_epoch: st.pending.as_ref().map(|p| p.bundle.epoch),
            })
        }
        PeerRequest::SyncBlock {
            raw_signed_block_hex,
            block_num,
        } => {
            // Isolate observer HTTP sync from `ctx.state` so slow WAN RPC fetches never stall
            // concurrent peer handshakes, `Ping`, OT rounds, or signing RPCs.
            let mut obs_guard = lock_observer(ctx);
            let obs = obs_guard
                .as_mut()
                .ok_or_else(|| MpcError::Observer("no observer attached on peer".into()))?;
            if let Some(raw_hex) = raw_signed_block_hex {
                let raw = hex::decode(&raw_hex)
                    .map_err(|e| MpcError::Encoding(format!("block hex: {e}")))?;
                obs.apply_signed_block_bytes(&raw)?;
            } else if let Some(bn) = block_num {
                let url =
                    ctx.config.antelope_rpc_url.as_deref().ok_or_else(|| {
                        MpcError::Observer("antelope_rpc_url not configured".into())
                    })?;
                obs.sync_to_finalized_block_from_http(url, bn)?;
            } else {
                return Err(MpcError::InvalidParameters(
                    "SyncBlock requires raw_signed_block_hex or block_num".into(),
                ));
            }
            persist_observer_state(&ctx.observer_state_path, obs)?;
            Ok(PeerResponse::Ack)
        }
        // ----------------------- DKG -----------------------
        PeerRequest::DkgStart { session_id, epoch } => {
            // Admission control (one key ceremony at a time, no silent re-key) runs before any
            // key material is generated, under a single lock so concurrent starts cannot race.
            let mut st = lock_state(ctx);
            admit_key_ceremony(&mut st)?;
            let rekey = admit_dkg_start(ctx, &mut st, epoch)?;
            let id = ctx.config.participant_id;
            let t = st.committee.threshold;
            let p = st.committee.participants.clone();
            let ecdsa = DkgParticipant::<Secp256k1>::new(id, t, p.clone(), epoch)?;
            let ed25519 = DkgParticipant::<Ed25519>::new(id, t, p.clone(), epoch)?;
            let bls = DkgParticipant::<Bls12381G2>::new(id, t, p, epoch)?;
            let r1 = sign_round(
                ctx,
                KIND_DKG_R1,
                &session_id,
                WireDkgR1Triple {
                    sender: id,
                    ecdsa: WireDkgR1Single::from_pkg(&ecdsa.round1_package()),
                    ed25519: WireDkgR1Single::from_pkg(&ed25519.round1_package()),
                    bls: WireDkgR1Single::from_pkg(&bls.round1_package()),
                },
            )?;
            st.dkg_sessions.insert(
                session_id,
                DkgSession {
                    rekey,
                    epoch,
                    started: Instant::now(),
                    ecdsa,
                    ed25519,
                    bls,
                    r1_all: None,
                    transcript: None,
                    echo_confirmed: false,
                    inbox_ecdsa: Vec::new(),
                    inbox_ed25519: Vec::new(),
                    inbox_bls: Vec::new(),
                },
            );
            Ok(PeerResponse::DkgR1(r1))
        }
        PeerRequest::DkgDistribute { session_id, r1_all } => {
            // Every relayed round-1 message must be signed by its sender: the coordinator can
            // neither forge nor alter another participant's commitments.
            let committee = committee_snapshot(ctx);
            verify_signed_round_with(
                ctx,
                &committee.peer_pubkeys,
                &committee.participants,
                KIND_DKG_R1,
                &session_id,
                &r1_all,
                |m| m.sender,
                |m| [m.ecdsa.sender, m.ed25519.sender, m.bls.sender],
            )?;
            dkg_r1_pkgs(&r1_all)?;
            let digest = transcript_digest(KIND_DKG_R1, &session_id, &r1_all)?;
            let mut st = lock_state(ctx);
            let (rekey, epoch) = st
                .dkg_sessions
                .get(&session_id)
                .map(|s| (s.rekey, s.epoch))
                .ok_or_else(|| MpcError::Protocol("unknown DKG session".into()))?;
            ensure_dkg_session_still_admissible(ctx, &st, rekey, epoch)?;
            let sess = st
                .dkg_sessions
                .get_mut(&session_id)
                .ok_or_else(|| MpcError::Protocol("unknown DKG session".into()))?;
            if sess.transcript.is_some() {
                return Err(MpcError::Protocol(
                    "DKG round 1 was already relayed for this session; refusing to echo a second \
                     transcript"
                        .into(),
                ));
            }
            sess.r1_all = Some(r1_all);
            sess.transcript = Some(digest);
            Ok(PeerResponse::Echo(make_echo(
                ctx,
                KIND_DKG_R1,
                &session_id,
                &digest,
            )))
        }
        PeerRequest::DkgEchoConfirm { session_id, echoes } => {
            let (participants, pkgs_k1, pkgs_ed, pkgs_bls) = {
                let mut st = lock_state(ctx);
                let committee = st.committee.clone();
                let (rekey, epoch) = st
                    .dkg_sessions
                    .get(&session_id)
                    .map(|s| (s.rekey, s.epoch))
                    .ok_or_else(|| MpcError::Protocol("unknown DKG session".into()))?;
                ensure_dkg_session_still_admissible(ctx, &st, rekey, epoch)?;
                let sess = st
                    .dkg_sessions
                    .get_mut(&session_id)
                    .ok_or_else(|| MpcError::Protocol("unknown DKG session".into()))?;
                if sess.echo_confirmed {
                    return Err(MpcError::Protocol("DKG echo already confirmed".into()));
                }
                let digest = sess
                    .transcript
                    .ok_or_else(|| MpcError::Protocol("DKG round 1 not relayed yet".into()))?;
                // Echo broadcast: no secret share leaves this node unless the whole committee
                // signed the identical round-1 transcript.
                verify_echoes_with(
                    ctx,
                    &committee.peer_pubkeys,
                    &committee.participants,
                    KIND_DKG_R1,
                    &session_id,
                    &digest,
                    &echoes,
                )?;
                let (r1_k1, r1_ed, r1_bls) = dkg_r1_pkgs(
                    sess.r1_all
                        .as_ref()
                        .ok_or_else(|| MpcError::Protocol("DKG round 1 missing".into()))?,
                )?;
                let pk1 = sess.ecdsa.round2_packages(&r1_k1)?;
                let ped = sess.ed25519.round2_packages(&r1_ed)?;
                let pbls = sess.bls.round2_packages(&r1_bls)?;
                sess.echo_confirmed = true;
                (committee.participants, pk1, ped, pbls)
            };
            // Deliver every peer's secret share DIRECTLY peer-to-peer over encrypted TCP!
            for (idx, &recipient) in participants.iter().enumerate() {
                let req = PeerRequest::DeliverDkgShare {
                    session_id: session_id.clone(),
                    ecdsa_share_hex: Secp256k1::scalar_to_hex(&pkgs_k1[idx].share),
                    ed25519_share_hex: Ed25519::scalar_to_hex(&pkgs_ed[idx].share),
                    bls_share_hex: Bls12381G2::scalar_to_hex(&pkgs_bls[idx].share),
                };
                call_peer(ctx, recipient, req)?;
            }
            Ok(PeerResponse::Ack)
        }
        PeerRequest::DeliverDkgShare {
            session_id,
            mut ecdsa_share_hex,
            mut ed25519_share_hex,
            mut bls_share_hex,
        } => {
            let s_k1 = Secp256k1::scalar_from_hex(&ecdsa_share_hex)?;
            let s_ed = Ed25519::scalar_from_hex(&ed25519_share_hex)?;
            let s_bls = Bls12381G2::scalar_from_hex(&bls_share_hex)?;
            ecdsa_share_hex.zeroize();
            ed25519_share_hex.zeroize();
            bls_share_hex.zeroize();

            let my_id = ctx.config.participant_id;
            let mut st = lock_state(ctx);
            let sess = st.dkg_sessions.get_mut(&session_id).ok_or_else(|| {
                MpcError::Protocol("unknown DKG session on share delivery".into())
            })?;
            if sess.inbox_ecdsa.iter().any(|p| p.sender == sender_id) {
                return Err(MpcError::Misbehavior {
                    participant: sender_id,
                    reason: "duplicate DKG share delivery".into(),
                });
            }
            sess.inbox_ecdsa.push(DkgRound2Package {
                sender: sender_id,
                recipient: my_id,
                share: s_k1,
            });
            sess.inbox_ed25519.push(DkgRound2Package {
                sender: sender_id,
                recipient: my_id,
                share: s_ed,
            });
            sess.inbox_bls.push(DkgRound2Package {
                sender: sender_id,
                recipient: my_id,
                share: s_bls,
            });
            Ok(PeerResponse::Ack)
        }
        PeerRequest::DkgFinalize { session_id } => {
            // Phase 1 of the epoch switch: stage the new bundle; the committed vault is untouched.
            let mut st = lock_state(ctx);
            let sess = st
                .dkg_sessions
                .remove(&session_id)
                .ok_or_else(|| MpcError::Protocol("unknown DKG session on finalize".into()))?;
            ensure_dkg_session_still_admissible(ctx, &st, sess.rekey, sess.epoch)?;
            if !sess.echo_confirmed {
                return Err(MpcError::Protocol(
                    "DKG round 1 transcript was not echo-confirmed by the whole committee".into(),
                ));
            }
            let (r1_k1, r1_ed, r1_bls) = dkg_r1_pkgs(
                sess.r1_all
                    .as_ref()
                    .ok_or_else(|| MpcError::Protocol("DKG round 1 missing".into()))?,
            )?;
            let k1 = sess.ecdsa.finalize(&r1_k1, &sess.inbox_ecdsa)?;
            let ed = sess.ed25519.finalize(&r1_ed, &sess.inbox_ed25519)?;
            let bls = sess.bls.finalize(&r1_bls, &sess.inbox_bls)?;
            let bundle = NodeKeyBundle {
                participant_id: ctx.config.participant_id,
                threshold: st.committee.threshold,
                participants: st.committee.participants.clone(),
                epoch: k1.epoch,
                committee_peers: st.committee.peer_entries.clone(),
                ecdsa: k1,
                ed25519: ed,
                bls,
            };
            let kind = if sess.rekey {
                CeremonyKind::Rekey
            } else {
                CeremonyKind::Dkg
            };
            let prepared = stage_pending_epoch(ctx, &mut st, session_id, kind, bundle)?;
            Ok(PeerResponse::Prepared(prepared))
        }
        // ----------------------- Proactive Refresh -----------------------
        PeerRequest::RefreshStart {
            session_id,
            new_threshold,
            base_fingerprint_hex,
        } => {
            let mut st = lock_state(ctx);
            admit_key_ceremony(&mut st)?;
            let keys = st
                .keys
                .as_ref()
                .ok_or_else(|| MpcError::Protocol("node has no keys to refresh".into()))?;
            let base_fingerprint = key_fingerprint(keys);
            if hex::encode(base_fingerprint) != base_fingerprint_hex {
                return Err(MpcError::Protocol(format!(
                    "refresh refused: participant {} holds key epoch {} with a different key \
                     fingerprint than the coordinator; every participant must refresh from the \
                     same committed epoch",
                    ctx.config.participant_id, keys.epoch
                )));
            }
            let ecdsa = RefreshParticipant::new(keys.ecdsa.clone(), new_threshold)?;
            let ed25519 = RefreshParticipant::new(keys.ed25519.clone(), new_threshold)?;
            let bls = RefreshParticipant::new(keys.bls.clone(), new_threshold)?;
            let r1 = sign_round(
                ctx,
                KIND_REFRESH_R1,
                &session_id,
                WireRefreshR1Triple {
                    sender: ctx.config.participant_id,
                    ecdsa: WireRefreshR1Single::from_pkg(&ecdsa.round1_package()),
                    ed25519: WireRefreshR1Single::from_pkg(&ed25519.round1_package()),
                    bls: WireRefreshR1Single::from_pkg(&bls.round1_package()),
                },
            )?;
            st.refresh_sessions.insert(
                session_id,
                RefreshSession {
                    started: Instant::now(),
                    base_fingerprint,
                    ecdsa,
                    ed25519,
                    bls,
                    r1_all: None,
                    transcript: None,
                    echo_confirmed: false,
                    inbox_ecdsa: Vec::new(),
                    inbox_ed25519: Vec::new(),
                    inbox_bls: Vec::new(),
                },
            );
            Ok(PeerResponse::RefreshR1(r1))
        }
        PeerRequest::RefreshDistribute { session_id, r1_all } => {
            let committee = committee_snapshot(ctx);
            verify_signed_round_with(
                ctx,
                &committee.peer_pubkeys,
                &committee.participants,
                KIND_REFRESH_R1,
                &session_id,
                &r1_all,
                |m| m.sender,
                |m| [m.ecdsa.sender, m.ed25519.sender, m.bls.sender],
            )?;
            refresh_r1_pkgs(&r1_all)?;
            let digest = transcript_digest(KIND_REFRESH_R1, &session_id, &r1_all)?;
            let mut st = lock_state(ctx);
            let base = st
                .refresh_sessions
                .get(&session_id)
                .map(|s| s.base_fingerprint)
                .ok_or_else(|| MpcError::Protocol("unknown refresh session".into()))?;
            ensure_refresh_base_current(&st, &base)?;
            let sess = st
                .refresh_sessions
                .get_mut(&session_id)
                .ok_or_else(|| MpcError::Protocol("unknown refresh session".into()))?;
            if sess.transcript.is_some() {
                return Err(MpcError::Protocol(
                    "refresh round 1 was already relayed for this session; refusing to echo a \
                     second transcript"
                        .into(),
                ));
            }
            sess.r1_all = Some(r1_all);
            sess.transcript = Some(digest);
            Ok(PeerResponse::Echo(make_echo(
                ctx,
                KIND_REFRESH_R1,
                &session_id,
                &digest,
            )))
        }
        PeerRequest::RefreshEchoConfirm { session_id, echoes } => {
            let (participants, pkgs_k1, pkgs_ed, pkgs_bls) = {
                let mut st = lock_state(ctx);
                let committee = st.committee.clone();
                let base = st
                    .refresh_sessions
                    .get(&session_id)
                    .map(|s| s.base_fingerprint)
                    .ok_or_else(|| MpcError::Protocol("unknown refresh session".into()))?;
                ensure_refresh_base_current(&st, &base)?;
                let sess = st
                    .refresh_sessions
                    .get_mut(&session_id)
                    .ok_or_else(|| MpcError::Protocol("unknown refresh session".into()))?;
                if sess.echo_confirmed {
                    return Err(MpcError::Protocol("refresh echo already confirmed".into()));
                }
                let digest = sess
                    .transcript
                    .ok_or_else(|| MpcError::Protocol("refresh round 1 not relayed yet".into()))?;
                verify_echoes_with(
                    ctx,
                    &committee.peer_pubkeys,
                    &committee.participants,
                    KIND_REFRESH_R1,
                    &session_id,
                    &digest,
                    &echoes,
                )?;
                let (r1_k1, r1_ed, r1_bls) = refresh_r1_pkgs(
                    sess.r1_all
                        .as_ref()
                        .ok_or_else(|| MpcError::Protocol("refresh round 1 missing".into()))?,
                )?;
                let pk1 = sess.ecdsa.round2_packages(&r1_k1)?;
                let ped = sess.ed25519.round2_packages(&r1_ed)?;
                let pbls = sess.bls.round2_packages(&r1_bls)?;
                sess.echo_confirmed = true;
                (committee.participants, pk1, ped, pbls)
            };
            for (idx, &recipient) in participants.iter().enumerate() {
                let req = PeerRequest::DeliverRefreshShare {
                    session_id: session_id.clone(),
                    ecdsa_share_hex: Secp256k1::scalar_to_hex(&pkgs_k1[idx].share),
                    ed25519_share_hex: Ed25519::scalar_to_hex(&pkgs_ed[idx].share),
                    bls_share_hex: Bls12381G2::scalar_to_hex(&pkgs_bls[idx].share),
                };
                call_peer(ctx, recipient, req)?;
            }
            Ok(PeerResponse::Ack)
        }
        PeerRequest::DeliverRefreshShare {
            session_id,
            mut ecdsa_share_hex,
            mut ed25519_share_hex,
            mut bls_share_hex,
        } => {
            let s_k1 = Secp256k1::scalar_from_hex(&ecdsa_share_hex)?;
            let s_ed = Ed25519::scalar_from_hex(&ed25519_share_hex)?;
            let s_bls = Bls12381G2::scalar_from_hex(&bls_share_hex)?;
            ecdsa_share_hex.zeroize();
            ed25519_share_hex.zeroize();
            bls_share_hex.zeroize();

            let my_id = ctx.config.participant_id;
            let mut st = lock_state(ctx);
            let sess = st
                .refresh_sessions
                .get_mut(&session_id)
                .ok_or_else(|| MpcError::Protocol("unknown refresh session".into()))?;
            if sess.inbox_ecdsa.iter().any(|p| p.sender == sender_id) {
                return Err(MpcError::Misbehavior {
                    participant: sender_id,
                    reason: "duplicate refresh share delivery".into(),
                });
            }
            sess.inbox_ecdsa.push(DkgRound2Package {
                sender: sender_id,
                recipient: my_id,
                share: s_k1,
            });
            sess.inbox_ed25519.push(DkgRound2Package {
                sender: sender_id,
                recipient: my_id,
                share: s_ed,
            });
            sess.inbox_bls.push(DkgRound2Package {
                sender: sender_id,
                recipient: my_id,
                share: s_bls,
            });
            Ok(PeerResponse::Ack)
        }
        PeerRequest::RefreshFinalize { session_id } => {
            // Phase 1 of the epoch switch: stage the refreshed bundle next to the old one.
            let mut st = lock_state(ctx);
            let sess = st
                .refresh_sessions
                .remove(&session_id)
                .ok_or_else(|| MpcError::Protocol("unknown refresh session on finalize".into()))?;
            ensure_refresh_base_current(&st, &sess.base_fingerprint)?;
            if !sess.echo_confirmed {
                return Err(MpcError::Protocol(
                    "refresh round 1 transcript was not echo-confirmed by the whole committee"
                        .into(),
                ));
            }
            let (r1_k1, r1_ed, r1_bls) = refresh_r1_pkgs(
                sess.r1_all
                    .as_ref()
                    .ok_or_else(|| MpcError::Protocol("refresh round 1 missing".into()))?,
            )?;
            let k1 = sess.ecdsa.finalize(&r1_k1, &sess.inbox_ecdsa)?;
            let ed = sess.ed25519.finalize(&r1_ed, &sess.inbox_ed25519)?;
            let bls = sess.bls.finalize(&r1_bls, &sess.inbox_bls)?;
            let bundle = NodeKeyBundle {
                participant_id: ctx.config.participant_id,
                threshold: st.committee.threshold,
                participants: st.committee.participants.clone(),
                epoch: k1.epoch,
                committee_peers: st.committee.peer_entries.clone(),
                ecdsa: k1,
                ed25519: ed,
                bls,
            };
            let prepared =
                stage_pending_epoch(ctx, &mut st, session_id, CeremonyKind::Refresh, bundle)?;
            Ok(PeerResponse::Prepared(prepared))
        }
        // ----------------------- Dynamic Committee Resharing -----------------------
        PeerRequest::ReshareStart {
            session_id,
            target_epoch,
            old_threshold,
            old_participants,
            dealers,
            new_threshold,
            new_peers,
            old_ecdsa_commitments_hex,
            old_ed25519_commitments_hex,
            old_bls_commitments_hex,
        } => {
            let mut st = lock_state(ctx);
            admit_key_ceremony(&mut st)?;
            let arm = admit_reshare_start(
                ctx,
                &mut st,
                target_epoch,
                old_threshold,
                &dealers,
                new_threshold,
                &new_peers,
            )?;
            let old_epoch = target_epoch.checked_sub(1).ok_or_else(|| {
                MpcError::InvalidParameters("reshare target_epoch must be >= 1".into())
            })?;
            let old_k1_commits = parse_curve_points::<Secp256k1>(
                &old_ecdsa_commitments_hex,
                usize::from(old_threshold),
            )?;
            let old_ed_commits = parse_curve_points::<Ed25519>(
                &old_ed25519_commitments_hex,
                usize::from(old_threshold),
            )?;
            let old_bls_commits = parse_curve_points::<Bls12381G2>(
                &old_bls_commitments_hex,
                usize::from(old_threshold),
            )?;
            if old_k1_commits[0] != arm.expected_root_k1
                || old_ed_commits[0] != arm.expected_root_ed
                || old_bls_commits[0] != arm.expected_root_bls
            {
                return Err(MpcError::Verification(
                    "reshare refused: old Feldman C_0 does not match armed expected_root_keys"
                        .into(),
                ));
            }
            let base_fingerprint = if let Some(keys) = &st.keys {
                if keys.epoch != old_epoch
                    || keys.threshold != old_threshold
                    || keys.participants != old_participants
                    || keys.ecdsa.feldman_commitments != old_k1_commits
                    || keys.ed25519.feldman_commitments != old_ed_commits
                    || keys.bls.feldman_commitments != old_bls_commits
                {
                    return Err(MpcError::Verification(
                        "reshare refused: old committee commitments mismatch this node's committed \
                         vault"
                            .into(),
                    ));
                }
                Some(key_fingerprint(keys))
            } else {
                if dealers.contains(&ctx.config.participant_id) {
                    return Err(MpcError::Protocol(
                        "reshare refused: keyless node cannot act as an old dealer".into(),
                    ));
                }
                None
            };

            let new_participants: Vec<u16> = new_peers.iter().map(|p| p.participant_id).collect();
            let params_ecdsa = ReshareParams::<Secp256k1> {
                old_threshold,
                old_participants: old_participants.clone(),
                old_epoch,
                old_group_public_key: old_k1_commits[0],
                old_feldman_commitments: old_k1_commits,
                dealers: dealers.clone(),
                new_threshold,
                new_participants: new_participants.clone(),
            };
            let params_ed25519 = ReshareParams::<Ed25519> {
                old_threshold,
                old_participants: old_participants.clone(),
                old_epoch,
                old_group_public_key: old_ed_commits[0],
                old_feldman_commitments: old_ed_commits,
                dealers: dealers.clone(),
                new_threshold,
                new_participants: new_participants.clone(),
            };
            let params_bls = ReshareParams::<Bls12381G2> {
                old_threshold,
                old_participants,
                old_epoch,
                old_group_public_key: old_bls_commits[0],
                old_feldman_commitments: old_bls_commits,
                dealers: dealers.clone(),
                new_threshold,
                new_participants: new_participants.clone(),
            };
            params_ecdsa.validate()?;
            params_ed25519.validate()?;
            params_bls.validate()?;

            let my_id = ctx.config.participant_id;
            let (dealer_ecdsa, dealer_ed25519, dealer_bls, r1_opt) = if dealers.contains(&my_id) {
                let keys = st
                    .keys
                    .as_ref()
                    .ok_or_else(|| MpcError::Protocol("dealer node holds no keys".into()))?;
                let d_k1 = ReshareDealer::new(keys.ecdsa.clone(), params_ecdsa.clone())?;
                let d_ed = ReshareDealer::new(keys.ed25519.clone(), params_ed25519.clone())?;
                let d_bls = ReshareDealer::new(keys.bls.clone(), params_bls.clone())?;
                let signed = sign_round(
                    ctx,
                    KIND_RESHARE_R1,
                    &session_id,
                    WireReshareR1Triple {
                        sender: my_id,
                        ecdsa: WireReshareR1Single::from_pkg(&d_k1.round1_package()),
                        ed25519: WireReshareR1Single::from_pkg(&d_ed.round1_package()),
                        bls: WireReshareR1Single::from_pkg(&d_bls.round1_package()),
                    },
                )?;
                (Some(d_k1), Some(d_ed), Some(d_bls), Some(signed))
            } else {
                (None, None, None, None)
            };

            let (recipient_ecdsa, recipient_ed25519, recipient_bls) =
                if new_participants.contains(&my_id) {
                    (
                        Some(ReshareRecipient::new(my_id, params_ecdsa.clone())?),
                        Some(ReshareRecipient::new(my_id, params_ed25519.clone())?),
                        Some(ReshareRecipient::new(my_id, params_bls.clone())?),
                    )
                } else {
                    (None, None, None)
                };

            let all_participants = union_sorted(&dealers, &new_participants);
            st.reshare_sessions.insert(
                session_id,
                ReshareSession {
                    started: Instant::now(),
                    target_epoch,
                    base_fingerprint,
                    dealers,
                    new_participants,
                    all_participants,
                    new_threshold,
                    new_peers,
                    peer_addrs: arm.all_peer_addrs,
                    peer_pubkeys: arm.all_peer_pubkeys,
                    expected_root_k1: arm.expected_root_k1,
                    expected_root_ed: arm.expected_root_ed,
                    expected_root_bls: arm.expected_root_bls,
                    params_ecdsa,
                    params_ed25519,
                    params_bls,
                    dealer_ecdsa,
                    dealer_ed25519,
                    dealer_bls,
                    recipient_ecdsa,
                    recipient_ed25519,
                    recipient_bls,
                    r1_all: None,
                    transcript: None,
                    echo_confirmed: false,
                    inbox_ecdsa: Vec::new(),
                    inbox_ed25519: Vec::new(),
                    inbox_bls: Vec::new(),
                },
            );
            Ok(PeerResponse::ReshareR1(r1_opt))
        }
        PeerRequest::ReshareDistribute { session_id, r1_all } => {
            let mut st = lock_state(ctx);
            let (base_fp, dealers, pubkeys, params_k1, params_ed, params_bls) = {
                let sess = st
                    .reshare_sessions
                    .get(&session_id)
                    .ok_or_else(|| MpcError::Protocol("unknown reshare session".into()))?;
                (
                    sess.base_fingerprint,
                    sess.dealers.clone(),
                    sess.peer_pubkeys.clone(),
                    sess.params_ecdsa.clone(),
                    sess.params_ed25519.clone(),
                    sess.params_bls.clone(),
                )
            };
            ensure_reshare_base_current(&st, base_fp.as_ref())?;
            verify_signed_round_with(
                ctx,
                &pubkeys,
                &dealers,
                KIND_RESHARE_R1,
                &session_id,
                &r1_all,
                |m| m.sender,
                |m| [m.ecdsa.sender, m.ed25519.sender, m.bls.sender],
            )?;
            let (r1_k1, r1_ed, r1_bls) = reshare_r1_pkgs(&r1_all)?;
            verify_reshare_round1(&r1_k1, &params_k1)?;
            verify_reshare_round1(&r1_ed, &params_ed)?;
            verify_reshare_round1(&r1_bls, &params_bls)?;
            let digest = transcript_digest(KIND_RESHARE_R1, &session_id, &r1_all)?;
            let sess = st
                .reshare_sessions
                .get_mut(&session_id)
                .ok_or_else(|| MpcError::Protocol("unknown reshare session".into()))?;
            if sess.transcript.is_some() {
                return Err(MpcError::Protocol(
                    "reshare round 1 was already relayed for this session; refusing to echo a \
                     second transcript"
                        .into(),
                ));
            }
            sess.r1_all = Some(r1_all);
            sess.transcript = Some(digest);
            Ok(PeerResponse::Echo(make_echo(
                ctx,
                KIND_RESHARE_R1,
                &session_id,
                &digest,
            )))
        }
        PeerRequest::ReshareEchoConfirm { session_id, echoes } => {
            let deliveries = {
                let mut st = lock_state(ctx);
                let base_fp = st
                    .reshare_sessions
                    .get(&session_id)
                    .ok_or_else(|| MpcError::Protocol("unknown reshare session".into()))?
                    .base_fingerprint;
                ensure_reshare_base_current(&st, base_fp.as_ref())?;
                let sess = st
                    .reshare_sessions
                    .get_mut(&session_id)
                    .ok_or_else(|| MpcError::Protocol("unknown reshare session".into()))?;
                if sess.echo_confirmed {
                    return Err(MpcError::Protocol("reshare echo already confirmed".into()));
                }
                let digest = sess
                    .transcript
                    .ok_or_else(|| MpcError::Protocol("reshare round 1 not relayed yet".into()))?;
                verify_echoes_with(
                    ctx,
                    &sess.peer_pubkeys,
                    &sess.all_participants,
                    KIND_RESHARE_R1,
                    &session_id,
                    &digest,
                    &echoes,
                )?;
                let (r1_k1, r1_ed, r1_bls) = reshare_r1_pkgs(
                    sess.r1_all
                        .as_ref()
                        .ok_or_else(|| MpcError::Protocol("reshare round 1 missing".into()))?,
                )?;
                let out = if let (Some(d_k1), Some(d_ed), Some(d_bls)) = (
                    sess.dealer_ecdsa.as_ref(),
                    sess.dealer_ed25519.as_ref(),
                    sess.dealer_bls.as_ref(),
                ) {
                    let pk1 = d_k1.round2_packages(&r1_k1)?;
                    let ped = d_ed.round2_packages(&r1_ed)?;
                    let pbls = d_bls.round2_packages(&r1_bls)?;
                    Some((
                        sess.new_participants.clone(),
                        sess.peer_addrs.clone(),
                        sess.peer_pubkeys.clone(),
                        pk1,
                        ped,
                        pbls,
                    ))
                } else {
                    None
                };
                sess.echo_confirmed = true;
                out
            };
            // Deliver every new committee member's private sub-share DIRECTLY peer-to-peer over
            // mutually authenticated forward-secret AMPC01 TCP!
            if let Some((new_participants, addrs, pubkeys, pkgs_k1, pkgs_ed, pkgs_bls)) = deliveries
            {
                for (idx, &recipient) in new_participants.iter().enumerate() {
                    let req = PeerRequest::DeliverReshareShare {
                        session_id: session_id.clone(),
                        ecdsa_share_hex: Secp256k1::scalar_to_hex(&pkgs_k1[idx].share),
                        ed25519_share_hex: Ed25519::scalar_to_hex(&pkgs_ed[idx].share),
                        bls_share_hex: Bls12381G2::scalar_to_hex(&pkgs_bls[idx].share),
                    };
                    if recipient == ctx.config.participant_id {
                        handle_peer_rpc(ctx, recipient, req)?;
                    } else {
                        let addr = addrs.get(&recipient).ok_or_else(|| {
                            MpcError::Protocol(format!(
                                "missing addr for reshare recipient {recipient}"
                            ))
                        })?;
                        let pk = pubkeys.get(&recipient).ok_or_else(|| {
                            MpcError::Protocol(format!(
                                "missing pubkey for reshare recipient {recipient}"
                            ))
                        })?;
                        call_peer_at(ctx, recipient, addr, pk, req, PEER_CONNECT_TIMEOUT)?;
                    }
                }
            }
            Ok(PeerResponse::Ack)
        }
        PeerRequest::DeliverReshareShare {
            session_id,
            mut ecdsa_share_hex,
            mut ed25519_share_hex,
            mut bls_share_hex,
        } => {
            let s_k1 = Secp256k1::scalar_from_hex(&ecdsa_share_hex)?;
            let s_ed = Ed25519::scalar_from_hex(&ed25519_share_hex)?;
            let s_bls = Bls12381G2::scalar_from_hex(&bls_share_hex)?;
            ecdsa_share_hex.zeroize();
            ed25519_share_hex.zeroize();
            bls_share_hex.zeroize();

            let my_id = ctx.config.participant_id;
            let mut st = lock_state(ctx);
            let sess = st.reshare_sessions.get_mut(&session_id).ok_or_else(|| {
                MpcError::Protocol("unknown reshare session on share delivery".into())
            })?;
            if sess.recipient_ecdsa.is_none() {
                return Err(MpcError::Protocol(
                    "this node is not a recipient in the reshare session".into(),
                ));
            }
            if !sess.dealers.contains(&sender_id) {
                return Err(MpcError::Misbehavior {
                    participant: sender_id,
                    reason: "reshare share delivered by non-dealer".into(),
                });
            }
            if sess.inbox_ecdsa.iter().any(|p| p.sender == sender_id) {
                return Err(MpcError::Misbehavior {
                    participant: sender_id,
                    reason: "duplicate reshare share delivery".into(),
                });
            }
            sess.inbox_ecdsa.push(DkgRound2Package {
                sender: sender_id,
                recipient: my_id,
                share: s_k1,
            });
            sess.inbox_ed25519.push(DkgRound2Package {
                sender: sender_id,
                recipient: my_id,
                share: s_ed,
            });
            sess.inbox_bls.push(DkgRound2Package {
                sender: sender_id,
                recipient: my_id,
                share: s_bls,
            });
            Ok(PeerResponse::Ack)
        }
        PeerRequest::ReshareFinalize { session_id } => {
            // Phase 1 of the reshare epoch switch: Feldman-verify every dealer sub-share and stage
            // the new vault; the committed vault & committee stay untouched until commit certificate.
            let mut st = lock_state(ctx);
            let sess = st
                .reshare_sessions
                .remove(&session_id)
                .ok_or_else(|| MpcError::Protocol("unknown reshare session on finalize".into()))?;
            ensure_reshare_base_current(&st, sess.base_fingerprint.as_ref())?;
            if !sess.echo_confirmed {
                return Err(MpcError::Protocol(
                    "reshare round 1 transcript was not echo-confirmed by all participants".into(),
                ));
            }
            let (Some(rec_k1), Some(rec_ed), Some(rec_bls)) = (
                sess.recipient_ecdsa.as_ref(),
                sess.recipient_ed25519.as_ref(),
                sess.recipient_bls.as_ref(),
            ) else {
                return Err(MpcError::Protocol(
                    "ReshareFinalize called on non-recipient node".into(),
                ));
            };
            let (r1_k1, r1_ed, r1_bls) = reshare_r1_pkgs(
                sess.r1_all
                    .as_ref()
                    .ok_or_else(|| MpcError::Protocol("reshare round 1 missing".into()))?,
            )?;
            let k1 = rec_k1.finalize(&r1_k1, &sess.inbox_ecdsa)?;
            let ed = rec_ed.finalize(&r1_ed, &sess.inbox_ed25519)?;
            let bls = rec_bls.finalize(&r1_bls, &sess.inbox_bls)?;
            if k1.group_public_key != sess.expected_root_k1
                || ed.group_public_key != sess.expected_root_ed
                || bls.group_public_key != sess.expected_root_bls
            {
                return Err(MpcError::Verification(
                    "reshared group root public key mismatches armed expected_root_keys".into(),
                ));
            }
            let bundle = NodeKeyBundle {
                participant_id: ctx.config.participant_id,
                threshold: sess.new_threshold,
                participants: sess.new_participants,
                epoch: sess.target_epoch,
                committee_peers: sess.new_peers,
                ecdsa: k1,
                ed25519: ed,
                bls,
            };
            if let Some(prev) = st.keys.as_ref() {
                bundle.verify_reshare_continuity(prev)?;
            } else {
                bundle.verify()?;
            }
            let prepared =
                stage_pending_epoch(ctx, &mut st, session_id, CeremonyKind::Reshare, bundle)?;
            Ok(PeerResponse::Prepared(prepared))
        }
        // ----------------------- Two-phase epoch switch -----------------------
        PeerRequest::CeremonyCommit {
            session_id,
            fingerprint_hex,
            acks,
        } => {
            let fingerprint = decode_hex_32(&fingerprint_hex)?;
            let mut st = lock_state(ctx);
            let staged_target = st
                .pending
                .as_ref()
                .filter(|p| p.session_id == session_id && p.fingerprint == fingerprint)
                .map(|p| {
                    let (participants, pubkeys) = pending_committee_keys(&st.committee, p)?;
                    Ok::<_, MpcError>((participants, pubkeys))
                })
                .transpose()?;
            if let Some((participants, pubkeys)) = staged_target {
                verify_commit_certificate_with(
                    ctx,
                    &pubkeys,
                    &participants,
                    &session_id,
                    &fingerprint,
                    &acks,
                )?;
                let epoch = commit_pending_epoch(ctx, &mut st, acks)?;
                return Ok(PeerResponse::Committed {
                    epoch,
                    fingerprint_hex,
                });
            }
            // Cooperative departing dealer in a reshare: verify the new committee's full commit
            // certificate before retiring local shares and wiping the old vault.
            if let Some(sess) = st.reshare_sessions.get(&session_id)
                && sess.recipient_ecdsa.is_none()
                && sess.echo_confirmed
            {
                verify_commit_certificate_with(
                    ctx,
                    &sess.peer_pubkeys,
                    &sess.new_participants,
                    &session_id,
                    &fingerprint,
                    &acks,
                )?;
                let target_epoch = sess.target_epoch;
                st.reshare_sessions.remove(&session_id);
                st.keys = None;
                st.triples.clear();
                st.triple_order.clear();
                secure_wipe_vault_file(&ctx.vault_path)?;
                return Ok(PeerResponse::Committed {
                    epoch: target_epoch,
                    fingerprint_hex,
                });
            }
            // Idempotent retry of an already applied commit.
            if let (Some(rec), Some(keys)) = (&st.last_commit, &st.keys)
                && rec.session_id == session_id
                && rec.fingerprint_hex == fingerprint_hex
            {
                return Ok(PeerResponse::Committed {
                    epoch: keys.epoch,
                    fingerprint_hex,
                });
            }
            Err(MpcError::Protocol(format!(
                "no staged epoch for session {session_id} with fingerprint {fingerprint_hex}"
            )))
        }
        PeerRequest::CeremonyAbort { session_id } => {
            let mut st = lock_state(ctx);
            let in_committed = st.committee.participants.contains(&sender_id);
            // An unprepared participant aborts unilaterally (and can never prepare this session
            // afterwards). A prepared one never drops its stage on the coordinator's word alone:
            // it asks the committee for the outcome instead. Uncommitted reshare peers may only
            // abort reshare sessions they participate in, never committed DKG/refresh sessions.
            if in_committed {
                st.dkg_sessions.remove(&session_id);
                st.refresh_sessions.remove(&session_id);
            }
            if in_committed
                || st
                    .reshare_sessions
                    .get(&session_id)
                    .is_some_and(|s| s.all_participants.contains(&sender_id))
            {
                st.reshare_sessions.remove(&session_id);
            }
            if let Some(p) = st.pending.as_mut()
                && p.session_id == session_id
                && (in_committed || p.bundle.participants.contains(&sender_id))
            {
                p.resolve_now = true;
            }
            Ok(PeerResponse::Ack)
        }
        PeerRequest::CeremonyStatus {
            session_id,
            fingerprint_hex,
        } => {
            let fingerprint = decode_hex_32(&fingerprint_hex)?;
            let mut st = lock_state(ctx);
            Ok(PeerResponse::Vote(ceremony_vote(
                ctx,
                &mut st,
                &session_id,
                &fingerprint,
            )))
        }
        // ----------------------- Networked OT Beaver Triples -----------------------
        PeerRequest::TripleInit { session_id } => {
            let a_add = Secp256k1::random_nonzero_scalar()?;
            let ap_add = Secp256k1::random_nonzero_scalar()?;
            let b_add = Secp256k1::random_nonzero_scalar()?;
            let c_add = a_add * b_add;
            let cp_add = ap_add * b_add;
            let mut st = lock_state(ctx);
            st.triple_sessions.insert(
                session_id,
                TripleSession {
                    a_add,
                    ap_add,
                    b_add,
                    c_add,
                    cp_add,
                    ot_rx: BTreeMap::new(),
                    inbox_evals: BTreeMap::new(),
                    all_commits: None,
                    transcript: None,
                    a_share: None,
                    b_share: None,
                    c_share: None,
                    a_pub: None,
                    ap_pub: None,
                    b_pub: None,
                    c_pub: None,
                    cp_pub: None,
                    a_pub_shares: BTreeMap::new(),
                    b_pub_shares: BTreeMap::new(),
                    c_pub_shares: BTreeMap::new(),
                    r_chal: None,
                },
            );
            Ok(PeerResponse::Ack)
        }
        PeerRequest::TripleRunOt { session_id } => {
            let (participants, mut a_add, mut ap_add) = {
                let st = lock_state(ctx);
                let sess = st
                    .triple_sessions
                    .get(&session_id)
                    .ok_or_else(|| MpcError::Protocol("unknown triple session".into()))?;
                (st.committee.participants.clone(), sess.a_add, sess.ap_add)
            };
            let my_id = ctx.config.participant_id;
            let mut delta_c = K1Scalar::ZERO;
            let mut delta_cp = K1Scalar::ZERO;
            for &peer_id in &participants {
                if peer_id == my_id {
                    continue;
                }
                for (slot, x_val) in [(0u8, a_add), (1u8, ap_add)] {
                    let mut tag = Vec::new();
                    tag.extend_from_slice(session_id.as_bytes());
                    tag.push(slot);
                    tag.extend_from_slice(&my_id.to_be_bytes());
                    tag.extend_from_slice(&peer_id.to_be_bytes());
                    let (s_state, setup) = ot_sender_start(tag.clone(), x_val)?;
                    let reply = call_peer(
                        ctx,
                        peer_id,
                        PeerRequest::OtQuery {
                            session_id: session_id.clone(),
                            slot,
                            tag_hex: hex::encode(&tag),
                            setup_hex: hex::encode(&setup.big_s_bytes),
                        },
                    )?;
                    let points_hex = match reply {
                        PeerResponse::OtQueryReply { points_hex } => points_hex,
                        _ => return Err(MpcError::Protocol("unexpected OtQuery reply".into())),
                    };
                    let points_bytes = points_hex
                        .iter()
                        .map(hex::decode)
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|e| MpcError::Encoding(e.to_string()))?;
                    let (alpha, resp) =
                        ot_sender_respond(s_state, &OtReceiverQuery { points_bytes })?;
                    let ciphertexts_hex: Vec<Vec<String>> = resp
                        .ciphertexts
                        .iter()
                        .map(|row| row.iter().map(hex::encode).collect())
                        .collect();
                    call_peer(
                        ctx,
                        peer_id,
                        PeerRequest::OtFinish {
                            session_id: session_id.clone(),
                            slot,
                            ciphertexts_hex,
                        },
                    )?;
                    if slot == 0 {
                        delta_c += alpha;
                    } else {
                        delta_cp += alpha;
                    }
                }
            }
            a_add.zeroize();
            ap_add.zeroize();
            let mut st = lock_state(ctx);
            let sess = st
                .triple_sessions
                .get_mut(&session_id)
                .ok_or_else(|| MpcError::Protocol("triple session vanished".into()))?;
            sess.c_add += delta_c;
            sess.cp_add += delta_cp;
            Ok(PeerResponse::Ack)
        }
        PeerRequest::OtQuery {
            session_id,
            slot,
            tag_hex,
            setup_hex,
        } => {
            let tag = hex::decode(&tag_hex).map_err(|e| MpcError::Encoding(e.to_string()))?;
            let setup_bytes =
                hex::decode(&setup_hex).map_err(|e| MpcError::Encoding(e.to_string()))?;
            // Copy `b_add` under a brief lock and execute heavy secp256k1 1-of-16 OT crypto
            // without holding `ctx.state`, so concurrent peer connects/pings never stall.
            let mut b_add = {
                let st = lock_state(ctx);
                let sess = st.triple_sessions.get(&session_id).ok_or_else(|| {
                    MpcError::Protocol("unknown triple session in OtQuery".into())
                })?;
                sess.b_add
            };
            let ot_res = ot_receiver_query(
                tag,
                &OtSenderSetup {
                    big_s_bytes: setup_bytes,
                },
                b_add,
            );
            b_add.zeroize();
            let (rx_state, query) = ot_res?;
            let points_hex = query.points_bytes.iter().map(hex::encode).collect();
            {
                let mut st = lock_state(ctx);
                let sess = st.triple_sessions.get_mut(&session_id).ok_or_else(|| {
                    MpcError::Protocol("triple session vanished in OtQuery".into())
                })?;
                sess.ot_rx.insert((sender_id, slot), rx_state);
            }
            Ok(PeerResponse::OtQueryReply { points_hex })
        }
        PeerRequest::OtFinish {
            session_id,
            slot,
            ciphertexts_hex,
        } => {
            let ciphertexts: Vec<Vec<Vec<u8>>> = ciphertexts_hex
                .iter()
                .map(|row| {
                    row.iter()
                        .map(hex::decode)
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|e| MpcError::Encoding(e.to_string()))
                })
                .collect::<MpcResult<Vec<_>>>()?;
            let rx_state = {
                let mut st = lock_state(ctx);
                let sess = st.triple_sessions.get_mut(&session_id).ok_or_else(|| {
                    MpcError::Protocol("unknown triple session in OtFinish".into())
                })?;
                sess.ot_rx
                    .remove(&(sender_id, slot))
                    .ok_or_else(|| MpcError::Protocol("missing OT receiver state".into()))?
            };
            let beta = ot_receiver_finish(rx_state, &OtSenderResponse { ciphertexts })?;
            {
                let mut st = lock_state(ctx);
                let sess = st.triple_sessions.get_mut(&session_id).ok_or_else(|| {
                    MpcError::Protocol("triple session vanished in OtFinish".into())
                })?;
                if slot == 0 {
                    sess.c_add += beta;
                } else {
                    sess.cp_add += beta;
                }
            }
            Ok(PeerResponse::Ack)
        }
        PeerRequest::TripleShareDistribute { session_id } => {
            let (t, participants, a0, ap0, b0, c0, cp0) = {
                let st = lock_state(ctx);
                let sess = st
                    .triple_sessions
                    .get(&session_id)
                    .ok_or_else(|| MpcError::Protocol("unknown triple session".into()))?;
                (
                    st.committee.threshold,
                    st.committee.participants.clone(),
                    sess.a_add,
                    sess.ap_add,
                    sess.b_add,
                    sess.c_add,
                    sess.cp_add,
                )
            };
            let (mut ca, comm_a) = make_poly(a0, t)?;
            let (mut cap, comm_ap) = make_poly(ap0, t)?;
            let (mut cb, comm_b) = make_poly(b0, t)?;
            let (mut cc, comm_c) = make_poly(c0, t)?;
            let (mut ccp, comm_cp) = make_poly(cp0, t)?;
            for &recipient in &participants {
                let req = PeerRequest::DeliverTripleEval {
                    session_id: session_id.clone(),
                    a_hex: Secp256k1::scalar_to_hex(&eval_polynomial::<Secp256k1>(&ca, recipient)),
                    ap_hex: Secp256k1::scalar_to_hex(&eval_polynomial::<Secp256k1>(
                        &cap, recipient,
                    )),
                    b_hex: Secp256k1::scalar_to_hex(&eval_polynomial::<Secp256k1>(&cb, recipient)),
                    c_hex: Secp256k1::scalar_to_hex(&eval_polynomial::<Secp256k1>(&cc, recipient)),
                    cp_hex: Secp256k1::scalar_to_hex(&eval_polynomial::<Secp256k1>(
                        &ccp, recipient,
                    )),
                };
                call_peer(ctx, recipient, req)?;
            }
            for poly in [&mut ca, &mut cap, &mut cb, &mut cc, &mut ccp] {
                for s in poly.iter_mut() {
                    s.zeroize();
                }
            }
            Ok(PeerResponse::TripleCommits(sign_round(
                ctx,
                KIND_TRIPLE_COMMITS,
                &session_id,
                WireTripleCommits {
                    sender: ctx.config.participant_id,
                    a: comm_a.iter().map(Secp256k1::point_to_hex).collect(),
                    ap: comm_ap.iter().map(Secp256k1::point_to_hex).collect(),
                    b: comm_b.iter().map(Secp256k1::point_to_hex).collect(),
                    c: comm_c.iter().map(Secp256k1::point_to_hex).collect(),
                    cp: comm_cp.iter().map(Secp256k1::point_to_hex).collect(),
                },
            )?))
        }
        PeerRequest::DeliverTripleEval {
            session_id,
            mut a_hex,
            mut ap_hex,
            mut b_hex,
            mut c_hex,
            mut cp_hex,
        } => {
            let vals = (
                Secp256k1::scalar_from_hex(&a_hex)?,
                Secp256k1::scalar_from_hex(&ap_hex)?,
                Secp256k1::scalar_from_hex(&b_hex)?,
                Secp256k1::scalar_from_hex(&c_hex)?,
                Secp256k1::scalar_from_hex(&cp_hex)?,
            );
            a_hex.zeroize();
            ap_hex.zeroize();
            b_hex.zeroize();
            c_hex.zeroize();
            cp_hex.zeroize();
            let mut st = lock_state(ctx);
            let sess = st
                .triple_sessions
                .get_mut(&session_id)
                .ok_or_else(|| MpcError::Protocol("unknown triple session".into()))?;
            sess.inbox_evals.insert(sender_id, vals);
            Ok(PeerResponse::Ack)
        }
        PeerRequest::TripleSacrificeOpen {
            session_id,
            all_commits,
        } => {
            let my_id = ctx.config.participant_id;
            let mut st = lock_state(ctx);
            let committee = st.committee.clone();
            let t = usize::from(committee.threshold);
            let sess = st
                .triple_sessions
                .get_mut(&session_id)
                .ok_or_else(|| MpcError::Protocol("unknown triple session".into()))?;
            // Relayed commitments must name every committee member exactly once, and an
            // evaluation must have been delivered by each of them, before anything is indexed.
            validate_round_senders(
                "triple commitments",
                all_commits.iter().map(|wc| wc.body.sender),
                &committee.participants,
            )?;
            validate_round_senders(
                "triple evaluations",
                sess.inbox_evals.keys().copied(),
                &committee.participants,
            )?;
            // Each relayed commitment vector is signed by its sender (coordinator cannot forge
            // it), and this node opens exactly one commitment transcript per session.
            for wc in &all_commits {
                verify_signed_with(
                    ctx,
                    &committee.peer_pubkeys,
                    KIND_TRIPLE_COMMITS,
                    &session_id,
                    wc.body.sender,
                    wc,
                )?;
            }
            if sess.transcript.is_some() {
                return Err(MpcError::Protocol(
                    "triple commitments were already opened for this session".into(),
                ));
            }
            let digest = transcript_digest(KIND_TRIPLE_COMMITS, &session_id, &all_commits)?;
            let mut a_all: BTreeMap<u16, Vec<K1Point>> = BTreeMap::new();
            let mut ap_all: BTreeMap<u16, Vec<K1Point>> = BTreeMap::new();
            let mut b_all: BTreeMap<u16, Vec<K1Point>> = BTreeMap::new();
            let mut c_all: BTreeMap<u16, Vec<K1Point>> = BTreeMap::new();
            let mut cp_all: BTreeMap<u16, Vec<K1Point>> = BTreeMap::new();
            let mut a_tot = K1Scalar::ZERO;
            let mut ap_tot = K1Scalar::ZERO;
            let mut b_tot = K1Scalar::ZERO;
            let mut c_tot = K1Scalar::ZERO;
            let mut cp_tot = K1Scalar::ZERO;
            for wc in all_commits.iter().map(|m| &m.body) {
                let ca = parse_point_vec(&wc.a, t)?;
                let cap = parse_point_vec(&wc.ap, t)?;
                let cb = parse_point_vec(&wc.b, t)?;
                let cc = parse_point_vec(&wc.c, t)?;
                let ccp = parse_point_vec(&wc.cp, t)?;
                let (ea, eap, eb, ec, ecp) =
                    sess.inbox_evals.get(&wc.sender).copied().ok_or_else(|| {
                        MpcError::Protocol("missing triple eval from sender".into())
                    })?;
                if Secp256k1::mul_base(&ea) != eval_commitments::<Secp256k1>(&ca, my_id)
                    || Secp256k1::mul_base(&eap) != eval_commitments::<Secp256k1>(&cap, my_id)
                    || Secp256k1::mul_base(&eb) != eval_commitments::<Secp256k1>(&cb, my_id)
                    || Secp256k1::mul_base(&ec) != eval_commitments::<Secp256k1>(&cc, my_id)
                    || Secp256k1::mul_base(&ecp) != eval_commitments::<Secp256k1>(&ccp, my_id)
                {
                    return Err(MpcError::Misbehavior {
                        participant: wc.sender,
                        reason: "networked Beaver triple Feldman check failed".into(),
                    });
                }
                a_tot += ea;
                ap_tot += eap;
                b_tot += eb;
                c_tot += ec;
                cp_tot += ecp;
                a_all.insert(wc.sender, ca);
                ap_all.insert(wc.sender, cap);
                b_all.insert(wc.sender, cb);
                c_all.insert(wc.sender, cc);
                cp_all.insert(wc.sender, ccp);
            }
            let _ = cp_tot;
            let comb_a = combine_commitments(&a_all, &committee.participants, t)?;
            let comb_ap = combine_commitments(&ap_all, &committee.participants, t)?;
            let comb_b = combine_commitments(&b_all, &committee.participants, t)?;
            let comb_c = combine_commitments(&c_all, &committee.participants, t)?;
            let comb_cp = combine_commitments(&cp_all, &committee.participants, t)?;

            let r_chal = Secp256k1::hash_to_scalar(
                TRIPLE_SACRIFICE_DST,
                &[
                    session_id.as_bytes(),
                    &Secp256k1::point_to_bytes(&comb_a[0]),
                    &Secp256k1::point_to_bytes(&comb_ap[0]),
                    &Secp256k1::point_to_bytes(&comb_b[0]),
                    &Secp256k1::point_to_bytes(&comb_c[0]),
                    &Secp256k1::point_to_bytes(&comb_cp[0]),
                ],
            );
            let rho_i = r_chal * a_tot + ap_tot;

            for &id in &committee.participants {
                sess.a_pub_shares
                    .insert(id, eval_commitments::<Secp256k1>(&comb_a, id));
                sess.b_pub_shares
                    .insert(id, eval_commitments::<Secp256k1>(&comb_b, id));
                sess.c_pub_shares
                    .insert(id, eval_commitments::<Secp256k1>(&comb_c, id));
            }
            sess.a_share = Some(a_tot);
            sess.b_share = Some(b_tot);
            sess.c_share = Some(c_tot);
            sess.a_pub = Some(comb_a[0]);
            sess.ap_pub = Some(comb_ap[0]);
            sess.b_pub = Some(comb_b[0]);
            sess.c_pub = Some(comb_c[0]);
            sess.cp_pub = Some(comb_cp[0]);
            sess.r_chal = Some(r_chal);
            sess.all_commits = Some(all_commits);
            sess.transcript = Some(digest);
            let rho = sign_round(
                ctx,
                KIND_TRIPLE_RHO,
                &session_id,
                WireRho {
                    sender: my_id,
                    rho_i_hex: Secp256k1::scalar_to_hex(&rho_i),
                },
            )?;
            Ok(PeerResponse::TripleRho {
                rho,
                echo: make_echo(ctx, KIND_TRIPLE_COMMITS, &session_id, &digest),
            })
        }
        PeerRequest::TripleCommit {
            session_id,
            rho_shares,
            echoes,
        } => {
            let mut st = lock_state(ctx);
            let committee = st.committee.clone();
            let sess = st
                .triple_sessions
                .remove(&session_id)
                .ok_or_else(|| MpcError::Protocol("unknown triple session on commit".into()))?;
            let r_chal = sess
                .r_chal
                .ok_or_else(|| MpcError::Protocol("missing sacrifice challenge".into()))?;
            let missing = || MpcError::Protocol("triple sacrifice opening incomplete".into());
            // Echo broadcast: the triple is only stored if the whole committee opened the
            // identical commitment transcript, and every rho share is signed by its sender.
            let digest = sess.transcript.ok_or_else(missing)?;
            verify_echoes_with(
                ctx,
                &committee.peer_pubkeys,
                &committee.participants,
                KIND_TRIPLE_COMMITS,
                &session_id,
                &digest,
                &echoes,
            )?;
            verify_signed_round_with(
                ctx,
                &committee.peer_pubkeys,
                &committee.participants,
                KIND_TRIPLE_RHO,
                &session_id,
                &rho_shares,
                |m| m.sender,
                |m| [m.sender],
            )?;
            let rho_shares_hex: BTreeMap<u16, &str> = rho_shares
                .iter()
                .map(|m| (m.body.sender, m.body.rho_i_hex.as_str()))
                .collect();
            let a_pub = sess.a_pub.ok_or_else(missing)?;
            let ap_pub = sess.ap_pub.ok_or_else(missing)?;
            let b_pub = sess.b_pub.ok_or_else(missing)?;
            let c_pub = sess.c_pub.ok_or_else(missing)?;
            let cp_pub = sess.cp_pub.ok_or_else(missing)?;
            let check_set = &committee.participants[..usize::from(committee.threshold)];
            let mut rho = K1Scalar::ZERO;
            for &id in check_set {
                let rho_hex = rho_shares_hex
                    .get(&id)
                    .ok_or_else(|| MpcError::Protocol(format!("missing rho share for {id}")))?;
                let rho_i = Secp256k1::scalar_from_hex(rho_hex)?;
                let lam = lagrange_at_zero::<Secp256k1>(id, check_set)?;
                rho += lam * rho_i;
            }
            if Secp256k1::mul_base(&rho) != a_pub * r_chal + ap_pub
                || b_pub * rho != c_pub * r_chal + cp_pub
            {
                return Err(MpcError::Verification(
                    "networked Beaver triple SPDZ sacrifice failed".into(),
                ));
            }
            let share = BeaverTripleShare::new_verified(
                ctx.config.participant_id,
                committee.threshold,
                committee.participants,
                a_pub,
                b_pub,
                c_pub,
                sess.a_pub_shares.clone(),
                sess.b_pub_shares.clone(),
                sess.c_pub_shares.clone(),
                sess.a_share.ok_or_else(missing)?,
                sess.b_share.ok_or_else(missing)?,
                sess.c_share.ok_or_else(missing)?,
            )?;
            let tid = share.triple_id;
            st.triples.insert(tid, share);
            st.triple_order.push_back(tid);
            Ok(PeerResponse::TripleCommitted {
                triple_id_hex: hex::encode(tid),
            })
        }
        // ----------------------- Domain 0 ECDSA 3-round -----------------------
        PeerRequest::EcdsaR1 {
            session_id,
            key_fingerprint_hex,
            signers,
            triple1_id_hex,
            triple2_id_hex,
            caller,
            path,
            msg_hash_hex,
            proof_gate,
            eosio_canonical,
            noncanonical_evidence,
        } => {
            let t1_id = decode_hex_32(&triple1_id_hex)?;
            let t2_id = decode_hex_32(&triple2_id_hex)?;
            let msg_hash = decode_hex_32(&msg_hash_hex)?;
            let caller_name = Name::from_str(&caller)
                .map_err(|e| MpcError::InvalidParameters(format!("caller: {e}")))?;
            let tweak = derive_tweak(&ctx.chain_id, caller_name, &path);

            let mut st = lock_state(ctx);
            ensure_key_fingerprint(&st, &key_fingerprint_hex)?;
            let verified_gate = verify_peer_proof_gate_ex(
                ctx,
                proof_gate.as_ref(),
                DOMAIN_ECDSA_SECP256K1,
                caller_name,
                &path,
                &msg_hash,
                eosio_canonical && noncanonical_evidence.is_some(),
            )?;

            let ecdsa_ks = st
                .keys
                .as_ref()
                .ok_or_else(|| MpcError::Protocol("node has no keys".into()))?
                .ecdsa
                .clone();
            if !st.triples.contains_key(&t1_id) {
                return Err(MpcError::Protocol("triple1 not found on peer".into()));
            }
            if !st.triples.contains_key(&t2_id) {
                return Err(MpcError::Protocol("triple2 not found on peer".into()));
            }
            let gate = match verified_gate {
                None => EcdsaSessionGate {
                    mark: None,
                    retry: false,
                    eosio_canonical,
                },
                Some((mark, false)) => EcdsaSessionGate {
                    mark: Some(mark),
                    retry: false,
                    eosio_canonical,
                },
                Some((mark, true)) => {
                    let evidence = noncanonical_evidence.as_ref().ok_or_else(|| {
                        MpcError::Protocol("retry admitted without evidence".into())
                    })?;
                    let derived_pk: [u8; 33] = Secp256k1::point_to_bytes(
                        &derive_secp256k1_child_pk(&ecdsa_ks.group_public_key, &tweak),
                    )
                    .try_into()
                    .map_err(|_| MpcError::Verification("derived public key is identity".into()))?;
                    admit_canonical_retry(
                        &mut st,
                        (mark.block_num, mark.global_sequence),
                        evidence,
                        &derived_pk,
                        &msg_hash,
                    )?;
                    EcdsaSessionGate {
                        mark: Some(mark),
                        retry: true,
                        eosio_canonical,
                    }
                }
            };
            let triple1 = st
                .triples
                .remove(&t1_id)
                .ok_or_else(|| MpcError::Protocol("triple1 not found on peer".into()))?;
            let triple2 = st
                .triples
                .remove(&t2_id)
                .ok_or_else(|| MpcError::Protocol("triple2 not found on peer".into()))?;
            st.triple_order.retain(|x| *x != t1_id && *x != t2_id);

            let sess_bytes: [u8; 32] = Sha256::digest(session_id.as_bytes()).into();
            let (r1_st, r1_msg) = ecdsa_sign_round1(
                &ecdsa_ks, triple1, triple2, &signers, sess_bytes, &msg_hash, &tweak,
            )?;
            st.ecdsa_r1.insert(session_id, (r1_st, gate));
            Ok(PeerResponse::EcdsaR1Reply(WireEcdsaR1::from_msg(&r1_msg)))
        }
        PeerRequest::EcdsaR2 {
            session_id,
            r1_msgs,
        } => {
            let decoded: Vec<EcdsaRound1Msg> = r1_msgs
                .iter()
                .map(WireEcdsaR1::to_msg)
                .collect::<MpcResult<Vec<_>>>()?;
            let mut st = lock_state(ctx);
            let (r1_st, gate) = st
                .ecdsa_r1
                .remove(&session_id)
                .ok_or_else(|| MpcError::Protocol("missing ECDSA R1 state".into()))?;
            let (r2_st, r2_msg) = ecdsa_sign_round2(r1_st, &decoded)?;
            st.ecdsa_r2.insert(session_id, (r2_st, gate));
            Ok(PeerResponse::EcdsaR2Reply(WireEcdsaR2::from_msg(&r2_msg)))
        }
        PeerRequest::EcdsaR3 {
            session_id,
            r2_msgs,
        } => {
            let decoded: Vec<EcdsaRound2Msg> = r2_msgs
                .iter()
                .map(WireEcdsaR2::to_msg)
                .collect::<MpcResult<Vec<_>>>()?;
            let mut st = lock_state(ctx);
            let (r2_st, gate) = st
                .ecdsa_r2
                .remove(&session_id)
                .ok_or_else(|| MpcError::Protocol("missing ECDSA R2 state".into()))?;
            let out = ecdsa_sign_round3(r2_st, &decoded)?;
            if let Some(mark) = gate.mark {
                // An admitted retry was already marked by the first attempt.
                if !gate.retry
                    && let Some(obs) = lock_observer(ctx).as_mut()
                {
                    obs.mark_request_observed(mark.block_num, mark.global_sequence)?;
                }
                if gate.eosio_canonical {
                    record_canonical_attempt(
                        &mut st,
                        (mark.block_num, mark.global_sequence),
                        gate.retry,
                        out.r_bytes,
                    );
                }
            }
            Ok(PeerResponse::EcdsaR3Reply(WireEcdsaR3::from_out(&out)))
        }
        // ----------------------- Domain 1 FROST Ed25519 -----------------------
        PeerRequest::FrostR1 {
            session_id,
            key_fingerprint_hex,
        } => {
            let mut st = lock_state(ctx);
            ensure_key_fingerprint(&st, &key_fingerprint_hex)?;
            let ks = st
                .keys
                .as_ref()
                .ok_or_else(|| MpcError::Protocol("node has no keys".into()))?
                .ed25519
                .clone();
            let (nonce_st, com) = frost_round1_commit(&ks)?;
            st.frost_r1.insert(session_id, nonce_st);
            Ok(PeerResponse::FrostR1Reply(WireFrostR1::from_com(&com)))
        }
        PeerRequest::FrostR2 {
            session_id,
            key_fingerprint_hex,
            commitments,
            caller,
            path,
            message_hex,
            proof_gate,
        } => {
            let caller_name = Name::from_str(&caller)
                .map_err(|e| MpcError::InvalidParameters(format!("caller: {e}")))?;
            let msg_bytes = hex::decode(&message_hex)
                .map_err(|e| MpcError::Encoding(format!("message hex: {e}")))?;
            let coms: Vec<FrostRound1Commitment> = commitments
                .iter()
                .map(WireFrostR1::to_com)
                .collect::<MpcResult<Vec<_>>>()?;

            let mut st = lock_state(ctx);
            ensure_key_fingerprint(&st, &key_fingerprint_hex)?;
            let pending_mark = verify_peer_proof_gate(
                ctx,
                proof_gate.as_ref(),
                DOMAIN_FROST_ED25519,
                caller_name,
                &path,
                &msg_bytes,
            )?;
            let ks = st
                .keys
                .as_ref()
                .ok_or_else(|| MpcError::Protocol("node has no keys".into()))?
                .ed25519
                .clone();
            let nonce_st = st
                .frost_r1
                .remove(&session_id)
                .ok_or_else(|| MpcError::Protocol("missing FROST R1 nonce state".into()))?;
            let tweak = derive_tweak(&ctx.chain_id, caller_name, &path);
            let share = frost_round2_sign_share(&ks, nonce_st, &coms, &msg_bytes, &tweak)?;
            if let Some(mark) = pending_mark
                && let Some(obs) = lock_observer(ctx).as_mut()
            {
                obs.mark_request_observed(mark.block_num, mark.global_sequence)?;
            }
            Ok(PeerResponse::FrostR2Reply {
                participant_id: share.participant_id,
                z_share_hex: Ed25519::scalar_to_hex(&share.z_share),
            })
        }
        // ----------------------- Domain 2 BLS12-381 CKD -----------------------
        PeerRequest::CkdEval {
            key_fingerprint_hex,
            signers,
            caller,
            path,
            a_g1_hex,
            a_g2_hex,
            proof_gate,
        } => {
            let caller_name = Name::from_str(&caller)
                .map_err(|e| MpcError::InvalidParameters(format!("caller: {e}")))?;
            let caller_key = parse_ckd_blinding_key(&a_g1_hex, &a_g2_hex)?;
            let st = lock_state(ctx);
            ensure_key_fingerprint(&st, &key_fingerprint_hex)?;
            // The finalized request's payload_hash must commit to this exact blinding key.
            let pending_mark = verify_peer_proof_gate(
                ctx,
                proof_gate.as_ref(),
                DOMAIN_CKD_BLS12381,
                caller_name,
                &path,
                &caller_key.request_payload_hash(),
            )?;
            let ks = st
                .keys
                .as_ref()
                .ok_or_else(|| MpcError::Protocol("node has no keys".into()))?
                .bls
                .clone();
            let app_id = derive_app_id(&ctx.chain_id, caller_name, &path);
            let partial = ckd_partial_eval(&ks, &signers, &app_id, &caller_key)?;
            if let Some(mark) = pending_mark
                && let Some(obs) = lock_observer(ctx).as_mut()
            {
                obs.mark_request_observed(mark.block_num, mark.global_sequence)?;
            }
            Ok(PeerResponse::CkdEvalReply {
                participant_id: partial.participant_id,
                big_y_i_hex: hex::encode(
                    bls12_381::G1Affine::from(partial.big_y_i).to_compressed(),
                ),
                big_c_i_hex: hex::encode(
                    bls12_381::G1Affine::from(partial.big_c_i).to_compressed(),
                ),
            })
        }
        // ----------------------- Domain 3 Taproot BIP-340 FROST -----------------------
        PeerRequest::TaprootR1 {
            session_id,
            key_fingerprint_hex,
        } => {
            let mut st = lock_state(ctx);
            ensure_key_fingerprint(&st, &key_fingerprint_hex)?;
            let ks = st
                .keys
                .as_ref()
                .ok_or_else(|| MpcError::Protocol("node has no keys".into()))?
                .ecdsa
                .clone();
            let (nonce_st, com) = frost_bip340_round1_commit(&ks)?;
            st.taproot_r1.insert(session_id, nonce_st);
            Ok(PeerResponse::TaprootR1Reply(WireTaprootR1::from_com(&com)))
        }
        PeerRequest::TaprootR2 {
            session_id,
            key_fingerprint_hex,
            commitments,
            caller,
            path,
            message_hex,
            taproot_tweak,
            proof_gate,
        } => {
            // On-chain `mpc.signer::sign` does not commit to custom TapTweak parameters, so
            // proof-gated Domain 3 signing strictly permits only canonical BIP-341 `KeyPathOnly`.
            // Enforce this before consuming the R1 nonce or burning the observer's replay slot.
            if (proof_gate.is_some() || !ctx.config.allow_direct_sign)
                && taproot_tweak != TaprootTweakMode::KeyPathOnly
            {
                return Err(MpcError::Observer(
                    "proof-gated Domain 3 Taproot signing only permits BIP-341 KeyPathOnly mode \
                     (custom TapTweak requires admin-authenticated /v1/mpc/sign)"
                        .into(),
                ));
            }
            let caller_name = Name::from_str(&caller)
                .map_err(|e| MpcError::InvalidParameters(format!("caller: {e}")))?;
            let msg_bytes = hex::decode(&message_hex)
                .map_err(|e| MpcError::Encoding(format!("message hex: {e}")))?;
            let coms: Vec<FrostSecp256k1Commitment> = commitments
                .iter()
                .map(WireTaprootR1::to_com)
                .collect::<MpcResult<Vec<_>>>()?;

            let mut st = lock_state(ctx);
            ensure_key_fingerprint(&st, &key_fingerprint_hex)?;
            let pending_mark = verify_peer_proof_gate(
                ctx,
                proof_gate.as_ref(),
                DOMAIN_TAPROOT_BIP340,
                caller_name,
                &path,
                &msg_bytes,
            )?;
            let ks = st
                .keys
                .as_ref()
                .ok_or_else(|| MpcError::Protocol("node has no keys".into()))?
                .ecdsa
                .clone();
            let nonce_st = st
                .taproot_r1
                .remove(&session_id)
                .ok_or_else(|| MpcError::Protocol("missing Taproot R1 nonce state".into()))?;
            let tweak = derive_taproot_tweak(&ctx.chain_id, caller_name, &path);
            let share = frost_bip340_round2_sign_share(
                &ks,
                nonce_st,
                &coms,
                &msg_bytes,
                &tweak,
                taproot_tweak,
            )?;
            if let Some(mark) = pending_mark
                && let Some(obs) = lock_observer(ctx).as_mut()
            {
                obs.mark_request_observed(mark.block_num, mark.global_sequence)?;
            }
            Ok(PeerResponse::TaprootR2Reply {
                participant_id: share.participant_id,
                z_share_hex: Secp256k1::scalar_to_hex(&share.z_share),
            })
        }
    }
}

// ===============================================================================================
// DKG admission control and relayed-round validation
// ===============================================================================================

fn dkg_refusal(ctx: &NodeContext, st: &NodeState) -> MpcError {
    let epoch = st.keys.as_ref().map(|k| k.epoch);
    let next = epoch.map_or_else(|| "<current epoch + 1>".to_owned(), |e| (e + 1).to_string());
    MpcError::Protocol(format!(
        "DKG refused on participant {}: this node already holds key shares{} and re-running DKG \
         would replace the custody key. For a deliberate re-key every operator must first call \
         POST /v1/mpc/rekey/arm {{\"epoch\": {next}}} on their own node, then the coordinator calls \
         POST /v1/mpc/dkg {{\"rekey\": true}}",
        ctx.config.participant_id,
        epoch.map_or_else(
            || " (existing vault)".to_owned(),
            |e| format!(" (epoch {e})")
        ),
    ))
}

/// Fails if this node already holds key shares in memory or a vault on disk.
fn ensure_no_existing_keys(ctx: &NodeContext, st: &NodeState) -> MpcResult<()> {
    if st.keys.is_some() || ctx.vault_path.exists() {
        return Err(dkg_refusal(ctx, st));
    }
    Ok(())
}

/// Peer-side admission of a `DkgStart` (whoever coordinates it). Returns `true` if the session is
/// an armed re-key. A node holding keys only accepts a DKG for exactly the epoch its own operator
/// armed via `POST /v1/mpc/rekey/arm`; the arm is consumed on success.
fn admit_dkg_start(ctx: &NodeContext, st: &mut NodeState, epoch: u64) -> MpcResult<bool> {
    if st.keys.is_none() && !ctx.vault_path.exists() {
        return Ok(false);
    }
    let current = st.keys.as_ref().map(|k| k.epoch);
    match st.rekey_arm.take() {
        Some(arm) if arm.expires_at <= Instant::now() => Err(dkg_refusal(ctx, st)),
        Some(arm) if arm.epoch == epoch && current.is_some_and(|c| epoch > c) => Ok(true),
        Some(arm) => {
            st.rekey_arm = Some(arm);
            Err(dkg_refusal(ctx, st))
        }
        None => Err(dkg_refusal(ctx, st)),
    }
}

/// Re-validates a DKG session at every later step: a fresh-DKG session must still find no keys,
/// and a re-key session must still be ahead of the current key epoch.
fn ensure_dkg_session_still_admissible(
    ctx: &NodeContext,
    st: &NodeState,
    rekey: bool,
    epoch: u64,
) -> MpcResult<()> {
    if !rekey {
        return ensure_no_existing_keys(ctx, st);
    }
    match &st.keys {
        Some(k) if epoch > k.epoch => Ok(()),
        _ => Err(MpcError::Protocol(format!(
            "re-key DKG session for epoch {epoch} is stale"
        ))),
    }
}

/// Checks that a relayed round names every expected participant exactly once (no duplicates,
/// no missing, no unknown IDs).
fn validate_round_senders(
    what: &str,
    senders: impl IntoIterator<Item = u16>,
    expected: &[u16],
) -> MpcResult<()> {
    let expected_set: BTreeSet<u16> = expected.iter().copied().collect();
    let mut seen = BTreeSet::new();
    for sender in senders {
        if !expected_set.contains(&sender) {
            return Err(MpcError::Misbehavior {
                participant: sender,
                reason: format!("unknown sender in relayed {what}"),
            });
        }
        if !seen.insert(sender) {
            return Err(MpcError::Misbehavior {
                participant: sender,
                reason: format!("duplicate sender in relayed {what}"),
            });
        }
    }
    if seen != expected_set {
        let missing: Vec<u16> = expected_set.difference(&seen).copied().collect();
        return Err(MpcError::Protocol(format!(
            "relayed {what} missing participants {missing:?}"
        )));
    }
    Ok(())
}

/// Sums per-participant Feldman commitment vectors coefficient-wise without panicking indexing.
fn combine_commitments(
    per_sender: &BTreeMap<u16, Vec<K1Point>>,
    participants: &[u16],
    t: usize,
) -> MpcResult<Vec<K1Point>> {
    let mut rows = Vec::with_capacity(participants.len());
    for id in participants {
        let row = per_sender
            .get(id)
            .filter(|r| r.len() == t)
            .ok_or_else(|| MpcError::Protocol(format!("missing commitments from {id}")))?;
        rows.push(row);
    }
    Ok((0..t)
        .map(|k| sum_points::<Secp256k1>(rows.iter().map(|r| r[k])))
        .collect())
}

// ===============================================================================================
// Key ceremony serialization, key fingerprints, and epoch checks
// ===============================================================================================

fn staged_refusal(p: &PendingEpoch) -> MpcError {
    MpcError::Protocol(format!(
        "key ceremony refused: epoch {} staged by session {} is awaiting its commit decision; it \
         is resolved automatically once the committee is reachable",
        p.bundle.epoch, p.session_id
    ))
}

/// Admits a new DKG / re-key / refresh / reshare session only if this node has no staged epoch
/// and no other (non-expired) key ceremony in progress: one key-changing ceremony at a time.
fn admit_key_ceremony(st: &mut NodeState) -> MpcResult<()> {
    if let Some(p) = &st.pending {
        return Err(staged_refusal(p));
    }
    st.dkg_sessions
        .retain(|_, s| s.started.elapsed() < CEREMONY_SESSION_TTL);
    st.refresh_sessions
        .retain(|_, s| s.started.elapsed() < CEREMONY_SESSION_TTL);
    st.reshare_sessions
        .retain(|_, s| s.started.elapsed() < CEREMONY_SESSION_TTL);
    if let Some(active) = st
        .dkg_sessions
        .keys()
        .chain(st.refresh_sessions.keys())
        .chain(st.reshare_sessions.keys())
        .next()
    {
        return Err(MpcError::Protocol(format!(
            "key ceremony refused: session {active} is still in progress on this participant (one \
             DKG/refresh/reshare at a time); retry after it completes, aborts, or expires"
        )));
    }
    Ok(())
}

fn reshare_refusal(ctx: &NodeContext, target_epoch: u64) -> MpcError {
    MpcError::Protocol(format!(
        "reshare refused on participant {}: this node has not been locally armed for target_epoch \
         {target_epoch} with the requested committee plan; its operator must first call \
         POST /v1/mpc/reshare/arm with confirm=true",
        ctx.config.participant_id
    ))
}

/// Consumes this node's one-shot local reshare arm only when unexpired and matching the exact
/// `(target_epoch, old_threshold, dealers, new_threshold, new_peers)` plan.
fn admit_reshare_start(
    ctx: &NodeContext,
    st: &mut NodeState,
    target_epoch: u64,
    old_threshold: u16,
    dealers: &[u16],
    new_threshold: u16,
    new_peers: &[PeerEntry],
) -> MpcResult<ReshareArm> {
    match st.reshare_arm.take() {
        Some(arm) if arm.expires_at <= Instant::now() => Err(reshare_refusal(ctx, target_epoch)),
        Some(arm)
            if arm.target_epoch == target_epoch
                && arm.old_threshold == old_threshold
                && arm.dealers == dealers
                && arm.new_threshold == new_threshold
                && arm.new_peers == new_peers =>
        {
            Ok(arm)
        }
        Some(arm) => {
            st.reshare_arm = Some(arm);
            Err(reshare_refusal(ctx, target_epoch))
        }
        None => Err(reshare_refusal(ctx, target_epoch)),
    }
}

/// Ensures the committed key snapshot did not change mid-reshare.
fn ensure_reshare_base_current(st: &NodeState, base: Option<&[u8; 32]>) -> MpcResult<()> {
    match (base, &st.keys) {
        (Some(expected), Some(k)) if key_fingerprint(k) == *expected => Ok(()),
        (None, None) => Ok(()),
        _ => Err(MpcError::Protocol(
            "reshare session is stale: the committed key epoch changed since it started".into(),
        )),
    }
}

/// A refresh session may only progress while the committed keys are still the ones it started
/// from (rejects finalizing against a different snapshot epoch).
fn ensure_refresh_base_current(st: &NodeState, base: &[u8; 32]) -> MpcResult<()> {
    match &st.keys {
        Some(k) if key_fingerprint(k) == *base => Ok(()),
        _ => Err(MpcError::Protocol(
            "refresh session is stale: the committed key epoch changed since it started".into(),
        )),
    }
}

/// Signing peers refuse to contribute unless they hold exactly the coordinator's key epoch.
fn ensure_key_fingerprint(st: &NodeState, expected_hex: &str) -> MpcResult<()> {
    let keys = st
        .keys
        .as_ref()
        .ok_or_else(|| MpcError::Protocol("node has no keys".into()))?;
    if hex::encode(key_fingerprint(keys)) != expected_hex {
        return Err(MpcError::Protocol(format!(
            "key epoch mismatch: this participant holds epoch {} with a different key \
             fingerprint than the coordinator; refusing to sign across epochs",
            keys.epoch
        )));
    }
    Ok(())
}

/// Committee-wide fingerprint of a key epoch: identical on every participant holding shares of
/// the same polynomial (public data only), different for every DKG/refresh outcome.
fn key_fingerprint(b: &NodeKeyBundle) -> [u8; 32] {
    fn absorb<C: MpcCurve>(h: &mut Sha256, k: &KeyShare<C>) {
        h.update(C::point_to_bytes(&k.group_public_key));
        for (id, p) in &k.public_key_shares {
            h.update(id.to_be_bytes());
            h.update(C::point_to_bytes(p));
        }
    }
    let mut h = Sha256::new();
    h.update(KEY_FINGERPRINT_DST);
    h.update(b.epoch.to_be_bytes());
    h.update(b.threshold.to_be_bytes());
    for id in &b.participants {
        h.update(id.to_be_bytes());
    }
    absorb(&mut h, &b.ecdsa);
    absorb(&mut h, &b.ed25519);
    absorb(&mut h, &b.bls);
    h.finalize().into()
}

// ===============================================================================================
// Signed relayed rounds and echo broadcast
// ===============================================================================================

fn round_sig_input(
    ctx: &NodeContext,
    kind: &str,
    session_id: &str,
    sender: u16,
    digest: &[u8; 32],
) -> Vec<u8> {
    let parts: [&[u8]; 4] = [
        ctx.config.cluster_id.as_bytes(),
        ctx.chain_id.as_bytes(),
        kind.as_bytes(),
        session_id.as_bytes(),
    ];
    let mut m = Vec::with_capacity(ROUND_SIG_DST.len() + 128);
    m.extend_from_slice(ROUND_SIG_DST);
    for part in parts {
        m.extend_from_slice(&(part.len() as u64).to_be_bytes());
        m.extend_from_slice(part);
    }
    m.extend_from_slice(&sender.to_be_bytes());
    m.extend_from_slice(digest);
    m
}

fn round_sig_hex(
    ctx: &NodeContext,
    secret: &MeshIdentitySecret,
    kind: &str,
    session_id: &str,
    sender: u16,
    digest: &[u8; 32],
) -> String {
    hex::encode(secret.sign(&round_sig_input(ctx, kind, session_id, sender, digest)))
}

fn verify_round_sig_with(
    ctx: &NodeContext,
    pubkeys: &BTreeMap<u16, MeshIdentityPublic>,
    kind: &str,
    session_id: &str,
    sender: u16,
    digest: &[u8; 32],
    sig_hex: &str,
) -> MpcResult<()> {
    let bad = |what: &str| MpcError::Misbehavior {
        participant: sender,
        reason: format!("{what} {kind} identity signature"),
    };
    let pk = pubkeys
        .get(&sender)
        .ok_or_else(|| bad("unknown signer for"))?;
    let sig: [u8; 64] = hex::decode(sig_hex)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| bad("malformed"))?;
    pk.verify(
        &round_sig_input(ctx, kind, session_id, sender, digest),
        &sig,
    )
    .map_err(|_| bad("invalid (forged or altered relayed message)"))
}

#[cfg(test)]
fn verify_round_sig(
    ctx: &NodeContext,
    kind: &str,
    session_id: &str,
    sender: u16,
    digest: &[u8; 32],
    sig_hex: &str,
) -> MpcResult<()> {
    let committee = committee_snapshot(ctx);
    verify_round_sig_with(
        ctx,
        &committee.peer_pubkeys,
        kind,
        session_id,
        sender,
        digest,
        sig_hex,
    )
}

fn body_digest<T: Serialize>(body: &T) -> MpcResult<[u8; 32]> {
    let bytes = serde_json::to_vec(body).map_err(|e| MpcError::Encoding(e.to_string()))?;
    Ok(Sha256::digest(&bytes).into())
}

/// Signs this node's own round message with its pinned identity key.
fn sign_round<T: Serialize>(
    ctx: &NodeContext,
    kind: &str,
    session_id: &str,
    body: T,
) -> MpcResult<SignedMsg<T>> {
    let digest = body_digest(&body)?;
    let sig_hex = round_sig_hex(
        ctx,
        &ctx.identity_secret,
        kind,
        session_id,
        ctx.config.participant_id,
        &digest,
    );
    Ok(SignedMsg { body, sig_hex })
}

fn verify_signed_with<T: Serialize>(
    ctx: &NodeContext,
    pubkeys: &BTreeMap<u16, MeshIdentityPublic>,
    kind: &str,
    session_id: &str,
    sender: u16,
    msg: &SignedMsg<T>,
) -> MpcResult<()> {
    verify_round_sig_with(
        ctx,
        pubkeys,
        kind,
        session_id,
        sender,
        &body_digest(&msg.body)?,
        &msg.sig_hex,
    )
}

#[cfg(test)]
fn verify_signed<T: Serialize>(
    ctx: &NodeContext,
    kind: &str,
    session_id: &str,
    sender: u16,
    msg: &SignedMsg<T>,
) -> MpcResult<()> {
    let committee = committee_snapshot(ctx);
    verify_signed_with(ctx, &committee.peer_pubkeys, kind, session_id, sender, msg)
}

/// Validates a relayed round against `expected_senders` and `pubkeys`: every expected sender
/// exactly once, consistent inner sender fields, and a valid identity signature per sender.
#[allow(clippy::too_many_arguments)]
fn verify_signed_round_with<T: Serialize, const N: usize>(
    ctx: &NodeContext,
    pubkeys: &BTreeMap<u16, MeshIdentityPublic>,
    expected_senders: &[u16],
    kind: &str,
    session_id: &str,
    msgs: &[SignedMsg<T>],
    sender_of: impl Fn(&T) -> u16,
    inner_senders: impl Fn(&T) -> [u16; N],
) -> MpcResult<()> {
    validate_round_senders(
        kind,
        msgs.iter().map(|m| sender_of(&m.body)),
        expected_senders,
    )?;
    for m in msgs {
        let sender = sender_of(&m.body);
        if inner_senders(&m.body).iter().any(|&s| s != sender) {
            return Err(MpcError::Misbehavior {
                participant: sender,
                reason: format!("inconsistent sender fields in relayed {kind}"),
            });
        }
        verify_signed_with(ctx, pubkeys, kind, session_id, sender, m)?;
    }
    Ok(())
}

/// Digest of a full relayed round as received by this node.
fn transcript_digest<T: Serialize>(kind: &str, session_id: &str, round: &T) -> MpcResult<[u8; 32]> {
    let bytes = serde_json::to_vec(round).map_err(|e| MpcError::Encoding(e.to_string()))?;
    let mut h = Sha256::new();
    h.update(TRANSCRIPT_DST);
    for part in [kind.as_bytes(), session_id.as_bytes()] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    h.update(&bytes);
    Ok(h.finalize().into())
}

fn echo_kind(kind: &str) -> String {
    format!("{kind}/echo")
}

/// This node's signed echo of the transcript digest it received (one per session and round).
fn make_echo(ctx: &NodeContext, kind: &str, session_id: &str, digest: &[u8; 32]) -> WireEcho {
    let me = ctx.config.participant_id;
    WireEcho {
        sender: me,
        digest_hex: hex::encode(digest),
        sig_hex: round_sig_hex(
            ctx,
            &ctx.identity_secret,
            &echo_kind(kind),
            session_id,
            me,
            digest,
        ),
    }
}

/// Echo-broadcast consistency check against `expected_senders` and `pubkeys`: every expected
/// participant must have signed an echo of exactly `own_digest`.
fn verify_echoes_with(
    ctx: &NodeContext,
    pubkeys: &BTreeMap<u16, MeshIdentityPublic>,
    expected_senders: &[u16],
    kind: &str,
    session_id: &str,
    own_digest: &[u8; 32],
    echoes: &[WireEcho],
) -> MpcResult<()> {
    let ek = echo_kind(kind);
    validate_round_senders(&ek, echoes.iter().map(|e| e.sender), expected_senders)?;
    for e in echoes {
        let claimed = decode_hex_32(&e.digest_hex)?;
        verify_round_sig_with(
            ctx, pubkeys, &ek, session_id, e.sender, &claimed, &e.sig_hex,
        )?;
        if claimed != *own_digest {
            return Err(MpcError::Verification(format!(
                "echo-broadcast mismatch in {kind}: participant {} received a different relayed \
                 transcript than this node (coordinator equivocation); aborting",
                e.sender
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
fn verify_echoes(
    ctx: &NodeContext,
    kind: &str,
    session_id: &str,
    own_digest: &[u8; 32],
    echoes: &[WireEcho],
) -> MpcResult<()> {
    let committee = committee_snapshot(ctx);
    verify_echoes_with(
        ctx,
        &committee.peer_pubkeys,
        &committee.participants,
        kind,
        session_id,
        own_digest,
        echoes,
    )
}

type DkgR1Pkgs = (
    Vec<DkgRound1Package<Secp256k1>>,
    Vec<DkgRound1Package<Ed25519>>,
    Vec<DkgRound1Package<Bls12381G2>>,
);

type RefreshR1Pkgs = (
    Vec<RefreshRound1Package<Secp256k1>>,
    Vec<RefreshRound1Package<Ed25519>>,
    Vec<RefreshRound1Package<Bls12381G2>>,
);

type ReshareR1Pkgs = (
    Vec<ReshareRound1Package<Secp256k1>>,
    Vec<ReshareRound1Package<Ed25519>>,
    Vec<ReshareRound1Package<Bls12381G2>>,
);

fn dkg_r1_pkgs(r1_all: &[SignedMsg<WireDkgR1Triple>]) -> MpcResult<DkgR1Pkgs> {
    Ok((
        r1_all
            .iter()
            .map(|m| m.body.ecdsa.to_pkg::<Secp256k1>())
            .collect::<MpcResult<Vec<_>>>()?,
        r1_all
            .iter()
            .map(|m| m.body.ed25519.to_pkg::<Ed25519>())
            .collect::<MpcResult<Vec<_>>>()?,
        r1_all
            .iter()
            .map(|m| m.body.bls.to_pkg::<Bls12381G2>())
            .collect::<MpcResult<Vec<_>>>()?,
    ))
}

fn refresh_r1_pkgs(r1_all: &[SignedMsg<WireRefreshR1Triple>]) -> MpcResult<RefreshR1Pkgs> {
    Ok((
        r1_all
            .iter()
            .map(|m| m.body.ecdsa.to_pkg::<Secp256k1>())
            .collect::<MpcResult<Vec<_>>>()?,
        r1_all
            .iter()
            .map(|m| m.body.ed25519.to_pkg::<Ed25519>())
            .collect::<MpcResult<Vec<_>>>()?,
        r1_all
            .iter()
            .map(|m| m.body.bls.to_pkg::<Bls12381G2>())
            .collect::<MpcResult<Vec<_>>>()?,
    ))
}

fn reshare_r1_pkgs(r1_all: &[SignedMsg<WireReshareR1Triple>]) -> MpcResult<ReshareR1Pkgs> {
    Ok((
        r1_all
            .iter()
            .map(|m| m.body.ecdsa.to_pkg::<Secp256k1>())
            .collect::<MpcResult<Vec<_>>>()?,
        r1_all
            .iter()
            .map(|m| m.body.ed25519.to_pkg::<Ed25519>())
            .collect::<MpcResult<Vec<_>>>()?,
        r1_all
            .iter()
            .map(|m| m.body.bls.to_pkg::<Bls12381G2>())
            .collect::<MpcResult<Vec<_>>>()?,
    ))
}

fn parse_curve_points<C: MpcCurve>(
    hexes: &[String],
    expected_len: usize,
) -> MpcResult<Vec<C::Point>> {
    if hexes.len() != expected_len {
        return Err(MpcError::Protocol(format!(
            "expected {expected_len} commitments, got {}",
            hexes.len()
        )));
    }
    hexes.iter().map(|h| C::point_from_hex(h)).collect()
}

fn union_sorted(a: &[u16], b: &[u16]) -> Vec<u16> {
    let mut set = BTreeSet::new();
    set.extend(a.iter().copied());
    set.extend(b.iter().copied());
    set.into_iter().collect()
}

// ===============================================================================================
// Two-phase epoch switch (prepare / commit / cooperative termination)
// ===============================================================================================

fn prepare_ack(ctx: &NodeContext, session_id: &str, fingerprint: &[u8; 32]) -> WirePrepareAck {
    let me = ctx.config.participant_id;
    WirePrepareAck {
        sender: me,
        fingerprint_hex: hex::encode(fingerprint),
        sig_hex: round_sig_hex(
            ctx,
            &ctx.identity_secret,
            KIND_EPOCH_PREPARE,
            session_id,
            me,
            fingerprint,
        ),
    }
}

fn verify_prepare_ack_with(
    ctx: &NodeContext,
    pubkeys: &BTreeMap<u16, MeshIdentityPublic>,
    session_id: &str,
    fingerprint: &[u8; 32],
    ack: &WirePrepareAck,
) -> MpcResult<()> {
    if decode_hex_32(&ack.fingerprint_hex)? != *fingerprint {
        return Err(MpcError::Verification(format!(
            "participant {} staged a different key epoch",
            ack.sender
        )));
    }
    verify_round_sig_with(
        ctx,
        pubkeys,
        KIND_EPOCH_PREPARE,
        session_id,
        ack.sender,
        fingerprint,
        &ack.sig_hex,
    )
}

#[cfg(test)]
fn verify_prepare_ack(
    ctx: &NodeContext,
    session_id: &str,
    fingerprint: &[u8; 32],
    ack: &WirePrepareAck,
) -> MpcResult<()> {
    let committee = committee_snapshot(ctx);
    verify_prepare_ack_with(ctx, &committee.peer_pubkeys, session_id, fingerprint, ack)
}

/// A commit certificate is a valid signed prepare acknowledgement of the same epoch from every
/// target committee member; no participant switches epochs without one.
fn verify_commit_certificate_with(
    ctx: &NodeContext,
    pubkeys: &BTreeMap<u16, MeshIdentityPublic>,
    expected_participants: &[u16],
    session_id: &str,
    fingerprint: &[u8; 32],
    acks: &[WirePrepareAck],
) -> MpcResult<()> {
    validate_round_senders(
        "epoch prepare acknowledgements",
        acks.iter().map(|a| a.sender),
        expected_participants,
    )?;
    for ack in acks {
        verify_prepare_ack_with(ctx, pubkeys, session_id, fingerprint, ack)?;
    }
    Ok(())
}

#[cfg(test)]
fn verify_commit_certificate(
    ctx: &NodeContext,
    session_id: &str,
    fingerprint: &[u8; 32],
    acks: &[WirePrepareAck],
) -> MpcResult<()> {
    let committee = committee_snapshot(ctx);
    verify_commit_certificate_with(
        ctx,
        &committee.peer_pubkeys,
        &committee.participants,
        session_id,
        fingerprint,
        acks,
    )
}

/// Returns the `(participants, pubkeys)` expected to sign the commit certificate of `pending`.
fn pending_committee_keys(
    current: &CommitteeView,
    pending: &PendingEpoch,
) -> MpcResult<(Vec<u16>, BTreeMap<u16, MeshIdentityPublic>)> {
    if !pending.bundle.committee_peers.is_empty() {
        let cv = CommitteeView::from_peers(
            pending.bundle.threshold,
            pending.bundle.committee_peers.clone(),
        )?;
        Ok((cv.participants, cv.peer_pubkeys))
    } else {
        Ok((current.participants.clone(), current.peer_pubkeys.clone()))
    }
}

/// Phase 1: persists `bundle` as a staged epoch next to the untouched committed vault and returns
/// this node's signed prepare acknowledgement.
fn stage_pending_epoch(
    ctx: &NodeContext,
    st: &mut NodeState,
    session_id: String,
    kind: CeremonyKind,
    bundle: NodeKeyBundle,
) -> MpcResult<WirePrepared> {
    if let Some(p) = &st.pending {
        return Err(staged_refusal(p));
    }
    let fingerprint = key_fingerprint(&bundle);
    let staged_path = pending_vault_path(&ctx.vault_path);
    save_encrypted_vault(&staged_path, &ctx.vault_passphrase, &bundle)?;
    let meta = PendingMeta {
        session_id: session_id.clone(),
        kind,
        epoch: bundle.epoch,
        fingerprint_hex: hex::encode(fingerprint),
    };
    if let Err(e) = write_json_atomic(&pending_meta_path(&ctx.vault_path), &meta) {
        let _ = fs::remove_file(&staged_path);
        return Err(e);
    }
    let prepared = WirePrepared {
        ack: prepare_ack(ctx, &session_id, &fingerprint),
        epoch: bundle.epoch,
        ecdsa_pk_hex: Secp256k1::point_to_hex(&bundle.ecdsa.group_public_key),
        ed25519_pk_hex: Ed25519::point_to_hex(&bundle.ed25519.group_public_key),
        bls_pk_hex: Bls12381G2::point_to_hex(&bundle.bls.group_public_key),
    };
    st.pending = Some(PendingEpoch {
        session_id,
        kind,
        bundle,
        fingerprint,
        staged_at: Instant::now(),
        resolve_now: false,
    });
    Ok(prepared)
}

/// Phase 2: atomically switches the committed vault to the staged epoch. The certificate is
/// persisted first so a crash at any point is completed deterministically on restart.
fn commit_pending_epoch(
    ctx: &NodeContext,
    st: &mut NodeState,
    acks: Vec<WirePrepareAck>,
) -> MpcResult<u64> {
    let (session_id, kind, fingerprint, next_committee) = {
        let p = st
            .pending
            .as_ref()
            .ok_or_else(|| MpcError::Protocol("no staged epoch to commit".into()))?;
        let next_cv = if !p.bundle.committee_peers.is_empty() {
            Some(CommitteeView::from_peers(
                p.bundle.threshold,
                p.bundle.committee_peers.clone(),
            )?)
        } else {
            None
        };
        (p.session_id.clone(), p.kind, p.fingerprint, next_cv)
    };
    let record = CommitRecord {
        session_id,
        fingerprint_hex: hex::encode(fingerprint),
        acks,
    };
    write_json_atomic(&commit_record_path(&ctx.vault_path), &record)?;
    if kind == CeremonyKind::Rekey && ctx.vault_path.exists() {
        let old_epoch = st.keys.as_ref().map_or(0, |k| k.epoch);
        archive_vault_for_commit(&ctx.vault_path, old_epoch)?;
    }
    fs::rename(pending_vault_path(&ctx.vault_path), &ctx.vault_path)
        .map_err(|e| MpcError::Protocol(format!("commit staged vault: {e}")))?;
    let _ = fs::remove_file(pending_meta_path(&ctx.vault_path));
    let p = st
        .pending
        .take()
        .ok_or_else(|| MpcError::Protocol("no staged epoch to commit".into()))?;
    let epoch = p.bundle.epoch;
    if p.kind != CeremonyKind::Refresh {
        // A freshly (re-)keyed or reshared committee starts with an empty Beaver triple pool.
        st.triples.clear();
        st.triple_order.clear();
    }
    st.frost_r1.clear();
    st.taproot_r1.clear();
    if let Some(cv) = next_committee {
        st.committee = cv;
    }
    st.keys = Some(p.bundle);
    st.last_commit = Some(record);
    Ok(epoch)
}

/// Drops a staged epoch that the committee aborted; the committed vault was never touched.
fn discard_pending_epoch(ctx: &NodeContext, st: &mut NodeState) {
    // Marker first: a staged vault without a marker is discarded on restart anyway.
    let _ = fs::remove_file(pending_meta_path(&ctx.vault_path));
    let _ = fs::remove_file(pending_vault_path(&ctx.vault_path));
    st.pending = None;
}

/// This node's vote on `(session_id, fingerprint)`. Answering `Aborted` for an unprepared
/// session is sticky: the session is dropped, so this node can never prepare it afterwards.
fn ceremony_vote(
    ctx: &NodeContext,
    st: &mut NodeState,
    session_id: &str,
    fingerprint: &[u8; 32],
) -> CeremonyVote {
    if let Some(p) = &st.pending
        && p.session_id == session_id
    {
        return if p.fingerprint == *fingerprint {
            CeremonyVote::Prepared {
                ack: prepare_ack(ctx, session_id, fingerprint),
            }
        } else {
            CeremonyVote::Aborted
        };
    }
    if let Some(rec) = &st.last_commit
        && rec.session_id == session_id
        && rec.fingerprint_hex == hex::encode(fingerprint)
    {
        return CeremonyVote::Committed {
            acks: rec.acks.clone(),
        };
    }
    st.dkg_sessions.remove(session_id);
    st.refresh_sessions.remove(session_id);
    st.reshare_sessions.remove(session_id);
    CeremonyVote::Aborted
}

/// Outcome of asking the committee about a staged epoch.
#[derive(Debug)]
enum Resolution {
    Commit(Vec<WirePrepareAck>),
    Abort,
    Undecided,
}

/// Deterministic cooperative termination: commit if anyone proves a commit (certificate) or all
/// target participants are prepared; abort if any participant never prepared; otherwise wait.
fn resolve_from_votes_with(
    ctx: &NodeContext,
    pubkeys: &BTreeMap<u16, MeshIdentityPublic>,
    expected_participants: &[u16],
    session_id: &str,
    fingerprint: &[u8; 32],
    own_ack: WirePrepareAck,
    votes: Vec<(u16, MpcResult<PeerResponse>)>,
) -> Resolution {
    let mut acks = vec![own_ack];
    let mut aborted = false;
    for (id, vote) in votes {
        match vote {
            Ok(PeerResponse::Vote(CeremonyVote::Committed { acks: cert })) => {
                if verify_commit_certificate_with(
                    ctx,
                    pubkeys,
                    expected_participants,
                    session_id,
                    fingerprint,
                    &cert,
                )
                .is_ok()
                {
                    return Resolution::Commit(cert);
                }
            }
            Ok(PeerResponse::Vote(CeremonyVote::Prepared { ack })) => {
                if ack.sender == id
                    && !acks.iter().any(|a| a.sender == id)
                    && verify_prepare_ack_with(ctx, pubkeys, session_id, fingerprint, &ack).is_ok()
                {
                    acks.push(ack);
                }
            }
            Ok(PeerResponse::Vote(CeremonyVote::Aborted)) => aborted = true,
            _ => {}
        }
    }
    if aborted {
        return Resolution::Abort;
    }
    if verify_commit_certificate_with(
        ctx,
        pubkeys,
        expected_participants,
        session_id,
        fingerprint,
        &acks,
    )
    .is_ok()
    {
        return Resolution::Commit(acks);
    }
    Resolution::Undecided
}

#[cfg(test)]
fn resolve_from_votes(
    ctx: &NodeContext,
    session_id: &str,
    fingerprint: &[u8; 32],
    own_ack: WirePrepareAck,
    votes: Vec<(u16, MpcResult<PeerResponse>)>,
) -> Resolution {
    let committee = committee_snapshot(ctx);
    resolve_from_votes_with(
        ctx,
        &committee.peer_pubkeys,
        &committee.participants,
        session_id,
        fingerprint,
        own_ack,
        votes,
    )
}

/// Resolves this node's staged epoch with the target committee. Returns `Some(true)` if committed,
/// `Some(false)` if aborted, `None` if there is nothing to resolve or the outcome is not yet
/// decidable (some participants unreachable).
fn try_resolve_pending(ctx: &Arc<NodeContext>) -> MpcResult<Option<bool>> {
    let (session_id, fingerprint, own_ack, target_committee) = {
        let mut st = lock_state(ctx);
        let Some(p) = st.pending.as_ref() else {
            return Ok(None);
        };
        let (sid, fp) = (p.session_id.clone(), p.fingerprint);
        // Crashed after persisting the commit certificate but before the vault rename.
        if let Some(rec) = st.last_commit.clone()
            && rec.session_id == sid
            && rec.fingerprint_hex == hex::encode(fp)
        {
            commit_pending_epoch(ctx, &mut st, rec.acks)?;
            return Ok(Some(true));
        }
        let target = if !p.bundle.committee_peers.is_empty() {
            CommitteeView::from_peers(p.bundle.threshold, p.bundle.committee_peers.clone())?
        } else {
            st.committee.clone()
        };
        let ack = prepare_ack(ctx, &sid, &fp);
        (sid, fp, ack, target)
    };
    let others: Vec<u16> = target_committee
        .participants
        .iter()
        .copied()
        .filter(|&id| id != ctx.config.participant_id)
        .collect();
    let fingerprint_hex = hex::encode(fingerprint);
    let votes = call_peers_parallel_with_dir(
        ctx,
        &others,
        &target_committee.peer_addrs,
        &target_committee.peer_pubkeys,
        PEER_PROBE_CONNECT_TIMEOUT,
        |_| PeerRequest::CeremonyStatus {
            session_id: session_id.clone(),
            fingerprint_hex: fingerprint_hex.clone(),
        },
    );
    let resolution = resolve_from_votes_with(
        ctx,
        &target_committee.peer_pubkeys,
        &target_committee.participants,
        &session_id,
        &fingerprint,
        own_ack,
        votes,
    );
    let mut st = lock_state(ctx);
    let still_staged = st
        .pending
        .as_ref()
        .is_some_and(|p| p.session_id == session_id && p.fingerprint == fingerprint);
    if !still_staged {
        return Ok(None);
    }
    match resolution {
        Resolution::Commit(acks) => commit_pending_epoch(ctx, &mut st, acks).map(|_| Some(true)),
        Resolution::Abort => {
            discard_pending_epoch(ctx, &mut st);
            Ok(Some(false))
        }
        Resolution::Undecided => Ok(None),
    }
}

/// Independent per-peer trustless gate: if a proof envelope is supplied, verifies it in THIS
/// peer's own embedded [`SavannaMpcObserver`] and binds `(domain_id, caller, path, payload_hash)`.
/// For Domain 2 CKD, `signing_bytes` is the blinding-key binding digest, which must equal the
/// finalized `payload_hash`.
/// If no proof envelope is supplied, requires `config.allow_direct_sign == true`.
fn verify_peer_proof_gate(
    ctx: &Arc<NodeContext>,
    gate: Option<&WireProofGate>,
    domain_id: u64,
    caller: Name,
    path: &str,
    signing_bytes: &[u8],
) -> MpcResult<Option<PendingProofMark>> {
    Ok(
        verify_peer_proof_gate_ex(ctx, gate, domain_id, caller, path, signing_bytes, false)?
            .map(|(mark, _)| mark),
    )
}

/// [`verify_peer_proof_gate`] that, with `allow_observed`, also accepts an already-observed
/// request and reports it (`.1 == true`); the caller must then apply the bounded
/// [`CanonicalRetryRecord`] policy before releasing any share.
#[allow(clippy::too_many_arguments)]
fn verify_peer_proof_gate_ex(
    ctx: &Arc<NodeContext>,
    gate: Option<&WireProofGate>,
    domain_id: u64,
    caller: Name,
    path: &str,
    signing_bytes: &[u8],
    allow_observed: bool,
) -> MpcResult<Option<(PendingProofMark, bool)>> {
    let Some(g) = gate else {
        if !ctx.config.allow_direct_sign {
            return Err(MpcError::Observer(
                "direct signing disabled: finalized SavannaActionProof required".into(),
            ));
        }
        return Ok(None);
    };
    let obs_guard = lock_observer(ctx);
    let obs = obs_guard
        .as_ref()
        .ok_or_else(|| MpcError::Observer("peer has no SavannaMpcObserver attached".into()))?;
    let (verified, already_observed) = if allow_observed {
        obs.verify_sign_request_allow_observed(&g.envelope)?
    } else {
        (obs.verify_sign_request(&g.envelope)?, false)
    };
    if verified.payload.domain_id != domain_id
        || verified.payload.caller != caller
        || verified.payload.path != path
    {
        return Err(MpcError::Observer(
            "coordinator sign parameters mismatch verified SavannaActionProof payload".into(),
        ));
    }
    match domain_id {
        DOMAIN_ECDSA_SECP256K1 => {
            if signing_bytes != verified.payload.payload_hash.as_bytes() {
                return Err(MpcError::Observer(
                    "ECDSA msg_hash does not match finalized payload_hash".into(),
                ));
            }
        }
        DOMAIN_FROST_ED25519 => {
            if let Some(raw_hex) = &g.ed25519_message_hex {
                let raw = hex::decode(raw_hex)
                    .map_err(|e| MpcError::Encoding(format!("ed25519_message_hex: {e}")))?;
                let digest: [u8; 32] = Sha256::digest(&raw).into();
                if &digest != verified.payload.payload_hash.as_bytes() || signing_bytes != raw {
                    return Err(MpcError::Observer(
                        "SHA-256(ed25519_message) != finalized payload_hash".into(),
                    ));
                }
            } else if signing_bytes != verified.payload.payload_hash.as_bytes() {
                return Err(MpcError::Observer(
                    "Ed25519 message does not match finalized payload_hash".into(),
                ));
            }
        }
        DOMAIN_CKD_BLS12381 => {
            // `signing_bytes` is the binding digest of the blinding key the output is encrypted
            // to; only the requester (who authorized the on-chain `sign`) chose it.
            if signing_bytes != verified.payload.payload_hash.as_bytes() {
                return Err(MpcError::Observer(
                    "CKD blinding key is not bound to the finalized request: payload_hash must equal CkdPublicBlindingKey::request_payload_hash() of the supplied key"
                        .into(),
                ));
            }
        }
        DOMAIN_TAPROOT_BIP340 => {
            if signing_bytes != verified.payload.payload_hash.as_bytes() {
                return Err(MpcError::Observer(
                    "Taproot BIP-340 message does not match finalized payload_hash".into(),
                ));
            }
        }
        _ => return Err(MpcError::InvalidParameters("unsupported domain_id".into())),
    }
    Ok(Some((
        PendingProofMark {
            block_num: verified.block_num,
            global_sequence: verified.global_sequence,
        },
        already_observed,
    )))
}

/// Admits one EOSIO-canonical retry of an already-observed request (see
/// [`CanonicalRetryRecord`]). Fails closed unless `evidence` is the valid, non-canonical
/// signature of this peer's latest completed attempt and the attempt budget is not exhausted.
fn admit_canonical_retry(
    st: &mut NodeState,
    key: (u32, u64),
    evidence: &EcdsaSignature,
    derived_pk: &[u8; 33],
    msg_hash: &[u8; 32],
) -> MpcResult<()> {
    let record = st.canonical_retries.get_mut(&key).ok_or_else(|| {
        MpcError::Observer(format!(
            "duplicate sign request already observed at block #{} global_seq {} (no \
             EOSIO-canonical retry recorded)",
            key.0, key.1
        ))
    })?;
    if record.attempts >= MAX_EOSIO_CANONICAL_ATTEMPTS {
        return Err(MpcError::Observer(
            "EOSIO-canonical retry budget exhausted for this request".into(),
        ));
    }
    if record.last_r != Some(evidence.r) {
        return Err(MpcError::Observer(
            "EOSIO-canonical retry evidence does not match this peer's latest attempt".into(),
        ));
    }
    if is_eosio_canonical(evidence) {
        return Err(MpcError::Observer(
            "EOSIO-canonical retry refused: previous signature was already canonical".into(),
        ));
    }
    evidence.verify_against(derived_pk, msg_hash)?;
    record.attempts += 1;
    record.last_r = None;
    Ok(())
}

/// Records a completed round 3 of an EOSIO-canonical proof-gated session.
fn record_canonical_attempt(st: &mut NodeState, key: (u32, u64), retry: bool, r: [u8; 32]) {
    if retry {
        if let Some(record) = st.canonical_retries.get_mut(&key) {
            record.last_r = Some(r);
        }
        return;
    }
    if st.canonical_retries.contains_key(&key) {
        return;
    }
    if st.canonical_retry_order.len() >= MAX_CANONICAL_RETRY_RECORDS
        && let Some(evicted) = st.canonical_retry_order.pop_front()
    {
        st.canonical_retries.remove(&evicted);
    }
    st.canonical_retry_order.push_back(key);
    st.canonical_retries.insert(
        key,
        CanonicalRetryRecord {
            attempts: 1,
            last_r: Some(r),
        },
    );
}

// ===============================================================================================
// Coordinator orchestration across networked peers
// ===============================================================================================

fn random_session_id(prefix: &str) -> MpcResult<String> {
    let mut rnd = [0u8; 16];
    getrandom::fill(&mut rnd).map_err(|e| MpcError::Rng(e.to_string()))?;
    Ok(format!("{prefix}-{}", hex::encode(rnd)))
}

/// One reachable committee member as reported by `Ping`.
struct LivePeer {
    id: u16,
    has_keys: bool,
    key_fingerprint_hex: Option<String>,
    triple_ids: Vec<[u8; 32]>,
}

fn discover_live_peers(ctx: &Arc<NodeContext>) -> Vec<LivePeer> {
    let participants = committee_snapshot(ctx).participants;
    let results = call_peers_parallel(ctx, &participants, PEER_PROBE_CONNECT_TIMEOUT, |_| {
        PeerRequest::Ping
    });
    let mut live = Vec::new();
    for (_id, reply) in results {
        if let Ok(PeerResponse::Pong {
            participant_id,
            has_keys,
            triple_ids_hex,
            key_fingerprint_hex,
            ..
        }) = reply
        {
            let triple_ids: Vec<[u8; 32]> = triple_ids_hex
                .iter()
                .filter_map(|h| decode_hex_32(h).ok())
                .collect();
            live.push(LivePeer {
                id: participant_id,
                has_keys,
                key_fingerprint_hex,
                triple_ids,
            });
        }
    }
    live
}

/// Serializes the key ceremonies this node coordinates (peers additionally admit only one
/// ceremony at a time, whoever coordinates it).
fn begin_coordinated_ceremony(ctx: &NodeContext) -> MpcResult<MutexGuard<'_, ()>> {
    match ctx.ceremony_lock.try_lock() {
        Ok(g) => Ok(g),
        Err(TryLockError::Poisoned(p)) => {
            ctx.ceremony_lock.clear_poison();
            Ok(p.into_inner())
        }
        Err(TryLockError::WouldBlock) => Err(MpcError::Protocol(
            "another key ceremony (DKG / re-key / refresh / reshare) is already being coordinated \
             by this node; retry after it finishes"
                .into(),
        )),
    }
}

/// Relays one round to every participant in `targets` and collects each participant's signed echo.
fn collect_echoes(
    ctx: &Arc<NodeContext>,
    targets: &[u16],
    make_req: impl Fn() -> PeerRequest,
) -> MpcResult<Vec<WireEcho>> {
    let mut echoes = Vec::with_capacity(targets.len());
    for &id in targets {
        match call_peer(ctx, id, make_req())? {
            PeerResponse::Echo(e) if e.sender == id => echoes.push(e),
            _ => return Err(MpcError::Protocol(format!("unexpected echo from {id}"))),
        }
    }
    Ok(echoes)
}

/// The epoch every participant staged, with the commit certificate (all `n` prepare acks).
struct PreparedEpoch {
    epoch: u64,
    fingerprint_hex: String,
    ecdsa_pk_hex: String,
    ed25519_pk_hex: String,
    bls_pk_hex: String,
    acks: Vec<WirePrepareAck>,
}

/// Phase 1 across `targets`: every participant must stage the identical epoch.
fn prepare_all(
    ctx: &Arc<NodeContext>,
    targets: &[u16],
    make_req: impl Fn() -> PeerRequest,
) -> MpcResult<PreparedEpoch> {
    let mut agreed: Option<PreparedEpoch> = None;
    for &id in targets {
        let PeerResponse::Prepared(p) = call_peer(ctx, id, make_req())? else {
            return Err(MpcError::Protocol(format!(
                "unexpected prepare response from {id}"
            )));
        };
        if p.ack.sender != id {
            return Err(MpcError::Protocol(format!(
                "prepare acknowledgement from {id} names {}",
                p.ack.sender
            )));
        }
        match &mut agreed {
            None => {
                agreed = Some(PreparedEpoch {
                    epoch: p.epoch,
                    fingerprint_hex: p.ack.fingerprint_hex.clone(),
                    ecdsa_pk_hex: p.ecdsa_pk_hex,
                    ed25519_pk_hex: p.ed25519_pk_hex,
                    bls_pk_hex: p.bls_pk_hex,
                    acks: vec![p.ack],
                });
            }
            Some(a) => {
                if a.epoch != p.epoch
                    || a.fingerprint_hex != p.ack.fingerprint_hex
                    || a.ecdsa_pk_hex != p.ecdsa_pk_hex
                    || a.ed25519_pk_hex != p.ed25519_pk_hex
                    || a.bls_pk_hex != p.bls_pk_hex
                {
                    return Err(MpcError::Verification(
                        "participants staged divergent key epochs; aborting".into(),
                    ));
                }
                a.acks.push(p.ack);
            }
        }
    }
    agreed.ok_or_else(|| MpcError::Protocol("empty committee".into()))
}

/// Phase 2 across `targets`. Returns participants that did not confirm the commit (they hold the
/// staged epoch and finish it themselves once reachable).
fn commit_all(
    ctx: &Arc<NodeContext>,
    targets: &[u16],
    session_id: &str,
    prepared: &PreparedEpoch,
) -> Vec<u16> {
    call_peers_parallel(ctx, targets, PEER_CONNECT_TIMEOUT, |_| {
        PeerRequest::CeremonyCommit {
            session_id: session_id.to_owned(),
            fingerprint_hex: prepared.fingerprint_hex.clone(),
            acks: prepared.acks.clone(),
        }
    })
    .into_iter()
    .filter(|(_, r)| !matches!(r, Ok(PeerResponse::Committed { .. })))
    .map(|(id, _)| id)
    .collect()
}

/// Best-effort abort: unprepared participants drop the session; prepared ones resolve the
/// outcome with the committee.
fn abort_ceremony(ctx: &Arc<NodeContext>, targets: &[u16], session_id: &str) {
    let _ = call_peers_parallel(ctx, targets, PEER_PROBE_CONNECT_TIMEOUT, |_| {
        PeerRequest::CeremonyAbort {
            session_id: session_id.to_owned(),
        }
    });
}

/// Coordinates a committee-wide DKG. A plain DKG only runs on a committee where no node holds
/// keys; `rekey = true` runs a deliberate re-key at `current epoch + 1`, which every node only
/// accepts after its own operator armed it (`POST /v1/mpc/rekey/arm`).
fn orchestrate_dkg(ctx: &Arc<NodeContext>, rekey: bool) -> MpcResult<serde_json::Value> {
    let _ceremony = begin_coordinated_ceremony(ctx)?;
    let (committee, local_epoch) = {
        let st = lock_state(ctx);
        if let Some(p) = &st.pending {
            return Err(staged_refusal(p));
        }
        if !rekey {
            ensure_no_existing_keys(ctx, &st)?;
        }
        (st.committee.clone(), st.keys.as_ref().map(|k| k.epoch))
    };
    let epoch = match (rekey, local_epoch) {
        (false, _) => 0,
        (true, Some(e)) => e
            .checked_add(1)
            .ok_or_else(|| MpcError::Protocol("key epoch overflow".into()))?,
        (true, None) => {
            return Err(MpcError::InvalidParameters(
                "rekey requested but this node holds no keys; run a plain DKG instead".into(),
            ));
        }
    };
    // Fail fast (before any peer generates polynomials) if a plain DKG would hit keyed peers.
    if !rekey {
        let keyed: Vec<u16> = discover_live_peers(ctx)
            .into_iter()
            .filter(|p| p.has_keys)
            .map(|p| p.id)
            .collect();
        if !keyed.is_empty() {
            return Err(MpcError::Protocol(format!(
                "DKG refused: participants {keyed:?} already hold key shares; use the re-key \
                 ceremony (POST /v1/mpc/rekey/arm on every node, then POST /v1/mpc/dkg \
                 {{\"rekey\": true}})"
            )));
        }
    }
    let session_id = random_session_id("dkg")?;
    let prepared = match run_dkg_rounds(ctx, &committee.participants, &session_id, epoch) {
        Ok(p) => p,
        Err(e) => {
            abort_ceremony(ctx, &committee.participants, &session_id);
            return Err(e);
        }
    };
    let commit_pending_on = commit_all(ctx, &committee.participants, &session_id, &prepared);
    Ok(serde_json::json!({
        "dkg": true,
        "epoch": prepared.epoch,
        "threshold": committee.threshold,
        "participants": committee.participants,
        "key_fingerprint": prepared.fingerprint_hex,
        "commit_pending_on": commit_pending_on,
        "domains": {
            "0_secp256k1": prepared.ecdsa_pk_hex,
            "1_ed25519": prepared.ed25519_pk_hex,
            "2_bls12381_g2": prepared.bls_pk_hex,
        }
    }))
}

/// DKG rounds up to (and including) phase 1: signed round 1, echo broadcast, share delivery,
/// and staging on every participant.
fn run_dkg_rounds(
    ctx: &Arc<NodeContext>,
    participants: &[u16],
    session_id: &str,
    epoch: u64,
) -> MpcResult<PreparedEpoch> {
    let mut r1_all = Vec::with_capacity(participants.len());
    for &id in participants {
        match call_peer(
            ctx,
            id,
            PeerRequest::DkgStart {
                session_id: session_id.to_owned(),
                epoch,
            },
        )? {
            PeerResponse::DkgR1(m) if m.body.sender == id => r1_all.push(m),
            _ => return Err(MpcError::Protocol("unexpected DkgStart response".into())),
        }
    }
    let echoes = collect_echoes(ctx, participants, || PeerRequest::DkgDistribute {
        session_id: session_id.to_owned(),
        r1_all: r1_all.clone(),
    })?;
    for &id in participants {
        call_peer(
            ctx,
            id,
            PeerRequest::DkgEchoConfirm {
                session_id: session_id.to_owned(),
                echoes: echoes.clone(),
            },
        )?;
    }
    prepare_all(ctx, participants, || PeerRequest::DkgFinalize {
        session_id: session_id.to_owned(),
    })
}

fn orchestrate_refresh(ctx: &Arc<NodeContext>, new_threshold: u16) -> MpcResult<serde_json::Value> {
    let _ceremony = begin_coordinated_ceremony(ctx)?;
    let (committee, base_fingerprint_hex) = {
        let st = lock_state(ctx);
        if new_threshold != st.committee.threshold {
            return Err(MpcError::ThresholdChangeRejected {
                old: st.committee.threshold,
                new: new_threshold,
            });
        }
        if let Some(p) = &st.pending {
            return Err(staged_refusal(p));
        }
        let keys = st
            .keys
            .as_ref()
            .ok_or_else(|| MpcError::Protocol("node has no keys to refresh".into()))?;
        (st.committee.clone(), hex::encode(key_fingerprint(keys)))
    };
    let session_id = random_session_id("refresh")?;
    let prepared = match run_refresh_rounds(
        ctx,
        &committee.participants,
        &session_id,
        new_threshold,
        &base_fingerprint_hex,
    ) {
        Ok(p) => p,
        Err(e) => {
            abort_ceremony(ctx, &committee.participants, &session_id);
            return Err(e);
        }
    };
    let commit_pending_on = commit_all(ctx, &committee.participants, &session_id, &prepared);
    Ok(serde_json::json!({
        "refreshed": true,
        "epoch": prepared.epoch,
        "key_fingerprint": prepared.fingerprint_hex,
        "commit_pending_on": commit_pending_on,
        "domains": {
            "0_secp256k1": prepared.ecdsa_pk_hex,
            "1_ed25519": prepared.ed25519_pk_hex,
            "2_bls12381_g2": prepared.bls_pk_hex,
        }
    }))
}

/// Refresh rounds up to (and including) phase 1, all from the same committed base epoch.
fn run_refresh_rounds(
    ctx: &Arc<NodeContext>,
    participants: &[u16],
    session_id: &str,
    new_threshold: u16,
    base_fingerprint_hex: &str,
) -> MpcResult<PreparedEpoch> {
    let mut r1_all = Vec::with_capacity(participants.len());
    for &id in participants {
        match call_peer(
            ctx,
            id,
            PeerRequest::RefreshStart {
                session_id: session_id.to_owned(),
                new_threshold,
                base_fingerprint_hex: base_fingerprint_hex.to_owned(),
            },
        )? {
            PeerResponse::RefreshR1(m) if m.body.sender == id => r1_all.push(m),
            _ => {
                return Err(MpcError::Protocol(
                    "unexpected RefreshStart response".into(),
                ));
            }
        }
    }
    let echoes = collect_echoes(ctx, participants, || PeerRequest::RefreshDistribute {
        session_id: session_id.to_owned(),
        r1_all: r1_all.clone(),
    })?;
    for &id in participants {
        call_peer(
            ctx,
            id,
            PeerRequest::RefreshEchoConfirm {
                session_id: session_id.to_owned(),
                echoes: echoes.clone(),
            },
        )?;
    }
    prepare_all(ctx, participants, || PeerRequest::RefreshFinalize {
        session_id: session_id.to_owned(),
    })
}

/// Merges peer endpoints across the current committee, `old_peers`, and `new_peers`, ensuring
/// pinned dealer public keys are never silently substituted and every member of `required_ids`
/// resolves to a valid `(addr, MeshIdentityPublic)`.
fn build_reshare_peer_dir(
    current: &CommitteeView,
    old_peers: &[PeerEntry],
    new_peers: &[PeerEntry],
    dealers: &[u16],
    required_ids: &[u16],
) -> MpcResult<(BTreeMap<u16, String>, BTreeMap<u16, MeshIdentityPublic>)> {
    let mut addrs = current.peer_addrs.clone();
    let mut pubkeys = current.peer_pubkeys.clone();
    for entry in old_peers.iter().chain(new_peers.iter()) {
        let pk = MeshIdentityPublic::from_str_hex(&entry.public_key).map_err(|e| {
            MpcError::InvalidParameters(format!(
                "invalid reshare peer {} public_key: {e}",
                entry.participant_id
            ))
        })?;
        if dealers.contains(&entry.participant_id)
            && let Some(pinned) = current.peer_pubkeys.get(&entry.participant_id)
            && pinned != &pk
        {
            return Err(MpcError::Verification(format!(
                "reshare plan mismatches pinned identity public key for dealer {}",
                entry.participant_id
            )));
        }
        if let Some(existing) = pubkeys.get(&entry.participant_id)
            && existing != &pk
        {
            return Err(MpcError::InvalidParameters(format!(
                "conflicting identity public key for participant {} in reshare plan",
                entry.participant_id
            )));
        }
        addrs.insert(entry.participant_id, entry.addr.clone());
        pubkeys.insert(entry.participant_id, pk);
    }
    for &id in required_ids {
        if !addrs.contains_key(&id) || !pubkeys.contains_key(&id) {
            return Err(MpcError::InvalidParameters(format!(
                "reshare plan missing peer endpoint/public_key for participant {id}"
            )));
        }
    }
    Ok((addrs, pubkeys))
}

/// Coordinates a live dynamic committee reshare `(t_old, old_committee) -> (t_new, new_committee)`
/// preserving all 3 group root public keys bit-for-bit across membership and threshold changes.
///
/// Requires `plan.confirm == true`, `plan.target_epoch == current_epoch + 1`, and every
/// participating peer in `dealers ∪ new_participants` to have been locally armed via
/// `POST /v1/mpc/reshare/arm`.
fn orchestrate_reshare(ctx: &Arc<NodeContext>, plan: &ResharePlan) -> MpcResult<serde_json::Value> {
    if !plan.confirm {
        return Err(MpcError::InvalidParameters(
            "reshare requires explicit confirmation (\"confirm\": true)".into(),
        ));
    }
    let _ceremony = begin_coordinated_ceremony(ctx)?;
    let new_committee = CommitteeView::from_peers(plan.new_threshold, plan.new_peers.clone())?;

    let (
        old_committee,
        old_threshold,
        old_participants,
        old_ecdsa_commits,
        old_ed_commits,
        old_bls_commits,
        orig_k1_hex,
        orig_ed_hex,
        orig_bls_hex,
    ) = {
        let st = lock_state(ctx);
        if let Some(p) = &st.pending {
            return Err(staged_refusal(p));
        }
        let keys = st.keys.as_ref().ok_or_else(|| {
            MpcError::Protocol("coordinator node holds no keys to reshare".into())
        })?;
        if keys.epoch.checked_add(1) != Some(plan.target_epoch) {
            return Err(MpcError::InvalidParameters(format!(
                "reshare epoch guard failed: target_epoch {} != current epoch + 1 ({})",
                plan.target_epoch,
                keys.epoch.saturating_add(1)
            )));
        }
        if let Some(ot) = plan.old_threshold
            && ot != keys.threshold
        {
            return Err(MpcError::InvalidParameters(format!(
                "reshare old_threshold {ot} != committed threshold {}",
                keys.threshold
            )));
        }
        crate::curve::validate_signer_set(&plan.dealers, keys.threshold, &keys.participants)?;
        let orig_k1_hex = Secp256k1::point_to_hex(&keys.ecdsa.group_public_key);
        let orig_ed_hex = Ed25519::point_to_hex(&keys.ed25519.group_public_key);
        let orig_bls_hex = Bls12381G2::point_to_hex(&keys.bls.group_public_key);
        if let Some(rk) = &plan.expected_root_keys
            && (rk.ecdsa_hex != orig_k1_hex
                || rk.ed25519_hex != orig_ed_hex
                || rk.bls_hex != orig_bls_hex)
        {
            return Err(MpcError::Verification(
                "reshare expected_root_keys do not match committed group root public keys".into(),
            ));
        }
        (
            st.committee.clone(),
            keys.threshold,
            keys.participants.clone(),
            keys.ecdsa
                .feldman_commitments
                .iter()
                .map(Secp256k1::point_to_hex)
                .collect::<Vec<_>>(),
            keys.ed25519
                .feldman_commitments
                .iter()
                .map(Ed25519::point_to_hex)
                .collect::<Vec<_>>(),
            keys.bls
                .feldman_commitments
                .iter()
                .map(Bls12381G2::point_to_hex)
                .collect::<Vec<_>>(),
            orig_k1_hex,
            orig_ed_hex,
            orig_bls_hex,
        )
    };

    let all_participants = union_sorted(&plan.dealers, &new_committee.participants);
    let (all_addrs, all_pubkeys) = build_reshare_peer_dir(
        &old_committee,
        &plan.old_peers,
        &plan.new_peers,
        &plan.dealers,
        &all_participants,
    )?;

    let session_id = random_session_id("reshare")?;
    let prepared = match run_reshare_rounds(
        ctx,
        &session_id,
        plan,
        old_threshold,
        &old_participants,
        &new_committee.participants,
        &all_participants,
        &all_addrs,
        &all_pubkeys,
        &old_ecdsa_commits,
        &old_ed_commits,
        &old_bls_commits,
    ) {
        Ok(p) => {
            if p.ecdsa_pk_hex != orig_k1_hex
                || p.ed25519_pk_hex != orig_ed_hex
                || p.bls_pk_hex != orig_bls_hex
            {
                let _ = call_peers_parallel_with_dir(
                    ctx,
                    &all_participants,
                    &all_addrs,
                    &all_pubkeys,
                    PEER_PROBE_CONNECT_TIMEOUT,
                    |_| PeerRequest::CeremonyAbort {
                        session_id: session_id.clone(),
                    },
                );
                return Err(MpcError::Verification(
                    "reshare staged divergent group root public keys; aborted".into(),
                ));
            }
            p
        }
        Err(e) => {
            let _ = call_peers_parallel_with_dir(
                ctx,
                &all_participants,
                &all_addrs,
                &all_pubkeys,
                PEER_PROBE_CONNECT_TIMEOUT,
                |_| PeerRequest::CeremonyAbort {
                    session_id: session_id.clone(),
                },
            );
            return Err(e);
        }
    };

    let commit_pending_on: Vec<u16> = call_peers_parallel_with_dir(
        ctx,
        &all_participants,
        &all_addrs,
        &all_pubkeys,
        PEER_CONNECT_TIMEOUT,
        |_| PeerRequest::CeremonyCommit {
            session_id: session_id.clone(),
            fingerprint_hex: prepared.fingerprint_hex.clone(),
            acks: prepared.acks.clone(),
        },
    )
    .into_iter()
    .filter(|(_, r)| !matches!(r, Ok(PeerResponse::Committed { .. })))
    .map(|(id, _)| id)
    .collect();

    Ok(serde_json::json!({
        "reshared": true,
        "epoch": prepared.epoch,
        "old_threshold": old_threshold,
        "new_threshold": plan.new_threshold,
        "dealers": plan.dealers,
        "participants": new_committee.participants,
        "key_fingerprint": prepared.fingerprint_hex,
        "commit_pending_on": commit_pending_on,
        "domains": {
            "0_secp256k1": prepared.ecdsa_pk_hex,
            "1_ed25519": prepared.ed25519_pk_hex,
            "2_bls12381_g2": prepared.bls_pk_hex,
        }
    }))
}

#[allow(clippy::too_many_arguments)]
fn run_reshare_rounds(
    ctx: &Arc<NodeContext>,
    session_id: &str,
    plan: &ResharePlan,
    old_threshold: u16,
    old_participants: &[u16],
    new_participants: &[u16],
    all_participants: &[u16],
    all_addrs: &BTreeMap<u16, String>,
    all_pubkeys: &BTreeMap<u16, MeshIdentityPublic>,
    old_ecdsa_commits: &[String],
    old_ed_commits: &[String],
    old_bls_commits: &[String],
) -> MpcResult<PreparedEpoch> {
    let call_one = |id: u16, req: PeerRequest| -> MpcResult<PeerResponse> {
        if id == ctx.config.participant_id {
            handle_peer_rpc(ctx, id, req)
        } else {
            let addr = all_addrs
                .get(&id)
                .ok_or_else(|| MpcError::Protocol(format!("missing addr for peer {id}")))?;
            let pk = all_pubkeys
                .get(&id)
                .ok_or_else(|| MpcError::Protocol(format!("missing pubkey for peer {id}")))?;
            call_peer_at(ctx, id, addr, pk, req, PEER_CONNECT_TIMEOUT)
        }
    };

    // Round 1: start reshare on all participants in dealers ∪ new_participants; collect signed
    // dealer commitments from every dealer.
    let mut r1_all = Vec::with_capacity(plan.dealers.len());
    for &id in all_participants {
        let resp = call_one(
            id,
            PeerRequest::ReshareStart {
                session_id: session_id.to_owned(),
                target_epoch: plan.target_epoch,
                old_threshold,
                old_participants: old_participants.to_vec(),
                dealers: plan.dealers.clone(),
                new_threshold: plan.new_threshold,
                new_peers: plan.new_peers.clone(),
                old_ecdsa_commitments_hex: old_ecdsa_commits.to_vec(),
                old_ed25519_commitments_hex: old_ed_commits.to_vec(),
                old_bls_commitments_hex: old_bls_commits.to_vec(),
            },
        )?;
        match (plan.dealers.contains(&id), resp) {
            (true, PeerResponse::ReshareR1(Some(m))) if m.body.sender == id => r1_all.push(m),
            (false, PeerResponse::ReshareR1(None)) => {}
            _ => {
                return Err(MpcError::Protocol(format!(
                    "unexpected ReshareStart response from participant {id}"
                )));
            }
        }
    }

    // Echo broadcast of Round 1 commitments across dealers ∪ new_participants.
    let mut echoes = Vec::with_capacity(all_participants.len());
    for &id in all_participants {
        match call_one(
            id,
            PeerRequest::ReshareDistribute {
                session_id: session_id.to_owned(),
                r1_all: r1_all.clone(),
            },
        )? {
            PeerResponse::Echo(e) if e.sender == id => echoes.push(e),
            _ => {
                return Err(MpcError::Protocol(format!(
                    "unexpected reshare echo from {id}"
                )));
            }
        }
    }

    // Confirm echoes on all participants; dealers deliver private sub-shares directly P2P to
    // every member of new_participants.
    for &id in all_participants {
        call_one(
            id,
            PeerRequest::ReshareEchoConfirm {
                session_id: session_id.to_owned(),
                echoes: echoes.clone(),
            },
        )?;
    }

    // Phase 1 Prepare: every new committee member Feldman-verifies all dealer sub-shares, stages
    // the new encrypted vault, and returns its signed prepare ack.
    let mut agreed: Option<PreparedEpoch> = None;
    for &id in new_participants {
        let PeerResponse::Prepared(p) = call_one(
            id,
            PeerRequest::ReshareFinalize {
                session_id: session_id.to_owned(),
            },
        )?
        else {
            return Err(MpcError::Protocol(format!(
                "unexpected reshare prepare response from {id}"
            )));
        };
        if p.ack.sender != id {
            return Err(MpcError::Protocol(format!(
                "reshare prepare ack from {id} names {}",
                p.ack.sender
            )));
        }
        match &mut agreed {
            None => {
                agreed = Some(PreparedEpoch {
                    epoch: p.epoch,
                    fingerprint_hex: p.ack.fingerprint_hex.clone(),
                    ecdsa_pk_hex: p.ecdsa_pk_hex,
                    ed25519_pk_hex: p.ed25519_pk_hex,
                    bls_pk_hex: p.bls_pk_hex,
                    acks: vec![p.ack],
                });
            }
            Some(a) => {
                if a.epoch != p.epoch
                    || a.fingerprint_hex != p.ack.fingerprint_hex
                    || a.ecdsa_pk_hex != p.ecdsa_pk_hex
                    || a.ed25519_pk_hex != p.ed25519_pk_hex
                    || a.bls_pk_hex != p.bls_pk_hex
                {
                    return Err(MpcError::Verification(
                        "new committee participants staged divergent reshared key epochs; aborting"
                            .into(),
                    ));
                }
                a.acks.push(p.ack);
            }
        }
    }
    agreed.ok_or_else(|| MpcError::Protocol("empty new committee".into()))
}

fn orchestrate_one_triple(ctx: &Arc<NodeContext>) -> MpcResult<[u8; 32]> {
    let participants = committee_snapshot(ctx).participants;
    let session_id = random_session_id("triple")?;
    for &id in &participants {
        call_peer(
            ctx,
            id,
            PeerRequest::TripleInit {
                session_id: session_id.clone(),
            },
        )?;
    }
    for &id in &participants {
        call_peer(
            ctx,
            id,
            PeerRequest::TripleRunOt {
                session_id: session_id.clone(),
            },
        )?;
    }
    let mut all_commits = Vec::with_capacity(participants.len());
    for &id in &participants {
        match call_peer(
            ctx,
            id,
            PeerRequest::TripleShareDistribute {
                session_id: session_id.clone(),
            },
        )? {
            PeerResponse::TripleCommits(wc) if wc.body.sender == id => all_commits.push(wc),
            _ => {
                return Err(MpcError::Protocol(
                    "unexpected TripleShareDistribute reply".into(),
                ));
            }
        }
    }
    let mut rho_shares = Vec::with_capacity(participants.len());
    let mut echoes = Vec::with_capacity(participants.len());
    for &id in &participants {
        match call_peer(
            ctx,
            id,
            PeerRequest::TripleSacrificeOpen {
                session_id: session_id.clone(),
                all_commits: all_commits.clone(),
            },
        )? {
            PeerResponse::TripleRho { rho, echo } if rho.body.sender == id && echo.sender == id => {
                rho_shares.push(rho);
                echoes.push(echo);
            }
            _ => {
                return Err(MpcError::Protocol(
                    "unexpected TripleSacrificeOpen reply".into(),
                ));
            }
        }
    }
    let mut committed_id: Option<[u8; 32]> = None;
    for &id in &participants {
        match call_peer(
            ctx,
            id,
            PeerRequest::TripleCommit {
                session_id: session_id.clone(),
                rho_shares: rho_shares.clone(),
                echoes: echoes.clone(),
            },
        )? {
            PeerResponse::TripleCommitted { triple_id_hex } => {
                let tid = decode_hex_32(&triple_id_hex)?;
                if let Some(prev) = committed_id {
                    if prev != tid {
                        return Err(MpcError::Verification(
                            "peers committed divergent Beaver triple IDs".into(),
                        ));
                    }
                } else {
                    committed_id = Some(tid);
                }
            }
            _ => return Err(MpcError::Protocol("unexpected TripleCommit reply".into())),
        }
    }
    committed_id.ok_or_else(|| MpcError::Protocol("no triple committed".into()))
}

/// Inputs of one networked Domain 0 signing attempt.
struct EcdsaAttempt<'a> {
    signers: &'a [u16],
    fingerprint_hex: &'a str,
    triple_ids: ([u8; 32], [u8; 32]),
    caller: Name,
    path: &'a str,
    msg_hash: &'a [u8; 32],
    proof_gate: Option<&'a WireProofGate>,
    eosio_canonical: bool,
    noncanonical_evidence: Option<EcdsaSignature>,
    root_pk: &'a K1Point,
    tweak: &'a [u8; 32],
}

/// Runs one complete 3-round ECDSA session (fresh session ID, the given never-used triple pair,
/// fresh nonce shares on every peer) and returns the combined, verified low-S signature.
fn run_ecdsa_attempt(ctx: &Arc<NodeContext>, a: &EcdsaAttempt<'_>) -> MpcResult<EcdsaSignature> {
    let session_id = random_session_id("ecdsa")?;
    let signers = a.signers.to_vec();
    let mut r1_msgs = Vec::with_capacity(signers.len());
    let r1_replies = call_peers_parallel(ctx, &signers, PEER_CONNECT_TIMEOUT, |_| {
        PeerRequest::EcdsaR1 {
            session_id: session_id.clone(),
            key_fingerprint_hex: a.fingerprint_hex.to_owned(),
            signers: signers.clone(),
            triple1_id_hex: hex::encode(a.triple_ids.0),
            triple2_id_hex: hex::encode(a.triple_ids.1),
            caller: a.caller.to_string(),
            path: a.path.to_owned(),
            msg_hash_hex: hex::encode(a.msg_hash),
            proof_gate: a.proof_gate.cloned(),
            eosio_canonical: a.eosio_canonical,
            noncanonical_evidence: a.noncanonical_evidence.clone(),
        }
    });
    for (_, reply) in r1_replies {
        match reply? {
            PeerResponse::EcdsaR1Reply(m) => r1_msgs.push(m),
            _ => return Err(MpcError::Protocol("unexpected EcdsaR1 reply".into())),
        }
    }
    let mut r2_msgs = Vec::with_capacity(signers.len());
    let r2_replies = call_peers_parallel(ctx, &signers, PEER_CONNECT_TIMEOUT, |_| {
        PeerRequest::EcdsaR2 {
            session_id: session_id.clone(),
            r1_msgs: r1_msgs.clone(),
        }
    });
    for (_, reply) in r2_replies {
        match reply? {
            PeerResponse::EcdsaR2Reply(m) => r2_msgs.push(m),
            _ => return Err(MpcError::Protocol("unexpected EcdsaR2 reply".into())),
        }
    }
    let mut r3_outs = Vec::with_capacity(signers.len());
    let r3_replies = call_peers_remote_first(ctx, &signers, PEER_CONNECT_TIMEOUT, |_| {
        PeerRequest::EcdsaR3 {
            session_id: session_id.clone(),
            r2_msgs: r2_msgs.clone(),
        }
    })?;
    for (_, reply) in r3_replies {
        match reply {
            PeerResponse::EcdsaR3Reply(o) => r3_outs.push(o.to_out()?),
            _ => return Err(MpcError::Protocol("unexpected EcdsaR3 reply".into())),
        }
    }
    ecdsa_combine_and_verify(a.root_pk, a.tweak, a.msg_hash, &signers, &r3_outs)
}

/// Extracts the remote peer ID from a `"peer <id>: duplicate sign request already observed..."`
/// error so a coordinator with spare live peers (`ready.len() > t`) can fall back to a clean
/// `t`-subset if a prior aborted partial round left a single remote peer marked.
fn extract_duplicate_peer_id(err: &MpcError) -> Option<u16> {
    let msg = err.to_string();
    if !msg.contains("duplicate sign request already observed") {
        return None;
    }
    let rest = msg.strip_prefix("peer ")?;
    let (id_str, _) = rest.split_once(':')?;
    id_str.trim().parse::<u16>().ok()
}

#[allow(clippy::too_many_arguments)]
fn orchestrate_sign(
    ctx: &Arc<NodeContext>,
    domain_id: u64,
    caller: Name,
    path: &str,
    payload_bytes: &[u8],
    ckd_key_hex: Option<(String, String)>,
    proof_gate: Option<WireProofGate>,
    request_key: Option<String>,
    eosio_canonical: bool,
    taproot_tweak: TaprootTweakMode,
) -> MpcResult<SignedResponse> {
    let (
        committee_threshold,
        committee_participants,
        epoch,
        fingerprint_hex,
        root_k1,
        ecdsa_pks,
        root_ed,
        ed_pks,
        root_bls,
        bls_pks,
    ) = {
        let st = lock_state(ctx);
        let keys = st
            .keys
            .as_ref()
            .ok_or_else(|| MpcError::Protocol("coordinator node has no keys".into()))?;
        (
            keys.threshold,
            keys.participants.clone(),
            keys.epoch,
            hex::encode(key_fingerprint(keys)),
            keys.ecdsa.group_public_key,
            keys.ecdsa.public_key_shares.clone(),
            keys.ed25519.group_public_key,
            keys.ed25519.public_key_shares.clone(),
            keys.bls.group_public_key,
            keys.bls.public_key_shares.clone(),
        )
    };

    // Only peers on exactly this node's committed key epoch can be signers.
    let live = discover_live_peers(ctx);
    let ready: Vec<LivePeer> = live
        .into_iter()
        .filter(|p| {
            p.has_keys && p.key_fingerprint_hex.as_deref() == Some(fingerprint_hex.as_str())
        })
        .collect();
    let t = usize::from(committee_threshold);
    if ready.len() < t {
        return Err(MpcError::Protocol(format!(
            "only {} live peers hold this node's key epoch {epoch}, need threshold {t}",
            ready.len()
        )));
    }

    let req_key = {
        let mut st = lock_state(ctx);
        match request_key {
            Some(k) => k,
            None => {
                st.direct_counter += 1;
                format!("direct:{}", st.direct_counter)
            }
        }
    };

    // Track proof dedup key so we NEVER burn local `seen_requests` on signing failure and always
    // commit `seen_requests` + `cached_responses` only after threshold signing succeeds.
    let proof_dedup_key: Option<(u32, u64)> = proof_gate.as_ref().map(|g| {
        (
            g.envelope.proof.finality_leaf.block_num,
            g.envelope.receipt.global_sequence,
        )
    });
    let local_was_observed = proof_dedup_key.is_some_and(|(bn, gseq)| {
        lock_observer(ctx)
            .as_ref()
            .is_some_and(|obs| obs.is_request_observed(bn, gseq))
    });

    let mut excluded_peers: BTreeSet<u16> = BTreeSet::new();
    let resp = loop {
        let candidates: Vec<&LivePeer> = ready
            .iter()
            .filter(|p| !excluded_peers.contains(&p.id))
            .collect();
        if candidates.len() < t {
            return Err(MpcError::Protocol(format!(
                "only {} eligible live peers remain for epoch {epoch}, need threshold {t}",
                candidates.len()
            )));
        }
        let mut signers: Vec<u16> = candidates.iter().take(t).map(|p| p.id).collect();
        signers.sort_unstable();

        let attempt_res: MpcResult<SignedResponse> = match domain_id {
            DOMAIN_ECDSA_SECP256K1 => (|| {
                let msg_hash: [u8; 32] = payload_bytes.try_into().map_err(|_| {
                    MpcError::InvalidParameters("ECDSA msg_hash must be 32 bytes".into())
                })?;
                // Verified Beaver triples held by every selected live signer (discovery snapshot).
                // Each is used at most once: popped here, and consumed by value on every peer.
                let mut common_triples: VecDeque<[u8; 32]> = VecDeque::new();
                if let Some(first) = ready.iter().find(|p| p.id == signers[0]) {
                    for &tid in &first.triple_ids {
                        let all_have = signers.iter().all(|sid| {
                            ready
                                .iter()
                                .find(|p| p.id == *sid)
                                .is_some_and(|p| p.triple_ids.contains(&tid))
                        });
                        if all_have {
                            common_triples.push_back(tid);
                        }
                    }
                }
                let tweak = derive_tweak(&ctx.chain_id, caller, path);
                let mut evidence: Option<EcdsaSignature> = None;
                // With `eosio_canonical`, a non-canonical result is discarded and the whole protocol
                // re-runs with a fresh session, fresh triple pair and fresh nonces (bounded).
                let sig = sign_until_eosio_canonical(eosio_canonical, |attempt| {
                    if attempt > 0 {
                        // Never continue across a key epoch switch.
                        ensure_key_fingerprint(&lock_state(ctx), &fingerprint_hex)?;
                    }
                    let t1_id = match common_triples.pop_front() {
                        Some(t) => t,
                        None => orchestrate_one_triple(ctx)?,
                    };
                    let t2_id = match common_triples.pop_front() {
                        Some(t) => t,
                        None => orchestrate_one_triple(ctx)?,
                    };
                    let sig = run_ecdsa_attempt(
                        ctx,
                        &EcdsaAttempt {
                            signers: &signers,
                            fingerprint_hex: &fingerprint_hex,
                            triple_ids: (t1_id, t2_id),
                            caller,
                            path,
                            msg_hash: &msg_hash,
                            proof_gate: proof_gate.as_ref(),
                            eosio_canonical,
                            noncanonical_evidence: evidence.take(),
                            root_pk: &root_k1,
                            tweak: &tweak,
                        },
                    )?;
                    evidence = Some(sig.clone());
                    Ok(sig)
                })?;
                let derived_pk = derive_secp256k1_child_pk(&root_k1, &tweak);
                Ok(SignedResponse {
                    request_key: req_key.clone(),
                    chain_id: ctx.chain_id.to_string(),
                    domain_id,
                    epoch,
                    signers: signers.clone(),
                    caller: caller.to_string(),
                    path: path.to_owned(),
                    derived_public_key_hex: Secp256k1::point_to_hex(&derived_pk),
                    derivation_digest_hex: hex::encode(tweak),
                    output: ThresholdOutput::EcdsaSecp256k1 {
                        antelope_compact_hex: hex::encode(sig.to_antelope_compact()),
                        eth_65_hex: hex::encode(sig.to_eth_65()),
                        signature: sig,
                    },
                })
            })(),
            DOMAIN_FROST_ED25519 => (|| {
                let session_id = random_session_id("frost")?;
                let mut wire_coms = Vec::with_capacity(signers.len());
                let r1_replies = call_peers_parallel(ctx, &signers, PEER_CONNECT_TIMEOUT, |_| {
                    PeerRequest::FrostR1 {
                        session_id: session_id.clone(),
                        key_fingerprint_hex: fingerprint_hex.clone(),
                    }
                });
                for (_, reply) in r1_replies {
                    match reply? {
                        PeerResponse::FrostR1Reply(c) => wire_coms.push(c),
                        _ => return Err(MpcError::Protocol("unexpected FrostR1 reply".into())),
                    }
                }
                let mut sig_shares = Vec::with_capacity(signers.len());
                let r2_replies =
                    call_peers_remote_first(ctx, &signers, PEER_CONNECT_TIMEOUT, |_| {
                        PeerRequest::FrostR2 {
                            session_id: session_id.clone(),
                            key_fingerprint_hex: fingerprint_hex.clone(),
                            commitments: wire_coms.clone(),
                            caller: caller.to_string(),
                            path: path.to_owned(),
                            message_hex: hex::encode(payload_bytes),
                            proof_gate: proof_gate.clone(),
                        }
                    })?;
                for (_, reply) in r2_replies {
                    match reply {
                        PeerResponse::FrostR2Reply {
                            participant_id,
                            z_share_hex,
                        } => sig_shares.push(FrostSignatureShare {
                            participant_id,
                            z_share: Ed25519::scalar_from_hex(&z_share_hex)?,
                        }),
                        _ => return Err(MpcError::Protocol("unexpected FrostR2 reply".into())),
                    }
                }
                let coms: Vec<FrostRound1Commitment> = wire_coms
                    .iter()
                    .map(WireFrostR1::to_com)
                    .collect::<MpcResult<Vec<_>>>()?;
                let tweak = derive_tweak(&ctx.chain_id, caller, path);
                let sig = frost_aggregate_and_verify(
                    &root_ed,
                    &ed_pks,
                    committee_threshold,
                    &committee_participants,
                    &coms,
                    &sig_shares,
                    payload_bytes,
                    &tweak,
                )?;
                let derived_pk = derive_ed25519_child_pk(&root_ed, &tweak);
                Ok(SignedResponse {
                    request_key: req_key.clone(),
                    chain_id: ctx.chain_id.to_string(),
                    domain_id,
                    epoch,
                    signers: signers.clone(),
                    caller: caller.to_string(),
                    path: path.to_owned(),
                    derived_public_key_hex: Ed25519::point_to_hex(&derived_pk),
                    derivation_digest_hex: hex::encode(tweak),
                    output: ThresholdOutput::FrostEd25519 {
                        signature_hex: hex::encode(&sig.bytes),
                        signature: sig,
                    },
                })
            })(),
            DOMAIN_CKD_BLS12381 => (|| {
                let (a_g1_hex, a_g2_hex) = ckd_key_hex.clone().ok_or_else(|| {
                    MpcError::InvalidParameters(
                        "Domain 2 CKD requires ckd_a_g1_hex and ckd_a_g2_hex".into(),
                    )
                })?;
                let caller_key = parse_ckd_blinding_key(&a_g1_hex, &a_g2_hex)?;
                let mut partials = Vec::with_capacity(signers.len());
                let ckd_replies =
                    call_peers_remote_first(ctx, &signers, PEER_CONNECT_TIMEOUT, |_| {
                        PeerRequest::CkdEval {
                            key_fingerprint_hex: fingerprint_hex.clone(),
                            signers: signers.clone(),
                            caller: caller.to_string(),
                            path: path.to_owned(),
                            a_g1_hex: a_g1_hex.clone(),
                            a_g2_hex: a_g2_hex.clone(),
                            proof_gate: proof_gate.clone(),
                        }
                    })?;
                for (_, reply) in ckd_replies {
                    match reply {
                        PeerResponse::CkdEvalReply {
                            participant_id,
                            big_y_i_hex,
                            big_c_i_hex,
                        } => {
                            partials.push(CkdPartialResponse {
                                participant_id,
                                big_y_i: parse_g1_hex(&big_y_i_hex)?,
                                big_c_i: parse_g1_hex(&big_c_i_hex)?,
                            });
                        }
                        _ => return Err(MpcError::Protocol("unexpected CkdEval reply".into())),
                    }
                }
                let app_id = derive_app_id(&ctx.chain_id, caller, path);
                let enc = ckd_combine_and_verify(
                    &root_bls,
                    &bls_pks,
                    committee_threshold,
                    &committee_participants,
                    &signers,
                    &app_id,
                    &caller_key,
                    &partials,
                )?;
                let h_app = ckd_hash_to_g1(&root_bls, &app_id);
                Ok(SignedResponse {
                    request_key: req_key.clone(),
                    chain_id: ctx.chain_id.to_string(),
                    domain_id,
                    epoch,
                    signers: signers.clone(),
                    caller: caller.to_string(),
                    path: path.to_owned(),
                    derived_public_key_hex: hex::encode(g1_to_spring_le(&h_app)),
                    derivation_digest_hex: hex::encode(app_id),
                    output: ThresholdOutput::CkdBls12381 {
                        output: enc.to_wire(),
                    },
                })
            })(),
            DOMAIN_TAPROOT_BIP340 => (|| {
                let session_id = random_session_id("taproot")?;
                let mut wire_coms = Vec::with_capacity(signers.len());
                let r1_replies = call_peers_parallel(ctx, &signers, PEER_CONNECT_TIMEOUT, |_| {
                    PeerRequest::TaprootR1 {
                        session_id: session_id.clone(),
                        key_fingerprint_hex: fingerprint_hex.clone(),
                    }
                });
                for (_, reply) in r1_replies {
                    match reply? {
                        PeerResponse::TaprootR1Reply(c) => wire_coms.push(c),
                        _ => return Err(MpcError::Protocol("unexpected TaprootR1 reply".into())),
                    }
                }
                let mut sig_shares = Vec::with_capacity(signers.len());
                let r2_replies =
                    call_peers_remote_first(ctx, &signers, PEER_CONNECT_TIMEOUT, |_| {
                        PeerRequest::TaprootR2 {
                            session_id: session_id.clone(),
                            key_fingerprint_hex: fingerprint_hex.clone(),
                            commitments: wire_coms.clone(),
                            caller: caller.to_string(),
                            path: path.to_owned(),
                            message_hex: hex::encode(payload_bytes),
                            taproot_tweak,
                            proof_gate: proof_gate.clone(),
                        }
                    })?;
                for (_, reply) in r2_replies {
                    match reply {
                        PeerResponse::TaprootR2Reply {
                            participant_id,
                            z_share_hex,
                        } => sig_shares.push(FrostSecp256k1SignatureShare {
                            participant_id,
                            z_share: Secp256k1::scalar_from_hex(&z_share_hex)?,
                        }),
                        _ => return Err(MpcError::Protocol("unexpected TaprootR2 reply".into())),
                    }
                }
                let coms: Vec<FrostSecp256k1Commitment> = wire_coms
                    .iter()
                    .map(WireTaprootR1::to_com)
                    .collect::<MpcResult<Vec<_>>>()?;
                let tweak = derive_taproot_tweak(&ctx.chain_id, caller, path);
                let (sig, derived) = frost_bip340_aggregate_and_verify(
                    &root_k1,
                    &ecdsa_pks,
                    committee_threshold,
                    &committee_participants,
                    &coms,
                    &sig_shares,
                    payload_bytes,
                    &tweak,
                    taproot_tweak,
                )?;
                let output_pk_hex = hex::encode(derived.output_xonly);
                Ok(SignedResponse {
                    request_key: req_key.clone(),
                    chain_id: ctx.chain_id.to_string(),
                    domain_id,
                    epoch,
                    signers: signers.clone(),
                    caller: caller.to_string(),
                    path: path.to_owned(),
                    derived_public_key_hex: output_pk_hex.clone(),
                    derivation_digest_hex: hex::encode(tweak),
                    output: ThresholdOutput::TaprootBip340 {
                        signature_hex: hex::encode(&sig.bytes),
                        signature: sig,
                        internal_public_key_hex: hex::encode(derived.internal_xonly),
                        output_public_key_hex: output_pk_hex,
                        taproot_address_mainnet: derived.mainnet_address,
                        taproot_address_testnet: derived.testnet_address,
                    },
                })
            })(),
            other => {
                return Err(MpcError::InvalidParameters(format!(
                    "unsupported domain_id {other}"
                )));
            }
        };

        match attempt_res {
            Ok(signed) => break signed,
            Err(err) => {
                // Roll back any local replay mark created during this failed attempt so transient
                // WAN errors NEVER permanently burn `seen_requests` on this node.
                if let Some((bn, gseq)) = proof_dedup_key
                    && !local_was_observed
                {
                    let mut st = lock_state(ctx);
                    if let Some(obs) = lock_observer(ctx).as_mut() {
                        obs.unmark_request_observed(bn, gseq);
                    }
                    st.canonical_retries.remove(&(bn, gseq));
                    st.canonical_retry_order.retain(|k| *k != (bn, gseq));
                }
                if let Some(bad_peer) = extract_duplicate_peer_id(&err)
                    && bad_peer != ctx.config.participant_id
                    && excluded_peers.insert(bad_peer)
                    && ready
                        .iter()
                        .filter(|p| !excluded_peers.contains(&p.id))
                        .count()
                        >= t
                {
                    continue;
                }
                return Err(err);
            }
        }
    };

    // Commit `(block_num, global_seq)` into `seen_requests` + `cached_responses` atomically ONLY
    // AFTER threshold signing has succeeded and been cryptographically verified.
    {
        let mut st = lock_state(ctx);
        if let Some((bn, gseq)) = proof_dedup_key
            && let Some(obs) = lock_observer(ctx).as_mut()
        {
            obs.mark_request_observed_idempotent(bn, gseq);
        }
        cache_signed_response(&mut st, resp.clone());
    }

    if let Some(proof_gate) = proof_gate {
        let targets: Vec<_> = committee_participants
            .into_iter()
            .filter(|&id| id != ctx.config.participant_id)
            .collect();
        let ctx = Arc::clone(ctx);
        let response = resp.clone();
        let _ = thread::Builder::new()
            .name("mpc-cache-fanout".into())
            .spawn(move || {
                let _ = call_peers_parallel(&ctx, &targets, PEER_PROBE_CONNECT_TIMEOUT, |_| {
                    PeerRequest::CacheSignedResponse {
                        response: Box::new(response.clone()),
                        proof_gate: Box::new(proof_gate.clone()),
                        ckd_key_hex: ckd_key_hex.clone(),
                    }
                });
            });
    }
    Ok(resp)
}

fn cache_signed_response(st: &mut NodeState, response: SignedResponse) {
    let req_key = response.request_key.clone();
    if st.responses.contains_key(&req_key) {
        return;
    }
    if st.response_order.len() >= MAX_CACHED_RESPONSES
        && let Some(evicted) = st.response_order.pop_front()
    {
        st.responses.remove(&evicted);
    }
    st.response_order.push_back(req_key.clone());
    st.responses.insert(req_key, response);
}

fn parse_cache_request_key(key: &str) -> Option<(u32, u64)> {
    if key.len() > 64 {
        return None;
    }
    let (block, sequence) = key.split_once(':')?;
    let block: u32 = block.parse().ok()?;
    let sequence: u64 = sequence.parse().ok()?;
    (key == format!("{block}:{sequence}")).then_some((block, sequence))
}

fn accept_peer_cached_response(
    ctx: &NodeContext,
    sender_id: u16,
    response: SignedResponse,
    gate: &WireProofGate,
    ckd_key_hex: Option<&(String, String)>,
) -> MpcResult<()> {
    let invalid = || MpcError::Protocol("invalid peer cached response".into());
    let (block, sequence) = parse_cache_request_key(&response.request_key).ok_or_else(invalid)?;
    if response.chain_id != ctx.chain_id.to_string() || !valid_peer_cached_response(&response) {
        return Err(invalid());
    }

    // The proof binds the key to the original caller, path, domain and 32-byte payload hash.
    // Recheck it against this observer so a valid signature for another request cannot be replayed.
    let verified = {
        let observer = lock_observer(ctx);
        let obs = observer.as_ref().ok_or_else(invalid)?;
        if !obs.is_request_observed(block, sequence) {
            return Err(invalid());
        }
        obs.verify_sign_request_allow_observed(&gate.envelope)?.0
    };
    let payload = verified.payload;
    if (verified.block_num, verified.global_sequence) != (block, sequence)
        || payload.caller.to_string() != response.caller
        || payload.path != response.path
        || payload.domain_id != response.domain_id
    {
        return Err(invalid());
    }

    let mut st = lock_state(ctx);
    let keys = st.keys.as_ref().ok_or_else(invalid)?;
    if !st.committee.participants.contains(&sender_id)
        || keys.epoch != response.epoch
        || response.signers.len() != usize::from(keys.threshold)
        || !response.signers.windows(2).all(|ids| ids[0] < ids[1])
        || !response
            .signers
            .iter()
            .all(|id| st.committee.participants.contains(id))
    {
        return Err(invalid());
    }
    verify_peer_cached_output(
        &ctx.chain_id,
        keys,
        &response,
        payload.caller,
        payload.payload_hash.as_bytes(),
        gate.ed25519_message_hex.as_deref(),
        ckd_key_hex,
    )?;
    cache_signed_response(&mut st, response);
    Ok(())
}

fn verify_peer_cached_output(
    chain_id: &Checksum256,
    keys: &NodeKeyBundle,
    response: &SignedResponse,
    caller: Name,
    payload_hash: &[u8; 32],
    ed25519_message_hex: Option<&str>,
    ckd_key_hex: Option<&(String, String)>,
) -> MpcResult<()> {
    let invalid =
        || MpcError::Protocol("peer cached output does not match verified request".into());
    let path = &response.path;
    let (digest, public_key) = match &response.output {
        ThresholdOutput::EcdsaSecp256k1 { signature, .. } => {
            let tweak = derive_tweak(chain_id, caller, path);
            let key = derive_secp256k1_child_pk(&keys.ecdsa.group_public_key, &tweak);
            let key: [u8; 33] = Secp256k1::point_to_bytes(&key)
                .try_into()
                .map_err(|_| invalid())?;
            signature.verify_against(&key, payload_hash)?;
            (tweak, hex::encode(key))
        }
        ThresholdOutput::FrostEd25519 { signature, .. } => {
            let tweak = derive_tweak(chain_id, caller, path);
            let key = derive_ed25519_child_pk(&keys.ed25519.group_public_key, &tweak)
                .compress()
                .to_bytes();
            let raw;
            let message = if let Some(message_hex) = ed25519_message_hex {
                raw = hex::decode(message_hex).map_err(|_| invalid())?;
                let digest: [u8; 32] = Sha256::digest(&raw).into();
                if &digest != payload_hash {
                    return Err(invalid());
                }
                raw.as_slice()
            } else {
                payload_hash.as_slice()
            };
            signature.verify_against(&key, message)?;
            (tweak, hex::encode(key))
        }
        ThresholdOutput::TaprootBip340 {
            signature,
            internal_public_key_hex,
            taproot_address_mainnet,
            taproot_address_testnet,
            ..
        } => {
            let tweak = derive_taproot_tweak(chain_id, caller, path);
            let derived = derive_taproot_key(
                &keys.ecdsa.group_public_key,
                &tweak,
                TaprootTweakMode::KeyPathOnly,
            )?;
            if *internal_public_key_hex != hex::encode(derived.internal_xonly)
                || *taproot_address_mainnet != derived.mainnet_address
                || *taproot_address_testnet != derived.testnet_address
            {
                return Err(invalid());
            }
            signature.verify_against(&derived.output_xonly, payload_hash)?;
            (tweak, hex::encode(derived.output_xonly))
        }
        ThresholdOutput::CkdBls12381 { output } => {
            let (a_g1, a_g2) = ckd_key_hex
                .filter(|(g1, g2)| g1.len() == 96 && g2.len() == 192)
                .ok_or_else(invalid)?;
            let caller_key = parse_ckd_blinding_key(a_g1, a_g2)?;
            caller_key.verify_request_binding(payload_hash)?;
            let root = &keys.bls.group_public_key;
            let app_id = derive_app_id(chain_id, caller, path);
            let encrypted = CkdEncryptedOutput {
                big_y: parse_g1_hex(&output.big_y_compressed_hex)?,
                big_c: parse_g1_hex(&output.big_c_compressed_hex)?,
            };
            encrypted.verify_publicly(root, &app_id, &caller_key)?;
            if encrypted.to_wire() != *output {
                return Err(invalid());
            }
            (
                app_id,
                hex::encode(g1_to_spring_le(&ckd_hash_to_g1(root, &app_id))),
            )
        }
    };
    if response.derived_public_key_hex != public_key
        || response.derivation_digest_hex != hex::encode(digest)
    {
        return Err(invalid());
    }
    Ok(())
}

fn valid_peer_cached_response(response: &SignedResponse) -> bool {
    if response.caller.len() > 16
        || response.path.len() > 256
        || response.derived_public_key_hex.len() > 192
    {
        return false;
    }
    let hex_len = |value: &str, len: usize| {
        value.len() == len * 2 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
    };
    if !hex_len(&response.derivation_digest_hex, 32) {
        return false;
    }

    let key_len = match (response.domain_id, &response.output) {
        (
            DOMAIN_ECDSA_SECP256K1,
            ThresholdOutput::EcdsaSecp256k1 {
                signature,
                antelope_compact_hex,
                eth_65_hex,
            },
        ) if signature.to_k256().is_ok()
            && *antelope_compact_hex == hex::encode(signature.to_antelope_compact())
            && *eth_65_hex == hex::encode(signature.to_eth_65()) =>
        {
            33
        }
        (
            DOMAIN_FROST_ED25519,
            ThresholdOutput::FrostEd25519 {
                signature,
                signature_hex,
            },
        ) if signature.bytes.len() == 64 && *signature_hex == hex::encode(&signature.bytes) => 32,
        (DOMAIN_CKD_BLS12381, ThresholdOutput::CkdBls12381 { output })
            if hex_len(&output.big_y_compressed_hex, 48)
                && hex_len(&output.big_c_compressed_hex, 48)
                && hex_len(&output.big_y_spring_le_hex, 96)
                && hex_len(&output.big_c_spring_le_hex, 96) =>
        {
            96
        }
        (
            DOMAIN_TAPROOT_BIP340,
            ThresholdOutput::TaprootBip340 {
                signature,
                signature_hex,
                internal_public_key_hex,
                output_public_key_hex,
                taproot_address_mainnet,
                taproot_address_testnet,
            },
        ) if taproot_address_mainnet.len() <= 128
            && taproot_address_testnet.len() <= 128
            && signature.bytes.len() == 64
            && *signature_hex == hex::encode(&signature.bytes)
            && hex_len(internal_public_key_hex, 32)
            && *output_public_key_hex == response.derived_public_key_hex =>
        {
            32
        }
        _ => return false,
    };
    hex_len(&response.derived_public_key_hex, key_len)
}

// ===============================================================================================
// HTTP Control & Query API
// ===============================================================================================

fn handle_http_conn(mut stream: TcpStream, ctx: &Arc<NodeContext>) -> MpcResult<()> {
    let _ = stream.set_nonblocking(false);
    let http_read = ctx.config.peer_io_timeout().max(Duration::from_secs(30));
    let http_write = ctx
        .config
        .ceremony_io_timeout()
        .max(Duration::from_secs(30));
    let _ = stream.set_read_timeout(Some(http_read));
    let _ = stream.set_write_timeout(Some(http_write));

    let HttpRequest {
        method,
        target,
        authorization,
        body,
    } = match read_http_req(&mut stream) {
        Ok(r) => r,
        Err(msg) => {
            write_http_json(&mut stream, 400, &serde_json::json!({ "error": msg }))?;
            return Ok(());
        }
    };
    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
    if route_requires_admin(ctx, &method, path) && !admin_authorized(ctx, authorization.as_deref())
    {
        write_http_json(
            &mut stream,
            401,
            &serde_json::json!({
                "error": "admin authorization required: send 'Authorization: Bearer <admin_token>'"
            }),
        )?;
        return Ok(());
    }
    let (code, payload) = match (method.as_str(), path) {
        ("GET", "/v1/mpc/status") => http_status(ctx),
        ("GET", "/v1/mpc/public_key") | ("GET", "/v1/mpc/derive") => http_public_key(ctx, query),
        ("GET", p) if p.starts_with("/v1/mpc/signature/") => {
            let raw_key = &p["/v1/mpc/signature/".len()..];
            match percent_decode(raw_key) {
                Ok(key) => match lock_state(ctx).responses.get(&key) {
                    Some(resp) => (200, serde_json::to_value(resp).expect("resp json")),
                    None => (
                        404,
                        serde_json::json!({ "error": format!("signature not found for '{key}'") }),
                    ),
                },
                Err(msg) => (400, serde_json::json!({ "error": msg })),
            }
        }
        ("POST", "/v1/mpc/dkg") => {
            #[derive(Deserialize, Default)]
            struct Req {
                #[serde(default)]
                rekey: bool,
            }
            let parsed = if body.iter().all(u8::is_ascii_whitespace) {
                Ok(Req::default())
            } else {
                serde_json::from_slice::<Req>(&body)
            };
            match parsed {
                Ok(r) => match orchestrate_dkg(ctx, r.rekey) {
                    Ok(v) => (200, v),
                    Err(e) => (400, serde_json::json!({ "error": e.to_string() })),
                },
                Err(e) => (
                    400,
                    serde_json::json!({ "error": format!("invalid JSON: {e}") }),
                ),
            }
        }
        ("POST", "/v1/mpc/rekey/arm") => http_rekey_arm(ctx, &body),
        ("POST", "/v1/mpc/reshare/arm") => http_reshare_arm(ctx, &body),
        ("POST", "/v1/mpc/reshare") => match serde_json::from_slice::<ResharePlan>(&body) {
            Ok(plan) => match orchestrate_reshare(ctx, &plan) {
                Ok(v) => (200, v),
                Err(e) => (400, serde_json::json!({ "error": e.to_string() })),
            },
            Err(e) => (
                400,
                serde_json::json!({ "error": format!("invalid JSON: {e}") }),
            ),
        },
        ("POST", "/v1/mpc/refresh") => {
            #[derive(Deserialize)]
            struct Req {
                new_threshold: u16,
            }
            match serde_json::from_slice::<Req>(&body) {
                Ok(r) => match orchestrate_refresh(ctx, r.new_threshold) {
                    Ok(v) => (200, v),
                    Err(e) => (400, serde_json::json!({ "error": e.to_string() })),
                },
                Err(e) => (
                    400,
                    serde_json::json!({ "error": format!("invalid JSON: {e}") }),
                ),
            }
        }
        ("POST", "/v1/mpc/triples") => {
            #[derive(Deserialize)]
            struct Req {
                #[serde(default = "default_pairs")]
                pairs: usize,
            }
            const fn default_pairs() -> usize {
                1
            }
            let pairs = serde_json::from_slice::<Req>(&body)
                .map(|r| r.pairs)
                .unwrap_or(1);
            // Generate and commit one Beaver triple pair at a time so each pair gets fresh
            // per-RPC ceremony I/O timeouts across WAN links and already-committed pairs are
            // never lost if a later pair encounters a transient peer error.
            let mut ids = Vec::with_capacity(pairs.saturating_mul(2));
            let mut pairs_completed = 0usize;
            let mut err = None;
            for _ in 0..pairs {
                match orchestrate_one_triple(ctx) {
                    Ok(tid1) => ids.push(hex::encode(tid1)),
                    Err(e) => {
                        err = Some(e.to_string());
                        break;
                    }
                }
                match orchestrate_one_triple(ctx) {
                    Ok(tid2) => {
                        ids.push(hex::encode(tid2));
                        pairs_completed += 1;
                    }
                    Err(e) => {
                        err = Some(e.to_string());
                        break;
                    }
                }
            }
            match err {
                None => (
                    200,
                    serde_json::json!({
                        "pairs_requested": pairs,
                        "pairs_completed": pairs_completed,
                        "triples_generated": ids.len(),
                        "triple_ids": ids,
                    }),
                ),
                Some(e) => (
                    400,
                    serde_json::json!({
                        "error": e,
                        "pairs_requested": pairs,
                        "pairs_completed": pairs_completed,
                        "triples_generated": ids.len(),
                        "triple_ids": ids,
                    }),
                ),
            }
        }
        ("POST", "/v1/mpc/sync_block") => {
            #[derive(Deserialize)]
            struct Req {
                #[serde(default)]
                raw_signed_block_hex: Option<String>,
                #[serde(default)]
                block_num: Option<u32>,
            }
            match serde_json::from_slice::<Req>(&body) {
                Ok(r) => {
                    let participants = committee_snapshot(ctx).participants;
                    let targets: Vec<u16> = participants
                        .into_iter()
                        .filter(|&id| !peer_in_backoff(ctx, id))
                        .collect();
                    let connect_timeout = if r.block_num.is_some() {
                        PEER_CONNECT_TIMEOUT
                    } else {
                        PEER_PROBE_CONNECT_TIMEOUT
                    };
                    let replies = call_peers_parallel(ctx, &targets, connect_timeout, |_| {
                        PeerRequest::SyncBlock {
                            raw_signed_block_hex: r.raw_signed_block_hex.clone(),
                            block_num: r.block_num,
                        }
                    });
                    let mut synced = Vec::new();
                    let mut last_err = None;
                    for (id, res) in replies {
                        match res {
                            Ok(_) => synced.push(id),
                            Err(e) => last_err = Some(e.to_string()),
                        }
                    }
                    if synced.is_empty() {
                        (
                            400,
                            serde_json::json!({ "error": last_err.unwrap_or_else(|| "no peers synced".into()) }),
                        )
                    } else {
                        (200, serde_json::json!({ "synced_peers": synced }))
                    }
                }
                Err(e) => (
                    400,
                    serde_json::json!({ "error": format!("invalid JSON: {e}") }),
                ),
            }
        }
        ("POST", "/v1/mpc/sign") => http_direct_sign(ctx, &body),
        ("POST", "/v1/mpc/observe_and_sign") => http_observe_and_sign(ctx, &body),
        _ => (
            404,
            serde_json::json!({ "error": format!("unknown route {method} {path}") }),
        ),
    };
    write_http_json(&mut stream, code, &payload)
}

/// Every non-GET route mutates node state or triggers protocol rounds and therefore needs admin
/// authorization, except `observe_and_sign` when the operator exposed it to public relayers.
fn route_requires_admin(ctx: &NodeContext, method: &str, path: &str) -> bool {
    if method == "GET" {
        return false;
    }
    !(method == "POST" && path == "/v1/mpc/observe_and_sign" && ctx.config.public_observe_and_sign)
}

/// `POST /v1/mpc/rekey/arm {"epoch": N}`: the local operator authorizes this node to take part in
/// exactly one re-key DKG at epoch `N` (`current + 1`) within the next 10 minutes.
fn http_rekey_arm(ctx: &Arc<NodeContext>, body: &[u8]) -> (u16, serde_json::Value) {
    #[derive(Deserialize)]
    struct Req {
        epoch: u64,
    }
    let req: Req = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => {
            return (
                400,
                serde_json::json!({ "error": format!("invalid JSON: {e}") }),
            );
        }
    };
    let mut st = lock_state(ctx);
    let Some(current) = st.keys.as_ref().map(|k| k.epoch) else {
        return (
            400,
            serde_json::json!({ "error": "node holds no keys; a plain DKG needs no re-key arm" }),
        );
    };
    if current.checked_add(1) != Some(req.epoch) {
        return (
            400,
            serde_json::json!({
                "error": format!("re-key epoch must be current epoch + 1 ({})", current.saturating_add(1))
            }),
        );
    }
    st.rekey_arm = Some(RekeyArm {
        epoch: req.epoch,
        expires_at: Instant::now() + REKEY_ARM_TTL,
    });
    (
        200,
        serde_json::json!({
            "armed": true,
            "epoch": req.epoch,
            "expires_in_secs": REKEY_ARM_TTL.as_secs(),
        }),
    )
}

/// `POST /v1/mpc/reshare/arm`: the local operator authorizes this node to participate in exactly
/// one dynamic committee reshare matching the supplied [`ResharePlan`] (requiring `confirm: true`,
/// monotonic `target_epoch == current + 1` on keyed nodes, and pinned `expected_root_keys` on
/// brand-new joining nodes).
fn http_reshare_arm(ctx: &Arc<NodeContext>, body: &[u8]) -> (u16, serde_json::Value) {
    let plan: ResharePlan = match serde_json::from_slice(body) {
        Ok(p) => p,
        Err(e) => {
            return (
                400,
                serde_json::json!({ "error": format!("invalid JSON: {e}") }),
            );
        }
    };
    if !plan.confirm {
        return (
            400,
            serde_json::json!({ "error": "reshare arm requires explicit confirmation (\"confirm\": true)" }),
        );
    }
    let new_committee = match CommitteeView::from_peers(plan.new_threshold, plan.new_peers.clone())
    {
        Ok(cv) => cv,
        Err(e) => return (400, serde_json::json!({ "error": e.to_string() })),
    };
    let my_id = ctx.config.participant_id;
    if new_committee.participants.contains(&my_id)
        && new_committee.peer_pubkeys.get(&my_id) != Some(&ctx.identity_secret.public_key())
    {
        return (
            400,
            serde_json::json!({
                "error": "local identity_secret does not match self entry in reshare new_peers"
            }),
        );
    }

    let mut st = lock_state(ctx);
    if let Some(p) = &st.pending {
        return (
            400,
            serde_json::json!({ "error": staged_refusal(p).to_string() }),
        );
    }

    let (old_threshold, expected_root_k1, expected_root_ed, expected_root_bls) = if let Some(keys) =
        &st.keys
    {
        if keys.epoch.checked_add(1) != Some(plan.target_epoch) {
            return (
                400,
                serde_json::json!({
                    "error": format!(
                        "reshare target_epoch must be current epoch + 1 ({})",
                        keys.epoch.saturating_add(1)
                    )
                }),
            );
        }
        if let Some(ot) = plan.old_threshold
            && ot != keys.threshold
        {
            return (
                400,
                serde_json::json!({
                    "error": format!(
                        "reshare old_threshold {ot} != current threshold {}",
                        keys.threshold
                    )
                }),
            );
        }
        if let Err(e) =
            crate::curve::validate_signer_set(&plan.dealers, keys.threshold, &keys.participants)
        {
            return (400, serde_json::json!({ "error": e.to_string() }));
        }
        let rk_k1 = keys.ecdsa.group_public_key;
        let rk_ed = keys.ed25519.group_public_key;
        let rk_bls = keys.bls.group_public_key;
        if let Some(rk) = &plan.expected_root_keys {
            let parsed_ok = Secp256k1::point_from_hex(&rk.ecdsa_hex).ok() == Some(rk_k1)
                && Ed25519::point_from_hex(&rk.ed25519_hex).ok() == Some(rk_ed)
                && Bls12381G2::point_from_hex(&rk.bls_hex).ok() == Some(rk_bls);
            if !parsed_ok {
                return (
                    400,
                    serde_json::json!({
                        "error": "reshare expected_root_keys mismatch this node's committed root public keys"
                    }),
                );
            }
        }
        (keys.threshold, rk_k1, rk_ed, rk_bls)
    } else {
        if ctx.vault_path.exists() {
            return (
                400,
                serde_json::json!({
                    "error": "refusing to arm reshare as joining node: an unloaded vault file exists on disk"
                }),
            );
        }
        if plan.target_epoch == 0 {
            return (
                400,
                serde_json::json!({ "error": "reshare target_epoch must be >= 1" }),
            );
        }
        if !new_committee.participants.contains(&my_id) || plan.dealers.contains(&my_id) {
            return (
                400,
                serde_json::json!({
                    "error": "joining node without existing vault must be a non-dealer member of new_peers"
                }),
            );
        }
        let Some(ot) = plan.old_threshold else {
            return (
                400,
                serde_json::json!({
                    "error": "joining node requires old_threshold in reshare arm plan"
                }),
            );
        };
        if let Err(e) = validate_committee(ot, &plan.dealers) {
            return (400, serde_json::json!({ "error": e.to_string() }));
        }
        let Some(rk) = &plan.expected_root_keys else {
            return (
                400,
                serde_json::json!({
                    "error": "joining node requires pinned expected_root_keys in reshare arm plan"
                }),
            );
        };
        let (k1, ed, bls) = match (
            Secp256k1::point_from_hex(&rk.ecdsa_hex),
            Ed25519::point_from_hex(&rk.ed25519_hex),
            Bls12381G2::point_from_hex(&rk.bls_hex),
        ) {
            (Ok(k1), Ok(ed), Ok(bls))
                if k1 != Secp256k1::identity()
                    && ed != Ed25519::identity()
                    && bls != Bls12381G2::identity() =>
            {
                (k1, ed, bls)
            }
            _ => {
                return (
                    400,
                    serde_json::json!({ "error": "invalid or identity expected_root_keys" }),
                );
            }
        };
        (ot, k1, ed, bls)
    };

    let is_dealer = plan.dealers.contains(&my_id);
    let is_recipient = new_committee.participants.contains(&my_id);
    if !is_dealer && !is_recipient {
        return (
            400,
            serde_json::json!({
                "error": format!("participant {my_id} is neither a dealer nor a new_peers member in this reshare plan")
            }),
        );
    }

    let all_participants = union_sorted(&plan.dealers, &new_committee.participants);
    let (all_peer_addrs, all_peer_pubkeys) = match build_reshare_peer_dir(
        &st.committee,
        &plan.old_peers,
        &plan.new_peers,
        &plan.dealers,
        &all_participants,
    ) {
        Ok(dir) => dir,
        Err(e) => return (400, serde_json::json!({ "error": e.to_string() })),
    };

    let role = match (is_dealer, is_recipient) {
        (true, true) => "dealer_and_recipient",
        (true, false) => "dealer_only",
        (false, true) => "recipient_only",
        (false, false) => unreachable!(),
    };
    st.reshare_arm = Some(ReshareArm {
        target_epoch: plan.target_epoch,
        old_threshold,
        dealers: plan.dealers.clone(),
        new_threshold: plan.new_threshold,
        new_peers: plan.new_peers.clone(),
        all_peer_addrs,
        all_peer_pubkeys,
        expected_root_k1,
        expected_root_ed,
        expected_root_bls,
        expires_at: Instant::now() + REKEY_ARM_TTL,
    });
    (
        200,
        serde_json::json!({
            "armed": true,
            "target_epoch": plan.target_epoch,
            "role": role,
            "dealers": plan.dealers,
            "new_threshold": plan.new_threshold,
            "new_participants": new_committee.participants,
            "expires_in_secs": REKEY_ARM_TTL.as_secs(),
        }),
    )
}

fn http_status(ctx: &Arc<NodeContext>) -> (u16, serde_json::Value) {
    let reachable_peers: Vec<u16> = discover_live_peers(ctx).into_iter().map(|p| p.id).collect();
    let (
        threshold,
        participants,
        beaver_triples_available,
        cached_responses,
        pending_epoch,
        has_keys,
        epoch,
        domains,
    ) = {
        let st = lock_state(ctx);
        let (has_keys, epoch, domains) = match &st.keys {
            Some(k) => (
                true,
                k.epoch,
                vec![
                    DomainStatus {
                        domain_id: DOMAIN_ECDSA_SECP256K1,
                        curve: CurveKind::Secp256k1,
                        purpose: "sign".into(),
                        threshold: k.threshold,
                        epoch: k.epoch,
                        root_public_key_hex: Secp256k1::point_to_hex(&k.ecdsa.group_public_key),
                    },
                    DomainStatus {
                        domain_id: DOMAIN_FROST_ED25519,
                        curve: CurveKind::Ed25519,
                        purpose: "sign".into(),
                        threshold: k.threshold,
                        epoch: k.epoch,
                        root_public_key_hex: Ed25519::point_to_hex(&k.ed25519.group_public_key),
                    },
                    DomainStatus {
                        domain_id: DOMAIN_CKD_BLS12381,
                        curve: CurveKind::Bls12381,
                        purpose: "ckd".into(),
                        threshold: k.threshold,
                        epoch: k.epoch,
                        root_public_key_hex: Bls12381G2::point_to_hex(&k.bls.group_public_key),
                    },
                    DomainStatus {
                        domain_id: DOMAIN_TAPROOT_BIP340,
                        curve: CurveKind::Secp256k1,
                        purpose: "taproot_bip340".into(),
                        threshold: k.threshold,
                        epoch: k.epoch,
                        root_public_key_hex: Secp256k1::point_to_hex(&k.ecdsa.group_public_key),
                    },
                ],
            ),
            None => (false, 0, Vec::new()),
        };
        (
            st.committee.threshold,
            st.committee.participants.clone(),
            st.triples.len(),
            st.responses.len(),
            st.pending.as_ref().map(|p| p.bundle.epoch),
            has_keys,
            epoch,
            domains,
        )
    };
    let observer = lock_observer(ctx).as_ref().map(SavannaMpcObserver::status);
    let status = NetNodeStatus {
        participant_id: ctx.config.participant_id,
        cluster_id: ctx.config.cluster_id.clone(),
        chain_id: ctx.chain_id.to_string(),
        threshold,
        participants,
        has_keys,
        epoch,
        domains,
        beaver_triples_available,
        cached_responses,
        reachable_peers,
        observer,
        pending_epoch,
    };
    (200, serde_json::to_value(status).expect("status json"))
}

fn http_public_key(ctx: &Arc<NodeContext>, query: &str) -> (u16, serde_json::Value) {
    let mut params = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            match (percent_decode(k), percent_decode(v)) {
                (Ok(dk), Ok(dv)) => {
                    params.insert(dk, dv);
                }
                (Err(e), _) | (_, Err(e)) => return (400, serde_json::json!({ "error": e })),
            }
        }
    }
    let Some(domain_id) = params.get("domain_id").and_then(|s| s.parse::<u64>().ok()) else {
        return (
            400,
            serde_json::json!({ "error": "missing or invalid domain_id" }),
        );
    };
    let Some(caller) = params.get("caller").and_then(|s| Name::from_str(s).ok()) else {
        return (
            400,
            serde_json::json!({ "error": "missing or invalid caller" }),
        );
    };
    let path = params.get("path").map(String::as_str).unwrap_or("");
    let st = lock_state(ctx);
    let Some(keys) = &st.keys else {
        return (
            400,
            serde_json::json!({ "error": "DKG has not completed yet" }),
        );
    };
    match domain_id {
        DOMAIN_ECDSA_SECP256K1 => {
            let tweak = derive_tweak(&ctx.chain_id, caller, path);
            let pk = derive_secp256k1_child_pk(&keys.ecdsa.group_public_key, &tweak);
            let sec1: [u8; 33] = Secp256k1::point_to_bytes(&pk).try_into().expect("33 bytes");
            let eth_addr = secp256k1_to_eth_address(&sec1)
                .map(|a| eth_address_eip55(&a))
                .unwrap_or_default();
            (
                200,
                serde_json::json!({
                    "chain_id": ctx.chain_id.to_string(),
                    "domain_id": domain_id,
                    "curve": "secp256k1",
                    "caller": caller.to_string(),
                    "path": path,
                    "derivation_digest_hex": hex::encode(tweak),
                    "derived_public_key_hex": hex::encode(sec1),
                    "ethereum_address": eth_addr,
                }),
            )
        }
        DOMAIN_FROST_ED25519 => {
            let tweak = derive_tweak(&ctx.chain_id, caller, path);
            let pk = derive_ed25519_child_pk(&keys.ed25519.group_public_key, &tweak);
            let pk_bytes = pk.compress().to_bytes();
            (
                200,
                serde_json::json!({
                    "chain_id": ctx.chain_id.to_string(),
                    "domain_id": domain_id,
                    "curve": "ed25519",
                    "caller": caller.to_string(),
                    "path": path,
                    "derivation_digest_hex": hex::encode(tweak),
                    "derived_public_key_hex": hex::encode(pk_bytes),
                    "solana_address": ed25519_to_solana_address(&pk_bytes),
                }),
            )
        }
        DOMAIN_CKD_BLS12381 => {
            let app_id = derive_app_id(&ctx.chain_id, caller, path);
            let h_app = ckd_hash_to_g1(&keys.bls.group_public_key, &app_id);
            (
                200,
                serde_json::json!({
                    "chain_id": ctx.chain_id.to_string(),
                    "domain_id": domain_id,
                    "curve": "bls12381",
                    "caller": caller.to_string(),
                    "path": path,
                    "derivation_digest_hex": hex::encode(app_id),
                    "derived_public_key_hex": hex::encode(g1_to_spring_le(&h_app)),
                }),
            )
        }
        DOMAIN_TAPROOT_BIP340 => {
            let mode = match parse_taproot_query_mode(&params) {
                Ok(m) => m,
                Err(e) => return (400, serde_json::json!({ "error": e })),
            };
            let tweak = derive_taproot_tweak(&ctx.chain_id, caller, path);
            match derive_taproot_key(&keys.ecdsa.group_public_key, &tweak, mode) {
                Ok(derived) => (
                    200,
                    serde_json::json!({
                        "chain_id": ctx.chain_id.to_string(),
                        "domain_id": domain_id,
                        "curve": "secp256k1",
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
            }
        }
        _ => (
            400,
            serde_json::json!({ "error": format!("unknown domain_id {domain_id}") }),
        ),
    }
}

fn parse_taproot_body_mode(
    merkle_root_hex: Option<&str>,
    untweaked: bool,
) -> Result<TaprootTweakMode, String> {
    if let Some(mr_hex) = merkle_root_hex.filter(|s| !s.is_empty()) {
        if untweaked {
            return Err(
                "cannot set both taproot_untweaked=true and taproot_merkle_root_hex".into(),
            );
        }
        let raw =
            hex::decode(mr_hex).map_err(|e| format!("invalid taproot_merkle_root_hex: {e}"))?;
        let merkle_root: [u8; 32] = raw
            .try_into()
            .map_err(|_| "taproot_merkle_root_hex must decode to 32 bytes".to_owned())?;
        Ok(TaprootTweakMode::ScriptTree { merkle_root })
    } else if untweaked {
        Ok(TaprootTweakMode::Untweaked)
    } else {
        Ok(TaprootTweakMode::KeyPathOnly)
    }
}

fn http_direct_sign(ctx: &Arc<NodeContext>, body: &[u8]) -> (u16, serde_json::Value) {
    #[derive(Deserialize)]
    struct Req {
        domain_id: u64,
        caller: String,
        path: String,
        #[serde(default)]
        payload_hex: String,
        #[serde(default)]
        ckd_a_g1_hex: Option<String>,
        #[serde(default)]
        ckd_a_g2_hex: Option<String>,
        /// Domain 0 only: require an EOSIO-canonical signature (default `false`).
        #[serde(default)]
        eosio_canonical: bool,
        /// Domain 3 only: optional 32-byte BIP-341 Tapscript Merkle root hex.
        #[serde(default)]
        taproot_merkle_root_hex: Option<String>,
        /// Domain 3 only: sign raw untweaked BIP-340 on internal key (default `false`, uses BIP-341 key-path TapTweak).
        #[serde(default)]
        taproot_untweaked: bool,
    }
    let req: Req = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => {
            return (
                400,
                serde_json::json!({ "error": format!("invalid JSON: {e}") }),
            );
        }
    };
    let caller = match Name::from_str(&req.caller) {
        Ok(n) => n,
        Err(e) => {
            return (
                400,
                serde_json::json!({ "error": format!("invalid caller: {e}") }),
            );
        }
    };
    let payload_bytes = match hex::decode(&req.payload_hex) {
        Ok(b) => b,
        Err(e) => {
            return (
                400,
                serde_json::json!({ "error": format!("invalid payload_hex: {e}") }),
            );
        }
    };
    let taproot_mode = match parse_taproot_body_mode(
        req.taproot_merkle_root_hex.as_deref(),
        req.taproot_untweaked,
    ) {
        Ok(m) => m,
        Err(e) => return (400, serde_json::json!({ "error": e })),
    };
    let ckd_pair = req.ckd_a_g1_hex.zip(req.ckd_a_g2_hex);
    match orchestrate_sign(
        ctx,
        req.domain_id,
        caller,
        &req.path,
        &payload_bytes,
        ckd_pair,
        None,
        None,
        req.eosio_canonical,
        taproot_mode,
    ) {
        Ok(resp) => (200, serde_json::to_value(resp).expect("resp json")),
        Err(e) => (400, serde_json::json!({ "error": e.to_string() })),
    }
}

fn http_observe_and_sign(ctx: &Arc<NodeContext>, body: &[u8]) -> (u16, serde_json::Value) {
    #[derive(Deserialize)]
    struct Wrapper {
        envelope: SignRequestProofEnvelope,
        #[serde(default)]
        ed25519_message_hex: Option<String>,
        #[serde(default)]
        ckd_a_g1_hex: Option<String>,
        #[serde(default)]
        ckd_a_g2_hex: Option<String>,
        /// Domain 0 only: require an EOSIO-canonical signature (default `false`). Taken from the
        /// relayer's HTTP body rather than the finalized on-chain request: every candidate is a
        /// valid signature by the same derived key over the same finalized `payload_hash`, so
        /// the flag selects among equally authorized outputs; peers bound the re-signs it
        /// causes (`CanonicalRetryRecord`).
        #[serde(default)]
        eosio_canonical: bool,
        /// Domain 3 custom TapTweak overrides are refused on `/v1/mpc/observe_and_sign` because
        /// on-chain `mpc.signer::sign` does not commit to them; present only to reject fail-closed.
        #[serde(default)]
        taproot_merkle_root_hex: Option<String>,
        #[serde(default)]
        taproot_untweaked: bool,
    }
    let (envelope, ed_msg_hex, ckd_pair, eosio_canonical) = if let Ok(w) =
        serde_json::from_slice::<Wrapper>(body)
    {
        if w.taproot_merkle_root_hex
            .as_deref()
            .is_some_and(|s| !s.is_empty())
            || w.taproot_untweaked
        {
            return (
                400,
                serde_json::json!({
                    "error": "custom Taproot tweak overrides (taproot_merkle_root_hex / \
                              taproot_untweaked) are forbidden on /v1/mpc/observe_and_sign; \
                              proof-gated Domain 3 strictly uses BIP-341 KeyPathOnly"
                }),
            );
        }
        (
            w.envelope,
            w.ed25519_message_hex,
            w.ckd_a_g1_hex.zip(w.ckd_a_g2_hex),
            w.eosio_canonical,
        )
    } else {
        match serde_json::from_slice::<SignRequestProofEnvelope>(body) {
            Ok(env) => (env, None, None, false),
            Err(e) => {
                return (
                    400,
                    serde_json::json!({ "error": format!("invalid SignRequestProofEnvelope: {e}") }),
                );
            }
        }
    };
    // Always verify the finalized Savanna proof envelope FIRST (even before checking cached
    // responses) so unauthorized or tampered requests can never probe `cached_responses`.
    let (verified, already_observed) = {
        let obs_guard = lock_observer(ctx);
        let Some(obs) = obs_guard.as_ref() else {
            return (400, serde_json::json!({ "error": "no observer attached" }));
        };
        match obs.verify_sign_request_allow_observed(&envelope) {
            Ok(v) => v,
            Err(e) => return (400, serde_json::json!({ "error": e.to_string() })),
        }
    };
    let signing_bytes = if verified.payload.domain_id == DOMAIN_FROST_ED25519
        && let Some(raw_hex) = &ed_msg_hex
    {
        match hex::decode(raw_hex) {
            Ok(b) => {
                let digest: [u8; 32] = Sha256::digest(&b).into();
                if &digest != verified.payload.payload_hash.as_bytes() {
                    return (
                        400,
                        serde_json::json!({
                            "error": "SHA-256(ed25519_message) != finalized payload_hash"
                        }),
                    );
                }
                b
            }
            Err(e) => {
                return (
                    400,
                    serde_json::json!({ "error": format!("invalid ed25519_message_hex: {e}") }),
                );
            }
        }
    } else {
        verified.payload.payload_hash.as_bytes().to_vec()
    };
    // PRR-017: refuse up front a CKD blinding key the finalized request does not commit to
    // (every signing peer enforces the same binding independently).
    if verified.payload.domain_id == DOMAIN_CKD_BLS12381 {
        let Some((a_g1_hex, a_g2_hex)) = &ckd_pair else {
            return (
                400,
                serde_json::json!({
                    "error": "Domain 2 CKD requires ckd_a_g1_hex and ckd_a_g2_hex"
                }),
            );
        };
        if let Err(e) = parse_ckd_blinding_key(a_g1_hex, a_g2_hex)
            .and_then(|k| k.verify_request_binding(verified.payload.payload_hash.as_bytes()))
        {
            return (400, serde_json::json!({ "error": e.to_string() }));
        }
    }
    let dedup_key = (verified.block_num, verified.global_sequence);
    let req_key = format!("{}:{}", verified.block_num, verified.global_sequence);
    // Atomically check cached_responses (idempotent 200 OK), already_observed replay, and
    // concurrent in-flight ceremony admission (409 Conflict).
    let _in_flight = {
        let mut st = lock_state(ctx);
        if let Some(cached) = st.responses.get(&req_key) {
            return (200, serde_json::to_value(cached).expect("cached resp json"));
        }
        if already_observed {
            return (
                400,
                serde_json::json!({
                    "error": format!(
                        "duplicate sign request already observed at block #{} global_seq {}",
                        dedup_key.0, dedup_key.1
                    )
                }),
            );
        }
        if !st.in_flight_requests.insert(dedup_key) {
            return (
                409,
                serde_json::json!({
                    "error": format!(
                        "signing ceremony already in flight for block #{} global_seq {}; retry shortly",
                        dedup_key.0, dedup_key.1
                    )
                }),
            );
        }
        InFlightGuard {
            ctx: Arc::clone(ctx),
            key: dedup_key,
        }
    };
    let gate = WireProofGate {
        envelope,
        ed25519_message_hex: ed_msg_hex,
    };
    match orchestrate_sign(
        ctx,
        verified.payload.domain_id,
        verified.payload.caller,
        &verified.payload.path,
        &signing_bytes,
        ckd_pair,
        Some(gate),
        Some(req_key),
        eosio_canonical,
        TaprootTweakMode::KeyPathOnly,
    ) {
        Ok(resp) => (200, serde_json::to_value(resp).expect("resp json")),
        Err(e) => (400, serde_json::json!({ "error": e.to_string() })),
    }
}

// ===============================================================================================
// Helpers
// ===============================================================================================

fn make_poly(s0: K1Scalar, threshold: u16) -> MpcResult<(Vec<K1Scalar>, Vec<K1Point>)> {
    let mut coeffs = Vec::with_capacity(usize::from(threshold));
    coeffs.push(s0);
    for _ in 1..threshold {
        coeffs.push(Secp256k1::random_nonzero_scalar()?);
    }
    let commits = coeffs.iter().map(Secp256k1::mul_base).collect();
    Ok((coeffs, commits))
}

fn parse_point_vec(hexes: &[String], expected_len: usize) -> MpcResult<Vec<K1Point>> {
    if hexes.len() != expected_len {
        return Err(MpcError::Protocol(format!(
            "expected {expected_len} commitments, got {}",
            hexes.len()
        )));
    }
    hexes.iter().map(|h| Secp256k1::point_from_hex(h)).collect()
}

fn decode_hex_32(s: &str) -> MpcResult<[u8; 32]> {
    let b = hex::decode(s).map_err(|e| MpcError::Encoding(format!("hex32: {e}")))?;
    b.try_into()
        .map_err(|_| MpcError::Encoding("expected 32 bytes".into()))
}

fn parse_g1_hex(s: &str) -> MpcResult<bls12_381::G1Projective> {
    let b = hex::decode(s).map_err(|e| MpcError::Encoding(format!("G1 hex: {e}")))?;
    let arr: [u8; 48] = b
        .try_into()
        .map_err(|_| MpcError::Encoding("G1 compressed point must be 48 bytes".into()))?;
    let aff: Option<bls12_381::G1Affine> = Option::from(bls12_381::G1Affine::from_compressed(&arr));
    aff.map(bls12_381::G1Projective::from)
        .ok_or_else(|| MpcError::Encoding("invalid BLS12-381 G1 point".into()))
}

fn parse_ckd_blinding_key(a_g1_hex: &str, a_g2_hex: &str) -> MpcResult<CkdPublicBlindingKey> {
    let a_g1 = parse_g1_hex(a_g1_hex)?;
    let a_g2 = Bls12381G2::point_from_hex(a_g2_hex)?;
    let k = CkdPublicBlindingKey { a_g1, a_g2 };
    k.verify()?;
    Ok(k)
}

struct HttpRequest {
    method: String,
    target: String,
    authorization: Option<String>,
    body: Vec<u8>,
}

fn read_http_req(stream: &mut TcpStream) -> Result<HttpRequest, String> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF".into());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return Err("HTTP headers too large".into());
        }
    };
    let head = std::str::from_utf8(&buf[..header_end]).map_err(|_| "non-UTF-8 headers")?;
    let mut lines = head.lines();
    let req_line = lines.next().ok_or("empty request line")?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or("missing method")?.to_owned();
    let target = parts.next().ok_or("missing target")?.to_owned();
    let mut content_len = 0usize;
    let mut authorization = None;
    for line in lines {
        if let Some((n, v)) = line.split_once(':') {
            if n.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().map_err(|_| "invalid Content-Length")?;
            } else if n.eq_ignore_ascii_case("authorization") {
                authorization = Some(v.trim().to_owned());
            }
        }
    }
    if content_len > 4 * 1024 * 1024 {
        return Err("body exceeds 4 MiB".into());
    }
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("read body: {e}"))?;
        if n == 0 {
            return Err("truncated HTTP body".into());
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    Ok(HttpRequest {
        method,
        target,
        authorization,
        body,
    })
}

fn write_http_json(stream: &mut TcpStream, status: u16, body: &serde_json::Value) -> MpcResult<()> {
    let json = serde_json::to_vec(body).map_err(|e| MpcError::Encoding(e.to_string()))?;
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        json.len()
    );
    stream
        .write_all(header.as_bytes())
        .map_err(|e| MpcError::Protocol(e.to_string()))?;
    stream
        .write_all(&json)
        .map_err(|e| MpcError::Protocol(e.to_string()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devnet::SavannaDevnet;
    use crate::dkg::{proactive_refresh, run_pedersen_dkg};

    const TOKEN: &str = "unit-test-admin-token-0123456789abcdef";

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "antelope-mpc-netnode-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Participant 1 of a 2-of-3 committee whose peers are never contacted.
    fn test_config(dir: &Path) -> NetNodeConfig {
        let mut peers = Vec::new();
        let mut own_secret = None;
        for id in 1u16..=3 {
            let sk = peer_secret(id);
            peers.push(PeerEntry {
                participant_id: id,
                addr: format!("127.0.0.1:{}", 1 + id),
                public_key: sk.public_key().to_prefixed_hex(),
            });
            if id == 1 {
                own_secret = Some(sk);
            }
        }
        NetNodeConfig {
            participant_id: 1,
            threshold: 2,
            cluster_id: "unit-test".into(),
            chain_id: Checksum256([0x4c; 32]).to_string(),
            mpc_contract: "mpc.signer".into(),
            block_interval_ms: 500,
            require_sign_receipt: false,
            allow_direct_sign: false,
            p2p_listen: "127.0.0.1:0".into(),
            http_listen: "127.0.0.1:0".into(),
            identity_secret: own_secret.unwrap().to_prefixed_hex(),
            vault_path: dir.join("node1.vault.json").to_string_lossy().into_owned(),
            vault_passphrase: "unit-test-passphrase!".into(),
            antelope_rpc_url: None,
            bootstrap_json_path: None,
            trust_anchor: None,
            observer_state_path: None,
            admin_token: TOKEN.into(),
            insecure_unauthenticated_admin: false,
            public_observe_and_sign: false,
            peer_io_timeout_secs: DEFAULT_PEER_IO_TIMEOUT_SECS,
            ceremony_io_timeout_secs: DEFAULT_CEREMONY_IO_TIMEOUT_SECS,
            peers,
        }
    }

    /// Deterministic per-participant identity keys so tests can sign as any committee member.
    fn peer_secret(id: u16) -> MeshIdentitySecret {
        MeshIdentitySecret::from_bytes([u8::try_from(id).unwrap(); 32])
    }

    fn test_ctx(dir: &Path) -> Arc<NodeContext> {
        Arc::new(build_context(test_config(dir), AdminAuth::Token(TOKEN.into())).unwrap())
    }

    fn key_bundle(epoch: u64) -> NodeKeyBundle {
        let p = [1u16, 2, 3];
        let k1 = run_pedersen_dkg::<Secp256k1>(2, &p, epoch).unwrap();
        let ed = run_pedersen_dkg::<Ed25519>(2, &p, epoch).unwrap();
        let bls = run_pedersen_dkg::<Bls12381G2>(2, &p, epoch).unwrap();
        NodeKeyBundle {
            participant_id: 1,
            threshold: 2,
            participants: p.to_vec(),
            epoch,
            committee_peers: Vec::new(),
            ecdsa: k1[0].clone(),
            ed25519: ed[0].clone(),
            bls: bls[0].clone(),
        }
    }

    fn dkg_start(ctx: &Arc<NodeContext>, session: &str, epoch: u64) -> MpcResult<PeerResponse> {
        handle_peer_rpc(
            ctx,
            2,
            PeerRequest::DkgStart {
                session_id: session.into(),
                epoch,
            },
        )
    }

    // ------------------------------- PRR-016 -------------------------------

    #[test]
    fn prr016_node_refuses_to_start_without_admin_token() {
        let dir = test_dir("no-token");
        let mut cfg = test_config(&dir);
        cfg.admin_token.clear();
        if std::env::var(ADMIN_TOKEN_ENV).is_err() {
            let err = MpcNetNode::start(cfg.clone())
                .err()
                .expect("start must fail without admin token");
            assert!(err.to_string().contains("admin_token"), "{err}");
        }
        cfg.admin_token = "too-short".into();
        let err = MpcNetNode::start(cfg).err().expect("short token rejected");
        assert!(err.to_string().contains("at least"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prr016_insecure_admin_opt_in_is_loopback_only() {
        let loopback: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let loopback6: SocketAddr = "[::1]:8080".parse().unwrap();
        let public: SocketAddr = "0.0.0.0:8080".parse().unwrap();
        assert!(check_admin_exposure(&AdminAuth::InsecureLoopback, loopback).is_ok());
        assert!(check_admin_exposure(&AdminAuth::InsecureLoopback, loopback6).is_ok());
        let err = check_admin_exposure(&AdminAuth::InsecureLoopback, public).unwrap_err();
        assert!(err.to_string().contains("loopback"), "{err}");
        assert!(check_admin_exposure(&AdminAuth::Token(TOKEN.into()), public).is_ok());
    }

    #[test]
    fn prr016_mutating_routes_require_bearer_token() {
        let dir = test_dir("bearer");
        let ctx = test_ctx(&dir);
        for path in [
            "/v1/mpc/dkg",
            "/v1/mpc/rekey/arm",
            "/v1/mpc/refresh",
            "/v1/mpc/triples",
            "/v1/mpc/sync_block",
            "/v1/mpc/sign",
            "/v1/mpc/observe_and_sign",
        ] {
            assert!(route_requires_admin(&ctx, "POST", path), "{path}");
        }
        assert!(route_requires_admin(&ctx, "DELETE", "/v1/mpc/status"));
        assert!(!route_requires_admin(&ctx, "GET", "/v1/mpc/status"));
        assert!(!route_requires_admin(&ctx, "GET", "/v1/mpc/public_key"));

        assert!(!admin_authorized(&ctx, None));
        assert!(!admin_authorized(&ctx, Some("Bearer not-the-token")));
        assert!(!admin_authorized(&ctx, Some(TOKEN)));
        assert!(!admin_authorized(&ctx, Some(&format!("Basic {TOKEN}"))));
        assert!(admin_authorized(&ctx, Some(&format!("Bearer {TOKEN}"))));
        assert!(admin_authorized(&ctx, Some(&format!("bearer  {TOKEN} "))));

        let mut cfg = test_config(&dir);
        cfg.public_observe_and_sign = true;
        let public_ctx = build_context(cfg, AdminAuth::Token(TOKEN.into())).unwrap();
        assert!(!route_requires_admin(
            &public_ctx,
            "POST",
            "/v1/mpc/observe_and_sign"
        ));
        assert!(route_requires_admin(&public_ctx, "POST", "/v1/mpc/dkg"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prr016_peer_dkg_start_refused_when_keys_exist() {
        let dir = test_dir("dkg-keys");
        let ctx = test_ctx(&dir);
        // Fresh node: DKG is admitted.
        assert!(matches!(
            dkg_start(&ctx, "fresh", 0),
            Ok(PeerResponse::DkgR1(_))
        ));
        // Only one key ceremony at a time (PRR-071): drop the fresh session first.
        lock_state(&ctx).dkg_sessions.clear();
        lock_state(&ctx).keys = Some(key_bundle(0));

        // A single committee peer cannot re-run DKG over existing keys.
        let err = dkg_start(&ctx, "attack", 0).unwrap_err();
        assert!(
            err.to_string().contains("already holds key shares"),
            "{err}"
        );
        let err = dkg_start(&ctx, "attack-next", 1).unwrap_err();
        assert!(err.to_string().contains("rekey/arm"), "{err}");
        assert!(!lock_state(&ctx).dkg_sessions.contains_key("attack-next"));

        // An arm for a different epoch does not admit, and is not consumed.
        lock_state(&ctx).rekey_arm = Some(RekeyArm {
            epoch: 5,
            expires_at: Instant::now() + REKEY_ARM_TTL,
        });
        assert!(dkg_start(&ctx, "wrong-epoch", 1).is_err());
        assert!(lock_state(&ctx).rekey_arm.is_some());

        // An expired arm is useless.
        lock_state(&ctx).rekey_arm = Some(RekeyArm {
            epoch: 1,
            expires_at: Instant::now() - Duration::from_secs(1),
        });
        assert!(dkg_start(&ctx, "expired", 1).is_err());

        // A matching local arm admits exactly one re-key session.
        lock_state(&ctx).rekey_arm = Some(RekeyArm {
            epoch: 1,
            expires_at: Instant::now() + REKEY_ARM_TTL,
        });
        assert!(matches!(
            dkg_start(&ctx, "rekey", 1),
            Ok(PeerResponse::DkgR1(_))
        ));
        assert!(lock_state(&ctx).dkg_sessions["rekey"].rekey);
        assert!(dkg_start(&ctx, "rekey-again", 1).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prr016_dkg_refused_when_vault_file_exists() {
        let dir = test_dir("dkg-vault");
        let ctx = test_ctx(&dir);
        save_encrypted_vault(&ctx.vault_path, &ctx.vault_passphrase, &key_bundle(0)).unwrap();
        assert!(lock_state(&ctx).keys.is_none());
        let err = dkg_start(&ctx, "s", 0).unwrap_err();
        assert!(err.to_string().contains("existing vault"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prr016_dkg_finalize_rechecks_and_never_overwrites_vault() {
        let dir = test_dir("dkg-finalize");
        let ctx = test_ctx(&dir);
        assert!(dkg_start(&ctx, "s", 0).is_ok());
        // Keys appear (e.g. another session finished) before this session finalizes.
        let bundle = key_bundle(0);
        save_encrypted_vault(&ctx.vault_path, &ctx.vault_passphrase, &bundle).unwrap();
        let before = fs::read(&ctx.vault_path).unwrap();
        lock_state(&ctx).keys = Some(bundle);
        let err = handle_peer_rpc(
            &ctx,
            2,
            PeerRequest::DkgFinalize {
                session_id: "s".into(),
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("refused"), "{err}");
        assert_eq!(fs::read(&ctx.vault_path).unwrap(), before);

        // Re-key archival keeps the previous epoch and never clobbers an existing archive.
        let archive = archive_vault(&ctx.vault_path, 0).unwrap();
        assert_eq!(fs::read(&archive).unwrap(), before);
        assert!(archive_vault(&ctx.vault_path, 0).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prr016_coordinator_refuses_plain_dkg_with_local_keys() {
        let dir = test_dir("dkg-coord");
        let ctx = test_ctx(&dir);
        lock_state(&ctx).keys = Some(key_bundle(0));
        let err = orchestrate_dkg(&ctx, false).unwrap_err();
        assert!(
            err.to_string().contains("already holds key shares"),
            "{err}"
        );
        assert!(lock_state(&ctx).dkg_sessions.is_empty());

        // Arming requires exactly current epoch + 1.
        assert_eq!(http_rekey_arm(&ctx, br#"{"epoch":0}"#).0, 400);
        assert_eq!(http_rekey_arm(&ctx, br#"{"epoch":2}"#).0, 400);
        assert_eq!(http_rekey_arm(&ctx, br#"{"epoch":1}"#).0, 200);
        assert_eq!(
            lock_state(&ctx).rekey_arm.as_ref().map(|a| a.epoch),
            Some(1)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    // ------------------------------- PRR-073 -------------------------------

    fn new_triple_session() -> TripleSession {
        TripleSession {
            a_add: K1Scalar::ONE,
            ap_add: K1Scalar::ONE,
            b_add: K1Scalar::ONE,
            c_add: K1Scalar::ONE,
            cp_add: K1Scalar::ONE,
            ot_rx: BTreeMap::new(),
            inbox_evals: BTreeMap::new(),
            all_commits: None,
            transcript: None,
            a_share: None,
            b_share: None,
            c_share: None,
            a_pub: None,
            ap_pub: None,
            b_pub: None,
            c_pub: None,
            cp_pub: None,
            a_pub_shares: BTreeMap::new(),
            b_pub_shares: BTreeMap::new(),
            c_pub_shares: BTreeMap::new(),
            r_chal: None,
        }
    }

    /// Installs a triple session on `ctx` whose evaluation inbox holds honest Feldman-consistent
    /// evaluations from all 3 participants, and returns the honest relayed commitments.
    fn seed_triple_session(
        ctx: &Arc<NodeContext>,
        session: &str,
    ) -> Vec<SignedMsg<WireTripleCommits>> {
        let my_id = ctx.config.participant_id;
        let committee = committee_snapshot(ctx);
        let t = committee.threshold;
        let mut sess = new_triple_session();
        let mut commits = Vec::new();
        for &sender in &committee.participants {
            let mut polys = Vec::new();
            let mut hexes = Vec::new();
            for _ in 0..5 {
                let (coeffs, comm) =
                    make_poly(Secp256k1::random_nonzero_scalar().unwrap(), t).expect("poly");
                hexes.push(comm.iter().map(Secp256k1::point_to_hex).collect::<Vec<_>>());
                polys.push(eval_polynomial::<Secp256k1>(&coeffs, my_id));
            }
            sess.inbox_evals
                .insert(sender, (polys[0], polys[1], polys[2], polys[3], polys[4]));
            commits.push(sign_as(
                ctx,
                sender,
                KIND_TRIPLE_COMMITS,
                session,
                WireTripleCommits {
                    sender,
                    a: hexes[0].clone(),
                    ap: hexes[1].clone(),
                    b: hexes[2].clone(),
                    c: hexes[3].clone(),
                    cp: hexes[4].clone(),
                },
            ));
        }
        lock_state(ctx).triple_sessions.insert(session.into(), sess);
        commits
    }

    /// Signs `body` as committee member `sender` (test-only: uses that member's identity key).
    fn sign_as<T: Serialize>(
        ctx: &NodeContext,
        sender: u16,
        kind: &str,
        session: &str,
        body: T,
    ) -> SignedMsg<T> {
        let digest = body_digest(&body).unwrap();
        let sig_hex = round_sig_hex(ctx, &peer_secret(sender), kind, session, sender, &digest);
        SignedMsg { body, sig_hex }
    }

    /// Echo of `digest` signed by committee member `sender`.
    fn echo_as(
        ctx: &NodeContext,
        sender: u16,
        kind: &str,
        session: &str,
        digest: &[u8; 32],
    ) -> WireEcho {
        WireEcho {
            sender,
            digest_hex: hex::encode(digest),
            sig_hex: round_sig_hex(
                ctx,
                &peer_secret(sender),
                &echo_kind(kind),
                session,
                sender,
                digest,
            ),
        }
    }

    /// Prepare acknowledgement of `fingerprint` signed by committee member `sender`.
    fn ack_as(
        ctx: &NodeContext,
        sender: u16,
        session: &str,
        fingerprint: &[u8; 32],
    ) -> WirePrepareAck {
        WirePrepareAck {
            sender,
            fingerprint_hex: hex::encode(fingerprint),
            sig_hex: round_sig_hex(
                ctx,
                &peer_secret(sender),
                KIND_EPOCH_PREPARE,
                session,
                sender,
                fingerprint,
            ),
        }
    }

    fn sacrifice_open(
        ctx: &Arc<NodeContext>,
        session: &str,
        all_commits: Vec<SignedMsg<WireTripleCommits>>,
    ) -> MpcResult<PeerResponse> {
        handle_peer_rpc(
            ctx,
            2,
            PeerRequest::TripleSacrificeOpen {
                session_id: session.into(),
                all_commits,
            },
        )
    }

    #[test]
    fn prr073_duplicate_missing_or_unknown_relayed_senders_are_rejected_without_panic() {
        let dir = test_dir("triple-dup");
        let ctx = test_ctx(&dir);
        let honest = seed_triple_session(&ctx, "s");

        // [wc1, wc1, wc2]: right length, Feldman-valid, but participant 3 is missing.
        let dup = vec![honest[0].clone(), honest[0].clone(), honest[1].clone()];
        let err = sacrifice_open(&ctx, "s", dup).unwrap_err();
        assert!(err.to_string().contains("duplicate sender"), "{err}");
        assert!(!ctx.state.is_poisoned());

        let missing = vec![honest[0].clone(), honest[1].clone()];
        let err = sacrifice_open(&ctx, "s", missing).unwrap_err();
        assert!(err.to_string().contains("missing participants"), "{err}");

        let mut unknown = honest.clone();
        unknown[2].body.sender = 9;
        let err = sacrifice_open(&ctx, "s", unknown).unwrap_err();
        assert!(err.to_string().contains("unknown sender"), "{err}");

        // The node keeps serving and the honest opening still succeeds.
        assert!(matches!(
            handle_peer_rpc(&ctx, 2, PeerRequest::Ping),
            Ok(PeerResponse::Pong { .. })
        ));
        assert!(matches!(
            sacrifice_open(&ctx, "s", honest),
            Ok(PeerResponse::TripleRho { .. })
        ));
        assert!(!ctx.state.is_poisoned());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prr073_triple_evaluation_inbox_must_cover_committee() {
        let dir = test_dir("triple-inbox");
        let ctx = test_ctx(&dir);
        let honest = seed_triple_session(&ctx, "s");
        lock_state(&ctx)
            .triple_sessions
            .get_mut("s")
            .unwrap()
            .inbox_evals
            .remove(&3);
        let err = sacrifice_open(&ctx, "s", honest).unwrap_err();
        assert!(err.to_string().contains("missing participants"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prr073_incomplete_triple_commit_errors_instead_of_panicking() {
        let dir = test_dir("triple-commit");
        let ctx = test_ctx(&dir);
        let mut sess = new_triple_session();
        sess.r_chal = Some(K1Scalar::ONE);
        lock_state(&ctx).triple_sessions.insert("s".into(), sess);
        let err = handle_peer_rpc(
            &ctx,
            2,
            PeerRequest::TripleCommit {
                session_id: "s".into(),
                rho_shares: Vec::new(),
                echoes: Vec::new(),
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("incomplete"), "{err}");
        assert!(!ctx.state.is_poisoned());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prr073_poisoned_state_lock_is_recovered() {
        let dir = test_dir("poison");
        let ctx = test_ctx(&dir);
        seed_triple_session(&ctx, "half-applied");
        let c = Arc::clone(&ctx);
        let _ = thread::spawn(move || {
            let _guard = c.state.lock().unwrap();
            panic!("simulated panic while holding the node state lock");
        })
        .join();
        assert!(ctx.state.is_poisoned());

        assert!(matches!(
            handle_peer_rpc(&ctx, 2, PeerRequest::Ping),
            Ok(PeerResponse::Pong { .. })
        ));
        assert!(!ctx.state.is_poisoned());
        // In-flight sessions that may have been half-applied are aborted.
        assert!(lock_state(&ctx).triple_sessions.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    // ------------------------------- PRR-070 -------------------------------

    #[test]
    fn prr070_rpc_bootstrap_requires_pinned_trust_anchor() {
        let dir = test_dir("rpc-anchor");
        let mut cfg = test_config(&dir);
        cfg.antelope_rpc_url = Some("http://127.0.0.1:1".into());
        let err = build_context(cfg, AdminAuth::Token(TOKEN.into()))
            .err()
            .expect("unpinned RPC bootstrap must be refused");
        assert!(err.to_string().contains("trust_anchor"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prr070_verified_anchor_is_persisted_and_resumed_never_rolled_back() {
        let dir = test_dir("persist");
        let chain_id = Checksum256([0x4c; 32]);
        let mut devnet = SavannaDevnet::new(chain_id).unwrap();
        let boot = dir.join("bootstrap.json");
        fs::write(&boot, &devnet.genesis_bootstrap_json).unwrap();
        let anchor = TrustAnchor::from_bootstrap_json(&devnet.genesis_bootstrap_json).unwrap();

        // Local bootstrap must match a configured anchor.
        let mut cfg = test_config(&dir);
        cfg.bootstrap_json_path = Some(boot.to_string_lossy().into_owned());
        let mut wrong = anchor.clone();
        wrong.finality_digest = Checksum256([0x01; 32]);
        cfg.trust_anchor = Some(wrong);
        assert!(build_context(cfg.clone(), AdminAuth::Token(TOKEN.into())).is_err());

        cfg.trust_anchor = Some(anchor.clone());
        let ctx = Arc::new(build_context(cfg.clone(), AdminAuth::Token(TOKEN.into())).unwrap());
        assert!(ctx.observer_state_path.exists());

        // Advance the verified head and persist it via SyncBlock.
        let b101 = devnet.produce_block(Vec::new(), true).unwrap();
        handle_peer_rpc(
            &ctx,
            2,
            PeerRequest::SyncBlock {
                raw_signed_block_hex: Some(hex::encode(&b101.raw_signed_block)),
                block_num: None,
            },
        )
        .unwrap();
        drop(ctx);

        // Restart resumes from the persisted head (#101), not from the bootstrap file (#100).
        let ctx = build_context(cfg.clone(), AdminAuth::Token(TOKEN.into())).unwrap();
        let head = lock_observer(&ctx)
            .as_ref()
            .map(|o| o.status().head_block_num);
        assert_eq!(head, Some(101));

        // A persisted head older than the pinned anchor is refused.
        let mut ahead = anchor;
        ahead.block_num = 500;
        cfg.trust_anchor = Some(ahead);
        let err = build_context(cfg, AdminAuth::Token(TOKEN.into()))
            .err()
            .expect("rollback behind anchor must be refused");
        assert!(err.to_string().contains("older than pinned"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prr070_trust_anchor_config_roundtrips_through_toml() {
        let dir = test_dir("anchor-toml");
        let devnet = SavannaDevnet::new(Checksum256([0x4c; 32])).unwrap();
        let mut cfg = test_config(&dir);
        cfg.trust_anchor =
            Some(TrustAnchor::from_bootstrap_json(&devnet.genesis_bootstrap_json).unwrap());
        let text = toml::to_string_pretty(&cfg).unwrap();
        assert!(text.contains("[trust_anchor]"), "{text}");
        let back: NetNodeConfig = toml::from_str(&text).unwrap();
        assert_eq!(back.trust_anchor, cfg.trust_anchor);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prr070_bootstrap_json_path_preferred_over_stale_rpc_with_strict_anchor_pinning() {
        use std::sync::atomic::AtomicUsize;

        let dir = test_dir("boot-precedence");
        let chain_id = Checksum256([0x4c; 32]);
        let mut devnet = SavannaDevnet::new(chain_id).unwrap();
        let anchor_100 = TrustAnchor::from_bootstrap_json(&devnet.genesis_bootstrap_json).unwrap();
        assert_eq!(anchor_100.block_num, 100);

        // Produce block #101 and export a valid bootstrap at #101 to simulate an RPC node whose
        // LightProofCache has rolled past the committee's shared pinned trust_anchor (#100).
        let mut obs_101 = SavannaMpcObserver::from_bootstrap_json(
            ObserverConfig::default_for_chain(chain_id),
            &devnet.genesis_bootstrap_json,
        )
        .unwrap();
        let b101 = devnet.produce_block(Vec::new(), true).unwrap();
        obs_101
            .apply_signed_block_bytes(&b101.raw_signed_block)
            .unwrap();
        let rpc_bootstrap_101 = obs_101.export_state_json().unwrap();
        let anchor_101 = TrustAnchor::from_bootstrap_json(&rpc_bootstrap_101).unwrap();
        assert_eq!(anchor_101.block_num, 101);

        // Local mock RPC server always serving the newer #101 bootstrap.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let rpc_addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let rpc_hits = Arc::new(AtomicUsize::new(0));
        let stop_bg = Arc::clone(&stop);
        let hits_bg = Arc::clone(&rpc_hits);
        let body_bg = rpc_bootstrap_101.clone();
        let server = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        hits_bg.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 4096];
                        let _ = stream.read(&mut buf);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body_bg.len(),
                            body_bg
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let boot_100 = dir.join("bootstrap_100.json");
        fs::write(&boot_100, &devnet.genesis_bootstrap_json).unwrap();
        let boot_101 = dir.join("bootstrap_101.json");
        fs::write(&boot_101, &rpc_bootstrap_101).unwrap();

        // 1. Both antelope_rpc_url (serving #101) AND bootstrap_json_path (serving pinned #100)
        //    configured with trust_anchor=#100 -> succeeds from bootstrap_json_path without hitting
        //    RPC, persists state, and keeps antelope_rpc_url available for subsequent sync.
        let mut cfg = test_config(&dir);
        cfg.antelope_rpc_url = Some(format!("http://{rpc_addr}"));
        cfg.bootstrap_json_path = Some(boot_100.to_string_lossy().into_owned());
        cfg.trust_anchor = Some(anchor_100.clone());
        let ctx = build_context(cfg.clone(), AdminAuth::Token(TOKEN.into()))
            .expect("bootstrap_json_path matching pinned trust_anchor must succeed even when RPC serves a newer block");
        let head = lock_observer(&ctx)
            .as_ref()
            .map(|o| o.status().head_block_num);
        assert_eq!(head, Some(100));
        assert_eq!(rpc_hits.load(Ordering::SeqCst), 0);
        assert!(ctx.observer_state_path.exists());
        drop(ctx);

        // 2. Security invariant: trust_anchor is STILL mandatory whenever antelope_rpc_url is set,
        //    even when bootstrap_json_path is also configured.
        let dir_no_anchor = test_dir("boot-precedence-no-anchor");
        let mut no_anchor_cfg = test_config(&dir_no_anchor);
        no_anchor_cfg.antelope_rpc_url = Some(format!("http://{rpc_addr}"));
        no_anchor_cfg.bootstrap_json_path = Some(boot_100.to_string_lossy().into_owned());
        no_anchor_cfg.trust_anchor = None;
        let err = build_context(no_anchor_cfg, AdminAuth::Token(TOKEN.into()))
            .err()
            .expect("antelope_rpc_url without trust_anchor must still fail closed");
        assert!(err.to_string().contains("trust_anchor"), "{err}");

        // 3. Security invariant: a local bootstrap_json_path that does NOT match trust_anchor
        //    fails closed even when antelope_rpc_url is also configured.
        let dir_mismatch = test_dir("boot-precedence-mismatch");
        let mut mismatch_cfg = test_config(&dir_mismatch);
        mismatch_cfg.antelope_rpc_url = Some(format!("http://{rpc_addr}"));
        mismatch_cfg.bootstrap_json_path = Some(boot_101.to_string_lossy().into_owned());
        mismatch_cfg.trust_anchor = Some(anchor_100.clone());
        let err = build_context(mismatch_cfg, AdminAuth::Token(TOKEN.into()))
            .err()
            .expect("mismatched local bootstrap_json_path must fail closed against trust_anchor");
        assert!(err.to_string().contains("trust_anchor"), "{err}");

        // 4. Fallback: when bootstrap_json_path does not exist on disk and RPC serves the pinned
        //    anchor (#101), init_observer falls back to RPC and succeeds.
        let dir_rpc_ok = test_dir("boot-precedence-rpc-ok");
        let mut rpc_ok_cfg = test_config(&dir_rpc_ok);
        rpc_ok_cfg.antelope_rpc_url = Some(format!("http://{rpc_addr}"));
        rpc_ok_cfg.bootstrap_json_path = Some(
            dir_rpc_ok
                .join("missing.json")
                .to_string_lossy()
                .into_owned(),
        );
        rpc_ok_cfg.trust_anchor = Some(anchor_101);
        let ctx_rpc = build_context(rpc_ok_cfg, AdminAuth::Token(TOKEN.into()))
            .expect("missing bootstrap_json_path should fall back to RPC matching trust_anchor");
        let head_rpc = lock_observer(&ctx_rpc)
            .as_ref()
            .map(|o| o.status().head_block_num);
        assert_eq!(head_rpc, Some(101));
        assert_eq!(rpc_hits.load(Ordering::SeqCst), 1);

        // 5. Fallback failure: missing bootstrap_json_path + RPC serving a different block (#101
        //    vs pinned #100) fails closed with both context details.
        let dir_rpc_err = test_dir("boot-precedence-rpc-err");
        let mut rpc_err_cfg = test_config(&dir_rpc_err);
        rpc_err_cfg.antelope_rpc_url = Some(format!("http://{rpc_addr}"));
        rpc_err_cfg.bootstrap_json_path = Some(
            dir_rpc_err
                .join("missing.json")
                .to_string_lossy()
                .into_owned(),
        );
        rpc_err_cfg.trust_anchor = Some(anchor_100);
        let err = build_context(rpc_err_cfg, AdminAuth::Token(TOKEN.into()))
            .err()
            .expect("missing bootstrap_json_path with mismatched RPC must fail closed");
        assert!(err.to_string().contains("bootstrap_json_path"), "{err}");
        assert!(err.to_string().contains("trust_anchor"), "{err}");

        stop.store(true, Ordering::Relaxed);
        let _ = server.join();
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir_no_anchor);
        let _ = fs::remove_dir_all(&dir_mismatch);
        let _ = fs::remove_dir_all(&dir_rpc_ok);
        let _ = fs::remove_dir_all(&dir_rpc_err);
    }

    // ------------------------------- PRR-072 -------------------------------

    fn peer_dkg_r1(id: u16, epoch: u64) -> WireDkgR1Triple {
        let p = vec![1u16, 2, 3];
        WireDkgR1Triple {
            sender: id,
            ecdsa: WireDkgR1Single::from_pkg(
                &DkgParticipant::<Secp256k1>::new(id, 2, p.clone(), epoch)
                    .unwrap()
                    .round1_package(),
            ),
            ed25519: WireDkgR1Single::from_pkg(
                &DkgParticipant::<Ed25519>::new(id, 2, p.clone(), epoch)
                    .unwrap()
                    .round1_package(),
            ),
            bls: WireDkgR1Single::from_pkg(
                &DkgParticipant::<Bls12381G2>::new(id, 2, p, epoch)
                    .unwrap()
                    .round1_package(),
            ),
        }
    }

    /// Starts DKG `session` on `ctx` (participant 1) and returns an honest signed round 1 from
    /// all three committee members.
    fn honest_dkg_round1(ctx: &Arc<NodeContext>, session: &str) -> Vec<SignedMsg<WireDkgR1Triple>> {
        let PeerResponse::DkgR1(own) = dkg_start(ctx, session, 0).unwrap() else {
            panic!("expected DkgR1");
        };
        let mut all = vec![own];
        for id in [2u16, 3] {
            all.push(sign_as(ctx, id, KIND_DKG_R1, session, peer_dkg_r1(id, 0)));
        }
        all
    }

    fn dkg_distribute(
        ctx: &Arc<NodeContext>,
        session: &str,
        r1_all: Vec<SignedMsg<WireDkgR1Triple>>,
    ) -> MpcResult<PeerResponse> {
        handle_peer_rpc(
            ctx,
            2,
            PeerRequest::DkgDistribute {
                session_id: session.into(),
                r1_all,
            },
        )
    }

    #[test]
    fn prr072_relayed_round1_must_be_signed_by_each_sender() {
        let dir = test_dir("echo-sig");
        let ctx = test_ctx(&dir);
        let honest = honest_dkg_round1(&ctx, "s");

        // The coordinator alters participant 2's commitments after they were signed.
        let mut altered = honest.clone();
        altered[1].body.ecdsa.commitments_hex.swap(0, 1);
        let err = dkg_distribute(&ctx, "s", altered).unwrap_err();
        assert!(err.to_string().contains("forged or altered"), "{err}");

        // The coordinator (participant 2) forges participant 3's message with its own key.
        let mut forged = honest.clone();
        forged[2] = sign_as(&ctx, 2, KIND_DKG_R1, "s", peer_dkg_r1(3, 0));
        let err = dkg_distribute(&ctx, "s", forged).unwrap_err();
        assert!(err.to_string().contains("forged or altered"), "{err}");

        // A genuine signature from another session cannot be replayed into this one.
        let mut replayed = honest.clone();
        replayed[1] = sign_as(&ctx, 2, KIND_DKG_R1, "other", honest[1].body.clone());
        let err = dkg_distribute(&ctx, "s", replayed).unwrap_err();
        assert!(err.to_string().contains("forged or altered"), "{err}");

        // Nothing was echoed for the bad transcripts; the honest one is echoed exactly once.
        assert!(lock_state(&ctx).dkg_sessions["s"].transcript.is_none());
        assert!(matches!(
            dkg_distribute(&ctx, "s", honest.clone()),
            Ok(PeerResponse::Echo(_))
        ));
        let mut reordered = honest;
        reordered.swap(1, 2);
        let err = dkg_distribute(&ctx, "s", reordered).unwrap_err();
        assert!(err.to_string().contains("already relayed"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prr072_equivocating_coordinator_is_caught_by_echo_before_shares_are_released() {
        let dir = test_dir("echo-equivocation");
        let ctx = test_ctx(&dir);
        let honest = honest_dkg_round1(&ctx, "s");
        let Ok(PeerResponse::Echo(own)) = dkg_distribute(&ctx, "s", honest.clone()) else {
            panic!("expected echo");
        };
        let own_digest = decode_hex_32(&own.digest_hex).unwrap();
        assert_eq!(
            own_digest,
            transcript_digest(KIND_DKG_R1, "s", &honest).unwrap()
        );
        assert!(
            verify_round_sig(
                &ctx,
                &echo_kind(KIND_DKG_R1),
                "s",
                1,
                &own_digest,
                &own.sig_hex
            )
            .is_ok()
        );

        // Malicious member 2 coordinates and shows participant 3 a round 1 containing a
        // different (validly self-signed) polynomial commitment of its own.
        let mut view3 = honest.clone();
        view3[1] = sign_as(&ctx, 2, KIND_DKG_R1, "s", peer_dkg_r1(2, 0));
        let digest3 = transcript_digest(KIND_DKG_R1, "s", &view3).unwrap();
        assert_ne!(digest3, own_digest);
        let confirm = |echoes: Vec<WireEcho>| {
            handle_peer_rpc(
                &ctx,
                2,
                PeerRequest::DkgEchoConfirm {
                    session_id: "s".into(),
                    echoes,
                },
            )
        };
        let err = confirm(vec![
            own.clone(),
            echo_as(&ctx, 2, KIND_DKG_R1, "s", &own_digest),
            echo_as(&ctx, 3, KIND_DKG_R1, "s", &digest3),
        ])
        .unwrap_err();
        assert!(err.to_string().contains("equivocation"), "{err}");

        // The coordinator cannot paper over it by forging participant 3's echo.
        let mut forged = echo_as(&ctx, 2, KIND_DKG_R1, "s", &own_digest);
        forged.sender = 3;
        let err = confirm(vec![
            own.clone(),
            echo_as(&ctx, 2, KIND_DKG_R1, "s", &own_digest),
            forged,
        ])
        .unwrap_err();
        assert!(err.to_string().contains("forged or altered"), "{err}");

        // Nor by omitting it.
        let err = confirm(vec![
            own.clone(),
            echo_as(&ctx, 2, KIND_DKG_R1, "s", &own_digest),
        ])
        .unwrap_err();
        assert!(err.to_string().contains("missing participants"), "{err}");

        // No secret share was released (self-delivery runs first once confirmation passes).
        {
            let st = lock_state(&ctx);
            let sess = &st.dkg_sessions["s"];
            assert!(!sess.echo_confirmed);
            assert!(sess.inbox_ecdsa.is_empty());
        }
        // Nothing is staged or written without the echo confirmation.
        let err = handle_peer_rpc(
            &ctx,
            2,
            PeerRequest::DkgFinalize {
                session_id: "s".into(),
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("echo-confirmed"), "{err}");
        assert!(lock_state(&ctx).pending.is_none());
        assert!(!ctx.vault_path.exists());
        assert!(!pending_vault_path(&ctx.vault_path).exists());

        // Matching signed echoes from the whole committee pass.
        assert!(
            verify_echoes(
                &ctx,
                KIND_DKG_R1,
                "s",
                &own_digest,
                &[
                    own,
                    echo_as(&ctx, 2, KIND_DKG_R1, "s", &own_digest),
                    echo_as(&ctx, 3, KIND_DKG_R1, "s", &own_digest),
                ],
            )
            .is_ok()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prr072_triple_commit_requires_signed_commitments_and_matching_echoes() {
        let dir = test_dir("triple-echo");
        let ctx = test_ctx(&dir);
        let honest = seed_triple_session(&ctx, "s");

        let mut forged = honest.clone();
        forged[1].body.a.swap(0, 1);
        let err = sacrifice_open(&ctx, "s", forged).unwrap_err();
        assert!(err.to_string().contains("forged or altered"), "{err}");

        let Ok(PeerResponse::TripleRho { rho, echo }) = sacrifice_open(&ctx, "s", honest.clone())
        else {
            panic!("expected rho");
        };
        assert!(verify_signed(&ctx, KIND_TRIPLE_RHO, "s", 1, &rho).is_ok());
        let err = sacrifice_open(&ctx, "s", honest).unwrap_err();
        assert!(err.to_string().contains("already opened"), "{err}");

        // Participant 3 was shown a different commitment transcript.
        let digest = decode_hex_32(&echo.digest_hex).unwrap();
        let rho_as = |id: u16| {
            sign_as(
                &ctx,
                id,
                KIND_TRIPLE_RHO,
                "s",
                WireRho {
                    sender: id,
                    rho_i_hex: Secp256k1::scalar_to_hex(&K1Scalar::ONE),
                },
            )
        };
        let err = handle_peer_rpc(
            &ctx,
            2,
            PeerRequest::TripleCommit {
                session_id: "s".into(),
                rho_shares: vec![rho, rho_as(2), rho_as(3)],
                echoes: vec![
                    echo,
                    echo_as(&ctx, 2, KIND_TRIPLE_COMMITS, "s", &digest),
                    echo_as(&ctx, 3, KIND_TRIPLE_COMMITS, "s", &[0x55; 32]),
                ],
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("equivocation"), "{err}");
        assert!(lock_state(&ctx).triples.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    // ------------------------------- PRR-071 -------------------------------

    fn bundles_from(
        k1: Vec<KeyShare<Secp256k1>>,
        ed: Vec<KeyShare<Ed25519>>,
        bls: Vec<KeyShare<Bls12381G2>>,
    ) -> Vec<NodeKeyBundle> {
        k1.into_iter()
            .zip(ed)
            .zip(bls)
            .map(|((k1, ed), bls)| NodeKeyBundle {
                participant_id: k1.participant_id,
                threshold: 2,
                participants: vec![1, 2, 3],
                epoch: k1.epoch,
                committee_peers: Vec::new(),
                ecdsa: k1,
                ed25519: ed,
                bls,
            })
            .collect()
    }

    /// All three participants' bundles of one DKG outcome.
    fn committee(epoch: u64) -> Vec<NodeKeyBundle> {
        let p = [1u16, 2, 3];
        bundles_from(
            run_pedersen_dkg::<Secp256k1>(2, &p, epoch).unwrap(),
            run_pedersen_dkg::<Ed25519>(2, &p, epoch).unwrap(),
            run_pedersen_dkg::<Bls12381G2>(2, &p, epoch).unwrap(),
        )
    }

    fn refreshed(b: &[NodeKeyBundle]) -> Vec<NodeKeyBundle> {
        let k1: Vec<_> = b.iter().map(|x| x.ecdsa.clone()).collect();
        let ed: Vec<_> = b.iter().map(|x| x.ed25519.clone()).collect();
        let bls: Vec<_> = b.iter().map(|x| x.bls.clone()).collect();
        bundles_from(
            proactive_refresh(&k1, 2).unwrap(),
            proactive_refresh(&ed, 2).unwrap(),
            proactive_refresh(&bls, 2).unwrap(),
        )
    }

    fn refresh_start(ctx: &Arc<NodeContext>, session: &str, base: &str) -> MpcResult<PeerResponse> {
        handle_peer_rpc(
            ctx,
            2,
            PeerRequest::RefreshStart {
                session_id: session.into(),
                new_threshold: 2,
                base_fingerprint_hex: base.into(),
            },
        )
    }

    fn commit(
        ctx: &Arc<NodeContext>,
        session: &str,
        fingerprint: &[u8; 32],
        acks: Vec<WirePrepareAck>,
    ) -> MpcResult<PeerResponse> {
        handle_peer_rpc(
            ctx,
            2,
            PeerRequest::CeremonyCommit {
                session_id: session.into(),
                fingerprint_hex: hex::encode(fingerprint),
                acks,
            },
        )
    }

    /// Installs participant 1's epoch-0 bundle as committed keys + vault and stages the refreshed
    /// epoch-1 bundle as session `r1`. Returns `(old fingerprint, new fingerprint, prepared)`.
    fn stage_refresh(ctx: &Arc<NodeContext>) -> ([u8; 32], [u8; 32], WirePrepared) {
        let old = committee(0);
        let new = refreshed(&old);
        let (fp_old, fp_new) = (key_fingerprint(&old[0]), key_fingerprint(&new[0]));
        let old1 = old.into_iter().next().unwrap();
        let new1 = new.into_iter().next().unwrap();
        save_encrypted_vault(&ctx.vault_path, &ctx.vault_passphrase, &old1).unwrap();
        let mut st = lock_state(ctx);
        st.keys = Some(old1);
        let prepared =
            stage_pending_epoch(ctx, &mut st, "r1".into(), CeremonyKind::Refresh, new1).unwrap();
        (fp_old, fp_new, prepared)
    }

    #[test]
    fn prr071_key_fingerprint_is_committee_wide_and_outcome_specific() {
        let c = committee(0);
        assert_eq!(key_fingerprint(&c[0]), key_fingerprint(&c[1]));
        assert_eq!(key_fingerprint(&c[1]), key_fingerprint(&c[2]));
        let r = refreshed(&c);
        assert_eq!(key_fingerprint(&r[0]), key_fingerprint(&r[2]));
        // Same group keys, new epoch and share polynomial.
        assert_eq!(r[0].ecdsa.group_public_key, c[0].ecdsa.group_public_key);
        assert_ne!(key_fingerprint(&r[0]), key_fingerprint(&c[0]));
        // Two concurrent refreshes of the same epoch have distinguishable outcomes.
        let r2 = refreshed(&c);
        assert_eq!(r2[0].epoch, r[0].epoch);
        assert_ne!(key_fingerprint(&r2[0]), key_fingerprint(&r[0]));
    }

    #[test]
    fn prr071_one_key_ceremony_at_a_time_and_refresh_pins_the_base_epoch() {
        let dir = test_dir("serialize");
        let ctx = test_ctx(&dir);
        let mine = committee(0).into_iter().next().unwrap();
        let fp = hex::encode(key_fingerprint(&mine));
        lock_state(&ctx).keys = Some(mine);

        let err = refresh_start(&ctx, "a", &hex::encode([0u8; 32])).unwrap_err();
        assert!(err.to_string().contains("same committed epoch"), "{err}");
        assert!(matches!(
            refresh_start(&ctx, "a", &fp),
            Ok(PeerResponse::RefreshR1(_))
        ));

        // A second concurrent refresh (e.g. from another coordinator) is refused, as is a re-key
        // DKG, and the re-key arm is not consumed by the refusal.
        let err = refresh_start(&ctx, "b", &fp).unwrap_err();
        assert!(err.to_string().contains("still in progress"), "{err}");
        lock_state(&ctx).rekey_arm = Some(RekeyArm {
            epoch: 1,
            expires_at: Instant::now() + REKEY_ARM_TTL,
        });
        let err = dkg_start(&ctx, "c", 1).unwrap_err();
        assert!(err.to_string().contains("still in progress"), "{err}");
        assert!(lock_state(&ctx).rekey_arm.is_some());

        // A coordinator abort releases the node.
        handle_peer_rpc(
            &ctx,
            2,
            PeerRequest::CeremonyAbort {
                session_id: "a".into(),
            },
        )
        .unwrap();
        assert!(refresh_start(&ctx, "b", &fp).is_ok());

        // An abandoned session expires instead of blocking forever.
        if let Some(old) = Instant::now().checked_sub(CEREMONY_SESSION_TTL + Duration::from_secs(1))
        {
            lock_state(&ctx)
                .refresh_sessions
                .get_mut("b")
                .unwrap()
                .started = old;
            assert!(refresh_start(&ctx, "c", &fp).is_ok());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prr071_epoch_switch_is_two_phase_and_keeps_old_share_until_commit() {
        let dir = test_dir("two-phase");
        let ctx = test_ctx(&dir);
        let (fp_old, fp_new, prepared) = stage_refresh(&ctx);
        let old_vault = fs::read(&ctx.vault_path).unwrap();
        assert_eq!(prepared.epoch, 1);
        assert!(verify_prepare_ack(&ctx, "r1", &fp_new, &prepared.ack).is_ok());

        // Phase 1 leaves the committed vault and keys untouched.
        assert!(pending_vault_path(&ctx.vault_path).exists());
        assert!(pending_meta_path(&ctx.vault_path).exists());
        assert_eq!(
            load_encrypted_vault(&ctx.vault_path, &ctx.vault_passphrase)
                .unwrap()
                .epoch,
            0
        );
        let Ok(PeerResponse::Pong {
            epoch,
            key_fingerprint_hex,
            pending_epoch,
            ..
        }) = handle_peer_rpc(&ctx, 2, PeerRequest::Ping)
        else {
            panic!("expected pong");
        };
        assert_eq!((epoch, pending_epoch), (0, Some(1)));
        assert_eq!(key_fingerprint_hex, Some(hex::encode(fp_old)));

        // No other key ceremony while an epoch is staged.
        let err = refresh_start(&ctx, "x", &hex::encode(fp_old)).unwrap_err();
        assert!(
            err.to_string().contains("awaiting its commit decision"),
            "{err}"
        );

        // Commit needs every participant's signed prepare of the same epoch.
        let own = prepared.ack;
        let err = commit(
            &ctx,
            "r1",
            &fp_new,
            vec![own.clone(), ack_as(&ctx, 2, "r1", &fp_new)],
        )
        .unwrap_err();
        assert!(err.to_string().contains("missing participants"), "{err}");
        let err = commit(
            &ctx,
            "r1",
            &fp_new,
            vec![
                own.clone(),
                ack_as(&ctx, 2, "r1", &fp_new),
                ack_as(&ctx, 3, "r1", &fp_old),
            ],
        )
        .unwrap_err();
        assert!(err.to_string().contains("different key epoch"), "{err}");
        let err = commit(&ctx, "r1", &fp_old, vec![]).unwrap_err();
        assert!(err.to_string().contains("no staged epoch"), "{err}");
        assert_eq!(fs::read(&ctx.vault_path).unwrap(), old_vault);
        assert!(lock_state(&ctx).pending.is_some());

        // Full certificate: atomic switch.
        let acks = vec![
            own,
            ack_as(&ctx, 2, "r1", &fp_new),
            ack_as(&ctx, 3, "r1", &fp_new),
        ];
        assert!(matches!(
            commit(&ctx, "r1", &fp_new, acks.clone()),
            Ok(PeerResponse::Committed { epoch: 1, .. })
        ));
        let on_disk = load_encrypted_vault(&ctx.vault_path, &ctx.vault_passphrase).unwrap();
        assert_eq!(key_fingerprint(&on_disk), fp_new);
        assert!(!pending_vault_path(&ctx.vault_path).exists());
        assert!(!pending_meta_path(&ctx.vault_path).exists());
        assert!(commit_record_path(&ctx.vault_path).exists());
        {
            let st = lock_state(&ctx);
            assert!(st.pending.is_none());
            assert_eq!(st.keys.as_ref().map(key_fingerprint), Some(fp_new));
        }
        // Idempotent retry, and the node proves the commit to anyone who asks.
        assert!(matches!(
            commit(&ctx, "r1", &fp_new, acks),
            Ok(PeerResponse::Committed { epoch: 1, .. })
        ));
        let Ok(PeerResponse::Vote(CeremonyVote::Committed { acks: cert })) = handle_peer_rpc(
            &ctx,
            3,
            PeerRequest::CeremonyStatus {
                session_id: "r1".into(),
                fingerprint_hex: hex::encode(fp_new),
            },
        ) else {
            panic!("expected committed vote");
        };
        assert!(verify_commit_certificate(&ctx, "r1", &fp_new, &cert).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prr071_restart_recovers_a_staged_epoch_deterministically() {
        let dir = test_dir("recover");
        let ctx = test_ctx(&dir);
        let (_, fp_new, _) = stage_refresh(&ctx);
        drop(ctx);

        // (a) Restart while staged: committed keys stay at the old epoch and the stage is
        // restored and flagged for immediate resolution with the committee.
        let ctx = test_ctx(&dir);
        {
            let st = lock_state(&ctx);
            assert_eq!(st.keys.as_ref().map(|k| k.epoch), Some(0));
            let p = st.pending.as_ref().expect("stage restored");
            assert_eq!((p.session_id.as_str(), p.bundle.epoch), ("r1", 1));
            assert_eq!(p.fingerprint, fp_new);
            assert!(p.resolve_now);
        }

        // (b) Crash after persisting the commit certificate but before the vault switch: the
        // node finishes the commit from its own certificate without contacting anyone.
        let record = CommitRecord {
            session_id: "r1".into(),
            fingerprint_hex: hex::encode(fp_new),
            acks: (1u16..=3)
                .map(|id| ack_as(&ctx, id, "r1", &fp_new))
                .collect(),
        };
        write_json_atomic(&commit_record_path(&ctx.vault_path), &record).unwrap();
        drop(ctx);
        let ctx = test_ctx(&dir);
        assert_eq!(try_resolve_pending(&ctx).unwrap(), Some(true));
        assert_eq!(
            lock_state(&ctx).keys.as_ref().map(key_fingerprint),
            Some(fp_new)
        );
        assert!(!pending_vault_path(&ctx.vault_path).exists());

        // (c) Crash after the vault switch but before the marker was removed: cleaned up.
        let meta = PendingMeta {
            session_id: "r1".into(),
            kind: CeremonyKind::Refresh,
            epoch: 1,
            fingerprint_hex: hex::encode(fp_new),
        };
        write_json_atomic(&pending_meta_path(&ctx.vault_path), &meta).unwrap();
        drop(ctx);
        let ctx = test_ctx(&dir);
        assert!(lock_state(&ctx).pending.is_none());
        assert!(!pending_meta_path(&ctx.vault_path).exists());

        // (d) A staged vault without a marker was never acknowledged: discarded.
        let stray = committee(0).into_iter().next().unwrap();
        save_encrypted_vault(
            &pending_vault_path(&ctx.vault_path),
            &ctx.vault_passphrase,
            &stray,
        )
        .unwrap();
        drop(ctx);
        let ctx = test_ctx(&dir);
        assert!(lock_state(&ctx).pending.is_none());
        assert!(!pending_vault_path(&ctx.vault_path).exists());
        assert_eq!(
            lock_state(&ctx).keys.as_ref().map(key_fingerprint),
            Some(fp_new)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prr071_cooperative_termination_is_deterministic() {
        let dir = test_dir("terminate");
        let ctx = test_ctx(&dir);
        let (fp_old, fp_new, prepared) = stage_refresh(&ctx);
        let own = prepared.ack;
        let vote = |v: CeremonyVote| -> MpcResult<PeerResponse> { Ok(PeerResponse::Vote(v)) };
        let prepared_by = |id: u16| {
            vote(CeremonyVote::Prepared {
                ack: ack_as(&ctx, id, "r1", &fp_new),
            })
        };
        let unreachable = || Err(MpcError::Protocol("unreachable".into()));
        let resolve = |votes| resolve_from_votes(&ctx, "r1", &fp_new, own.clone(), votes);

        // Everyone prepared: the only possible outcome is commit (coordinator not needed).
        match resolve(vec![(2, prepared_by(2)), (3, prepared_by(3))]) {
            Resolution::Commit(acks) => assert_eq!(acks.len(), 3),
            other => panic!("expected commit, got {other:?}"),
        }
        // Someone never prepared: abort, even if others did.
        assert!(matches!(
            resolve(vec![(2, prepared_by(2)), (3, vote(CeremonyVote::Aborted))]),
            Resolution::Abort
        ));
        // A proven commit wins.
        let cert: Vec<_> = (1u16..=3)
            .map(|id| ack_as(&ctx, id, "r1", &fp_new))
            .collect();
        assert!(matches!(
            resolve(vec![
                (2, vote(CeremonyVote::Committed { acks: cert })),
                (3, unreachable()),
            ]),
            Resolution::Commit(_)
        ));
        // Unproven claims and unreachable peers leave it undecided.
        assert!(matches!(
            resolve(vec![
                (
                    2,
                    vote(CeremonyVote::Committed {
                        acks: vec![own.clone()]
                    })
                ),
                (3, unreachable()),
            ]),
            Resolution::Undecided
        ));
        assert!(matches!(
            resolve(vec![(2, prepared_by(3)), (3, unreachable())]),
            Resolution::Undecided
        ));

        // This node's own votes.
        {
            let mut st = lock_state(&ctx);
            let pubkeys = st.committee.peer_pubkeys.clone();
            let CeremonyVote::Prepared { ack } = ceremony_vote(&ctx, &mut st, "r1", &fp_new) else {
                panic!("expected prepared vote");
            };
            assert!(verify_prepare_ack_with(&ctx, &pubkeys, "r1", &fp_new, &ack).is_ok());
            assert!(matches!(
                ceremony_vote(&ctx, &mut st, "r1", &fp_old),
                CeremonyVote::Aborted
            ));
            discard_pending_epoch(&ctx, &mut st);
        }
        assert!(!pending_vault_path(&ctx.vault_path).exists());
        assert_eq!(
            load_encrypted_vault(&ctx.vault_path, &ctx.vault_passphrase)
                .unwrap()
                .epoch,
            0
        );

        // An unprepared participant asked about a session votes abort and can never prepare it.
        assert!(refresh_start(&ctx, "x", &hex::encode(fp_old)).is_ok());
        let Ok(PeerResponse::Vote(CeremonyVote::Aborted)) = handle_peer_rpc(
            &ctx,
            3,
            PeerRequest::CeremonyStatus {
                session_id: "x".into(),
                fingerprint_hex: hex::encode(fp_new),
            },
        ) else {
            panic!("expected abort vote");
        };
        let err = handle_peer_rpc(
            &ctx,
            2,
            PeerRequest::RefreshFinalize {
                session_id: "x".into(),
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("unknown refresh session"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prr071_signing_peers_refuse_a_mismatched_key_epoch() {
        let dir = test_dir("sign-epoch");
        let ctx = test_ctx(&dir);
        let c = committee(0);
        let other = hex::encode(key_fingerprint(&refreshed(&c)[0]));
        let mine = c.into_iter().next().unwrap();
        let fp = hex::encode(key_fingerprint(&mine));
        lock_state(&ctx).keys = Some(mine);
        let frost_r1 = |session: &str, fp: &str| {
            handle_peer_rpc(
                &ctx,
                2,
                PeerRequest::FrostR1 {
                    session_id: session.into(),
                    key_fingerprint_hex: fp.into(),
                },
            )
        };
        assert!(matches!(
            frost_r1("ok", &fp),
            Ok(PeerResponse::FrostR1Reply(_))
        ));
        let err = frost_r1("stale", &other).unwrap_err();
        assert!(err.to_string().contains("key epoch mismatch"), "{err}");
        let err = handle_peer_rpc(
            &ctx,
            2,
            PeerRequest::EcdsaR1 {
                session_id: "e".into(),
                key_fingerprint_hex: other.clone(),
                signers: vec![1, 2],
                triple1_id_hex: hex::encode([1u8; 32]),
                triple2_id_hex: hex::encode([2u8; 32]),
                caller: "alice".into(),
                path: "p".into(),
                msg_hash_hex: hex::encode([3u8; 32]),
                proof_gate: None,
                eosio_canonical: false,
                noncanonical_evidence: None,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("key epoch mismatch"), "{err}");
        let eph = crate::ckd_bls::CkdEphemeralKeypair::generate().unwrap();
        let err = handle_peer_rpc(
            &ctx,
            2,
            PeerRequest::CkdEval {
                key_fingerprint_hex: other,
                signers: vec![1, 2],
                caller: "alice".into(),
                path: "p".into(),
                a_g1_hex: hex::encode(bls12_381::G1Affine::from(eph.public.a_g1).to_compressed()),
                a_g2_hex: Bls12381G2::point_to_hex(&eph.public.a_g2),
                proof_gate: None,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("key epoch mismatch"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    // ------------------------------- PRR-017 -------------------------------

    #[test]
    fn prr017_peer_gate_binds_ckd_blinding_key_to_the_finalized_request() {
        use crate::ckd_bls::CkdEphemeralKeypair;
        use crate::observer::SignActionPayload;

        let dir = test_dir("ckd-bind");
        let chain_id = Checksum256([0x4c; 32]);
        let mut devnet = SavannaDevnet::new(chain_id).unwrap();
        let boot = dir.join("bootstrap.json");
        fs::write(&boot, &devnet.genesis_bootstrap_json).unwrap();
        let mut cfg = test_config(&dir);
        cfg.bootstrap_json_path = Some(boot.to_string_lossy().into_owned());
        let ctx = Arc::new(build_context(cfg, AdminAuth::Token(TOKEN.into())).unwrap());
        let mine = committee(0).into_iter().next().unwrap();
        let fp = hex::encode(key_fingerprint(&mine));
        lock_state(&ctx).keys = Some(mine);

        // The requester commits to its own blinding key in the on-chain request.
        let victim = CkdEphemeralKeypair::generate().unwrap();
        let payload = SignActionPayload {
            caller: Name::from_str("alice").unwrap(),
            domain_id: DOMAIN_CKD_BLS12381,
            path: "tee/0".into(),
            payload_hash: Checksum256(victim.public.request_payload_hash()),
            callback_contract: Name::from_raw(0),
            callback_action: Name::from_raw(0),
        };
        let b101 = devnet
            .produce_block(
                vec![(
                    SavannaDevnet::build_sign_action(&payload).unwrap(),
                    Vec::new(),
                )],
                false,
            )
            .unwrap();
        let b102 = devnet.produce_block(Vec::new(), true).unwrap();
        let b103 = devnet.produce_block(Vec::new(), true).unwrap();
        for b in [&b101, &b102, &b103] {
            handle_peer_rpc(
                &ctx,
                2,
                PeerRequest::SyncBlock {
                    raw_signed_block_hex: Some(hex::encode(&b.raw_signed_block)),
                    block_num: None,
                },
            )
            .unwrap();
        }
        let gate = WireProofGate {
            envelope: devnet.build_sign_proof_envelope(101, 0).unwrap(),
            ed25519_message_hex: None,
        };
        let ckd_eval = |key: &CkdPublicBlindingKey| {
            handle_peer_rpc(
                &ctx,
                2,
                PeerRequest::CkdEval {
                    key_fingerprint_hex: fp.clone(),
                    signers: vec![1, 2],
                    caller: "alice".into(),
                    path: "tee/0".into(),
                    a_g1_hex: hex::encode(bls12_381::G1Affine::from(key.a_g1).to_compressed()),
                    a_g2_hex: Bls12381G2::point_to_hex(&key.a_g2),
                    proof_gate: Some(gate.clone()),
                },
            )
        };

        // A front-runner replaying the public proof with its own key gets nothing, and does not
        // burn the requester's replay slot.
        let thief = CkdEphemeralKeypair::generate().unwrap();
        let err = ckd_eval(&thief.public).unwrap_err();
        assert!(err.to_string().contains("not bound"), "{err}");
        assert!(matches!(
            ckd_eval(&victim.public),
            Ok(PeerResponse::CkdEvalReply { .. })
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    // ------------------------- EOSIO-canonical Domain 0 retries -------------------------

    #[test]
    #[allow(clippy::too_many_lines)]
    fn eosio_canonical_retry_ledger_admits_only_justified_bounded_resigns() {
        use crate::ecdsa_threshold::dealer_beaver_triple_for_tests;
        use crate::observer::SignActionPayload;

        const REQUESTS: usize = 24;
        let dir = test_dir("canonical-retry");
        let chain_id = Checksum256([0x4c; 32]);
        let mut devnet = SavannaDevnet::new(chain_id).unwrap();
        let boot = dir.join("bootstrap.json");
        fs::write(&boot, &devnet.genesis_bootstrap_json).unwrap();
        let mut cfg = test_config(&dir);
        cfg.bootstrap_json_path = Some(boot.to_string_lossy().into_owned());
        let ctx = Arc::new(build_context(cfg, AdminAuth::Token(TOKEN.into())).unwrap());
        let c = committee(0);
        let fp = hex::encode(key_fingerprint(&c[0]));
        let k1: BTreeMap<u16, KeyShare<Secp256k1>> = c
            .iter()
            .map(|b| (b.ecdsa.participant_id, b.ecdsa.clone()))
            .collect();
        let root = k1[&1].group_public_key;
        lock_state(&ctx).keys = c.into_iter().next();
        let caller = Name::from_str("alice").unwrap();
        let path = "antelope/0";
        let tweak = derive_tweak(&chain_id, caller, path);

        // Many finalized Domain 0 requests, so both canonical and non-canonical first attempts
        // occur (each is ~50%).
        let actions = (0..REQUESTS)
            .map(|i| {
                let payload = SignActionPayload {
                    caller,
                    domain_id: DOMAIN_ECDSA_SECP256K1,
                    path: path.into(),
                    payload_hash: Checksum256([u8::try_from(i).unwrap() + 1; 32]),
                    callback_contract: Name::from_raw(0),
                    callback_action: Name::from_raw(0),
                };
                (
                    SavannaDevnet::build_sign_action(&payload).unwrap(),
                    Vec::new(),
                )
            })
            .collect();
        let b101 = devnet.produce_block(actions, false).unwrap();
        let b102 = devnet.produce_block(Vec::new(), true).unwrap();
        let b103 = devnet.produce_block(Vec::new(), true).unwrap();
        for b in [&b101, &b102, &b103] {
            handle_peer_rpc(
                &ctx,
                2,
                PeerRequest::SyncBlock {
                    raw_signed_block_hex: Some(hex::encode(&b.raw_signed_block)),
                    block_num: None,
                },
            )
            .unwrap();
        }

        // One full attempt: this node (participant 1) through its peer RPCs, participant 2
        // in-process, each with its share of a fresh never-used triple pair.
        let mut session_n = 0u32;
        let mut attempt = |i: usize,
                           eosio_canonical: bool,
                           evidence: Option<EcdsaSignature>|
         -> MpcResult<EcdsaSignature> {
            session_n += 1;
            let session = format!("ecdsa-{session_n}");
            let msg = [u8::try_from(i).unwrap() + 1; 32];
            let gate = WireProofGate {
                envelope: devnet.build_sign_proof_envelope(101, i).unwrap(),
                ed25519_message_hex: None,
            };
            let mut t1 = dealer_beaver_triple_for_tests(2, &[1, 2, 3]).unwrap();
            let mut t2 = dealer_beaver_triple_for_tests(2, &[1, 2, 3]).unwrap();
            let (p1, p2) = (t1.remove(&1).unwrap(), t2.remove(&1).unwrap());
            let (id1, id2) = (p1.triple_id, p2.triple_id);
            {
                let mut st = lock_state(&ctx);
                st.triples.insert(id1, p1);
                st.triples.insert(id2, p2);
                st.triple_order.extend([id1, id2]);
            }
            let r1 = handle_peer_rpc(
                &ctx,
                2,
                PeerRequest::EcdsaR1 {
                    session_id: session.clone(),
                    key_fingerprint_hex: fp.clone(),
                    signers: vec![1, 2],
                    triple1_id_hex: hex::encode(id1),
                    triple2_id_hex: hex::encode(id2),
                    caller: caller.to_string(),
                    path: path.into(),
                    msg_hash_hex: hex::encode(msg),
                    proof_gate: Some(gate),
                    eosio_canonical,
                    noncanonical_evidence: evidence,
                },
            );
            let w1 = match r1 {
                Ok(PeerResponse::EcdsaR1Reply(w)) => w,
                Ok(_) => panic!("unexpected R1 reply"),
                Err(e) => {
                    // A refused round 1 must not consume this node's triples.
                    let st = lock_state(&ctx);
                    assert!(st.triples.contains_key(&id1) && st.triples.contains_key(&id2));
                    return Err(e);
                }
            };
            let sess: [u8; 32] = Sha256::digest(session.as_bytes()).into();
            let (s2, m2) = ecdsa_sign_round1(
                &k1[&2],
                t1.remove(&2).unwrap(),
                t2.remove(&2).unwrap(),
                &[1, 2],
                sess,
                &msg,
                &tweak,
            )?;
            let r1_msgs = vec![w1.to_msg()?, m2];
            let Ok(PeerResponse::EcdsaR2Reply(w2)) = handle_peer_rpc(
                &ctx,
                2,
                PeerRequest::EcdsaR2 {
                    session_id: session.clone(),
                    r1_msgs: r1_msgs.iter().map(WireEcdsaR1::from_msg).collect(),
                },
            ) else {
                panic!("R2 failed");
            };
            let (s2, m2) = ecdsa_sign_round2(s2, &r1_msgs)?;
            let r2_msgs = vec![w2.to_msg()?, m2];
            let Ok(PeerResponse::EcdsaR3Reply(w3)) = handle_peer_rpc(
                &ctx,
                2,
                PeerRequest::EcdsaR3 {
                    session_id: session,
                    r2_msgs: r2_msgs.iter().map(WireEcdsaR2::from_msg).collect(),
                },
            ) else {
                panic!("R3 failed");
            };
            let o2 = ecdsa_sign_round3(s2, &r2_msgs)?;
            ecdsa_combine_and_verify(&root, &tweak, &msg, &[1, 2], &[w3.to_out()?, o2])
        };

        let mut saw_canonical_first = false;
        let mut saw_noncanonical_first = false;
        for i in 0..REQUESTS {
            let first = attempt(i, true, None).unwrap();
            let gseq = devnet
                .build_sign_proof_envelope(101, i)
                .unwrap()
                .receipt
                .global_sequence;
            let key = (101u32, gseq);
            assert_eq!(
                lock_state(&ctx).canonical_retries[&key].last_r,
                Some(first.r)
            );
            // Plain replays of the observed request are still refused.
            let err = attempt(i, true, None).unwrap_err();
            assert!(err.to_string().contains("duplicate"), "{err}");
            let err = attempt(i, false, Some(first.clone())).unwrap_err();
            assert!(err.to_string().contains("duplicate"), "{err}");

            if is_eosio_canonical(&first) {
                if !saw_canonical_first {
                    saw_canonical_first = true;
                    let err = attempt(i, true, Some(first)).unwrap_err();
                    assert!(err.to_string().contains("already canonical"), "{err}");
                }
                continue;
            }
            if saw_noncanonical_first {
                continue;
            }
            saw_noncanonical_first = true;

            // Evidence that is not this peer's latest attempt is refused.
            let mut forged = first.clone();
            forged.r[31] ^= 1;
            let err = attempt(i, true, Some(forged)).unwrap_err();
            assert!(err.to_string().contains("latest attempt"), "{err}");

            // Justified retries proceed with fresh triples and fresh nonces until canonical.
            let mut prev = first;
            let mut rs = BTreeSet::from([prev.r]);
            let canonical = loop {
                let next = attempt(i, true, Some(prev.clone())).unwrap();
                assert!(rs.insert(next.r), "nonce reused across attempts");
                // Stale evidence (the attempt before) can never be replayed.
                let err = attempt(i, true, Some(prev)).unwrap_err();
                assert!(err.to_string().contains("latest attempt"), "{err}");
                if is_eosio_canonical(&next) {
                    break next;
                }
                prev = next;
            };
            let err = attempt(i, true, Some(canonical)).unwrap_err();
            assert!(err.to_string().contains("already canonical"), "{err}");
            assert_eq!(lock_state(&ctx).canonical_retries[&key].attempts, rs.len());

            // The per-request budget is a hard cap.
            let last = rs.len();
            assert!(last < MAX_EOSIO_CANONICAL_ATTEMPTS);
            lock_state(&ctx)
                .canonical_retries
                .get_mut(&key)
                .unwrap()
                .attempts = MAX_EOSIO_CANONICAL_ATTEMPTS;
            let mut noncanonical = None;
            for _ in 0..64 {
                let t = dealer_beaver_triple_for_tests(2, &[1, 2, 3]).unwrap();
                let u = dealer_beaver_triple_for_tests(2, &[1, 2, 3]).unwrap();
                let sig = crate::ecdsa_threshold::sign_threshold_ecdsa(
                    &k1,
                    t,
                    u,
                    &[1, 3],
                    &[u8::try_from(i).unwrap() + 1; 32],
                    &tweak,
                )
                .unwrap();
                if !is_eosio_canonical(&sig) {
                    noncanonical = Some(sig);
                    break;
                }
            }
            let evidence = noncanonical.unwrap();
            lock_state(&ctx)
                .canonical_retries
                .get_mut(&key)
                .unwrap()
                .last_r = Some(evidence.r);
            let err = attempt(i, true, Some(evidence)).unwrap_err();
            assert!(err.to_string().contains("budget exhausted"), "{err}");
        }
        assert!(saw_canonical_first && saw_noncanonical_first);
        let _ = fs::remove_dir_all(&dir);
    }

    // ------------------------- Dynamic Committee Resharing -------------------------

    fn five_peers() -> Vec<PeerEntry> {
        (1u16..=5)
            .map(|id| PeerEntry {
                participant_id: id,
                addr: format!("127.0.0.1:{}", 21000 + id),
                public_key: peer_secret(id).public_key().to_prefixed_hex(),
            })
            .collect()
    }

    fn root_keys_of(b: &NodeKeyBundle) -> ReshareRootKeys {
        ReshareRootKeys {
            ecdsa_hex: Secp256k1::point_to_hex(&b.ecdsa.group_public_key),
            ed25519_hex: Ed25519::point_to_hex(&b.ed25519.group_public_key),
            bls_hex: Bls12381G2::point_to_hex(&b.bls.group_public_key),
        }
    }

    #[test]
    fn reshare_control_routes_require_bearer_auth_confirm_epoch_guard_and_toml_plan_roundtrip() {
        let dir = test_dir("reshare-guards");
        let ctx = test_ctx(&dir);
        assert!(route_requires_admin(&ctx, "POST", "/v1/mpc/reshare/arm"));
        assert!(route_requires_admin(&ctx, "POST", "/v1/mpc/reshare"));

        let c = committee(0);
        let rk = root_keys_of(&c[0]);
        let mine = c.into_iter().next().unwrap();
        save_encrypted_vault(&ctx.vault_path, &ctx.vault_passphrase, &mine).unwrap();
        lock_state(&ctx).keys = Some(mine);

        let peers5 = five_peers();
        let mut plan = ResharePlan {
            target_epoch: 1,
            old_threshold: Some(2),
            dealers: vec![1, 2, 3],
            new_threshold: 3,
            new_peers: peers5.clone(),
            old_peers: Vec::new(),
            expected_root_keys: Some(rk.clone()),
            confirm: false,
        };

        // TOML serialization round-trip used by `antelope-mpc reshare-arm/exec --plan`.
        let toml_text = toml::to_string_pretty(&plan).unwrap();
        let from_toml: ResharePlan = toml::from_str(&toml_text).unwrap();
        assert_eq!(from_toml, plan);

        // Missing confirm=true is rejected on both arm and execute.
        let (code, body) = http_reshare_arm(&ctx, &serde_json::to_vec(&plan).unwrap());
        assert_eq!(code, 400, "{body}");
        assert!(body["error"].as_str().unwrap().contains("confirm"));
        assert!(orchestrate_reshare(&ctx, &plan).is_err());

        // Wrong target_epoch (replay of 0 or skip to 2) is rejected.
        plan.confirm = true;
        plan.target_epoch = 0;
        assert_eq!(
            http_reshare_arm(&ctx, &serde_json::to_vec(&plan).unwrap()).0,
            400
        );
        plan.target_epoch = 2;
        assert_eq!(
            http_reshare_arm(&ctx, &serde_json::to_vec(&plan).unwrap()).0,
            400
        );

        // Mismatched expected_root_keys is rejected.
        plan.target_epoch = 1;
        let mut bad_rk = rk.clone();
        bad_rk.ecdsa_hex = Secp256k1::point_to_hex(&Secp256k1::generator());
        plan.expected_root_keys = Some(bad_rk);
        assert_eq!(
            http_reshare_arm(&ctx, &serde_json::to_vec(&plan).unwrap()).0,
            400
        );

        // Valid plan arms once cleanly.
        plan.expected_root_keys = Some(rk);
        let (code, resp) = http_reshare_arm(&ctx, &serde_json::to_vec(&plan).unwrap());
        assert_eq!(code, 200, "{resp}");
        assert_eq!(resp["armed"], true);
        assert_eq!(resp["role"], "dealer_and_recipient");

        // Unarmed peer refuses ReshareStart without touching state or vault.
        lock_state(&ctx).reshare_arm = None;
        let err = handle_peer_rpc(
            &ctx,
            2,
            PeerRequest::ReshareStart {
                session_id: "unarmed".into(),
                target_epoch: 1,
                old_threshold: 2,
                old_participants: vec![1, 2, 3],
                dealers: vec![1, 2, 3],
                new_threshold: 3,
                new_peers: peers5,
                old_ecdsa_commitments_hex: Vec::new(),
                old_ed25519_commitments_hex: Vec::new(),
                old_bls_commitments_hex: Vec::new(),
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("not been locally armed"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cheating_reshare_dealer_subshare_is_caught_and_rejected_without_mutating_vault() {
        let dir = test_dir("reshare-cheat");
        let ctx = test_ctx(&dir);
        let c = committee(0);
        let rk = root_keys_of(&c[0]);
        save_encrypted_vault(&ctx.vault_path, &ctx.vault_passphrase, &c[0]).unwrap();
        let vault_bytes_before = fs::read(&ctx.vault_path).unwrap();
        let old_fp = key_fingerprint(&c[0]);
        lock_state(&ctx).keys = Some(NodeKeyBundle {
            participant_id: 1,
            threshold: 2,
            participants: vec![1, 2, 3],
            epoch: 0,
            committee_peers: five_peers()[..3].to_vec(),
            ecdsa: c[0].ecdsa.clone(),
            ed25519: c[0].ed25519.clone(),
            bls: c[0].bls.clone(),
        });

        let peers5 = five_peers();
        let plan = ResharePlan {
            target_epoch: 1,
            old_threshold: Some(2),
            dealers: vec![1, 2, 3],
            new_threshold: 3,
            new_peers: peers5.clone(),
            old_peers: Vec::new(),
            expected_root_keys: Some(rk),
            confirm: true,
        };
        let (code, resp) = http_reshare_arm(&ctx, &serde_json::to_vec(&plan).unwrap());
        assert_eq!(code, 200, "{resp}");

        let session = "reshare-cheat-session";
        let old_k1_c: Vec<String> = c[0]
            .ecdsa
            .feldman_commitments
            .iter()
            .map(Secp256k1::point_to_hex)
            .collect();
        let old_ed_c: Vec<String> = c[0]
            .ed25519
            .feldman_commitments
            .iter()
            .map(Ed25519::point_to_hex)
            .collect();
        let old_bls_c: Vec<String> = c[0]
            .bls
            .feldman_commitments
            .iter()
            .map(Bls12381G2::point_to_hex)
            .collect();

        // Start reshare on participant 1.
        let PeerResponse::ReshareR1(Some(r1_p1)) = handle_peer_rpc(
            &ctx,
            2,
            PeerRequest::ReshareStart {
                session_id: session.into(),
                target_epoch: 1,
                old_threshold: 2,
                old_participants: vec![1, 2, 3],
                dealers: vec![1, 2, 3],
                new_threshold: 3,
                new_peers: peers5,
                old_ecdsa_commitments_hex: old_k1_c,
                old_ed25519_commitments_hex: old_ed_c,
                old_bls_commitments_hex: old_bls_c,
            },
        )
        .unwrap() else {
            panic!("expected ReshareR1 from dealer 1");
        };

        // Construct honest dealers 2 and 3 in-process to produce valid signed Round 1 broadcasts.
        let params_k1 =
            ReshareParams::from_old_share(&c[0].ecdsa, vec![1, 2, 3], 3, vec![1, 2, 3, 4, 5])
                .unwrap();
        let params_ed =
            ReshareParams::from_old_share(&c[0].ed25519, vec![1, 2, 3], 3, vec![1, 2, 3, 4, 5])
                .unwrap();
        let params_bls =
            ReshareParams::from_old_share(&c[0].bls, vec![1, 2, 3], 3, vec![1, 2, 3, 4, 5])
                .unwrap();

        let d2_k1 = ReshareDealer::new(c[1].ecdsa.clone(), params_k1.clone()).unwrap();
        let d2_ed = ReshareDealer::new(c[1].ed25519.clone(), params_ed.clone()).unwrap();
        let d2_bls = ReshareDealer::new(c[1].bls.clone(), params_bls.clone()).unwrap();
        let d3_k1 = ReshareDealer::new(c[2].ecdsa.clone(), params_k1).unwrap();
        let d3_ed = ReshareDealer::new(c[2].ed25519.clone(), params_ed).unwrap();
        let d3_bls = ReshareDealer::new(c[2].bls.clone(), params_bls).unwrap();

        let r1_p2 = sign_as(
            &ctx,
            2,
            KIND_RESHARE_R1,
            session,
            WireReshareR1Triple {
                sender: 2,
                ecdsa: WireReshareR1Single::from_pkg(&d2_k1.round1_package()),
                ed25519: WireReshareR1Single::from_pkg(&d2_ed.round1_package()),
                bls: WireReshareR1Single::from_pkg(&d2_bls.round1_package()),
            },
        );
        let r1_p3 = sign_as(
            &ctx,
            3,
            KIND_RESHARE_R1,
            session,
            WireReshareR1Triple {
                sender: 3,
                ecdsa: WireReshareR1Single::from_pkg(&d3_k1.round1_package()),
                ed25519: WireReshareR1Single::from_pkg(&d3_ed.round1_package()),
                bls: WireReshareR1Single::from_pkg(&d3_bls.round1_package()),
            },
        );
        let r1_all = vec![r1_p1, r1_p2, r1_p3];

        // Relay Round 1 and collect participant 1's echo.
        let PeerResponse::Echo(echo1) = handle_peer_rpc(
            &ctx,
            2,
            PeerRequest::ReshareDistribute {
                session_id: session.into(),
                r1_all: r1_all.clone(),
            },
        )
        .unwrap() else {
            panic!("expected echo");
        };
        let digest = decode_hex_32(&echo1.digest_hex).unwrap();
        let echoes = vec![
            echo1,
            echo_as(&ctx, 2, KIND_RESHARE_R1, session, &digest),
            echo_as(&ctx, 3, KIND_RESHARE_R1, session, &digest),
            echo_as(&ctx, 4, KIND_RESHARE_R1, session, &digest),
            echo_as(&ctx, 5, KIND_RESHARE_R1, session, &digest),
        ];

        // Confirm echoes on participant 1 (it will self-deliver its own sub-share, and fail on
        // remote TCP to 2..5 since no servers listen, so instead simulate echo confirmation +
        // deliver dealer 1, 2, 3 sub-shares directly with dealer 2 corrupting its ECDSA sub-share!).
        let (r1_k1, r1_ed, r1_bls) = reshare_r1_pkgs(&r1_all).unwrap();
        let (p1_k1, p1_ed, p1_bls) = {
            let mut st = lock_state(&ctx);
            let sess = st.reshare_sessions.get_mut(session).unwrap();
            verify_echoes_with(
                &ctx,
                &sess.peer_pubkeys,
                &sess.all_participants,
                KIND_RESHARE_R1,
                session,
                &digest,
                &echoes,
            )
            .unwrap();
            sess.echo_confirmed = true;
            let pk1 = sess
                .dealer_ecdsa
                .as_ref()
                .unwrap()
                .round2_packages(&r1_k1)
                .unwrap();
            let ped = sess
                .dealer_ed25519
                .as_ref()
                .unwrap()
                .round2_packages(&r1_ed)
                .unwrap();
            let pbls = sess
                .dealer_bls
                .as_ref()
                .unwrap()
                .round2_packages(&r1_bls)
                .unwrap();
            (pk1[0].share, ped[0].share, pbls[0].share)
        };
        let p2_k1 = d2_k1.round2_packages(&r1_k1).unwrap()[0].share + Secp256k1::scalar_one(); // CHEATING!
        let p2_ed = d2_ed.round2_packages(&r1_ed).unwrap()[0].share;
        let p2_bls = d2_bls.round2_packages(&r1_bls).unwrap()[0].share;
        let p3_k1 = d3_k1.round2_packages(&r1_k1).unwrap()[0].share;
        let p3_ed = d3_ed.round2_packages(&r1_ed).unwrap()[0].share;
        let p3_bls = d3_bls.round2_packages(&r1_bls).unwrap()[0].share;

        for (sender, sk1, sed, sbls) in [
            (1u16, p1_k1, p1_ed, p1_bls),
            (2u16, p2_k1, p2_ed, p2_bls),
            (3u16, p3_k1, p3_ed, p3_bls),
        ] {
            handle_peer_rpc(
                &ctx,
                sender,
                PeerRequest::DeliverReshareShare {
                    session_id: session.into(),
                    ecdsa_share_hex: Secp256k1::scalar_to_hex(&sk1),
                    ed25519_share_hex: Ed25519::scalar_to_hex(&sed),
                    bls_share_hex: Bls12381G2::scalar_to_hex(&sbls),
                },
            )
            .unwrap();
        }

        // ReshareFinalize MUST catch cheating dealer 2 and leave vault & keys completely untouched!
        let err = handle_peer_rpc(
            &ctx,
            2,
            PeerRequest::ReshareFinalize {
                session_id: session.into(),
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, MpcError::Misbehavior { participant: 2, ref reason } if reason.contains("Feldman")),
            "expected Feldman misbehavior blame on dealer 2, got {err:?}"
        );
        assert_eq!(
            fs::read(&ctx.vault_path).unwrap(),
            vault_bytes_before,
            "cheating dealer MUST NOT mutate vault on disk"
        );
        assert!(!pending_vault_path(&ctx.vault_path).exists());
        assert!(!pending_meta_path(&ctx.vault_path).exists());
        {
            let st = lock_state(&ctx);
            assert!(st.pending.is_none());
            assert_eq!(st.committee.threshold, 2);
            assert_eq!(st.committee.participants, vec![1, 2, 3]);
            assert_eq!(st.keys.as_ref().map(key_fingerprint), Some(old_fp));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prr_audit_uncommitted_reshare_peer_cannot_invoke_committed_committee_rpcs() {
        let dir = test_dir("prr-audit-uncommitted-peer");
        let ctx = test_ctx(&dir);
        let c = committee(0);
        let root_keys = root_keys_of(&c[0]);
        let bundle = NodeKeyBundle {
            participant_id: 1,
            threshold: 2,
            participants: vec![1, 2, 3],
            epoch: 0,
            committee_peers: five_peers()[..3].to_vec(),
            ecdsa: c[0].ecdsa.clone(),
            ed25519: c[0].ed25519.clone(),
            bls: c[0].bls.clone(),
        };
        let fp_hex = hex::encode(key_fingerprint(&bundle));
        let k1_commits: Vec<String> = bundle
            .ecdsa
            .feldman_commitments
            .iter()
            .map(Secp256k1::point_to_hex)
            .collect();
        let ed_commits: Vec<String> = bundle
            .ed25519
            .feldman_commitments
            .iter()
            .map(Ed25519::point_to_hex)
            .collect();
        let bls_commits: Vec<String> = bundle
            .bls
            .feldman_commitments
            .iter()
            .map(Bls12381G2::point_to_hex)
            .collect();
        lock_state(&ctx).keys = Some(bundle);

        // Arm Node 1 for a reshare onboarding uncommitted joining peers 4 and 5.
        let new_peers = five_peers();
        let plan = ResharePlan {
            target_epoch: 1,
            old_threshold: Some(2),
            dealers: vec![1, 2, 3],
            new_threshold: 3,
            new_peers: new_peers.clone(),
            old_peers: Vec::new(),
            expected_root_keys: Some(root_keys),
            confirm: true,
        };
        let (code, body) = http_reshare_arm(&ctx, serde_json::to_string(&plan).unwrap().as_bytes());
        assert_eq!(code, 200, "reshare arm failed: {body}");

        // Peer 4 is now in the temporary AMPC01 allowlist (Ping succeeds), ...
        assert!(effective_peer_allowlist(&ctx).contains_key(&4));
        assert!(matches!(
            handle_peer_rpc(&ctx, 4, PeerRequest::Ping),
            Ok(PeerResponse::Pong { .. })
        ));

        // ... but MUST be rejected on every committed-committee RPC AND on ReshareStart
        // (cannot prematurely consume dealer 1's one-shot arm!).
        let forbidden: Vec<PeerRequest> = vec![
            PeerRequest::SyncBlock {
                raw_signed_block_hex: None,
                block_num: Some(101),
            },
            PeerRequest::DkgStart {
                session_id: "evil-dkg".into(),
                epoch: 1,
            },
            PeerRequest::RefreshStart {
                session_id: "evil-ref".into(),
                new_threshold: 2,
                base_fingerprint_hex: fp_hex.clone(),
            },
            PeerRequest::TripleInit {
                session_id: "evil-triple".into(),
            },
            PeerRequest::FrostR1 {
                session_id: "evil-frost".into(),
                key_fingerprint_hex: fp_hex.clone(),
            },
            PeerRequest::TaprootR1 {
                session_id: "evil-taproot".into(),
                key_fingerprint_hex: fp_hex.clone(),
            },
            PeerRequest::CeremonyAbort {
                session_id: "other-session".into(),
            },
            PeerRequest::CeremonyStatus {
                session_id: "other-session".into(),
                fingerprint_hex: fp_hex,
            },
            PeerRequest::ReshareStart {
                session_id: "evil-reshare".into(),
                target_epoch: 1,
                old_threshold: 2,
                old_participants: vec![1, 2, 3],
                dealers: vec![1, 2, 3],
                new_threshold: 3,
                new_peers,
                old_ecdsa_commitments_hex: k1_commits,
                old_ed25519_commitments_hex: ed_commits,
                old_bls_commitments_hex: bls_commits,
            },
        ];
        for req in forbidden {
            let err = handle_peer_rpc(&ctx, 4, req).unwrap_err();
            assert!(
                err.to_string().contains("unauthorized peer 4"),
                "expected unauthorized error for peer 4, got {err}"
            );
        }
        // Dealer 1's one-shot reshare arm must still be intact after peer 4's rejected attempts!
        assert!(lock_state(&ctx).reshare_arm.is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prr_audit_expired_reshare_session_is_pruned_from_allowlist_and_endpoint_lookup() {
        let dir = test_dir("prr-audit-expired-reshare");
        let ctx = test_ctx(&dir);
        let c = committee(0);
        let root_keys = root_keys_of(&c[0]);
        let bundle = NodeKeyBundle {
            participant_id: 1,
            threshold: 2,
            participants: vec![1, 2, 3],
            epoch: 0,
            committee_peers: five_peers()[..3].to_vec(),
            ecdsa: c[0].ecdsa.clone(),
            ed25519: c[0].ed25519.clone(),
            bls: c[0].bls.clone(),
        };
        let k1_commits: Vec<String> = bundle
            .ecdsa
            .feldman_commitments
            .iter()
            .map(Secp256k1::point_to_hex)
            .collect();
        let ed_commits: Vec<String> = bundle
            .ed25519
            .feldman_commitments
            .iter()
            .map(Ed25519::point_to_hex)
            .collect();
        let bls_commits: Vec<String> = bundle
            .bls
            .feldman_commitments
            .iter()
            .map(Bls12381G2::point_to_hex)
            .collect();
        lock_state(&ctx).keys = Some(bundle);

        let new_peers = five_peers();
        let plan = ResharePlan {
            target_epoch: 1,
            old_threshold: Some(2),
            dealers: vec![1, 2, 3],
            new_threshold: 3,
            new_peers: new_peers.clone(),
            old_peers: Vec::new(),
            expected_root_keys: Some(root_keys),
            confirm: true,
        };
        let (code, body) = http_reshare_arm(&ctx, serde_json::to_string(&plan).unwrap().as_bytes());
        assert_eq!(code, 200, "arm failed: {body}");

        // Committed peer 2 starts the reshare session, consuming the arm and adding peers 4 & 5.
        handle_peer_rpc(
            &ctx,
            2,
            PeerRequest::ReshareStart {
                session_id: "stalled-reshare".into(),
                target_epoch: 1,
                old_threshold: 2,
                old_participants: vec![1, 2, 3],
                dealers: vec![1, 2, 3],
                new_threshold: 3,
                new_peers,
                old_ecdsa_commitments_hex: k1_commits,
                old_ed25519_commitments_hex: ed_commits,
                old_bls_commitments_hex: bls_commits,
            },
        )
        .unwrap();

        assert!(effective_peer_allowlist(&ctx).contains_key(&4));
        assert!(lookup_peer_endpoint(&ctx, 4).is_ok());

        // Age the stalled session past CEREMONY_SESSION_TTL -> both allowlist and endpoint lookup
        // must immediately prune and reject uncommitted peer 4!
        {
            let mut st = lock_state(&ctx);
            let sess = st.reshare_sessions.get_mut("stalled-reshare").unwrap();
            sess.started = Instant::now() - CEREMONY_SESSION_TTL - Duration::from_secs(1);
        }
        assert!(
            !effective_peer_allowlist(&ctx).contains_key(&4),
            "expired reshare session leaked peer 4 into AMPC01 allowlist"
        );
        assert!(
            lookup_peer_endpoint(&ctx, 4).is_err(),
            "expired reshare session leaked peer 4 into lookup_peer_endpoint"
        );
        assert!(
            lock_state(&ctx).reshare_sessions.is_empty(),
            "expired reshare session was not pruned"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prr_audit_taproot_proof_gate_rejects_non_keypath_tweak_without_burning_replay_slot() {
        let dir = test_dir("prr-audit-taproot-tweak-gate");
        let chain_id = Checksum256([0x88; 32]);
        let mut devnet = SavannaDevnet::new(chain_id).unwrap();
        let boot = dir.join("bootstrap.json");
        fs::write(&boot, &devnet.genesis_bootstrap_json).unwrap();

        let mut cfg = test_config(&dir);
        cfg.chain_id = chain_id.to_string();
        cfg.allow_direct_sign = false;
        cfg.bootstrap_json_path = Some(boot.to_string_lossy().into_owned());
        let ctx = Arc::new(build_context(cfg, AdminAuth::Token(TOKEN.into())).unwrap());
        let mut all = committee(0).into_iter();
        let mine = all.next().unwrap();
        let peer2 = all.next().unwrap();
        let fp = hex::encode(key_fingerprint(&mine));
        lock_state(&ctx).keys = Some(mine);

        let sighash = Checksum256([0x5du8; 32]);
        let payload = crate::observer::SignActionPayload {
            caller: Name::from_str("alice").unwrap(),
            domain_id: DOMAIN_TAPROOT_BIP340,
            path: "btc/0".into(),
            payload_hash: sighash,
            callback_contract: Name::from_raw(0),
            callback_action: Name::from_raw(0),
        };
        let b101 = devnet
            .produce_block(
                vec![(
                    SavannaDevnet::build_sign_action(&payload).unwrap(),
                    Vec::new(),
                )],
                false,
            )
            .unwrap();
        let b102 = devnet.produce_block(Vec::new(), true).unwrap();
        let b103 = devnet.produce_block(Vec::new(), true).unwrap();
        for b in [&b101, &b102, &b103] {
            handle_peer_rpc(
                &ctx,
                2,
                PeerRequest::SyncBlock {
                    raw_signed_block_hex: Some(hex::encode(&b.raw_signed_block)),
                    block_num: None,
                },
            )
            .unwrap();
        }
        let env = devnet.build_sign_proof_envelope(101, 0).unwrap();
        let gate = WireProofGate {
            envelope: env.clone(),
            ed25519_message_hex: None,
        };

        // HTTP /v1/mpc/observe_and_sign must reject custom TapTweak overrides fail-closed.
        let (c_untweaked, b_untweaked) = http_observe_and_sign(
            &ctx,
            serde_json::json!({ "envelope": env, "taproot_untweaked": true })
                .to_string()
                .as_bytes(),
        );
        assert_eq!(c_untweaked, 400, "{b_untweaked}");
        let (c_script, b_script) = http_observe_and_sign(
            &ctx,
            serde_json::json!({
                "envelope": env,
                "taproot_merkle_root_hex": hex::encode([0x11u8; 32]),
            })
            .to_string()
            .as_bytes(),
        );
        assert_eq!(c_script, 400, "{b_script}");

        // Run TaprootR1 on peer 1 and prepare peer 2's commitment.
        let PeerResponse::TaprootR1Reply(c1_wire) = handle_peer_rpc(
            &ctx,
            2,
            PeerRequest::TaprootR1 {
                session_id: "tr-gate".into(),
                key_fingerprint_hex: fp.clone(),
            },
        )
        .unwrap() else {
            panic!("expected TaprootR1Reply");
        };
        let (_st2, c2) = frost_bip340_round1_commit(&peer2.ecdsa).unwrap();
        let coms = vec![c1_wire, WireTaprootR1::from_com(&c2)];

        // Malicious coordinator attempts Untweaked & ScriptTree with the valid proof_gate:
        // both MUST fail closed without consuming the R1 nonce or burning the replay slot!
        for bad_mode in [
            TaprootTweakMode::Untweaked,
            TaprootTweakMode::ScriptTree {
                merkle_root: [0x22; 32],
            },
        ] {
            let err = handle_peer_rpc(
                &ctx,
                2,
                PeerRequest::TaprootR2 {
                    session_id: "tr-gate".into(),
                    key_fingerprint_hex: fp.clone(),
                    commitments: coms.clone(),
                    caller: "alice".into(),
                    path: "btc/0".into(),
                    message_hex: hex::encode(sighash.as_bytes()),
                    taproot_tweak: bad_mode,
                    proof_gate: Some(gate.clone()),
                },
            )
            .unwrap_err();
            assert!(err.to_string().contains("KeyPathOnly"), "{err}");
        }

        // Neither the R1 nonce state nor the observer replay slot was burned: legitimate
        // KeyPathOnly signing succeeds on the exact same finalized request!
        assert!(matches!(
            handle_peer_rpc(
                &ctx,
                2,
                PeerRequest::TaprootR2 {
                    session_id: "tr-gate".into(),
                    key_fingerprint_hex: fp,
                    commitments: coms,
                    caller: "alice".into(),
                    path: "btc/0".into(),
                    message_hex: hex::encode(sighash.as_bytes()),
                    taproot_tweak: TaprootTweakMode::KeyPathOnly,
                    proof_gate: Some(gate),
                },
            ),
            Ok(PeerResponse::TaprootR2Reply { .. })
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn net_node_config_wan_io_timeout_defaults_and_overrides() {
        let dir = test_dir("wan-timeouts");
        let base = test_config(&dir);
        // Strip timeout fields from TOML to verify serde defaults apply cleanly.
        let mut val: toml::Value = toml::Value::try_from(&base).unwrap();
        val.as_table_mut().unwrap().remove("peer_io_timeout_secs");
        val.as_table_mut()
            .unwrap()
            .remove("ceremony_io_timeout_secs");
        let stripped = toml::to_string(&val).unwrap();
        let defaulted: NetNodeConfig = toml::from_str(&stripped).unwrap();
        assert_eq!(defaulted.peer_io_timeout_secs, 60);
        assert_eq!(defaulted.ceremony_io_timeout_secs, 300);
        assert_eq!(defaulted.peer_io_timeout(), Duration::from_secs(60));
        assert_eq!(defaulted.ceremony_io_timeout(), Duration::from_secs(300));

        // Custom overrides and clamping (ceremony_io_timeout >= peer_io_timeout >= 1s).
        let mut custom = defaulted.clone();
        custom.peer_io_timeout_secs = 90;
        custom.ceremony_io_timeout_secs = 420;
        assert_eq!(custom.peer_io_timeout(), Duration::from_secs(90));
        assert_eq!(custom.ceremony_io_timeout(), Duration::from_secs(420));

        custom.peer_io_timeout_secs = 120;
        custom.ceremony_io_timeout_secs = 30;
        assert_eq!(custom.ceremony_io_timeout(), Duration::from_secs(120));

        custom.peer_io_timeout_secs = 0;
        custom.ceremony_io_timeout_secs = 0;
        assert_eq!(custom.peer_io_timeout(), Duration::from_secs(1));
        assert_eq!(custom.ceremony_io_timeout(), Duration::from_secs(1));

        // Ceremony classification check.
        assert!(is_ceremony_rpc(&PeerRequest::TripleRunOt {
            session_id: "s".into()
        }));
        assert!(is_ceremony_rpc(&PeerRequest::DkgStart {
            session_id: "s".into(),
            epoch: 0
        }));
        assert!(!is_ceremony_rpc(&PeerRequest::Ping));
        assert!(!is_ceremony_rpc(&PeerRequest::SyncBlock {
            raw_signed_block_hex: None,
            block_num: Some(100),
        }));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn observe_and_sign_propagates_ed25519_response_to_observing_peer() {
        let dir = test_dir("obs-peer-cache");
        let chain_id = Checksum256([0x78; 32]);
        let mut devnet = SavannaDevnet::new(chain_id).unwrap();
        let boot = dir.join("bootstrap.json");
        fs::write(&boot, &devnet.genesis_bootstrap_json).unwrap();

        let mut config = test_config(&dir);
        config.chain_id = chain_id.to_string();
        config.bootstrap_json_path = Some(boot.to_string_lossy().into_owned());
        config.public_observe_and_sign = true;
        let reservations: Vec<_> = config
            .peers
            .iter_mut()
            .map(|peer| {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                peer.addr = listener.local_addr().unwrap().to_string();
                listener
            })
            .collect();
        let mut nodes = Vec::new();
        for (reservation, bundle) in reservations.into_iter().zip(committee(0)) {
            let id = bundle.participant_id;
            let mut cfg = config.clone();
            cfg.participant_id = id;
            cfg.p2p_listen = reservation.local_addr().unwrap().to_string();
            cfg.identity_secret = peer_secret(id).to_prefixed_hex();
            let vault = dir.join(format!("node{id}.vault.json"));
            cfg.vault_path = vault.to_string_lossy().into_owned();
            save_encrypted_vault(&vault, &cfg.vault_passphrase, &bundle).unwrap();
            drop(reservation);
            nodes.push(MpcNetNode::start(cfg).unwrap());
        }

        let request = |node: &MpcNetNode, method: &str, path: &str, auth: &str, body: &str| {
            let mut stream = TcpStream::connect(node.http_addr()).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(30)))
                .unwrap();
            write!(
                stream,
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len(),
            )
            .unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            let (headers, body) = response.split_once("\r\n\r\n").unwrap();
            let status = headers
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse::<u16>()
                .unwrap();
            (
                status,
                serde_json::from_str::<serde_json::Value>(body).unwrap(),
            )
        };
        let payload = crate::observer::SignActionPayload {
            caller: Name::from_str("alice").unwrap(),
            domain_id: DOMAIN_FROST_ED25519,
            path: "sol/0".into(),
            payload_hash: Checksum256([0x42; 32]),
            callback_contract: Name::from_raw(0),
            callback_action: Name::from_raw(0),
        };
        let b101 = devnet
            .produce_block(
                vec![(
                    SavannaDevnet::build_sign_action(&payload).unwrap(),
                    Vec::new(),
                )],
                false,
            )
            .unwrap();
        let b102 = devnet.produce_block(Vec::new(), true).unwrap();
        let b103 = devnet.produce_block(Vec::new(), true).unwrap();
        for block in [&b101, &b102, &b103] {
            let body =
                serde_json::json!({ "raw_signed_block_hex": hex::encode(&block.raw_signed_block) });
            let (status, response) = request(
                &nodes[0],
                "POST",
                "/v1/mpc/sync_block",
                &format!("Authorization: Bearer {TOKEN}\r\n"),
                &body.to_string(),
            );
            assert_eq!(status, 200, "{response}");
        }

        let envelope = devnet.build_sign_proof_envelope(101, 0).unwrap();
        let proof = serde_json::to_string(&envelope).unwrap();
        let signature_path = format!("/v1/mpc/signature/101:{}", envelope.receipt.global_sequence);
        assert_eq!(request(&nodes[1], "GET", &signature_path, "", "").0, 404);
        let (status, signed) = request(&nodes[0], "POST", "/v1/mpc/observe_and_sign", "", &proof);
        assert_eq!(status, 200, "{signed}");
        assert_eq!(signed["signers"], serde_json::json!([1, 2]));

        // Peer 2 released a share and recorded the request as observed. Fanout runs in
        // the background, so wait for its cache to become available.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let fetched = request(&nodes[1], "GET", &signature_path, "", "");
            if fetched.0 == 200 || Instant::now() >= deadline {
                assert_eq!(fetched, (200, signed.clone()));
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            request(&nodes[1], "POST", "/v1/mpc/observe_and_sign", "", &proof),
            (200, signed)
        );
        assert_eq!(request(&nodes[2], "GET", &signature_path, "", "").0, 404);
        drop(nodes);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn peer_cache_rejects_invalid_responses_and_keeps_first_verified_entry() {
        let dir = test_dir("peer-cache-admission");
        let chain_id = Checksum256([0x79; 32]);
        let mut devnet = SavannaDevnet::new(chain_id).unwrap();
        let boot = dir.join("bootstrap.json");
        fs::write(&boot, &devnet.genesis_bootstrap_json).unwrap();
        let mut config = test_config(&dir);
        config.chain_id = chain_id.to_string();
        config.bootstrap_json_path = Some(boot.to_string_lossy().into_owned());
        let ctx = Arc::new(build_context(config, AdminAuth::Token(TOKEN.into())).unwrap());
        let bundles = committee(0);

        let caller = Name::from_str("alice").unwrap();
        let payload = crate::observer::SignActionPayload {
            caller,
            domain_id: DOMAIN_FROST_ED25519,
            path: "sol/0".into(),
            payload_hash: Checksum256([0x42; 32]),
            callback_contract: Name::from_raw(0),
            callback_action: Name::from_raw(0),
        };
        let action = SavannaDevnet::build_sign_action(&payload).unwrap();
        let b101 = devnet
            .produce_block(vec![(action, Vec::new())], false)
            .unwrap();
        let b102 = devnet.produce_block(Vec::new(), true).unwrap();
        let b103 = devnet.produce_block(Vec::new(), true).unwrap();
        for block in [b101, b102, b103] {
            lock_observer(&ctx)
                .as_mut()
                .unwrap()
                .apply_signed_block_bytes(&block.raw_signed_block)
                .unwrap();
        }
        let envelope = devnet.build_sign_proof_envelope(101, 0).unwrap();
        let sequence = envelope.receipt.global_sequence;
        let request_key = format!("101:{sequence}");
        let proof_gate = WireProofGate {
            envelope,
            ed25519_message_hex: None,
        };
        let tweak = derive_tweak(&chain_id, caller, &payload.path);
        let shares = bundles
            .iter()
            .map(|b| (b.participant_id, b.ed25519.clone()))
            .collect();
        let signature = crate::frost_ed25519::sign_frost_ed25519(
            &shares,
            &[1, 2],
            payload.payload_hash.as_bytes(),
            &tweak,
        )
        .unwrap();
        let key = derive_ed25519_child_pk(&bundles[0].ed25519.group_public_key, &tweak);
        lock_state(&ctx).keys = bundles.into_iter().next();
        let valid = SignedResponse {
            request_key: request_key.clone(),
            chain_id: chain_id.to_string(),
            domain_id: payload.domain_id,
            epoch: 0,
            signers: vec![1, 2],
            caller: caller.to_string(),
            path: payload.path,
            derived_public_key_hex: Ed25519::point_to_hex(&key),
            derivation_digest_hex: hex::encode(tweak),
            output: ThresholdOutput::FrostEd25519 {
                signature_hex: hex::encode(&signature.bytes),
                signature,
            },
        };
        let push = |response| {
            handle_peer_rpc(
                &ctx,
                2,
                PeerRequest::CacheSignedResponse {
                    response: Box::new(response),
                    proof_gate: Box::new(proof_gate.clone()),
                    ckd_key_hex: None,
                },
            )
        };
        assert!(push(valid.clone()).is_err(), "unobserved request");
        lock_observer(&ctx)
            .as_mut()
            .unwrap()
            .mark_request_observed(101, sequence)
            .unwrap();

        let mut forged = valid.clone();
        let ThresholdOutput::FrostEd25519 {
            signature,
            signature_hex,
        } = &mut forged.output
        else {
            unreachable!()
        };
        signature.bytes[0] ^= 1;
        *signature_hex = hex::encode(&signature.bytes);
        assert!(push(forged).is_err(), "forged signature");

        let mut oversized = valid.clone();
        oversized.path = "x".repeat(257);
        assert!(!valid_peer_cached_response(&oversized));
        assert!(push(oversized).is_err(), "oversized path");
        let mut wrong_epoch = valid.clone();
        wrong_epoch.epoch += 1;
        assert!(push(wrong_epoch).is_err(), "wrong epoch");
        let mut wrong_chain = valid.clone();
        wrong_chain.chain_id = Checksum256([0; 32]).to_string();
        assert!(push(wrong_chain).is_err(), "wrong chain");

        lock_observer(&ctx)
            .as_mut()
            .unwrap()
            .mark_request_observed(102, sequence)
            .unwrap();
        let mut replay = valid.clone();
        replay.request_key = format!("102:{sequence}");
        assert!(
            push(replay).is_err(),
            "signature replay under another observed key"
        );
        assert!(lock_state(&ctx).responses.is_empty());

        assert!(matches!(push(valid.clone()).unwrap(), PeerResponse::Ack));
        let mut duplicate = valid.clone();
        duplicate.signers = vec![2, 3];
        assert!(matches!(push(duplicate).unwrap(), PeerResponse::Ack));
        assert_eq!(lock_state(&ctx).responses.get(&request_key), Some(&valid));

        *lock_observer(&ctx) = None;
        assert!(push(valid).is_err(), "missing observer");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn peer_cache_request_key_requires_canonical_unsigned_decimals() {
        assert_eq!(
            parse_cache_request_key("4294967295:18446744073709551615"),
            Some((u32::MAX, u64::MAX))
        );
        for key in [
            "1",
            "1:2:3",
            "01:2",
            "1:+2",
            " 1:2",
            "1:2 ",
            "4294967296:2",
            "1:18446744073709551616",
        ] {
            assert_eq!(parse_cache_request_key(key), None, "{key}");
        }
        assert_eq!(parse_cache_request_key(&"1".repeat(65)), None);
    }

    #[test]
    fn observe_and_sign_in_flight_guard_never_burns_seen_and_caches_idempotently() {
        let dir = test_dir("obs-idempotent-inflight");
        let chain_id = Checksum256([0x77; 32]);
        let mut devnet = SavannaDevnet::new(chain_id).unwrap();
        let boot = dir.join("bootstrap.json");
        fs::write(&boot, &devnet.genesis_bootstrap_json).unwrap();

        let mut cfg = test_config(&dir);
        cfg.chain_id = chain_id.to_string();
        cfg.allow_direct_sign = false;
        cfg.bootstrap_json_path = Some(boot.to_string_lossy().into_owned());
        let ctx = Arc::new(build_context(cfg, AdminAuth::Token(TOKEN.into())).unwrap());
        let mut all = committee(0).into_iter();
        let mine = all.next().unwrap();
        lock_state(&ctx).keys = Some(mine);

        let payload = crate::observer::SignActionPayload {
            caller: Name::from_str("alice").unwrap(),
            domain_id: DOMAIN_FROST_ED25519,
            path: "sol/0".into(),
            payload_hash: Checksum256([0x42u8; 32]),
            callback_contract: Name::from_raw(0),
            callback_action: Name::from_raw(0),
        };
        let b101 = devnet
            .produce_block(
                vec![(
                    SavannaDevnet::build_sign_action(&payload).unwrap(),
                    Vec::new(),
                )],
                false,
            )
            .unwrap();
        let b102 = devnet.produce_block(Vec::new(), true).unwrap();
        let b103 = devnet.produce_block(Vec::new(), true).unwrap();
        for b in [&b101, &b102, &b103] {
            handle_peer_rpc(
                &ctx,
                2,
                PeerRequest::SyncBlock {
                    raw_signed_block_hex: Some(hex::encode(&b.raw_signed_block)),
                    block_num: None,
                },
            )
            .unwrap();
        }
        let env = devnet.build_sign_proof_envelope(101, 0).unwrap();
        let dedup_key = (101u32, env.receipt.global_sequence);
        let req_key = format!("{}:{}", dedup_key.0, dedup_key.1);
        let body_bytes = serde_json::to_vec(&env).unwrap();

        // 1. Peer 2 & 3 are unreachable -> signing fails, MUST NOT burn `seen_requests` and MUST
        //    release `in_flight_requests` automatically via RAII guard!
        let (code_fail, body_fail) = http_observe_and_sign(&ctx, &body_bytes);
        assert_eq!(code_fail, 400, "{body_fail}");
        assert!(
            !lock_observer(&ctx)
                .as_ref()
                .unwrap()
                .is_request_observed(dedup_key.0, dedup_key.1),
            "failed signing must never burn seen_requests"
        );
        assert!(
            !lock_state(&ctx).in_flight_requests.contains(&dedup_key),
            "RAII InFlightGuard must release in_flight_requests on failure"
        );

        // 2. While another ceremony holds `in_flight_requests` for `(block_num, global_seq)`, a
        //    concurrent `POST /v1/mpc/observe_and_sign` returns `409 Conflict`, and dropping the
        //    RAII guard frees the slot automatically.
        {
            lock_state(&ctx).in_flight_requests.insert(dedup_key);
            let _guard = InFlightGuard {
                ctx: Arc::clone(&ctx),
                key: dedup_key,
            };
            let (code_busy, body_busy) = http_observe_and_sign(&ctx, &body_bytes);
            assert_eq!(code_busy, 409, "expected 409 Conflict, got {body_busy}");
            assert!(
                body_busy["error"].as_str().unwrap().contains("in flight"),
                "{body_busy}"
            );
        }
        assert!(
            !lock_state(&ctx).in_flight_requests.contains(&dedup_key),
            "InFlightGuard drop must clear in_flight_requests"
        );

        // 3. Once a completed `SignedResponse` is cached and marked observed, duplicate
        //    `POST /v1/mpc/observe_and_sign` returns `200 OK` with that exact cached response
        //    idempotently (even with no peers reachable!), while a tampered proof is still
        //    rejected with `400` before touching the cache.
        let cached_resp = SignedResponse {
            request_key: req_key.clone(),
            chain_id: chain_id.to_string(),
            domain_id: DOMAIN_FROST_ED25519,
            epoch: 0,
            signers: vec![1, 2],
            caller: "alice".into(),
            path: "sol/0".into(),
            derived_public_key_hex: "11".repeat(32),
            derivation_digest_hex: "22".repeat(32),
            output: ThresholdOutput::FrostEd25519 {
                signature_hex: "33".repeat(64),
                signature: crate::frost_ed25519::FrostEd25519Signature {
                    bytes: [0x33; 64].to_vec(),
                },
            },
        };
        {
            let mut st = lock_state(&ctx);
            lock_observer(&ctx)
                .as_mut()
                .unwrap()
                .mark_request_observed_idempotent(dedup_key.0, dedup_key.1);
            st.responses.insert(req_key, cached_resp.clone());
        }
        let (code_ok, body_ok) = http_observe_and_sign(&ctx, &body_bytes);
        assert_eq!(
            code_ok, 200,
            "idempotent cache hit must return 200: {body_ok}"
        );
        let returned: SignedResponse = serde_json::from_value(body_ok).unwrap();
        assert_eq!(returned, cached_resp);

        let mut tampered = env;
        tampered.chain_id = Checksum256([0x99; 32]);
        let (code_bad, _) = http_observe_and_sign(&ctx, &serde_json::to_vec(&tampered).unwrap());
        assert_eq!(
            code_bad, 400,
            "tampered proof must be rejected before returning cached response"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn peer_ping_and_allowlist_do_not_stall_while_observer_lock_is_held() {
        let dir = test_dir("observer-lock-isolation");
        let chain_id = Checksum256([0x55; 32]);
        let devnet = SavannaDevnet::new(chain_id).unwrap();
        let boot = dir.join("bootstrap.json");
        fs::write(&boot, &devnet.genesis_bootstrap_json).unwrap();
        let mut cfg = test_config(&dir);
        cfg.chain_id = chain_id.to_string();
        cfg.bootstrap_json_path = Some(boot.to_string_lossy().into_owned());
        let ctx = Arc::new(build_context(cfg, AdminAuth::Token(TOKEN.into())).unwrap());

        // Hold the observer lock (simulating a slow WAN HTTP SyncBlock fetch) and confirm
        // `effective_peer_allowlist` and `PeerRequest::Ping` still complete immediately!
        let _obs_hold = lock_observer(&ctx);
        let allow = effective_peer_allowlist(&ctx);
        assert!(allow.contains_key(&1));
        let pong = handle_peer_rpc(&ctx, 2, PeerRequest::Ping).unwrap();
        assert!(matches!(
            pong,
            PeerResponse::Pong {
                participant_id: 1,
                ..
            }
        ));
        drop(_obs_hold);
        let _ = fs::remove_dir_all(&dir);
    }
}

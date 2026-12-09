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
//!   embedded [`SavannaMpcObserver`] before emitting a single threshold signing share.

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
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
    CkdPartialResponse, CkdPublicBlindingKey, ckd_combine_and_verify, ckd_partial_eval,
    g1_to_spring_le,
};
use crate::cross_chain::{ed25519_to_solana_address, eth_address_eip55, secp256k1_to_eth_address};
use crate::curve::{
    Bls12381G2, CurveKind, Ed25519, MpcCurve, Secp256k1, lagrange_at_zero, sum_points,
};
use crate::dkg::{
    DkgParticipant, DkgRound1Package, DkgRound2Package, RefreshParticipant, RefreshRound1Package,
    SchnorrPok, eval_commitments, eval_polynomial, validate_committee,
};
use crate::ecdsa_threshold::{
    BeaverTripleShare, EcdsaRound1Msg, EcdsaRound1State, EcdsaRound2Msg, EcdsaRound2State,
    EcdsaRound3Msg, EcdsaRound3Output, OtReceiverQuery, OtReceiverState, OtSenderResponse,
    OtSenderSetup, ecdsa_combine_and_verify, ecdsa_sign_round1, ecdsa_sign_round2,
    ecdsa_sign_round3, ot_receiver_finish, ot_receiver_query, ot_sender_respond, ot_sender_start,
};
use crate::error::{MpcError, MpcResult};
use crate::frost_ed25519::{
    FrostNonceState, FrostRound1Commitment, FrostSignatureShare, frost_aggregate_and_verify,
    frost_round1_commit, frost_round2_sign_share,
};
use crate::kdf::{
    ckd_hash_to_g1, derive_app_id, derive_ed25519_child_pk, derive_secp256k1_child_pk, derive_tweak,
};
use crate::keystore::{NodeKeyBundle, load_encrypted_vault, save_encrypted_vault};
use crate::observer::{ObserverConfig, SavannaMpcObserver, SignRequestProofEnvelope};
use crate::peer_transport::{
    EncryptedPeerStream, PEER_CONNECT_TIMEOUT, PEER_PROBE_CONNECT_TIMEOUT,
};

/// Duration to skip retrying a recently unreachable peer during high-frequency block sync fan-out.
///
/// Liveness discovery (`/v1/mpc/status` and signing quorum selection) still probes all configured
/// peers in parallel with [`PEER_PROBE_CONNECT_TIMEOUT`] so restarted peers rejoin immediately.
const DEAD_PEER_BACKOFF: Duration = Duration::from_secs(5);
use crate::service::{
    DOMAIN_CKD_BLS12381, DOMAIN_ECDSA_SECP256K1, DOMAIN_FROST_ED25519, DomainStatus,
    MAX_CACHED_RESPONSES, SignedResponse, ThresholdOutput, percent_decode,
};

const TRIPLE_SACRIFICE_DST: &[u8] = b"antelope-mpc/beaver-sacrifice/v1";

// ===============================================================================================
// Node configuration (TOML)
// ===============================================================================================

/// Peer directory entry for one committee member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerEntry {
    /// 1-based committee participant identifier (`1..=n`).
    pub participant_id: u16,
    /// Peer TCP address (`host:port`) for encrypted `AMPC01` peer RPCs.
    pub addr: String,
    /// Pinned static Ed25519 identity public key (`ed25519:<64-hex>`).
    pub public_key: String,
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
    /// Optional `antelope-node` HTTP RPC URL for auto Savanna light-client bootstrap & sync.
    #[serde(default)]
    pub antelope_rpc_url: Option<String>,
    /// Optional local bootstrap JSON file path (alternative to `antelope_rpc_url` for offline/devnet tests).
    #[serde(default)]
    pub bootstrap_json_path: Option<String>,
    /// Full committee peer directory (must include all `n` participants in ascending ID order).
    pub peers: Vec<PeerEntry>,
}

fn default_contract() -> String {
    "mpc.signer".into()
}

const fn default_timing_ms() -> u32 {
    500
}

impl NetNodeConfig {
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
struct WireProofGate {
    envelope: SignRequestProofEnvelope,
    #[serde(default)]
    ed25519_message_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum PeerRequest {
    Ping,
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
        r1_all: Vec<WireDkgR1Triple>,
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
    },
    RefreshDistribute {
        session_id: String,
        r1_all: Vec<WireRefreshR1Triple>,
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
        all_commits: Vec<WireTripleCommits>,
    },
    TripleCommit {
        session_id: String,
        rho_shares_hex: BTreeMap<u16, String>,
    },
    // Domain 0 ECDSA 3-round signing
    EcdsaR1 {
        session_id: String,
        signers: Vec<u16>,
        triple1_id_hex: String,
        triple2_id_hex: String,
        caller: String,
        path: String,
        msg_hash_hex: String,
        proof_gate: Option<WireProofGate>,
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
    },
    FrostR2 {
        session_id: String,
        commitments: Vec<WireFrostR1>,
        caller: String,
        path: String,
        message_hex: String,
        proof_gate: Option<WireProofGate>,
    },
    // Domain 2 BLS12-381 1-round CKD
    CkdEval {
        signers: Vec<u16>,
        caller: String,
        path: String,
        a_g1_hex: String,
        a_g2_hex: String,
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
    },
    DkgR1(WireDkgR1Triple),
    DkgDone {
        ecdsa_pk_hex: String,
        ed25519_pk_hex: String,
        bls_pk_hex: String,
        epoch: u64,
    },
    RefreshR1(WireRefreshR1Triple),
    OtQueryReply {
        points_hex: Vec<String>,
    },
    TripleCommits(WireTripleCommits),
    TripleRho {
        rho_i_hex: String,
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
}

// ===============================================================================================
// Local node in-memory protocol session states
// ===============================================================================================

struct DkgSession {
    ecdsa: DkgParticipant<Secp256k1>,
    ed25519: DkgParticipant<Ed25519>,
    bls: DkgParticipant<Bls12381G2>,
    r1_all: Option<Vec<WireDkgR1Triple>>,
    inbox_ecdsa: Vec<DkgRound2Package<Secp256k1>>,
    inbox_ed25519: Vec<DkgRound2Package<Ed25519>>,
    inbox_bls: Vec<DkgRound2Package<Bls12381G2>>,
}

struct RefreshSession {
    ecdsa: RefreshParticipant<Secp256k1>,
    ed25519: RefreshParticipant<Ed25519>,
    bls: RefreshParticipant<Bls12381G2>,
    r1_all: Option<Vec<WireRefreshR1Triple>>,
    inbox_ecdsa: Vec<DkgRound2Package<Secp256k1>>,
    inbox_ed25519: Vec<DkgRound2Package<Ed25519>>,
    inbox_bls: Vec<DkgRound2Package<Bls12381G2>>,
}

struct TripleSession {
    a_add: K1Scalar,
    ap_add: K1Scalar,
    b_add: K1Scalar,
    c_add: K1Scalar,
    cp_add: K1Scalar,
    ot_rx: BTreeMap<(u16, u8), OtReceiverState>,
    inbox_evals: BTreeMap<u16, (K1Scalar, K1Scalar, K1Scalar, K1Scalar, K1Scalar)>,
    all_commits: Option<Vec<WireTripleCommits>>,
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

struct NodeState {
    keys: Option<NodeKeyBundle>,
    triples: BTreeMap<[u8; 32], BeaverTripleShare>,
    triple_order: VecDeque<[u8; 32]>,
    observer: Option<SavannaMpcObserver>,
    responses: BTreeMap<String, SignedResponse>,
    response_order: VecDeque<String>,
    direct_counter: u64,
    // Active multi-round protocol sessions
    dkg_sessions: BTreeMap<String, DkgSession>,
    refresh_sessions: BTreeMap<String, RefreshSession>,
    triple_sessions: BTreeMap<String, TripleSession>,
    ecdsa_r1: BTreeMap<String, (EcdsaRound1State, Option<PendingProofMark>)>,
    ecdsa_r2: BTreeMap<String, (EcdsaRound2State, Option<PendingProofMark>)>,
    frost_r1: BTreeMap<String, FrostNonceState>,
}

struct NodeContext {
    config: NetNodeConfig,
    chain_id: Checksum256,
    participants: Vec<u16>,
    identity_secret: MeshIdentitySecret,
    peer_addrs: BTreeMap<u16, String>,
    peer_pubkeys: BTreeMap<u16, MeshIdentityPublic>,
    vault_path: PathBuf,
    vault_passphrase: String,
    peer_backoff: Mutex<BTreeMap<u16, Instant>>,
    state: Mutex<NodeState>,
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
}

/// Running multi-process networked MPC node (P2P encrypted listener + HTTP API listener).
pub struct MpcNetNode {
    p2p_addr: SocketAddr,
    http_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    p2p_thread: Option<JoinHandle<()>>,
    http_thread: Option<JoinHandle<()>>,
}

impl MpcNetNode {
    /// Starts the encrypted P2P peer server and HTTP control API for `config`.
    ///
    /// Automatically loads an existing encrypted vault from `config.vault_path` if present and
    /// bootstraps the embedded Savanna light client from `config.antelope_rpc_url` if configured.
    pub fn start(config: NetNodeConfig) -> MpcResult<Self> {
        let chain_id = Checksum256::from_str(&config.chain_id)
            .map_err(|e| MpcError::InvalidParameters(format!("invalid chain_id hex: {e}")))?;
        let participants: Vec<u16> = config.peers.iter().map(|p| p.participant_id).collect();
        validate_committee(config.threshold, &participants)?;
        if !participants.contains(&config.participant_id) {
            return Err(MpcError::InvalidParameters(format!(
                "participant_id {} not present in peers list",
                config.participant_id
            )));
        }
        let identity_secret = MeshIdentitySecret::from_str_hex(&config.identity_secret)
            .map_err(|e| MpcError::InvalidParameters(format!("invalid identity_secret: {e}")))?;
        let mut peer_addrs = BTreeMap::new();
        let mut peer_pubkeys = BTreeMap::new();
        for p in &config.peers {
            let pk = MeshIdentityPublic::from_str_hex(&p.public_key).map_err(|e| {
                MpcError::InvalidParameters(format!(
                    "invalid peer {} public_key: {e}",
                    p.participant_id
                ))
            })?;
            peer_addrs.insert(p.participant_id, p.addr.clone());
            peer_pubkeys.insert(p.participant_id, pk);
        }
        if peer_pubkeys[&config.participant_id] != identity_secret.public_key() {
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

        let mut obs_cfg = ObserverConfig::default_for_chain(chain_id);
        obs_cfg.contract = Name::from_str(&config.mpc_contract)
            .map_err(|e| MpcError::InvalidParameters(format!("invalid mpc_contract: {e}")))?;
        obs_cfg.timing = config.timing_spec();
        obs_cfg.require_sign_receipt = config.require_sign_receipt;

        let observer = match (
            config.antelope_rpc_url.as_deref(),
            config.bootstrap_json_path.as_deref(),
        ) {
            (Some(url), _) if !url.is_empty() => {
                Some(SavannaMpcObserver::bootstrap_from_http(obs_cfg, url, None)?)
            }
            (_, Some(path)) if !path.is_empty() => {
                let raw = std::fs::read_to_string(path).map_err(|e| {
                    MpcError::Observer(format!("read bootstrap_json_path {path}: {e}"))
                })?;
                Some(SavannaMpcObserver::from_bootstrap_json(obs_cfg, &raw)?)
            }
            _ => None,
        };

        let p2p_listener = TcpListener::bind(&config.p2p_listen).map_err(|e| {
            MpcError::Protocol(format!("bind p2p_listen {}: {e}", config.p2p_listen))
        })?;
        let p2p_addr = p2p_listener
            .local_addr()
            .map_err(|e| MpcError::Protocol(e.to_string()))?;
        p2p_listener
            .set_nonblocking(true)
            .map_err(|e| MpcError::Protocol(e.to_string()))?;

        let http_listener = TcpListener::bind(&config.http_listen).map_err(|e| {
            MpcError::Protocol(format!("bind http_listen {}: {e}", config.http_listen))
        })?;
        let http_addr = http_listener
            .local_addr()
            .map_err(|e| MpcError::Protocol(e.to_string()))?;
        http_listener
            .set_nonblocking(true)
            .map_err(|e| MpcError::Protocol(e.to_string()))?;

        let ctx = Arc::new(NodeContext {
            config,
            chain_id,
            participants,
            identity_secret,
            peer_addrs,
            peer_pubkeys,
            vault_path,
            vault_passphrase,
            peer_backoff: Mutex::new(BTreeMap::new()),
            state: Mutex::new(NodeState {
                keys,
                triples: BTreeMap::new(),
                triple_order: VecDeque::new(),
                observer,
                responses: BTreeMap::new(),
                response_order: VecDeque::new(),
                direct_counter: 0,
                dkg_sessions: BTreeMap::new(),
                refresh_sessions: BTreeMap::new(),
                triple_sessions: BTreeMap::new(),
                ecdsa_r1: BTreeMap::new(),
                ecdsa_r2: BTreeMap::new(),
                frost_r1: BTreeMap::new(),
            }),
        });

        let stop = Arc::new(AtomicBool::new(false));

        // P2P accept thread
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
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            p2p_addr,
            http_addr,
            stop,
            p2p_thread: Some(p2p_thread),
            http_thread: Some(http_thread),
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
    let addr = ctx
        .peer_addrs
        .get(&target_id)
        .ok_or_else(|| MpcError::InvalidParameters(format!("unknown peer {target_id}")))?;
    let pk = ctx
        .peer_pubkeys
        .get(&target_id)
        .ok_or_else(|| MpcError::InvalidParameters(format!("missing pubkey for {target_id}")))?;
    let mut ch = match EncryptedPeerStream::connect_with_timeout(
        addr,
        &ctx.config.cluster_id,
        ctx.config.participant_id,
        &ctx.identity_secret,
        target_id,
        pk,
        connect_timeout,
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

fn handle_peer_conn(stream: TcpStream, ctx: &Arc<NodeContext>) -> MpcResult<()> {
    let mut ch = EncryptedPeerStream::accept(
        stream,
        &ctx.config.cluster_id,
        ctx.config.participant_id,
        &ctx.identity_secret,
        &ctx.peer_pubkeys,
    )?;
    let req: PeerRequest = ch.read_json()?;
    let resp = match handle_peer_rpc(ctx, ch.peer_id, req) {
        Ok(r) => r,
        Err(e) => PeerResponse::Err(e.to_string()),
    };
    ch.write_json(&resp)?;
    Ok(())
}

fn handle_peer_rpc(
    ctx: &Arc<NodeContext>,
    sender_id: u16,
    req: PeerRequest,
) -> MpcResult<PeerResponse> {
    match req {
        PeerRequest::Ping => {
            let st = ctx
                .state
                .lock()
                .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
            let triple_ids_hex = st.triple_order.iter().map(hex::encode).collect();
            Ok(PeerResponse::Pong {
                participant_id: ctx.config.participant_id,
                has_keys: st.keys.is_some(),
                epoch: st.keys.as_ref().map_or(0, |k| k.epoch),
                triple_ids_hex,
            })
        }
        PeerRequest::SyncBlock {
            raw_signed_block_hex,
            block_num,
        } => {
            let mut st = ctx
                .state
                .lock()
                .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
            let obs = st
                .observer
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
                obs.sync_block_header_from_http(url, bn)?;
            } else {
                return Err(MpcError::InvalidParameters(
                    "SyncBlock requires raw_signed_block_hex or block_num".into(),
                ));
            }
            Ok(PeerResponse::Ack)
        }
        // ----------------------- DKG -----------------------
        PeerRequest::DkgStart { session_id, epoch } => {
            let id = ctx.config.participant_id;
            let t = ctx.config.threshold;
            let p = ctx.participants.clone();
            let ecdsa = DkgParticipant::<Secp256k1>::new(id, t, p.clone(), epoch)?;
            let ed25519 = DkgParticipant::<Ed25519>::new(id, t, p.clone(), epoch)?;
            let bls = DkgParticipant::<Bls12381G2>::new(id, t, p, epoch)?;
            let r1 = WireDkgR1Triple {
                sender: id,
                ecdsa: WireDkgR1Single::from_pkg(&ecdsa.round1_package()),
                ed25519: WireDkgR1Single::from_pkg(&ed25519.round1_package()),
                bls: WireDkgR1Single::from_pkg(&bls.round1_package()),
            };
            let mut st = ctx
                .state
                .lock()
                .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
            st.dkg_sessions.insert(
                session_id,
                DkgSession {
                    ecdsa,
                    ed25519,
                    bls,
                    r1_all: None,
                    inbox_ecdsa: Vec::new(),
                    inbox_ed25519: Vec::new(),
                    inbox_bls: Vec::new(),
                },
            );
            Ok(PeerResponse::DkgR1(r1))
        }
        PeerRequest::DkgDistribute { session_id, r1_all } => {
            let r1_k1: Vec<_> = r1_all
                .iter()
                .map(|x| x.ecdsa.to_pkg::<Secp256k1>())
                .collect::<MpcResult<Vec<_>>>()?;
            let r1_ed: Vec<_> = r1_all
                .iter()
                .map(|x| x.ed25519.to_pkg::<Ed25519>())
                .collect::<MpcResult<Vec<_>>>()?;
            let r1_bls: Vec<_> = r1_all
                .iter()
                .map(|x| x.bls.to_pkg::<Bls12381G2>())
                .collect::<MpcResult<Vec<_>>>()?;

            let (pkgs_k1, pkgs_ed, pkgs_bls) = {
                let mut st = ctx
                    .state
                    .lock()
                    .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
                let sess = st
                    .dkg_sessions
                    .get_mut(&session_id)
                    .ok_or_else(|| MpcError::Protocol("unknown DKG session".into()))?;
                let pk1 = sess.ecdsa.round2_packages(&r1_k1)?;
                let ped = sess.ed25519.round2_packages(&r1_ed)?;
                let pbls = sess.bls.round2_packages(&r1_bls)?;
                sess.r1_all = Some(r1_all);
                (pk1, ped, pbls)
            };
            // Deliver every peer's secret share DIRECTLY peer-to-peer over encrypted TCP!
            for idx in 0..ctx.participants.len() {
                let recipient = ctx.participants[idx];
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
            let mut st = ctx
                .state
                .lock()
                .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
            let sess = st.dkg_sessions.get_mut(&session_id).ok_or_else(|| {
                MpcError::Protocol("unknown DKG session on share delivery".into())
            })?;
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
            let mut st = ctx
                .state
                .lock()
                .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
            let sess = st
                .dkg_sessions
                .remove(&session_id)
                .ok_or_else(|| MpcError::Protocol("unknown DKG session on finalize".into()))?;
            let r1_all = sess
                .r1_all
                .as_ref()
                .ok_or_else(|| MpcError::Protocol("DKG round 1 missing".into()))?;
            let r1_k1: Vec<_> = r1_all
                .iter()
                .map(|x| x.ecdsa.to_pkg::<Secp256k1>())
                .collect::<MpcResult<Vec<_>>>()?;
            let r1_ed: Vec<_> = r1_all
                .iter()
                .map(|x| x.ed25519.to_pkg::<Ed25519>())
                .collect::<MpcResult<Vec<_>>>()?;
            let r1_bls: Vec<_> = r1_all
                .iter()
                .map(|x| x.bls.to_pkg::<Bls12381G2>())
                .collect::<MpcResult<Vec<_>>>()?;

            let k1 = sess.ecdsa.finalize(&r1_k1, &sess.inbox_ecdsa)?;
            let ed = sess.ed25519.finalize(&r1_ed, &sess.inbox_ed25519)?;
            let bls = sess.bls.finalize(&r1_bls, &sess.inbox_bls)?;
            let ecdsa_pk_hex = Secp256k1::point_to_hex(&k1.group_public_key);
            let ed25519_pk_hex = Ed25519::point_to_hex(&ed.group_public_key);
            let bls_pk_hex = Bls12381G2::point_to_hex(&bls.group_public_key);
            let epoch = k1.epoch;
            let bundle = NodeKeyBundle {
                participant_id: ctx.config.participant_id,
                threshold: ctx.config.threshold,
                participants: ctx.participants.clone(),
                epoch,
                ecdsa: k1,
                ed25519: ed,
                bls,
            };
            save_encrypted_vault(&ctx.vault_path, &ctx.vault_passphrase, &bundle)?;
            st.keys = Some(bundle);
            st.triples.clear();
            st.triple_order.clear();
            Ok(PeerResponse::DkgDone {
                ecdsa_pk_hex,
                ed25519_pk_hex,
                bls_pk_hex,
                epoch,
            })
        }
        // ----------------------- Proactive Refresh -----------------------
        PeerRequest::RefreshStart {
            session_id,
            new_threshold,
        } => {
            let mut st = ctx
                .state
                .lock()
                .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
            let keys = st
                .keys
                .as_ref()
                .ok_or_else(|| MpcError::Protocol("node has no keys to refresh".into()))?;
            let ecdsa = RefreshParticipant::new(keys.ecdsa.clone(), new_threshold)?;
            let ed25519 = RefreshParticipant::new(keys.ed25519.clone(), new_threshold)?;
            let bls = RefreshParticipant::new(keys.bls.clone(), new_threshold)?;
            let r1 = WireRefreshR1Triple {
                sender: ctx.config.participant_id,
                ecdsa: WireRefreshR1Single::from_pkg(&ecdsa.round1_package()),
                ed25519: WireRefreshR1Single::from_pkg(&ed25519.round1_package()),
                bls: WireRefreshR1Single::from_pkg(&bls.round1_package()),
            };
            st.refresh_sessions.insert(
                session_id,
                RefreshSession {
                    ecdsa,
                    ed25519,
                    bls,
                    r1_all: None,
                    inbox_ecdsa: Vec::new(),
                    inbox_ed25519: Vec::new(),
                    inbox_bls: Vec::new(),
                },
            );
            Ok(PeerResponse::RefreshR1(r1))
        }
        PeerRequest::RefreshDistribute { session_id, r1_all } => {
            let r1_k1: Vec<_> = r1_all
                .iter()
                .map(|x| x.ecdsa.to_pkg::<Secp256k1>())
                .collect::<MpcResult<Vec<_>>>()?;
            let r1_ed: Vec<_> = r1_all
                .iter()
                .map(|x| x.ed25519.to_pkg::<Ed25519>())
                .collect::<MpcResult<Vec<_>>>()?;
            let r1_bls: Vec<_> = r1_all
                .iter()
                .map(|x| x.bls.to_pkg::<Bls12381G2>())
                .collect::<MpcResult<Vec<_>>>()?;
            let (pkgs_k1, pkgs_ed, pkgs_bls) = {
                let mut st = ctx
                    .state
                    .lock()
                    .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
                let sess = st
                    .refresh_sessions
                    .get_mut(&session_id)
                    .ok_or_else(|| MpcError::Protocol("unknown refresh session".into()))?;
                let pk1 = sess.ecdsa.round2_packages(&r1_k1)?;
                let ped = sess.ed25519.round2_packages(&r1_ed)?;
                let pbls = sess.bls.round2_packages(&r1_bls)?;
                sess.r1_all = Some(r1_all);
                (pk1, ped, pbls)
            };
            for idx in 0..ctx.participants.len() {
                let recipient = ctx.participants[idx];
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
            let mut st = ctx
                .state
                .lock()
                .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
            let sess = st
                .refresh_sessions
                .get_mut(&session_id)
                .ok_or_else(|| MpcError::Protocol("unknown refresh session".into()))?;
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
            let mut st = ctx
                .state
                .lock()
                .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
            let sess = st
                .refresh_sessions
                .remove(&session_id)
                .ok_or_else(|| MpcError::Protocol("unknown refresh session on finalize".into()))?;
            let r1_all = sess
                .r1_all
                .as_ref()
                .ok_or_else(|| MpcError::Protocol("refresh round 1 missing".into()))?;
            let r1_k1: Vec<_> = r1_all
                .iter()
                .map(|x| x.ecdsa.to_pkg::<Secp256k1>())
                .collect::<MpcResult<Vec<_>>>()?;
            let r1_ed: Vec<_> = r1_all
                .iter()
                .map(|x| x.ed25519.to_pkg::<Ed25519>())
                .collect::<MpcResult<Vec<_>>>()?;
            let r1_bls: Vec<_> = r1_all
                .iter()
                .map(|x| x.bls.to_pkg::<Bls12381G2>())
                .collect::<MpcResult<Vec<_>>>()?;

            let k1 = sess.ecdsa.finalize(&r1_k1, &sess.inbox_ecdsa)?;
            let ed = sess.ed25519.finalize(&r1_ed, &sess.inbox_ed25519)?;
            let bls = sess.bls.finalize(&r1_bls, &sess.inbox_bls)?;
            let ecdsa_pk_hex = Secp256k1::point_to_hex(&k1.group_public_key);
            let ed25519_pk_hex = Ed25519::point_to_hex(&ed.group_public_key);
            let bls_pk_hex = Bls12381G2::point_to_hex(&bls.group_public_key);
            let epoch = k1.epoch;
            let bundle = NodeKeyBundle {
                participant_id: ctx.config.participant_id,
                threshold: ctx.config.threshold,
                participants: ctx.participants.clone(),
                epoch,
                ecdsa: k1,
                ed25519: ed,
                bls,
            };
            save_encrypted_vault(&ctx.vault_path, &ctx.vault_passphrase, &bundle)?;
            st.keys = Some(bundle);
            Ok(PeerResponse::DkgDone {
                ecdsa_pk_hex,
                ed25519_pk_hex,
                bls_pk_hex,
                epoch,
            })
        }
        // ----------------------- Networked OT Beaver Triples -----------------------
        PeerRequest::TripleInit { session_id } => {
            let a_add = Secp256k1::random_nonzero_scalar()?;
            let ap_add = Secp256k1::random_nonzero_scalar()?;
            let b_add = Secp256k1::random_nonzero_scalar()?;
            let c_add = a_add * b_add;
            let cp_add = ap_add * b_add;
            let mut st = ctx
                .state
                .lock()
                .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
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
            let (mut a_add, mut ap_add) = {
                let st = ctx
                    .state
                    .lock()
                    .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
                let sess = st
                    .triple_sessions
                    .get(&session_id)
                    .ok_or_else(|| MpcError::Protocol("unknown triple session".into()))?;
                (sess.a_add, sess.ap_add)
            };
            let my_id = ctx.config.participant_id;
            let mut delta_c = K1Scalar::ZERO;
            let mut delta_cp = K1Scalar::ZERO;
            for &peer_id in &ctx.participants {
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
            let mut st = ctx
                .state
                .lock()
                .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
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
            let mut st = ctx
                .state
                .lock()
                .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
            let sess = st
                .triple_sessions
                .get_mut(&session_id)
                .ok_or_else(|| MpcError::Protocol("unknown triple session in OtQuery".into()))?;
            let (rx_state, query) = ot_receiver_query(
                tag,
                &OtSenderSetup {
                    big_s_bytes: setup_bytes,
                },
                sess.b_add,
            )?;
            sess.ot_rx.insert((sender_id, slot), rx_state);
            let points_hex = query.points_bytes.iter().map(hex::encode).collect();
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
            let mut st = ctx
                .state
                .lock()
                .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
            let sess = st
                .triple_sessions
                .get_mut(&session_id)
                .ok_or_else(|| MpcError::Protocol("unknown triple session in OtFinish".into()))?;
            let rx_state = sess
                .ot_rx
                .remove(&(sender_id, slot))
                .ok_or_else(|| MpcError::Protocol("missing OT receiver state".into()))?;
            let beta = ot_receiver_finish(rx_state, &OtSenderResponse { ciphertexts })?;
            if slot == 0 {
                sess.c_add += beta;
            } else {
                sess.cp_add += beta;
            }
            Ok(PeerResponse::Ack)
        }
        PeerRequest::TripleShareDistribute { session_id } => {
            let (a0, ap0, b0, c0, cp0) = {
                let st = ctx
                    .state
                    .lock()
                    .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
                let sess = st
                    .triple_sessions
                    .get(&session_id)
                    .ok_or_else(|| MpcError::Protocol("unknown triple session".into()))?;
                (sess.a_add, sess.ap_add, sess.b_add, sess.c_add, sess.cp_add)
            };
            let t = ctx.config.threshold;
            let (mut ca, comm_a) = make_poly(a0, t)?;
            let (mut cap, comm_ap) = make_poly(ap0, t)?;
            let (mut cb, comm_b) = make_poly(b0, t)?;
            let (mut cc, comm_c) = make_poly(c0, t)?;
            let (mut ccp, comm_cp) = make_poly(cp0, t)?;
            for &recipient in &ctx.participants {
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
            Ok(PeerResponse::TripleCommits(WireTripleCommits {
                sender: ctx.config.participant_id,
                a: comm_a.iter().map(Secp256k1::point_to_hex).collect(),
                ap: comm_ap.iter().map(Secp256k1::point_to_hex).collect(),
                b: comm_b.iter().map(Secp256k1::point_to_hex).collect(),
                c: comm_c.iter().map(Secp256k1::point_to_hex).collect(),
                cp: comm_cp.iter().map(Secp256k1::point_to_hex).collect(),
            }))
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
            let mut st = ctx
                .state
                .lock()
                .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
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
            let t = usize::from(ctx.config.threshold);
            let mut st = ctx
                .state
                .lock()
                .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
            let sess = st
                .triple_sessions
                .get_mut(&session_id)
                .ok_or_else(|| MpcError::Protocol("unknown triple session".into()))?;
            if all_commits.len() != ctx.participants.len()
                || sess.inbox_evals.len() != ctx.participants.len()
            {
                return Err(MpcError::Protocol(
                    "incomplete triple commitments or evaluations".into(),
                ));
            }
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
            for wc in &all_commits {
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
            let comb_a: Vec<K1Point> = (0..t)
                .map(|k| sum_points::<Secp256k1>(ctx.participants.iter().map(|id| a_all[id][k])))
                .collect();
            let comb_ap: Vec<K1Point> = (0..t)
                .map(|k| sum_points::<Secp256k1>(ctx.participants.iter().map(|id| ap_all[id][k])))
                .collect();
            let comb_b: Vec<K1Point> = (0..t)
                .map(|k| sum_points::<Secp256k1>(ctx.participants.iter().map(|id| b_all[id][k])))
                .collect();
            let comb_c: Vec<K1Point> = (0..t)
                .map(|k| sum_points::<Secp256k1>(ctx.participants.iter().map(|id| c_all[id][k])))
                .collect();
            let comb_cp: Vec<K1Point> = (0..t)
                .map(|k| sum_points::<Secp256k1>(ctx.participants.iter().map(|id| cp_all[id][k])))
                .collect();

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

            for &id in &ctx.participants {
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
            Ok(PeerResponse::TripleRho {
                rho_i_hex: Secp256k1::scalar_to_hex(&rho_i),
            })
        }
        PeerRequest::TripleCommit {
            session_id,
            rho_shares_hex,
        } => {
            let mut st = ctx
                .state
                .lock()
                .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
            let sess = st
                .triple_sessions
                .remove(&session_id)
                .ok_or_else(|| MpcError::Protocol("unknown triple session on commit".into()))?;
            let r_chal = sess
                .r_chal
                .ok_or_else(|| MpcError::Protocol("missing sacrifice challenge".into()))?;
            let a_pub = sess.a_pub.expect("a_pub");
            let ap_pub = sess.ap_pub.expect("ap_pub");
            let b_pub = sess.b_pub.expect("b_pub");
            let c_pub = sess.c_pub.expect("c_pub");
            let cp_pub = sess.cp_pub.expect("cp_pub");
            let check_set = &ctx.participants[..usize::from(ctx.config.threshold)];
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
                ctx.config.threshold,
                ctx.participants.clone(),
                a_pub,
                b_pub,
                c_pub,
                sess.a_pub_shares.clone(),
                sess.b_pub_shares.clone(),
                sess.c_pub_shares.clone(),
                sess.a_share.expect("a_share"),
                sess.b_share.expect("b_share"),
                sess.c_share.expect("c_share"),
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
            signers,
            triple1_id_hex,
            triple2_id_hex,
            caller,
            path,
            msg_hash_hex,
            proof_gate,
        } => {
            let t1_id = decode_hex_32(&triple1_id_hex)?;
            let t2_id = decode_hex_32(&triple2_id_hex)?;
            let msg_hash = decode_hex_32(&msg_hash_hex)?;
            let caller_name = Name::from_str(&caller)
                .map_err(|e| MpcError::InvalidParameters(format!("caller: {e}")))?;

            let mut st = ctx
                .state
                .lock()
                .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
            let pending_mark = verify_peer_proof_gate(
                ctx,
                &st,
                proof_gate.as_ref(),
                DOMAIN_ECDSA_SECP256K1,
                caller_name,
                &path,
                &msg_hash,
            )?;

            let ecdsa_ks = st
                .keys
                .as_ref()
                .ok_or_else(|| MpcError::Protocol("node has no keys".into()))?
                .ecdsa
                .clone();
            let triple1 = st
                .triples
                .remove(&t1_id)
                .ok_or_else(|| MpcError::Protocol("triple1 not found on peer".into()))?;
            let triple2 = st
                .triples
                .remove(&t2_id)
                .ok_or_else(|| MpcError::Protocol("triple2 not found on peer".into()))?;
            st.triple_order.retain(|x| *x != t1_id && *x != t2_id);

            let tweak = derive_tweak(&ctx.chain_id, caller_name, &path);
            let sess_bytes: [u8; 32] = Sha256::digest(session_id.as_bytes()).into();
            let (r1_st, r1_msg) = ecdsa_sign_round1(
                &ecdsa_ks, triple1, triple2, &signers, sess_bytes, &msg_hash, &tweak,
            )?;
            st.ecdsa_r1.insert(session_id, (r1_st, pending_mark));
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
            let mut st = ctx
                .state
                .lock()
                .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
            let (r1_st, pending_mark) = st
                .ecdsa_r1
                .remove(&session_id)
                .ok_or_else(|| MpcError::Protocol("missing ECDSA R1 state".into()))?;
            let (r2_st, r2_msg) = ecdsa_sign_round2(r1_st, &decoded)?;
            st.ecdsa_r2.insert(session_id, (r2_st, pending_mark));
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
            let mut st = ctx
                .state
                .lock()
                .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
            let (r2_st, pending_mark) = st
                .ecdsa_r2
                .remove(&session_id)
                .ok_or_else(|| MpcError::Protocol("missing ECDSA R2 state".into()))?;
            let out = ecdsa_sign_round3(r2_st, &decoded)?;
            if let Some(mark) = pending_mark
                && let Some(obs) = st.observer.as_mut()
            {
                obs.mark_request_observed(mark.block_num, mark.global_sequence)?;
            }
            Ok(PeerResponse::EcdsaR3Reply(WireEcdsaR3::from_out(&out)))
        }
        // ----------------------- Domain 1 FROST Ed25519 -----------------------
        PeerRequest::FrostR1 { session_id } => {
            let mut st = ctx
                .state
                .lock()
                .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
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

            let mut st = ctx
                .state
                .lock()
                .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
            let pending_mark = verify_peer_proof_gate(
                ctx,
                &st,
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
                && let Some(obs) = st.observer.as_mut()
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
            let mut st = ctx
                .state
                .lock()
                .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
            let pending_mark = verify_peer_proof_gate(
                ctx,
                &st,
                proof_gate.as_ref(),
                DOMAIN_CKD_BLS12381,
                caller_name,
                &path,
                &[],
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
                && let Some(obs) = st.observer.as_mut()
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
    }
}

/// Independent per-peer trustless gate: if a proof envelope is supplied, verifies it in THIS
/// peer's own embedded [`SavannaMpcObserver`] and binds `(domain_id, caller, path, payload_hash)`.
/// If no proof envelope is supplied, requires `config.allow_direct_sign == true`.
fn verify_peer_proof_gate(
    ctx: &Arc<NodeContext>,
    st: &NodeState,
    gate: Option<&WireProofGate>,
    domain_id: u64,
    caller: Name,
    path: &str,
    signing_bytes: &[u8],
) -> MpcResult<Option<PendingProofMark>> {
    let Some(g) = gate else {
        if !ctx.config.allow_direct_sign {
            return Err(MpcError::Observer(
                "direct signing disabled: finalized SavannaActionProof required".into(),
            ));
        }
        return Ok(None);
    };
    let obs = st
        .observer
        .as_ref()
        .ok_or_else(|| MpcError::Observer("peer has no SavannaMpcObserver attached".into()))?;
    let verified = obs.verify_sign_request(&g.envelope)?;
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
        DOMAIN_CKD_BLS12381 => {}
        _ => return Err(MpcError::InvalidParameters("unsupported domain_id".into())),
    }
    Ok(Some(PendingProofMark {
        block_num: verified.block_num,
        global_sequence: verified.global_sequence,
    }))
}

// ===============================================================================================
// Coordinator orchestration across networked peers
// ===============================================================================================

fn random_session_id(prefix: &str) -> MpcResult<String> {
    let mut rnd = [0u8; 16];
    getrandom::fill(&mut rnd).map_err(|e| MpcError::Rng(e.to_string()))?;
    Ok(format!("{prefix}-{}", hex::encode(rnd)))
}

fn discover_live_peers(ctx: &Arc<NodeContext>) -> Vec<(u16, bool, u64, Vec<[u8; 32]>)> {
    let results = call_peers_parallel(ctx, &ctx.participants, PEER_PROBE_CONNECT_TIMEOUT, |_| {
        PeerRequest::Ping
    });
    let mut live = Vec::new();
    for (_id, reply) in results {
        if let Ok(PeerResponse::Pong {
            participant_id,
            has_keys,
            epoch,
            triple_ids_hex,
        }) = reply
        {
            let tids: Vec<[u8; 32]> = triple_ids_hex
                .iter()
                .filter_map(|h| decode_hex_32(h).ok())
                .collect();
            live.push((participant_id, has_keys, epoch, tids));
        }
    }
    live
}

fn orchestrate_dkg(ctx: &Arc<NodeContext>) -> MpcResult<serde_json::Value> {
    let session_id = random_session_id("dkg")?;
    let mut r1_all = Vec::with_capacity(ctx.participants.len());
    for &id in &ctx.participants {
        match call_peer(
            ctx,
            id,
            PeerRequest::DkgStart {
                session_id: session_id.clone(),
                epoch: 0,
            },
        )? {
            PeerResponse::DkgR1(pkg) => r1_all.push(pkg),
            _ => return Err(MpcError::Protocol("unexpected DkgStart response".into())),
        }
    }
    for &id in &ctx.participants {
        call_peer(
            ctx,
            id,
            PeerRequest::DkgDistribute {
                session_id: session_id.clone(),
                r1_all: r1_all.clone(),
            },
        )?;
    }
    let mut agreed: Option<(String, String, String, u64)> = None;
    for &id in &ctx.participants {
        match call_peer(
            ctx,
            id,
            PeerRequest::DkgFinalize {
                session_id: session_id.clone(),
            },
        )? {
            PeerResponse::DkgDone {
                ecdsa_pk_hex,
                ed25519_pk_hex,
                bls_pk_hex,
                epoch,
            } => {
                let tuple = (ecdsa_pk_hex, ed25519_pk_hex, bls_pk_hex, epoch);
                if let Some(prev) = &agreed {
                    if prev != &tuple {
                        return Err(MpcError::Verification(
                            "DKG peers diverged on group public key".into(),
                        ));
                    }
                } else {
                    agreed = Some(tuple);
                }
            }
            _ => return Err(MpcError::Protocol("unexpected DkgFinalize response".into())),
        }
    }
    let (ecdsa_pk, ed25519_pk, bls_pk, epoch) = agreed.expect("non-empty committee");
    Ok(serde_json::json!({
        "dkg": true,
        "epoch": epoch,
        "threshold": ctx.config.threshold,
        "participants": ctx.participants,
        "domains": {
            "0_secp256k1": ecdsa_pk,
            "1_ed25519": ed25519_pk,
            "2_bls12381_g2": bls_pk,
        }
    }))
}

fn orchestrate_refresh(ctx: &Arc<NodeContext>, new_threshold: u16) -> MpcResult<serde_json::Value> {
    if new_threshold != ctx.config.threshold {
        return Err(MpcError::ThresholdChangeRejected {
            old: ctx.config.threshold,
            new: new_threshold,
        });
    }
    let session_id = random_session_id("refresh")?;
    let mut r1_all = Vec::with_capacity(ctx.participants.len());
    for &id in &ctx.participants {
        match call_peer(
            ctx,
            id,
            PeerRequest::RefreshStart {
                session_id: session_id.clone(),
                new_threshold,
            },
        )? {
            PeerResponse::RefreshR1(pkg) => r1_all.push(pkg),
            _ => {
                return Err(MpcError::Protocol(
                    "unexpected RefreshStart response".into(),
                ));
            }
        }
    }
    for &id in &ctx.participants {
        call_peer(
            ctx,
            id,
            PeerRequest::RefreshDistribute {
                session_id: session_id.clone(),
                r1_all: r1_all.clone(),
            },
        )?;
    }
    let mut agreed: Option<(String, String, String, u64)> = None;
    for &id in &ctx.participants {
        match call_peer(
            ctx,
            id,
            PeerRequest::RefreshFinalize {
                session_id: session_id.clone(),
            },
        )? {
            PeerResponse::DkgDone {
                ecdsa_pk_hex,
                ed25519_pk_hex,
                bls_pk_hex,
                epoch,
            } => {
                let tuple = (ecdsa_pk_hex, ed25519_pk_hex, bls_pk_hex, epoch);
                if let Some(prev) = &agreed {
                    if prev != &tuple {
                        return Err(MpcError::Verification(
                            "refresh peers diverged on group public key".into(),
                        ));
                    }
                } else {
                    agreed = Some(tuple);
                }
            }
            _ => {
                return Err(MpcError::Protocol(
                    "unexpected RefreshFinalize response".into(),
                ));
            }
        }
    }
    let (ecdsa_pk, ed25519_pk, bls_pk, epoch) = agreed.expect("non-empty committee");
    Ok(serde_json::json!({
        "refreshed": true,
        "epoch": epoch,
        "domains": {
            "0_secp256k1": ecdsa_pk,
            "1_ed25519": ed25519_pk,
            "2_bls12381_g2": bls_pk,
        }
    }))
}

fn orchestrate_one_triple(ctx: &Arc<NodeContext>) -> MpcResult<[u8; 32]> {
    let session_id = random_session_id("triple")?;
    for &id in &ctx.participants {
        call_peer(
            ctx,
            id,
            PeerRequest::TripleInit {
                session_id: session_id.clone(),
            },
        )?;
    }
    for &id in &ctx.participants {
        call_peer(
            ctx,
            id,
            PeerRequest::TripleRunOt {
                session_id: session_id.clone(),
            },
        )?;
    }
    let mut all_commits = Vec::with_capacity(ctx.participants.len());
    for &id in &ctx.participants {
        match call_peer(
            ctx,
            id,
            PeerRequest::TripleShareDistribute {
                session_id: session_id.clone(),
            },
        )? {
            PeerResponse::TripleCommits(wc) => all_commits.push(wc),
            _ => {
                return Err(MpcError::Protocol(
                    "unexpected TripleShareDistribute reply".into(),
                ));
            }
        }
    }
    let mut rho_shares_hex = BTreeMap::new();
    for &id in &ctx.participants {
        match call_peer(
            ctx,
            id,
            PeerRequest::TripleSacrificeOpen {
                session_id: session_id.clone(),
                all_commits: all_commits.clone(),
            },
        )? {
            PeerResponse::TripleRho { rho_i_hex } => {
                rho_shares_hex.insert(id, rho_i_hex);
            }
            _ => {
                return Err(MpcError::Protocol(
                    "unexpected TripleSacrificeOpen reply".into(),
                ));
            }
        }
    }
    let mut committed_id: Option<[u8; 32]> = None;
    for &id in &ctx.participants {
        match call_peer(
            ctx,
            id,
            PeerRequest::TripleCommit {
                session_id: session_id.clone(),
                rho_shares_hex: rho_shares_hex.clone(),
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
) -> MpcResult<SignedResponse> {
    let live = discover_live_peers(ctx);
    let ready: Vec<_> = live.into_iter().filter(|(_, has_k, _, _)| *has_k).collect();
    let t = usize::from(ctx.config.threshold);
    if ready.len() < t {
        return Err(MpcError::Protocol(format!(
            "only {} live initialized peers, need threshold {t}",
            ready.len()
        )));
    }
    let mut signers: Vec<u16> = ready.iter().take(t).map(|(id, _, _, _)| *id).collect();
    signers.sort_unstable();

    let (epoch, root_k1, root_ed, ed_pks, root_bls, bls_pks) = {
        let st = ctx
            .state
            .lock()
            .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
        let keys = st
            .keys
            .as_ref()
            .ok_or_else(|| MpcError::Protocol("coordinator node has no keys".into()))?;
        (
            keys.epoch,
            keys.ecdsa.group_public_key,
            keys.ed25519.group_public_key,
            keys.ed25519.public_key_shares.clone(),
            keys.bls.group_public_key,
            keys.bls.public_key_shares.clone(),
        )
    };

    let req_key = {
        let mut st = ctx
            .state
            .lock()
            .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
        match request_key {
            Some(k) => k,
            None => {
                st.direct_counter += 1;
                format!("direct:{}", st.direct_counter)
            }
        }
    };

    let resp = match domain_id {
        DOMAIN_ECDSA_SECP256K1 => {
            let msg_hash: [u8; 32] = payload_bytes.try_into().map_err(|_| {
                MpcError::InvalidParameters("ECDSA msg_hash must be 32 bytes".into())
            })?;
            // Find 2 common verified Beaver triples held by all selected live signers.
            let mut common_triples: Vec<[u8; 32]> = Vec::new();
            if let Some((_, _, _, first_tids)) =
                ready.iter().find(|(id, _, _, _)| *id == signers[0])
            {
                for &tid in first_tids {
                    let all_have = signers.iter().all(|sid| {
                        ready
                            .iter()
                            .find(|(id, _, _, _)| id == sid)
                            .is_some_and(|(_, _, _, list)| list.contains(&tid))
                    });
                    if all_have {
                        common_triples.push(tid);
                        if common_triples.len() == 2 {
                            break;
                        }
                    }
                }
            }
            while common_triples.len() < 2 {
                let tid = orchestrate_one_triple(ctx)?;
                common_triples.push(tid);
            }
            let (t1_id, t2_id) = (common_triples[0], common_triples[1]);
            let session_id = random_session_id("ecdsa")?;

            let mut r1_msgs = Vec::with_capacity(signers.len());
            let r1_replies = call_peers_parallel(ctx, &signers, PEER_CONNECT_TIMEOUT, |_| {
                PeerRequest::EcdsaR1 {
                    session_id: session_id.clone(),
                    signers: signers.clone(),
                    triple1_id_hex: hex::encode(t1_id),
                    triple2_id_hex: hex::encode(t2_id),
                    caller: caller.to_string(),
                    path: path.to_owned(),
                    msg_hash_hex: hex::encode(msg_hash),
                    proof_gate: proof_gate.clone(),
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
            let r3_replies = call_peers_parallel(ctx, &signers, PEER_CONNECT_TIMEOUT, |_| {
                PeerRequest::EcdsaR3 {
                    session_id: session_id.clone(),
                    r2_msgs: r2_msgs.clone(),
                }
            });
            for (_, reply) in r3_replies {
                match reply? {
                    PeerResponse::EcdsaR3Reply(o) => r3_outs.push(o.to_out()?),
                    _ => return Err(MpcError::Protocol("unexpected EcdsaR3 reply".into())),
                }
            }
            let tweak = derive_tweak(&ctx.chain_id, caller, path);
            let sig = ecdsa_combine_and_verify(&root_k1, &tweak, &msg_hash, &signers, &r3_outs)?;
            let derived_pk = derive_secp256k1_child_pk(&root_k1, &tweak);
            SignedResponse {
                request_key: req_key.clone(),
                chain_id: ctx.chain_id.to_string(),
                domain_id,
                epoch,
                signers,
                caller: caller.to_string(),
                path: path.to_owned(),
                derived_public_key_hex: Secp256k1::point_to_hex(&derived_pk),
                derivation_digest_hex: hex::encode(tweak),
                output: ThresholdOutput::EcdsaSecp256k1 {
                    antelope_compact_hex: hex::encode(sig.to_antelope_compact()),
                    eth_65_hex: hex::encode(sig.to_eth_65()),
                    signature: sig,
                },
            }
        }
        DOMAIN_FROST_ED25519 => {
            let session_id = random_session_id("frost")?;
            let mut wire_coms = Vec::with_capacity(signers.len());
            let r1_replies = call_peers_parallel(ctx, &signers, PEER_CONNECT_TIMEOUT, |_| {
                PeerRequest::FrostR1 {
                    session_id: session_id.clone(),
                }
            });
            for (_, reply) in r1_replies {
                match reply? {
                    PeerResponse::FrostR1Reply(c) => wire_coms.push(c),
                    _ => return Err(MpcError::Protocol("unexpected FrostR1 reply".into())),
                }
            }
            let mut sig_shares = Vec::with_capacity(signers.len());
            let r2_replies = call_peers_parallel(ctx, &signers, PEER_CONNECT_TIMEOUT, |_| {
                PeerRequest::FrostR2 {
                    session_id: session_id.clone(),
                    commitments: wire_coms.clone(),
                    caller: caller.to_string(),
                    path: path.to_owned(),
                    message_hex: hex::encode(payload_bytes),
                    proof_gate: proof_gate.clone(),
                }
            });
            for (_, reply) in r2_replies {
                match reply? {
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
                ctx.config.threshold,
                &ctx.participants,
                &coms,
                &sig_shares,
                payload_bytes,
                &tweak,
            )?;
            let derived_pk = derive_ed25519_child_pk(&root_ed, &tweak);
            SignedResponse {
                request_key: req_key.clone(),
                chain_id: ctx.chain_id.to_string(),
                domain_id,
                epoch,
                signers,
                caller: caller.to_string(),
                path: path.to_owned(),
                derived_public_key_hex: Ed25519::point_to_hex(&derived_pk),
                derivation_digest_hex: hex::encode(tweak),
                output: ThresholdOutput::FrostEd25519 {
                    signature_hex: hex::encode(&sig.bytes),
                    signature: sig,
                },
            }
        }
        DOMAIN_CKD_BLS12381 => {
            let (a_g1_hex, a_g2_hex) = ckd_key_hex.ok_or_else(|| {
                MpcError::InvalidParameters(
                    "Domain 2 CKD requires ckd_a_g1_hex and ckd_a_g2_hex".into(),
                )
            })?;
            let caller_key = parse_ckd_blinding_key(&a_g1_hex, &a_g2_hex)?;
            let mut partials = Vec::with_capacity(signers.len());
            let ckd_replies = call_peers_parallel(ctx, &signers, PEER_CONNECT_TIMEOUT, |_| {
                PeerRequest::CkdEval {
                    signers: signers.clone(),
                    caller: caller.to_string(),
                    path: path.to_owned(),
                    a_g1_hex: a_g1_hex.clone(),
                    a_g2_hex: a_g2_hex.clone(),
                    proof_gate: proof_gate.clone(),
                }
            });
            for (_, reply) in ckd_replies {
                match reply? {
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
                ctx.config.threshold,
                &ctx.participants,
                &signers,
                &app_id,
                &caller_key,
                &partials,
            )?;
            let h_app = ckd_hash_to_g1(&root_bls, &app_id);
            SignedResponse {
                request_key: req_key.clone(),
                chain_id: ctx.chain_id.to_string(),
                domain_id,
                epoch,
                signers,
                caller: caller.to_string(),
                path: path.to_owned(),
                derived_public_key_hex: hex::encode(g1_to_spring_le(&h_app)),
                derivation_digest_hex: hex::encode(app_id),
                output: ThresholdOutput::CkdBls12381 {
                    output: enc.to_wire(),
                },
            }
        }
        other => {
            return Err(MpcError::InvalidParameters(format!(
                "unsupported domain_id {other}"
            )));
        }
    };

    let mut st = ctx
        .state
        .lock()
        .map_err(|_| MpcError::Protocol("lock poisoned".into()))?;
    if !st.responses.contains_key(&req_key) {
        if st.response_order.len() >= MAX_CACHED_RESPONSES
            && let Some(evicted) = st.response_order.pop_front()
        {
            st.responses.remove(&evicted);
        }
        st.response_order.push_back(req_key.clone());
    }
    st.responses.insert(req_key, resp.clone());
    Ok(resp)
}

// ===============================================================================================
// HTTP Control & Query API
// ===============================================================================================

fn handle_http_conn(mut stream: TcpStream, ctx: &Arc<NodeContext>) -> MpcResult<()> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    let (method, target, body) = match read_http_req(&mut stream) {
        Ok(r) => r,
        Err(msg) => {
            write_http_json(&mut stream, 400, &serde_json::json!({ "error": msg }))?;
            return Ok(());
        }
    };
    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
    let (code, payload) = match (method.as_str(), path) {
        ("GET", "/v1/mpc/status") => http_status(ctx),
        ("GET", "/v1/mpc/public_key") => http_public_key(ctx, query),
        ("GET", p) if p.starts_with("/v1/mpc/signature/") => {
            let raw_key = &p["/v1/mpc/signature/".len()..];
            match percent_decode(raw_key) {
                Ok(key) => match ctx.state.lock() {
                    Ok(st) => match st.responses.get(&key) {
                        Some(resp) => (200, serde_json::to_value(resp).expect("resp json")),
                        None => (
                            404,
                            serde_json::json!({ "error": format!("signature not found for '{key}'") }),
                        ),
                    },
                    Err(_) => (500, serde_json::json!({ "error": "lock poisoned" })),
                },
                Err(msg) => (400, serde_json::json!({ "error": msg })),
            }
        }
        ("POST", "/v1/mpc/dkg") => match orchestrate_dkg(ctx) {
            Ok(v) => (200, v),
            Err(e) => (400, serde_json::json!({ "error": e.to_string() })),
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
            let mut ids = Vec::new();
            let mut err = None;
            for _ in 0..(pairs * 2) {
                match orchestrate_one_triple(ctx) {
                    Ok(tid) => ids.push(hex::encode(tid)),
                    Err(e) => {
                        err = Some(e.to_string());
                        break;
                    }
                }
            }
            match err {
                None => (
                    200,
                    serde_json::json!({ "triples_generated": ids.len(), "triple_ids": ids }),
                ),
                Some(e) => (400, serde_json::json!({ "error": e })),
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
                    let targets: Vec<u16> = ctx
                        .participants
                        .iter()
                        .copied()
                        .filter(|&id| !peer_in_backoff(ctx, id))
                        .collect();
                    let replies =
                        call_peers_parallel(ctx, &targets, PEER_PROBE_CONNECT_TIMEOUT, |_| {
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

fn http_status(ctx: &Arc<NodeContext>) -> (u16, serde_json::Value) {
    let reachable_peers: Vec<u16> = discover_live_peers(ctx)
        .into_iter()
        .map(|(id, _, _, _)| id)
        .collect();
    let st = match ctx.state.lock() {
        Ok(g) => g,
        Err(_) => return (500, serde_json::json!({ "error": "lock poisoned" })),
    };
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
            ],
        ),
        None => (false, 0, Vec::new()),
    };
    let status = NetNodeStatus {
        participant_id: ctx.config.participant_id,
        cluster_id: ctx.config.cluster_id.clone(),
        chain_id: ctx.chain_id.to_string(),
        threshold: ctx.config.threshold,
        participants: ctx.participants.clone(),
        has_keys,
        epoch,
        domains,
        beaver_triples_available: st.triples.len(),
        cached_responses: st.responses.len(),
        reachable_peers,
        observer: st.observer.as_ref().map(SavannaMpcObserver::status),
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
    let st = match ctx.state.lock() {
        Ok(g) => g,
        Err(_) => return (500, serde_json::json!({ "error": "lock poisoned" })),
    };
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
        _ => (
            400,
            serde_json::json!({ "error": format!("unknown domain_id {domain_id}") }),
        ),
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
    }
    let (envelope, ed_msg_hex, ckd_pair) = if let Ok(w) = serde_json::from_slice::<Wrapper>(body) {
        (
            w.envelope,
            w.ed25519_message_hex,
            w.ckd_a_g1_hex.zip(w.ckd_a_g2_hex),
        )
    } else {
        match serde_json::from_slice::<SignRequestProofEnvelope>(body) {
            Ok(env) => (env, None, None),
            Err(e) => {
                return (
                    400,
                    serde_json::json!({ "error": format!("invalid SignRequestProofEnvelope: {e}") }),
                );
            }
        }
    };
    let verified = {
        let st = match ctx.state.lock() {
            Ok(g) => g,
            Err(_) => return (500, serde_json::json!({ "error": "lock poisoned" })),
        };
        let Some(obs) = st.observer.as_ref() else {
            return (400, serde_json::json!({ "error": "no observer attached" }));
        };
        match obs.verify_sign_request(&envelope) {
            Ok(v) => v,
            Err(e) => return (400, serde_json::json!({ "error": e.to_string() })),
        }
    };
    let signing_bytes = if verified.payload.domain_id == DOMAIN_FROST_ED25519
        && let Some(raw_hex) = &ed_msg_hex
    {
        match hex::decode(raw_hex) {
            Ok(b) => b,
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
    let req_key = format!("{}:{}", verified.block_num, verified.global_sequence);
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

fn read_http_req(stream: &mut TcpStream) -> Result<(String, String, Vec<u8>), String> {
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
    for line in lines {
        if let Some((n, v)) = line.split_once(':')
            && n.eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().map_err(|_| "invalid Content-Length")?;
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
    Ok((method, target, body))
}

fn write_http_json(stream: &mut TcpStream, status: u16, body: &serde_json::Value) -> MpcResult<()> {
    let json = serde_json::to_vec(body).map_err(|e| MpcError::Encoding(e.to_string()))?;
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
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

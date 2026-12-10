//! `SavannaActionProof`-verified light-client observer for finalized `mpc.signer::sign` requests.
//!
//! Embeds [`CoreSavannaLightClient`] (~50 MB RAM; zero embedded full node required) to verify:
//! 1. Strict `chain_id` binding (preventing cross-chain replay into the enclave).
//! 2. Savanna block headers, producer signatures, BLS12-381 Quorum Certificates, and LIB progress.
//! 3. Two-step [`SavannaActionProof`] anchoring an individual action receipt digest all the way
//!    to a BLS-certified `finality_mroot_claim`, strictly enforcing `block_num <= LIB`.
//! 4. Exact cryptographic binding of the `mpc.signer::sign` action payload (`account == contract`,
//!    `receipt.receiver == contract`, `action.name == sign`, `action.digest(return_value) ==
//!    receipt.act_digest`, `receipt.digest_savanna(...) == proof.receipt_digest`, caller
//!    authorization match) and replay protection by `(block_num, global_sequence)`.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::str::FromStr;
use std::time::{Duration, Instant};

use antelope_finality::{
    PqFinalizerPolicy, SavannaActionProof, SavannaBlockHeaderState, SavannaBootstrapState,
};
use antelope_light_wasm::verifier::{
    AppliedBlockSummary, CorePqSavannaLightClient, CoreSavannaLightClient, LightClientStatus,
    PqAppliedBlockSummary, PqBlockInput, PqGenesisInput, PqLightClientStatus,
    VerifiedActionProofSummary,
};
use antelope_primitives::{
    Action, ActionReceipt, BlockSlot, Checksum256, FcDecode, FcEncode, FcReader, FcWriter, Name,
    TimingSpec,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{MpcError, MpcResult};
use crate::kdf::{derive_app_id, derive_taproot_tweak, derive_tweak};

/// Default on-chain MPC signer contract account (`mpc.signer`).
pub const DEFAULT_MPC_CONTRACT: &str = "mpc.signer";
/// Default on-chain signing request action name (`sign`).
pub const DEFAULT_SIGN_ACTION: &str = "sign";
/// Maximum allowed derivation path length matching `contracts/mpc-signer` (`MAX_PATH_LEN = 128`).
pub const MAX_PATH_LEN: usize = 128;
/// Maximum accepted HTTP response size (headers + body) from a light-client RPC endpoint.
pub const MAX_RPC_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// TCP connect timeout for light-client RPC requests.
pub const RPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Overall wall-clock deadline for one light-client RPC request (connect + write + read).
pub const RPC_TOTAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Operator-pinned Savanna light-client trust anchor.
///
/// A bootstrap state fetched from an (untrusted) RPC endpoint is only accepted when every field
/// recomputed from it matches the pinned values, so a malicious or intercepted RPC cannot inject
/// a forged finalizer policy. Generate it from an independently verified bootstrap with
/// `antelope-mpc trust-anchor --bootstrap-json <file>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustAnchor {
    /// Anchor block number (the bootstrap is requested at exactly this block).
    pub block_num: u32,
    /// Canonical block ID of the anchor block.
    pub block_id: Checksum256,
    /// `SHA-256(fc::raw::pack(active_finalizer_policy))` at the anchor block.
    pub finalizer_policy_digest: Checksum256,
    /// Strong Savanna finality digest of the anchor block header state (commits to the
    /// proposer/pending finalizer policies, finality core, and header).
    pub finality_digest: Checksum256,
}

impl TrustAnchor {
    /// Computes the trust anchor committed to by a `/v1/chain/get_light_bootstrap` response (or a
    /// bare `SavannaBootstrapState` JSON).
    pub fn from_bootstrap_json(bootstrap_json: &str) -> MpcResult<Self> {
        let val: Value = serde_json::from_str(bootstrap_json)
            .map_err(|e| MpcError::Observer(format!("invalid bootstrap JSON: {e}")))?;
        let inner = val
            .get("bootstrap")
            .filter(|v| v.is_object())
            .unwrap_or(&val);
        let bs: SavannaBootstrapState = serde_json::from_value(inner.clone())
            .map_err(|e| MpcError::Observer(format!("invalid SavannaBootstrapState: {e}")))?;
        let finalizer_policy_digest = bs
            .active_finalizer_policy
            .digest()
            .map_err(|e| MpcError::Observer(format!("finalizer policy digest: {e}")))?;
        let state = SavannaBlockHeaderState::from_bootstrap(bs)
            .map_err(|e| MpcError::Observer(format!("invalid bootstrap state: {e}")))?;
        Ok(Self {
            block_num: state.block_num(),
            block_id: state.block_id(),
            finalizer_policy_digest,
            finality_digest: state.strong_digest(),
        })
    }

    /// Fails unless `bootstrap_json` commits to exactly this pinned anchor.
    pub fn verify_bootstrap_json(&self, bootstrap_json: &str) -> MpcResult<()> {
        let got = Self::from_bootstrap_json(bootstrap_json)?;
        let mismatch = |field: &str, want: &dyn std::fmt::Display, have: &dyn std::fmt::Display| {
            MpcError::Observer(format!(
                "bootstrap does not match pinned trust_anchor: {field} expected {want}, got {have}"
            ))
        };
        if got.block_num != self.block_num {
            return Err(mismatch("block_num", &self.block_num, &got.block_num));
        }
        if got.block_id != self.block_id {
            return Err(mismatch("block_id", &self.block_id, &got.block_id));
        }
        if got.finalizer_policy_digest != self.finalizer_policy_digest {
            return Err(mismatch(
                "finalizer_policy_digest",
                &self.finalizer_policy_digest,
                &got.finalizer_policy_digest,
            ));
        }
        if got.finality_digest != self.finality_digest {
            return Err(mismatch(
                "finality_digest",
                &self.finality_digest,
                &got.finality_digest,
            ));
        }
        Ok(())
    }
}

/// On-chain `sign_receipt` return value emitted by `mpc.signer::sign` via `set_action_return_value`.
///
/// Layout matches `contracts/mpc-signer/src/lib.rs` lines 817-832 byte-for-byte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnChainSignReceipt {
    /// Auto-incremented on-chain `requests` primary key (used in `mpc.signer::respond`).
    pub request_id: u64,
    /// Authenticated caller account.
    pub caller: Name,
    /// Domain ID.
    pub domain_id: u64,
    /// Curve ID (`0 = Secp256k1`, `1 = Ed25519`, `2 = Bls12381`).
    pub curve: u8,
    /// Purpose ID (`0 = Sign`, `1 = Ckd`, `2 = ForeignTx`).
    pub purpose: u8,
    /// On-chain governance epoch when `sign` executed.
    pub epoch: u64,
    /// Pinned `chain_id` stored in `mpc.signer`'s `config` singleton.
    pub chain_id: Checksum256,
    /// Signing payload hash.
    pub payload_hash: Checksum256,
    /// On-chain native `env.sha3` tweak / `app_id`.
    pub tweak: Checksum256,
    /// Mode 1 callback contract (`Name(0)` for Mode 2).
    pub callback_contract: Name,
    /// Mode 1 callback action (`Name(0)` for Mode 2).
    pub callback_action: Name,
    /// Block number when `sign` executed.
    pub created_block: u32,
}

impl OnChainSignReceipt {
    /// Decodes strictly from `mpc.signer::sign`'s `fc::raw` `return_value` bytes.
    pub fn from_fc_bytes(bytes: &[u8]) -> MpcResult<Self> {
        let mut r = FcReader::new(bytes);
        let request_id = u64::fc_decode(&mut r).map_err(|e| MpcError::Encoding(e.to_string()))?;
        let caller = Name::fc_decode(&mut r).map_err(|e| MpcError::Encoding(e.to_string()))?;
        let domain_id = u64::fc_decode(&mut r).map_err(|e| MpcError::Encoding(e.to_string()))?;
        let curve = u8::fc_decode(&mut r).map_err(|e| MpcError::Encoding(e.to_string()))?;
        let purpose = u8::fc_decode(&mut r).map_err(|e| MpcError::Encoding(e.to_string()))?;
        let epoch = u64::fc_decode(&mut r).map_err(|e| MpcError::Encoding(e.to_string()))?;
        let chain_id =
            Checksum256::fc_decode(&mut r).map_err(|e| MpcError::Encoding(e.to_string()))?;
        let payload_hash =
            Checksum256::fc_decode(&mut r).map_err(|e| MpcError::Encoding(e.to_string()))?;
        let tweak =
            Checksum256::fc_decode(&mut r).map_err(|e| MpcError::Encoding(e.to_string()))?;
        let callback_contract =
            Name::fc_decode(&mut r).map_err(|e| MpcError::Encoding(e.to_string()))?;
        let callback_action =
            Name::fc_decode(&mut r).map_err(|e| MpcError::Encoding(e.to_string()))?;
        let created_block =
            u32::fc_decode(&mut r).map_err(|e| MpcError::Encoding(e.to_string()))?;
        if r.remaining() != 0 {
            return Err(MpcError::Encoding(format!(
                "trailing {} bytes in OnChainSignReceipt",
                r.remaining()
            )));
        }
        Ok(Self {
            request_id,
            caller,
            domain_id,
            curve,
            purpose,
            epoch,
            chain_id,
            payload_hash,
            tweak,
            callback_contract,
            callback_action,
            created_block,
        })
    }

    /// Encodes canonically into `fc::raw` wire bytes matching `mpc.signer::sign`.
    pub fn to_fc_bytes(&self) -> MpcResult<Vec<u8>> {
        let mut w = FcWriter::new();
        self.request_id
            .fc_encode(&mut w)
            .map_err(|e| MpcError::Encoding(e.to_string()))?;
        self.caller
            .fc_encode(&mut w)
            .map_err(|e| MpcError::Encoding(e.to_string()))?;
        self.domain_id
            .fc_encode(&mut w)
            .map_err(|e| MpcError::Encoding(e.to_string()))?;
        self.curve
            .fc_encode(&mut w)
            .map_err(|e| MpcError::Encoding(e.to_string()))?;
        self.purpose
            .fc_encode(&mut w)
            .map_err(|e| MpcError::Encoding(e.to_string()))?;
        self.epoch
            .fc_encode(&mut w)
            .map_err(|e| MpcError::Encoding(e.to_string()))?;
        self.chain_id
            .fc_encode(&mut w)
            .map_err(|e| MpcError::Encoding(e.to_string()))?;
        self.payload_hash
            .fc_encode(&mut w)
            .map_err(|e| MpcError::Encoding(e.to_string()))?;
        self.tweak
            .fc_encode(&mut w)
            .map_err(|e| MpcError::Encoding(e.to_string()))?;
        self.callback_contract
            .fc_encode(&mut w)
            .map_err(|e| MpcError::Encoding(e.to_string()))?;
        self.callback_action
            .fc_encode(&mut w)
            .map_err(|e| MpcError::Encoding(e.to_string()))?;
        self.created_block
            .fc_encode(&mut w)
            .map_err(|e| MpcError::Encoding(e.to_string()))?;
        Ok(w.into_bytes())
    }
}

/// Canonical `fc::raw`-encoded payload of `mpc.signer::sign`, matching the on-chain contract ABI:
/// `sign(caller, domain_id, path, payload_hash, callback_contract, callback_action)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignActionPayload {
    /// Requesting Antelope account (`require_auth(caller)` on-chain).
    pub caller: Name,
    /// Target MPC domain ID (`0 = Secp256k1`, `1 = Ed25519`, `2 = Bls12381Ckd`).
    pub domain_id: u64,
    /// Caller-chosen derivation path (e.g., `"ethereum/0"`, `"solana/0"`).
    pub path: String,
    /// 32-byte signing payload hash (ECDSA prehash, Ed25519 digest/message, or CKD tag).
    pub payload_hash: Checksum256,
    /// Optional Mode 1 inline callback contract (`Name(0)` for Mode 2 off-chain fetch).
    pub callback_contract: Name,
    /// Optional Mode 1 inline callback action name (`Name(0)` for Mode 2 off-chain fetch).
    pub callback_action: Name,
}

impl SignActionPayload {
    /// Encodes canonically into Antelope `fc::raw` wire bytes.
    pub fn to_fc_bytes(&self) -> MpcResult<Vec<u8>> {
        let mut w = FcWriter::new();
        self.caller
            .fc_encode(&mut w)
            .map_err(|e| MpcError::Encoding(e.to_string()))?;
        self.domain_id
            .fc_encode(&mut w)
            .map_err(|e| MpcError::Encoding(e.to_string()))?;
        w.write_str(&self.path)
            .map_err(|e| MpcError::Encoding(e.to_string()))?;
        self.payload_hash
            .fc_encode(&mut w)
            .map_err(|e| MpcError::Encoding(e.to_string()))?;
        self.callback_contract
            .fc_encode(&mut w)
            .map_err(|e| MpcError::Encoding(e.to_string()))?;
        self.callback_action
            .fc_encode(&mut w)
            .map_err(|e| MpcError::Encoding(e.to_string()))?;
        Ok(w.into_bytes())
    }

    /// Decodes strictly from Antelope `fc::raw` wire bytes (rejecting trailing garbage).
    pub fn from_fc_bytes(bytes: &[u8]) -> MpcResult<Self> {
        let mut r = FcReader::new(bytes);
        let caller = Name::fc_decode(&mut r).map_err(|e| MpcError::Encoding(e.to_string()))?;
        let domain_id = u64::fc_decode(&mut r).map_err(|e| MpcError::Encoding(e.to_string()))?;
        let path = r
            .read_string()
            .map_err(|e| MpcError::Encoding(e.to_string()))?;
        if path.len() > MAX_PATH_LEN {
            return Err(MpcError::Encoding(format!(
                "SignActionPayload path exceeds {MAX_PATH_LEN} bytes ({} bytes)",
                path.len()
            )));
        }
        let payload_hash =
            Checksum256::fc_decode(&mut r).map_err(|e| MpcError::Encoding(e.to_string()))?;
        let callback_contract =
            Name::fc_decode(&mut r).map_err(|e| MpcError::Encoding(e.to_string()))?;
        let callback_action =
            Name::fc_decode(&mut r).map_err(|e| MpcError::Encoding(e.to_string()))?;
        if r.remaining() != 0 {
            return Err(MpcError::Encoding(format!(
                "trailing {} bytes in SignActionPayload",
                r.remaining()
            )));
        }
        Ok(Self {
            caller,
            domain_id,
            path,
            payload_hash,
            callback_contract,
            callback_action,
        })
    }
}

/// Complete untrusted relay package proving that a specific `mpc.signer::sign` action executed in
/// a Savanna-finalized block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignRequestProofEnvelope {
    /// Claimed chain ID (checked strictly against the observer's pinned `chain_id`).
    pub chain_id: Checksum256,
    /// Executed Antelope consensus [`Action`].
    pub action: Action,
    /// Action return value bytes (`set_action_return_value`; empty if none).
    #[serde(default)]
    pub return_value: Vec<u8>,
    /// Consensus [`ActionReceipt`] emitted by the Antelope VM.
    pub receipt: ActionReceipt,
    /// Two-step Savanna inclusion proof anchoring `receipt.digest_savanna(...)` to a BLS QC.
    pub proof: SavannaActionProof,
}

/// Verified, finalized MPC signing request emitted by [`SavannaMpcObserver`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedSignRequest {
    /// Verified chain ID.
    pub chain_id: Checksum256,
    /// Finalized block number (`<= LIB`).
    pub block_num: u32,
    /// Verified block ID (hex).
    pub block_id: String,
    /// Chain-wide action `global_sequence`.
    pub global_sequence: u64,
    /// Verified `mpc.signer` contract account.
    pub contract: Name,
    /// Decoded `sign(...)` action payload.
    pub payload: SignActionPayload,
    /// Decoded & cross-verified on-chain `sign_receipt` (if `envelope.return_value` was non-empty).
    pub sign_receipt: Option<OnChainSignReceipt>,
    /// Deterministic `chain_id`-bound SHA3-256 epsilon tweak (`[u8; 32]`).
    pub tweak: [u8; 32],
    /// Deterministic `chain_id`-bound SHA3-256 CKD `app_id` (`[u8; 32]`).
    pub app_id: [u8; 32],
    /// Light-client proof verification summary.
    pub proof_summary: VerifiedActionProofSummary,
}

/// Configuration for [`SavannaMpcObserver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObserverConfig {
    /// Pinned Antelope chain ID (rejects cross-chain bootstrap/requests).
    pub chain_id: Checksum256,
    /// Expected `mpc.signer` contract account.
    pub contract: Name,
    /// Expected signing action name (`sign`).
    pub sign_action: Name,
    /// Chain timing parameters (`block_interval_ms`, `blocks_per_round`, `epoch_ms`).
    pub timing: TimingSpec,
    /// When `true`, requires `envelope.return_value` to contain a valid [`OnChainSignReceipt`].
    pub require_sign_receipt: bool,
}

impl ObserverConfig {
    /// Standard 500 ms Savanna observer config watching `mpc.signer::sign`.
    pub fn default_for_chain(chain_id: Checksum256) -> Self {
        Self {
            chain_id,
            contract: Name::from_str(DEFAULT_MPC_CONTRACT).expect("valid static name"),
            sign_action: Name::from_str(DEFAULT_SIGN_ACTION).expect("valid static name"),
            timing: TimingSpec::ANTELOPE_500MS,
            require_sign_receipt: false,
        }
    }
}

/// Trustless light-client observer verifying finalized `mpc.signer::sign` action receipts via
/// [`CoreSavannaLightClient`] + [`antelope_finality::verify_savanna_action_proof`].
pub struct SavannaMpcObserver {
    config: ObserverConfig,
    light_client: CoreSavannaLightClient,
    seen_requests: BTreeSet<(u32, u64)>,
}

impl SavannaMpcObserver {
    /// Bootstraps from a `/v1/chain/get_light_bootstrap` JSON envelope, strictly requiring a
    /// top-level `chain_id` equal to the configured one.
    ///
    /// This trusts `bootstrap_json` as-is: only use it with operator-supplied local files or
    /// state persisted by [`Self::export_state_json`]. For RPC-fetched data use
    /// [`Self::bootstrap_from_http`] or [`Self::from_pinned_bootstrap_json`].
    pub fn from_bootstrap_json(config: ObserverConfig, bootstrap_json: &str) -> MpcResult<Self> {
        let val: Value = serde_json::from_str(bootstrap_json)
            .map_err(|e| MpcError::Observer(format!("invalid bootstrap JSON: {e}")))?;
        let cid_str = val.get("chain_id").and_then(Value::as_str).ok_or_else(|| {
            MpcError::Observer("bootstrap JSON is missing the required chain_id field".into())
        })?;
        let parsed = Checksum256::from_str(cid_str)
            .map_err(|e| MpcError::Observer(format!("invalid bootstrap chain_id: {e}")))?;
        if parsed != config.chain_id {
            return Err(MpcError::Observer(format!(
                "bootstrap chain_id {parsed} != expected {}",
                config.chain_id
            )));
        }
        let light_client =
            CoreSavannaLightClient::from_bootstrap_json(bootstrap_json, config.timing)
                .map_err(MpcError::Observer)?;
        Ok(Self {
            config,
            light_client,
            seen_requests: BTreeSet::new(),
        })
    }

    /// Bootstraps directly from a Savanna genesis JSON (`SavannaGenesisInput`).
    pub fn from_genesis_json(config: ObserverConfig, genesis_json: &str) -> MpcResult<Self> {
        let light_client = CoreSavannaLightClient::from_genesis_json(genesis_json, config.timing)
            .map_err(MpcError::Observer)?;
        Ok(Self {
            config,
            light_client,
            seen_requests: BTreeSet::new(),
        })
    }

    /// Bootstraps from `bootstrap_json` only if it commits to exactly the pinned `anchor`
    /// (block number, block ID, active finalizer policy digest, and strong finality digest) and
    /// carries the configured `chain_id`.
    pub fn from_pinned_bootstrap_json(
        config: ObserverConfig,
        bootstrap_json: &str,
        anchor: &TrustAnchor,
    ) -> MpcResult<Self> {
        anchor.verify_bootstrap_json(bootstrap_json)?;
        Self::from_bootstrap_json(config, bootstrap_json)
    }

    /// Bootstraps over HTTP from `<base_url>/v1/chain/get_light_bootstrap` at the pinned
    /// `anchor.block_num`, rejecting any response that does not match `anchor`.
    pub fn bootstrap_from_http(
        config: ObserverConfig,
        base_url: &str,
        anchor: &TrustAnchor,
    ) -> MpcResult<Self> {
        let body = serde_json::json!({ "block_num_or_id": anchor.block_num }).to_string();
        let resp = http_post_json(base_url, "/v1/chain/get_light_bootstrap", &body)?;
        Self::from_pinned_bootstrap_json(config, &resp, anchor)
    }

    /// Exports the current verified light-client head as a `chain_id`-bound bootstrap envelope
    /// suitable for persisting and resuming with [`Self::from_bootstrap_json`].
    pub fn export_state_json(&self) -> MpcResult<String> {
        let inner = self
            .light_client
            .export_bootstrap_json()
            .map_err(MpcError::Observer)?;
        let bootstrap: Value = serde_json::from_str(&inner)
            .map_err(|e| MpcError::Observer(format!("exported bootstrap JSON: {e}")))?;
        serde_json::to_string(&serde_json::json!({
            "chain_id": self.config.chain_id.to_string(),
            "bootstrap": bootstrap,
        }))
        .map_err(|e| MpcError::Encoding(e.to_string()))
    }

    /// Applies and cryptographically verifies a raw `fc::raw`-encoded `SignedBlock`.
    pub fn apply_signed_block_bytes(&mut self, raw_block: &[u8]) -> MpcResult<AppliedBlockSummary> {
        self.light_client
            .apply_signed_block_bytes(raw_block)
            .map_err(MpcError::Observer)
    }

    /// Applies and cryptographically verifies a `/v1/chain/get_block_header` JSON response
    /// (`include_extensions: true`).
    pub fn apply_rpc_block_json(&mut self, block_json: &str) -> MpcResult<AppliedBlockSummary> {
        self.light_client
            .apply_rpc_block_json(block_json)
            .map_err(MpcError::Observer)
    }

    /// Fetches block `block_num` from `<base_url>/v1/chain/get_block_header` (`include_extensions:
    /// true`) and verifies it into the light client.
    pub fn sync_block_header_from_http(
        &mut self,
        base_url: &str,
        block_num: u32,
    ) -> MpcResult<AppliedBlockSummary> {
        let body = serde_json::json!({
            "block_num_or_id": block_num,
            "include_extensions": true,
        })
        .to_string();
        let resp = http_post_json(base_url, "/v1/chain/get_block_header", &body)?;
        self.apply_rpc_block_json(&resp)
    }

    /// Fetches a raw [`SavannaActionProof`] from `<base_url>/v1/chain/get_action_proof`.
    pub fn fetch_action_proof_from_http(
        base_url: &str,
        block_num: u32,
        action_index: usize,
    ) -> MpcResult<SavannaActionProof> {
        let body = serde_json::json!({
            "block_num_or_id": block_num,
            "action_index": action_index,
        })
        .to_string();
        let resp = http_post_json(base_url, "/v1/chain/get_action_proof", &body)?;
        serde_json::from_str(&resp)
            .map_err(|e| MpcError::Observer(format!("invalid get_action_proof response: {e}")))
    }

    /// Returns the observer's pinned configuration.
    #[must_use]
    pub const fn config(&self) -> &ObserverConfig {
        &self.config
    }

    /// Returns the current verified Savanna light-client status (head, LIB, QCs verified).
    #[must_use]
    pub fn status(&self) -> LightClientStatus {
        self.light_client.status()
    }

    /// Read-only verification of a [`SignRequestProofEnvelope`] (does **not** mutate
    /// `seen_requests`, so downstream signing errors never burn a replay slot).
    ///
    /// Call [`Self::mark_request_observed`] once threshold signing succeeds, or use
    /// [`Self::observe_sign_request`] to verify and record in one step.
    pub fn verify_sign_request(
        &self,
        envelope: &SignRequestProofEnvelope,
    ) -> MpcResult<VerifiedSignRequest> {
        verify_sign_request_envelope(&self.config, &self.seen_requests, envelope, true, |proof| {
            self.light_client
                .verify_finalized_action_proof(proof, true)
                .map_err(MpcError::Observer)
        })
    }

    /// Like [`Self::verify_sign_request`] but does not reject an already-observed request; the
    /// second value reports whether it was already observed. Only for callers that apply their
    /// own bounded re-use policy (EOSIO-canonical ECDSA re-signing of the same request).
    pub(crate) fn verify_sign_request_allow_observed(
        &self,
        envelope: &SignRequestProofEnvelope,
    ) -> MpcResult<(VerifiedSignRequest, bool)> {
        let verified = verify_sign_request_envelope(
            &self.config,
            &self.seen_requests,
            envelope,
            false,
            |proof| {
                self.light_client
                    .verify_finalized_action_proof(proof, true)
                    .map_err(MpcError::Observer)
            },
        )?;
        let observed = self
            .seen_requests
            .contains(&(verified.block_num, verified.global_sequence));
        Ok((verified, observed))
    }

    /// Marks `(block_num, global_sequence)` as observed for replay protection.
    pub fn mark_request_observed(&mut self, block_num: u32, global_sequence: u64) -> MpcResult<()> {
        if !self.seen_requests.insert((block_num, global_sequence)) {
            return Err(MpcError::Observer(format!(
                "duplicate sign request already observed at block #{block_num} global_seq {global_sequence}"
            )));
        }
        Ok(())
    }

    /// Trustlessly verifies a [`SignRequestProofEnvelope`] end-to-end and records it in
    /// `seen_requests` atomically.
    pub fn observe_sign_request(
        &mut self,
        envelope: &SignRequestProofEnvelope,
    ) -> MpcResult<VerifiedSignRequest> {
        let verified = self.verify_sign_request(envelope)?;
        self.mark_request_observed(verified.block_num, verified.global_sequence)?;
        Ok(verified)
    }
}

/// Trustless Post-Quantum Savanna light-client observer verifying finalized `mpc.signer::sign`
/// action receipts via [`CorePqSavannaLightClient`] (`ML-DSA-87`, `ML-DSA-65`, `FN-DSA-512`,
/// `FN-DSA-1024`, `LMS`/`HSS`, or BLS transition policies) + two-step [`SavannaActionProof`].
///
/// Mirrors [`SavannaMpcObserver`] bit-for-bit on `chain_id` binding, `OnChainSignReceipt`
/// cross-verification, SHA3-256 KDF tweak/app_id checks, and `(block_num, global_sequence)` replay
/// protection while keeping classical BLS mainnet/Alcor observers untouched.
pub struct PqSavannaMpcObserver {
    config: ObserverConfig,
    light_client: CorePqSavannaLightClient,
    seen_requests: BTreeSet<(u32, u64)>,
}

impl PqSavannaMpcObserver {
    /// Bootstraps directly from a Savanna PQ genesis block and initial [`PqFinalizerPolicy`].
    pub fn from_genesis(
        config: ObserverConfig,
        genesis_block_id: Checksum256,
        genesis_timestamp: BlockSlot,
        genesis_finality_digest: Checksum256,
        active_policy: PqFinalizerPolicy,
    ) -> MpcResult<Self> {
        let light_client = CorePqSavannaLightClient::from_genesis(PqGenesisInput {
            block_id: genesis_block_id,
            timestamp_slot: genesis_timestamp.as_u32(),
            finality_digest: genesis_finality_digest,
            active_policy,
        })
        .map_err(MpcError::Observer)?;
        Ok(Self {
            config,
            light_client,
            seen_requests: BTreeSet::new(),
        })
    }

    /// Bootstraps from a [`antelope_light_wasm::verifier::PqGenesisInput`] JSON payload.
    pub fn from_genesis_json(config: ObserverConfig, genesis_json: &str) -> MpcResult<Self> {
        let light_client = CorePqSavannaLightClient::from_genesis_json(genesis_json)
            .map_err(MpcError::Observer)?;
        Ok(Self {
            config,
            light_client,
            seen_requests: BTreeSet::new(),
        })
    }

    /// Stages a pending [`PqFinalizerPolicy`] for dual-policy BLS->PQ or PQ->PQ hot-swap cutover.
    pub fn stage_pending_policy(&mut self, policy: PqFinalizerPolicy) -> MpcResult<()> {
        self.light_client
            .stage_pending_policy(policy)
            .map_err(MpcError::Observer)
    }

    /// Applies and cryptographically verifies a [`PqBlockInput`] (including its optional `PqQc`
    /// and PQ-certified `finality_mroot_claim`).
    pub fn apply_pq_block(&mut self, input: &PqBlockInput) -> MpcResult<PqAppliedBlockSummary> {
        self.light_client
            .apply_pq_block(input.clone())
            .map_err(MpcError::Observer)
    }

    /// Applies and cryptographically verifies a JSON-encoded [`PqBlockInput`].
    pub fn apply_pq_block_json(&mut self, block_json: &str) -> MpcResult<PqAppliedBlockSummary> {
        self.light_client
            .apply_pq_block_json(block_json)
            .map_err(MpcError::Observer)
    }

    /// Returns the observer's pinned configuration.
    #[must_use]
    pub const fn config(&self) -> &ObserverConfig {
        &self.config
    }

    /// Returns the current verified PQ Savanna light-client status (head, PQ LIB, QCs verified).
    #[must_use]
    pub fn status(&self) -> PqLightClientStatus {
        self.light_client.status()
    }

    /// Read-only verification of a [`SignRequestProofEnvelope`] anchored to a preimage-bound,
    /// PQ-QC-certified `finality_mroot_claim` with `require_finalized = true`
    /// (`block_num <= PQ LIB`).
    pub fn verify_sign_request(
        &self,
        envelope: &SignRequestProofEnvelope,
    ) -> MpcResult<VerifiedSignRequest> {
        verify_sign_request_envelope(&self.config, &self.seen_requests, envelope, true, |proof| {
            let summary = self
                .light_client
                .verify_finalized_action_proof(proof, true)
                .map_err(MpcError::Observer)?;
            if !summary.finalized || summary.certified_by_block_num <= summary.block_num {
                return Err(MpcError::Observer(format!(
                    "PQ sign request proof for block #{} lacks a finalized PQ-QC-bound mroot anchor",
                    summary.block_num
                )));
            }
            Ok(summary)
        })
    }

    /// Marks `(block_num, global_sequence)` as observed for replay protection.
    pub fn mark_request_observed(&mut self, block_num: u32, global_sequence: u64) -> MpcResult<()> {
        if !self.seen_requests.insert((block_num, global_sequence)) {
            return Err(MpcError::Observer(format!(
                "duplicate sign request already observed at block #{block_num} global_seq {global_sequence}"
            )));
        }
        Ok(())
    }

    /// Trustlessly verifies a PQ-finalized [`SignRequestProofEnvelope`] end-to-end and records it
    /// in `seen_requests` atomically.
    pub fn observe_sign_request(
        &mut self,
        envelope: &SignRequestProofEnvelope,
    ) -> MpcResult<VerifiedSignRequest> {
        let verified = self.verify_sign_request(envelope)?;
        self.mark_request_observed(verified.block_num, verified.global_sequence)?;
        Ok(verified)
    }
}

fn verify_sign_request_envelope<F>(
    config: &ObserverConfig,
    seen_requests: &BTreeSet<(u32, u64)>,
    envelope: &SignRequestProofEnvelope,
    check_replay: bool,
    verify_proof: F,
) -> MpcResult<VerifiedSignRequest>
where
    F: FnOnce(&SavannaActionProof) -> MpcResult<VerifiedActionProofSummary>,
{
    // 1. Strict chain_id binding.
    if envelope.chain_id != config.chain_id {
        return Err(MpcError::Observer(format!(
            "chain_id mismatch: got {}, expected {}",
            envelope.chain_id, config.chain_id
        )));
    }

    // 2. Contract & action binding (reject notifications on foreign receivers too).
    if envelope.action.account != config.contract {
        return Err(MpcError::Observer(format!(
            "action account {} != configured contract {}",
            envelope.action.account, config.contract
        )));
    }
    if envelope.receipt.receiver != config.contract {
        return Err(MpcError::Observer(format!(
            "receipt receiver {} != configured contract {}",
            envelope.receipt.receiver, config.contract
        )));
    }
    if envelope.action.name != config.sign_action {
        return Err(MpcError::Observer(format!(
            "action name {} != expected {}",
            envelope.action.name, config.sign_action
        )));
    }

    // 3. Decode action payload and verify caller declared authorization.
    let payload = SignActionPayload::from_fc_bytes(&envelope.action.data)?;
    let caller_authorized = envelope
        .action
        .authorization
        .iter()
        .any(|perm| perm.actor == payload.caller);
    if !caller_authorized {
        return Err(MpcError::Observer(format!(
            "sign action missing authorization for caller {}",
            payload.caller
        )));
    }

    let tweak = derive_tweak(&config.chain_id, payload.caller, &payload.path);
    let app_id = derive_app_id(&config.chain_id, payload.caller, &payload.path);

    // 3b. If `mpc.signer::sign` emitted a `sign_receipt` return value (or config requires it),
    //     decode and cross-check every field against `config.chain_id`, `payload`, and `tweak`.
    let sign_receipt = if !envelope.return_value.is_empty() {
        let rcpt = OnChainSignReceipt::from_fc_bytes(&envelope.return_value)?;
        if rcpt.chain_id != config.chain_id {
            return Err(MpcError::Observer(format!(
                "sign_receipt chain_id {} != expected {}",
                rcpt.chain_id, config.chain_id
            )));
        }
        if rcpt.caller != payload.caller
            || rcpt.domain_id != payload.domain_id
            || rcpt.payload_hash != payload.payload_hash
            || rcpt.callback_contract != payload.callback_contract
            || rcpt.callback_action != payload.callback_action
        {
            return Err(MpcError::Observer(
                "sign_receipt fields do not match sign action payload".into(),
            ));
        }
        let expected_kdf = if rcpt.purpose == 1 { app_id } else { tweak };
        let taproot_kdf = derive_taproot_tweak(&config.chain_id, payload.caller, &payload.path);
        let tweak_ok = rcpt.tweak.as_bytes() == &expected_kdf
            || (payload.domain_id == 3 && rcpt.tweak.as_bytes() == &taproot_kdf);
        if !tweak_ok {
            return Err(MpcError::Observer(
                "sign_receipt on-chain tweak != observer SHA3-256 KDF derivation".into(),
            ));
        }
        Some(rcpt)
    } else if config.require_sign_receipt {
        return Err(MpcError::Observer(
            "missing required OnChainSignReceipt in action return_value".into(),
        ));
    } else {
        None
    };

    // 4. Bind action + return_value -> receipt.act_digest -> receipt.digest_savanna -> proof.
    let computed_act_digest = envelope
        .action
        .digest(&envelope.return_value)
        .map_err(|e| MpcError::Observer(format!("action digest failed: {e}")))?;
    if computed_act_digest != envelope.receipt.act_digest {
        return Err(MpcError::Observer(format!(
            "action digest {computed_act_digest} != receipt.act_digest {}",
            envelope.receipt.act_digest
        )));
    }
    let computed_receipt_digest = envelope
        .receipt
        .digest_savanna(envelope.action.account, envelope.action.name)
        .map_err(|e| MpcError::Observer(format!("receipt Savanna digest failed: {e}")))?;
    if computed_receipt_digest != envelope.proof.receipt_digest {
        return Err(MpcError::Observer(format!(
            "computed receipt_digest {computed_receipt_digest} != proof.receipt_digest {}",
            envelope.proof.receipt_digest
        )));
    }

    // 5. Two-step SavannaActionProof verification against certified finality_mroot_claim
    //    with `require_finalized = true` (`block_num <= LIB`).
    let proof_summary = verify_proof(&envelope.proof)?;
    if !proof_summary.verified || !proof_summary.finalized {
        return Err(MpcError::Observer(
            "SavannaActionProof did not certify finalization".into(),
        ));
    }
    if let Some(rcpt) = &sign_receipt
        && rcpt.created_block != proof_summary.block_num
    {
        return Err(MpcError::Observer(format!(
            "sign_receipt created_block {} != proven block_num {}",
            rcpt.created_block, proof_summary.block_num
        )));
    }

    // 6. Replay check (read-only; caller records via `mark_request_observed` upon completion).
    let dedup_key = (proof_summary.block_num, envelope.receipt.global_sequence);
    if check_replay && seen_requests.contains(&dedup_key) {
        return Err(MpcError::Observer(format!(
            "duplicate sign request already observed at block #{} global_seq {}",
            dedup_key.0, dedup_key.1
        )));
    }

    Ok(VerifiedSignRequest {
        chain_id: config.chain_id,
        block_num: proof_summary.block_num,
        block_id: proof_summary.block_id.clone(),
        global_sequence: envelope.receipt.global_sequence,
        contract: config.contract,
        payload,
        sign_receipt,
        tweak,
        app_id,
        proof_summary,
    })
}

/// Minimal pure-std HTTP/1.1 JSON POST helper for talking to `antelope-node` light-client RPCs
/// (`/v1/chain/{get_light_bootstrap,get_block_header,get_action_proof}`) with zero external HTTP
/// client crates.
///
/// Responses are bounded to [`MAX_RPC_RESPONSE_BYTES`] and the whole exchange to
/// [`RPC_TOTAL_TIMEOUT`]. Plain HTTP carries no authenticity: every response is either checked
/// against a pinned [`TrustAnchor`] or cryptographically verified by the light client.
pub fn http_post_json(base_url: &str, path: &str, body: &str) -> MpcResult<String> {
    http_post_json_limited(
        base_url,
        path,
        body,
        MAX_RPC_RESPONSE_BYTES,
        RPC_TOTAL_TIMEOUT,
    )
}

fn http_post_json_limited(
    base_url: &str,
    path: &str,
    body: &str,
    max_response_bytes: usize,
    total_timeout: Duration,
) -> MpcResult<String> {
    let deadline = Instant::now() + total_timeout;
    let trimmed = base_url
        .strip_prefix("http://")
        .ok_or_else(|| MpcError::Observer("only http:// RPC URLs are supported".into()))?;
    let (host_port, base_path) = match trimmed.find('/') {
        Some(idx) => (&trimmed[..idx], trimmed[idx..].trim_end_matches('/')),
        None => (trimmed, ""),
    };
    let full_path = format!("{base_path}{path}");
    let addrs: Vec<_> = host_port
        .to_socket_addrs()
        .map_err(|e| MpcError::Observer(format!("HTTP resolve {host_port} failed: {e}")))?
        .collect();
    let mut stream = None;
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, RPC_CONNECT_TIMEOUT.min(total_timeout)) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let mut stream = stream.ok_or_else(|| {
        MpcError::Observer(format!(
            "HTTP connect {host_port} failed: {}",
            last_err.map_or_else(|| "no addresses".to_owned(), |e| e.to_string())
        ))
    })?;
    let remaining = |deadline: Instant| -> MpcResult<Duration> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(MpcError::Observer(format!(
                "HTTP request to {full_path} exceeded {}s deadline",
                total_timeout.as_secs_f32()
            )));
        }
        Ok(left)
    };
    stream
        .set_write_timeout(Some(remaining(deadline)?))
        .map_err(|e| MpcError::Observer(e.to_string()))?;

    let req = format!(
        "POST {full_path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| MpcError::Observer(format!("HTTP write failed: {e}")))?;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(|e| MpcError::Observer(e.to_string()))?;
        let n = match stream.read(&mut chunk) {
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                remaining(deadline)?;
                continue;
            }
            Err(e) => return Err(MpcError::Observer(format!("HTTP read failed: {e}"))),
        };
        if n == 0 {
            break;
        }
        if raw.len() + n > max_response_bytes {
            return Err(MpcError::Observer(format!(
                "HTTP response from {full_path} exceeds {max_response_bytes} bytes"
            )));
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let text = String::from_utf8(raw)
        .map_err(|e| MpcError::Observer(format!("non-UTF-8 HTTP response: {e}")))?;
    let (head, resp_body) = text.split_once("\r\n\r\n").ok_or_else(|| {
        MpcError::Observer("malformed HTTP response (missing header separator)".into())
    })?;
    let status_line = head.lines().next().unwrap_or("");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if !(200..300).contains(&code) {
        return Err(MpcError::Observer(format!(
            "HTTP {code} from {full_path}: {resp_body}"
        )));
    }
    Ok(resp_body.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devnet::SavannaDevnet;
    use std::net::TcpListener;
    use std::thread;

    fn devnet_bootstrap() -> (Checksum256, String) {
        let chain_id = Checksum256([0x31; 32]);
        let devnet = SavannaDevnet::new(chain_id).unwrap();
        (chain_id, devnet.genesis_bootstrap_json)
    }

    /// Serves `response` (raw bytes after the request is read) once on a loopback port.
    fn serve_once(response: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(&response);
            }
        });
        format!("http://{addr}")
    }

    fn http_ok(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    /// Replaces the bootstrap's active finalizer policy threshold, simulating an RPC that serves
    /// a forged finalizer set while keeping the (header-bound) block ID intact.
    fn tamper_finalizer_policy(bootstrap_json: &str) -> String {
        let mut v: Value = serde_json::from_str(bootstrap_json).unwrap();
        let pol = &mut v["bootstrap"]["active_finalizer_policy"];
        let total: u64 = pol["finalizers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["weight"].as_u64().unwrap())
            .sum();
        pol["threshold"] = Value::from(total);
        v.to_string()
    }

    #[test]
    fn prr070_bootstrap_json_requires_chain_id() {
        let (chain_id, json) = devnet_bootstrap();
        let mut v: Value = serde_json::from_str(&json).unwrap();
        v.as_object_mut().unwrap().remove("chain_id");
        let err = SavannaMpcObserver::from_bootstrap_json(
            ObserverConfig::default_for_chain(chain_id),
            &v.to_string(),
        )
        .err()
        .expect("bootstrap without chain_id must be rejected");
        assert!(err.to_string().contains("chain_id"), "{err}");
        // Bare SavannaBootstrapState (no envelope, no chain_id) is rejected too.
        let bare = v["bootstrap"].to_string();
        assert!(
            SavannaMpcObserver::from_bootstrap_json(
                ObserverConfig::default_for_chain(chain_id),
                &bare
            )
            .is_err()
        );
    }

    #[test]
    fn prr070_trust_anchor_rejects_forged_finalizer_policy() {
        let (chain_id, json) = devnet_bootstrap();
        let anchor = TrustAnchor::from_bootstrap_json(&json).unwrap();
        assert_eq!(anchor.block_num, 100);
        anchor.verify_bootstrap_json(&json).unwrap();

        let forged = tamper_finalizer_policy(&json);
        // The forged bootstrap is internally consistent (the unpinned path accepts it) ...
        assert!(
            SavannaMpcObserver::from_bootstrap_json(
                ObserverConfig::default_for_chain(chain_id),
                &forged
            )
            .is_ok()
        );
        // ... but it keeps the same block_id, so only the pinned digests catch it.
        let forged_anchor = TrustAnchor::from_bootstrap_json(&forged).unwrap();
        assert_eq!(forged_anchor.block_id, anchor.block_id);
        let err = SavannaMpcObserver::from_pinned_bootstrap_json(
            ObserverConfig::default_for_chain(chain_id),
            &forged,
            &anchor,
        )
        .err()
        .expect("forged finalizer policy must be rejected");
        assert!(err.to_string().contains("finalizer_policy_digest"), "{err}");
    }

    #[test]
    fn prr070_http_bootstrap_is_checked_against_pinned_anchor() {
        let (chain_id, json) = devnet_bootstrap();
        let anchor = TrustAnchor::from_bootstrap_json(&json).unwrap();

        let url = serve_once(http_ok(&tamper_finalizer_policy(&json)));
        let err = SavannaMpcObserver::bootstrap_from_http(
            ObserverConfig::default_for_chain(chain_id),
            &url,
            &anchor,
        )
        .err()
        .expect("forged RPC bootstrap must be rejected");
        assert!(err.to_string().contains("trust_anchor"), "{err}");

        let url = serve_once(http_ok(&json));
        let obs = SavannaMpcObserver::bootstrap_from_http(
            ObserverConfig::default_for_chain(chain_id),
            &url,
            &anchor,
        )
        .unwrap();
        assert_eq!(obs.status().head_block_num, 100);

        // Persisted state round-trips with chain_id binding.
        let persisted = obs.export_state_json().unwrap();
        let resumed = SavannaMpcObserver::from_bootstrap_json(
            ObserverConfig::default_for_chain(chain_id),
            &persisted,
        )
        .unwrap();
        assert_eq!(resumed.status().head_block_id, obs.status().head_block_id);
        assert!(
            SavannaMpcObserver::from_bootstrap_json(
                ObserverConfig::default_for_chain(Checksum256([0x32; 32])),
                &persisted
            )
            .is_err()
        );
    }

    #[test]
    fn prr070_http_response_size_is_bounded() {
        let mut resp = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        resp.extend(std::iter::repeat_n(b'x', 64 * 1024));
        let url = serve_once(resp);
        let err = http_post_json_limited(&url, "/x", "{}", 8 * 1024, Duration::from_secs(10))
            .expect_err("oversized response must be rejected");
        assert!(err.to_string().contains("exceeds"), "{err}");
    }

    #[test]
    fn prr070_http_response_has_total_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                // Drip one byte at a time so per-read timeouts never fire.
                for _ in 0..200 {
                    if s.write_all(b"x").is_err() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(20));
                }
            }
        });
        let started = Instant::now();
        let err = http_post_json_limited(
            &format!("http://{addr}"),
            "/x",
            "{}",
            1024 * 1024,
            Duration::from_millis(300),
        )
        .expect_err("slow-drip response must hit the deadline");
        assert!(err.to_string().contains("deadline"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(3));
    }
}

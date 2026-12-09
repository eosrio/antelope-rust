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
use std::net::TcpStream;
use std::str::FromStr;
use std::time::Duration;

use antelope_finality::SavannaActionProof;
use antelope_light_wasm::verifier::{
    AppliedBlockSummary, CoreSavannaLightClient, LightClientStatus, VerifiedActionProofSummary,
};
use antelope_primitives::{
    Action, ActionReceipt, Checksum256, FcDecode, FcEncode, FcReader, FcWriter, Name, TimingSpec,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{MpcError, MpcResult};
use crate::kdf::{derive_app_id, derive_tweak};

/// Default on-chain MPC signer contract account (`mpc.signer`).
pub const DEFAULT_MPC_CONTRACT: &str = "mpc.signer";
/// Default on-chain signing request action name (`sign`).
pub const DEFAULT_SIGN_ACTION: &str = "sign";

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
}

impl ObserverConfig {
    /// Standard 500 ms Savanna observer config watching `mpc.signer::sign`.
    pub fn default_for_chain(chain_id: Checksum256) -> Self {
        Self {
            chain_id,
            contract: Name::from_str(DEFAULT_MPC_CONTRACT).expect("valid static name"),
            sign_action: Name::from_str(DEFAULT_SIGN_ACTION).expect("valid static name"),
            timing: TimingSpec::ANTELOPE_500MS,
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
    /// Bootstraps from a `/v1/chain/get_light_bootstrap` JSON response (or bare
    /// `SavannaBootstrapState` JSON), strictly enforcing `chain_id` binding if present in the
    /// envelope.
    pub fn from_bootstrap_json(config: ObserverConfig, bootstrap_json: &str) -> MpcResult<Self> {
        let val: Value = serde_json::from_str(bootstrap_json)
            .map_err(|e| MpcError::Observer(format!("invalid bootstrap JSON: {e}")))?;
        if let Some(cid_str) = val.get("chain_id").and_then(Value::as_str) {
            let parsed = Checksum256::from_str(cid_str)
                .map_err(|e| MpcError::Observer(format!("invalid bootstrap chain_id: {e}")))?;
            if parsed != config.chain_id {
                return Err(MpcError::Observer(format!(
                    "bootstrap chain_id {parsed} != expected {}",
                    config.chain_id
                )));
            }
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

    /// Bootstraps directly over HTTP from `<base_url>/v1/chain/get_light_bootstrap`.
    pub fn bootstrap_from_http(
        config: ObserverConfig,
        base_url: &str,
        block_num_or_id: Option<u32>,
    ) -> MpcResult<Self> {
        let body = match block_num_or_id {
            Some(bn) => serde_json::json!({ "block_num_or_id": bn }).to_string(),
            None => "{}".to_owned(),
        };
        let resp = http_post_json(base_url, "/v1/chain/get_light_bootstrap", &body)?;
        Self::from_bootstrap_json(config, &resp)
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

    /// Trustlessly verifies a [`SignRequestProofEnvelope`] end-to-end and returns the
    /// authenticated [`VerifiedSignRequest`] atomically (rejecting any chain mismatch, wrong
    /// contract/action, unauthorized caller, digest mismatch, unfinalized block, tampered proof,
    /// or duplicate replay).
    pub fn observe_sign_request(
        &mut self,
        envelope: &SignRequestProofEnvelope,
    ) -> MpcResult<VerifiedSignRequest> {
        // 1. Strict chain_id binding.
        if envelope.chain_id != self.config.chain_id {
            return Err(MpcError::Observer(format!(
                "chain_id mismatch: got {}, expected {}",
                envelope.chain_id, self.config.chain_id
            )));
        }

        // 2. Contract & action binding (reject notifications on foreign receivers too).
        if envelope.action.account != self.config.contract {
            return Err(MpcError::Observer(format!(
                "action account {} != configured contract {}",
                envelope.action.account, self.config.contract
            )));
        }
        if envelope.receipt.receiver != self.config.contract {
            return Err(MpcError::Observer(format!(
                "receipt receiver {} != configured contract {}",
                envelope.receipt.receiver, self.config.contract
            )));
        }
        if envelope.action.name != self.config.sign_action {
            return Err(MpcError::Observer(format!(
                "action name {} != expected {}",
                envelope.action.name, self.config.sign_action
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

        // 5. Two-step SavannaActionProof verification against BLS-certified finality_mroot_claim
        //    with `require_finalized = true` (`block_num <= LIB`).
        let proof_summary = self
            .light_client
            .verify_finalized_action_proof(&envelope.proof, true)
            .map_err(MpcError::Observer)?;
        if !proof_summary.verified || !proof_summary.finalized {
            return Err(MpcError::Observer(
                "SavannaActionProof did not certify finalization".into(),
            ));
        }

        // 6. Replay protection (atomic: only recorded after ALL cryptographic checks pass).
        let dedup_key = (proof_summary.block_num, envelope.receipt.global_sequence);
        if !self.seen_requests.insert(dedup_key) {
            return Err(MpcError::Observer(format!(
                "duplicate sign request already observed at block #{} global_seq {}",
                dedup_key.0, dedup_key.1
            )));
        }

        let tweak = derive_tweak(&self.config.chain_id, payload.caller, &payload.path);
        let app_id = derive_app_id(&self.config.chain_id, payload.caller, &payload.path);

        Ok(VerifiedSignRequest {
            chain_id: self.config.chain_id,
            block_num: proof_summary.block_num,
            block_id: proof_summary.block_id.clone(),
            global_sequence: envelope.receipt.global_sequence,
            contract: self.config.contract,
            payload,
            tweak,
            app_id,
            proof_summary,
        })
    }
}

/// Minimal pure-std HTTP/1.1 JSON POST helper for talking to `antelope-node` light-client RPCs
/// (`/v1/chain/{get_light_bootstrap,get_block_header,get_action_proof}`) with zero external HTTP
/// client crates.
pub fn http_post_json(base_url: &str, path: &str, body: &str) -> MpcResult<String> {
    let trimmed = base_url
        .strip_prefix("http://")
        .ok_or_else(|| MpcError::Observer("only http:// RPC URLs are supported".into()))?;
    let (host_port, base_path) = match trimmed.find('/') {
        Some(idx) => (&trimmed[..idx], trimmed[idx..].trim_end_matches('/')),
        None => (trimmed, ""),
    };
    let full_path = format!("{base_path}{path}");
    let mut stream = TcpStream::connect(host_port)
        .map_err(|e| MpcError::Observer(format!("HTTP connect {host_port} failed: {e}")))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| MpcError::Observer(e.to_string()))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| MpcError::Observer(e.to_string()))?;

    let req = format!(
        "POST {full_path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| MpcError::Observer(format!("HTTP write failed: {e}")))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| MpcError::Observer(format!("HTTP read failed: {e}")))?;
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

//! `antelope-light-wasm`: In-browser WebAssembly Savanna BFT & Post-Quantum finality light client
//! and Savanna `action_mroot` Merkle inclusion proof verifier.
//!
//! Zero `unsafe` blocks, zero network/filesystem assumptions — compiles identically to native Rust
//! (`rlib` for workspace tests) and `wasm32-unknown-unknown` (`cdylib` via `wasm-bindgen`).

pub mod parsers;
pub mod verifier;

use antelope_finality::SavannaActionProof;
use wasm_bindgen::prelude::*;

use crate::parsers::{extract_v8_block_state_section, parse_timing_spec};
use crate::verifier::{
    CorePqSavannaLightClient, CoreSavannaLightClient, compute_action_mroot_hex,
    generate_action_inclusion_proof_json, verify_action_inclusion, verify_bls_qc_standalone,
    verify_pq_qc_standalone, verify_savanna_action_proof_standalone,
};

fn to_js_err(msg: String) -> JsValue {
    JsValue::from_str(&msg)
}

/// Returns the `antelope-light-wasm` crate version string.
#[wasm_bindgen]
#[must_use]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Extracts the raw `eosio::chain::block_state` section payload from an uncompressed Spring v8
/// portable snapshot (or leading prefix buffer), explicitly rejecting legacy v7 and older snapshots.
#[wasm_bindgen(js_name = extractSnapshotV8BlockStateSection)]
pub fn extract_snapshot_v8_block_state_section_js(
    snapshot_prefix_bytes: &[u8],
) -> Result<Vec<u8>, JsValue> {
    extract_v8_block_state_section(snapshot_prefix_bytes).map_err(to_js_err)
}

/// Stateful Savanna BFT light client exposed to JavaScript / TypeScript via `wasm-bindgen`.
///
/// Verifies every block header, producer ECDSA signature, dual-policy BLS12-381 Quorum
/// Certificate, proposer/finalizer policy transition, two-chain LIB advancement, and
/// two-step `action_mroot` inclusion proof locally inside WebAssembly.
#[wasm_bindgen]
pub struct SavannaLightClient {
    inner: CoreSavannaLightClient,
}

#[wasm_bindgen]
impl SavannaLightClient {
    /// Bootstraps from raw Spring v8 `eosio::chain::block_state` section bytes.
    ///
    /// `timing_spec` may be omitted (defaults to `500ms`), a preset name (`"500ms"`, `"200ms"`,
    /// `"vaulta"`, `"telos"`, `"alcor"`), or a JSON object `{ block_interval_ms, blocks_per_round }`.
    #[wasm_bindgen(js_name = fromSnapshotV8Section)]
    pub fn from_snapshot_v8_section(
        section_bytes: &[u8],
        timing_spec: Option<String>,
    ) -> Result<Self, JsValue> {
        let timing = parse_timing_spec(timing_spec.as_deref()).map_err(to_js_err)?;
        let inner = CoreSavannaLightClient::from_snapshot_v8_section(section_bytes, timing)
            .map_err(to_js_err)?;
        Ok(Self { inner })
    }

    /// Bootstraps directly from an uncompressed Spring v8 portable snapshot prefix
    /// (validates magic + v8 header, rejects v7 and older, and extracts `block_state`).
    #[wasm_bindgen(js_name = fromSnapshotV8Prefix)]
    pub fn from_snapshot_v8_prefix(
        snapshot_prefix_bytes: &[u8],
        timing_spec: Option<String>,
    ) -> Result<Self, JsValue> {
        let timing = parse_timing_spec(timing_spec.as_deref()).map_err(to_js_err)?;
        let inner = CoreSavannaLightClient::from_snapshot_v8_prefix(snapshot_prefix_bytes, timing)
            .map_err(to_js_err)?;
        Ok(Self { inner })
    }

    /// Bootstraps from a JSON-serialized `SavannaBootstrapState` (or a
    /// `/v1/chain/get_light_bootstrap` response envelope containing `"bootstrap"`).
    #[wasm_bindgen(js_name = fromBootstrapJson)]
    pub fn from_bootstrap_json(
        bootstrap_json: &str,
        timing_spec: Option<String>,
    ) -> Result<Self, JsValue> {
        let timing = parse_timing_spec(timing_spec.as_deref()).map_err(to_js_err)?;
        let inner = CoreSavannaLightClient::from_bootstrap_json(bootstrap_json, timing)
            .map_err(to_js_err)?;
        Ok(Self { inner })
    }

    /// Bootstraps from a JSON-serialized `SavannaGenesisInput`.
    #[wasm_bindgen(js_name = fromGenesisJson)]
    pub fn from_genesis_json(
        genesis_json: &str,
        timing_spec: Option<String>,
    ) -> Result<Self, JsValue> {
        let timing = parse_timing_spec(timing_spec.as_deref()).map_err(to_js_err)?;
        let inner =
            CoreSavannaLightClient::from_genesis_json(genesis_json, timing).map_err(to_js_err)?;
        Ok(Self { inner })
    }

    /// Verifies and applies a raw `fc::raw`-encoded Spring `signed_block`
    /// (exact binary format returned by `/v1/chain/get_raw_block`).
    /// Returns JSON-serialized `AppliedBlockSummary`.
    #[wasm_bindgen(js_name = applySignedBlockBytes)]
    pub fn apply_signed_block_bytes(&mut self, raw_block_bytes: &[u8]) -> Result<String, JsValue> {
        let summary = self
            .inner
            .apply_signed_block_bytes(raw_block_bytes)
            .map_err(to_js_err)?;
        serde_json::to_string(&summary).map_err(|e| to_js_err(e.to_string()))
    }

    /// Verifies and applies raw `fc::raw` `SignedBlockHeader` and `Vec<Extension>` buffers
    /// (zero transaction payload overhead). Returns JSON-serialized `AppliedBlockSummary`.
    #[wasm_bindgen(js_name = applyHeaderAndExtensionsBytes)]
    pub fn apply_header_and_extensions_bytes(
        &mut self,
        signed_header_bytes: &[u8],
        block_extensions_bytes: &[u8],
    ) -> Result<String, JsValue> {
        let summary = self
            .inner
            .apply_header_and_extensions_bytes(signed_header_bytes, block_extensions_bytes)
            .map_err(to_js_err)?;
        serde_json::to_string(&summary).map_err(|e| to_js_err(e.to_string()))
    }

    /// Verifies and applies a Spring JSON block response (`/v1/chain/get_block_header` with
    /// `include_extensions: true`, `/v1/chain/get_block`, or `/v1/chain/get_raw_block`).
    /// Returns JSON-serialized `AppliedBlockSummary`.
    #[wasm_bindgen(js_name = applyRpcBlockJson)]
    pub fn apply_rpc_block_json(&mut self, block_json: &str) -> Result<String, JsValue> {
        let summary = self
            .inner
            .apply_rpc_block_json(block_json)
            .map_err(to_js_err)?;
        serde_json::to_string(&summary).map_err(|e| to_js_err(e.to_string()))
    }

    /// Verifies a two-step `SavannaActionProof` JSON end-to-end against this client's own
    /// BLS-verified headers and `finality_mroot_claim`. Returns JSON `VerifiedActionProofSummary`.
    #[wasm_bindgen(js_name = verifyFinalizedActionProofJson)]
    pub fn verify_finalized_action_proof_json(
        &self,
        proof_json: &str,
        require_finalized: Option<bool>,
    ) -> Result<String, JsValue> {
        let proof: SavannaActionProof = serde_json::from_str(proof_json)
            .map_err(|e| to_js_err(format!("invalid SavannaActionProof JSON: {e}")))?;
        let summary = self
            .inner
            .verify_finalized_action_proof(&proof, require_finalized.unwrap_or(true))
            .map_err(to_js_err)?;
        serde_json::to_string(&summary).map_err(|e| to_js_err(e.to_string()))
    }

    /// Returns JSON-serialized `LightClientStatus`.
    #[wasm_bindgen(js_name = statusJson)]
    pub fn status_json(&self) -> Result<String, JsValue> {
        serde_json::to_string(&self.inner.status()).map_err(|e| to_js_err(e.to_string()))
    }

    /// Exports the current verified state as a compact portable `SavannaBootstrapState` JSON
    /// checkpoint suitable for browser storage and instant resume.
    #[wasm_bindgen(js_name = exportBootstrapJson)]
    pub fn export_bootstrap_json(&self) -> Result<String, JsValue> {
        self.inner.export_bootstrap_json().map_err(to_js_err)
    }
}

/// Stateful Track P1 Post-Quantum Savanna light client (`ML-DSA-87`, `LMS`, `HSS`, and dual-policy
/// BLS -> PQ hot-swap) exposed to JavaScript / TypeScript via `wasm-bindgen`.
#[wasm_bindgen]
pub struct PqSavannaLightClient {
    inner: CorePqSavannaLightClient,
}

#[wasm_bindgen]
impl PqSavannaLightClient {
    /// Bootstraps from a JSON-serialized `PqGenesisInput`.
    #[wasm_bindgen(js_name = fromGenesisJson)]
    pub fn from_genesis_json(genesis_json: &str) -> Result<Self, JsValue> {
        let inner = CorePqSavannaLightClient::from_genesis_json(genesis_json).map_err(to_js_err)?;
        Ok(Self { inner })
    }

    /// Stages a pending `PqFinalizerPolicy` JSON for live dual-policy hot-swap verification.
    #[wasm_bindgen(js_name = stagePendingPolicyJson)]
    pub fn stage_pending_policy_json(&mut self, policy_json: &str) -> Result<(), JsValue> {
        self.inner
            .stage_pending_policy_json(policy_json)
            .map_err(to_js_err)
    }

    /// Verifies and applies a `PqBlockInput` JSON carrying an optional `PqQc`.
    /// Returns JSON-serialized `PqAppliedBlockSummary`.
    #[wasm_bindgen(js_name = applyPqBlockJson)]
    pub fn apply_pq_block_json(&mut self, block_json: &str) -> Result<String, JsValue> {
        let summary = self
            .inner
            .apply_pq_block_json(block_json)
            .map_err(to_js_err)?;
        serde_json::to_string(&summary).map_err(|e| to_js_err(e.to_string()))
    }

    /// Verifies a two-step `SavannaActionProof` JSON end-to-end against this PQ light client's
    /// PQ-QC-verified headers and `finality_mroot_claim`. Returns JSON `VerifiedActionProofSummary`.
    #[wasm_bindgen(js_name = verifyFinalizedActionProofJson)]
    pub fn verify_finalized_action_proof_json(
        &self,
        proof_json: &str,
        require_finalized: Option<bool>,
    ) -> Result<String, JsValue> {
        let proof: SavannaActionProof = serde_json::from_str(proof_json)
            .map_err(|e| to_js_err(format!("invalid SavannaActionProof JSON: {e}")))?;
        let summary = self
            .inner
            .verify_finalized_action_proof(&proof, require_finalized.unwrap_or(true))
            .map_err(to_js_err)?;
        serde_json::to_string(&summary).map_err(|e| to_js_err(e.to_string()))
    }

    /// Returns JSON-serialized `PqLightClientStatus`.
    #[wasm_bindgen(js_name = statusJson)]
    pub fn status_json(&self) -> Result<String, JsValue> {
        serde_json::to_string(&self.inner.status()).map_err(|e| to_js_err(e.to_string()))
    }
}

/// Verifies a standalone BLS12-381 Savanna Quorum Certificate (`StandaloneBlsQcRequest` JSON).
#[wasm_bindgen(js_name = verifyBlsQcJson)]
pub fn verify_bls_qc_json(req_json: &str) -> Result<String, JsValue> {
    let res = verify_bls_qc_standalone(req_json).map_err(to_js_err)?;
    serde_json::to_string(&res).map_err(|e| to_js_err(e.to_string()))
}

/// Verifies a standalone Track P1 Post-Quantum Quorum Certificate (`ML-DSA-87`, `LMS`, `HSS`, or `BLS`).
#[wasm_bindgen(js_name = verifyPqQcJson)]
pub fn verify_pq_qc_json(req_json: &str) -> Result<String, JsValue> {
    let res = verify_pq_qc_standalone(req_json).map_err(to_js_err)?;
    serde_json::to_string(&res).map_err(|e| to_js_err(e.to_string()))
}

/// Verifies a Savanna `bit_floor` Merkle inclusion proof (`receipt_digest ∈ action_mroot`).
#[wasm_bindgen(js_name = verifyActionInclusionJson)]
pub fn verify_action_inclusion_json(
    action_mroot_hex: &str,
    receipt_digest_hex: &str,
    proof_json: &str,
) -> Result<bool, JsValue> {
    verify_action_inclusion(action_mroot_hex, receipt_digest_hex, proof_json).map_err(to_js_err)
}

/// Computes the Savanna `bit_floor` Merkle root (`action_mroot`) for a JSON array of hex digests.
#[wasm_bindgen(js_name = computeActionMrootHex)]
pub fn compute_action_mroot_hex_js(receipt_digests_json: &str) -> Result<String, JsValue> {
    compute_action_mroot_hex(receipt_digests_json).map_err(to_js_err)
}

/// Generates a `SavannaMerkleProof` JSON proving `leaves[leaf_index]` belongs to `action_mroot`.
#[wasm_bindgen(js_name = generateActionInclusionProofJson)]
pub fn generate_action_inclusion_proof_json_js(
    receipt_digests_json: &str,
    leaf_index: usize,
) -> Result<String, JsValue> {
    generate_action_inclusion_proof_json(receipt_digests_json, leaf_index).map_err(to_js_err)
}

/// Verifies a two-step `SavannaActionProof` JSON against an explicit `SavannaActionProofContext` JSON.
/// Returns the authenticated `action_mroot` hex string on success.
#[wasm_bindgen(js_name = verifySavannaActionProofStandaloneJson)]
pub fn verify_savanna_action_proof_standalone_json(
    ctx_json: &str,
    proof_json: &str,
) -> Result<String, JsValue> {
    verify_savanna_action_proof_standalone(ctx_json, proof_json).map_err(to_js_err)
}

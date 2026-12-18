/**
 * TypeScript interfaces matching the JSON schemas exposed by `antelope-light-wasm`
 * (`crates/tools/antelope-light-wasm/src/{lib,verifier,parsers}.rs`) and
 * `antelope-node` light-client HTTP APIs (`crates/node/antelope-node/src/http_api.rs`).
 */

/** 64-character lowercase hexadecimal SHA-256 / Antelope `Checksum256` digest. */
export type Checksum256Hex = string;

/** Raw Antelope `block_timestamp_type` (`u32` slot index from chain epoch). */
export type BlockSlot = number;

/** Well-known built-in Antelope timing presets accepted by `parse_timing_spec`. */
export type TimingPreset =
  | "500ms"
  | "antelope"
  | "vaulta"
  | "eos"
  | "telos"
  | "telos-testnet"
  | "jungle4"
  | "wax"
  | "200ms"
  | "alcor"
  | "alcor-testnet";

/** Canonical chain timing specification (`antelope_primitives::TimingSpec`). */
export interface TimingSpec {
  /** Duration of one block slot in milliseconds (e.g. `500` on Vaulta/Telos, `200` on Alcor). */
  block_interval_ms: number;
  /** Chain block-timestamp epoch in milliseconds since Unix epoch. */
  epoch_ms: number;
  /** Consecutive block slots per producer/proposer round (`12` standard, `30` on Alcor). */
  blocks_per_round: number;
}

/** Custom timing specification object accepted by WASM bootstrap constructors. */
export interface CustomTimingSpecInput {
  block_interval_ms: number;
  blocks_per_round: number;
  epoch_ms?: number;
}

/**
 * Timing specification input accepted by `SavannaLightClient` bootstrap constructors:
 * either a built-in preset name (`"500ms"`, `"200ms"`, `"vaulta"`, `"telos"`, `"alcor"`, ...)
 * or an explicit `{ block_interval_ms, blocks_per_round, epoch_ms? }` object.
 */
export type TimingSpecInput = TimingPreset | (string & {}) | CustomTimingSpecInput;

/** Summary of an individual finalizer inside the active or pending policy. */
export interface FinalizerMemberSummary {
  /** Zero-based index inside the policy's `finalizers` array (matches QC bitset indices). */
  index: number;
  /** Human-readable description from the on-chain finalizer authority. */
  description: string;
  /** Voting weight. */
  weight: number;
  /** Spring `PUB_BLS_...` formatted public key (falls back to lowercase hex if non-standard). */
  public_key: string;
}

/** Summary of a Savanna finalizer policy (`antelope_light_wasm::verifier::FinalizerPolicySummary`). */
export interface FinalizerPolicySummary {
  /** Policy generation number. */
  generation: number;
  /** Required quorum weight threshold. */
  threshold: number;
  /** Sum of weights across all members. */
  total_weight: number;
  /** Finalizer members in canonical policy order. */
  finalizers: FinalizerMemberSummary[];
}

/** Detailed telemetry returned for every verified block applied to `SavannaLightClient`. */
export interface AppliedBlockSummary {
  /** Block height. */
  block_num: number;
  /** Canonical block ID (64-char lowercase hex). */
  block_id: Checksum256Hex;
  /** Producer account name. */
  producer: string;
  /** Block timestamp slot (`BlockSlot::as_u32()`). */
  timestamp_slot: BlockSlot;
  /** Strong Savanna finality digest (`compute_finality_digest()`). */
  strong_digest: Checksum256Hex;
  /** Weak Savanna finality digest (`strong_digest || "WEAK"` -> 72-char lowercase hex). */
  weak_digest_hex: string;
  /** `header.action_mroot` (in Savanna, the `finality_mroot_claim` for `qc_claim_block_num`). */
  finality_mroot_claim: Checksum256Hex;
  /** Block number claimed in `FinalityExtension.qc_claim`. */
  qc_claim_block_num: number;
  /** Whether `FinalityExtension.qc_claim` is strong (`true`) or weak (`false`). */
  qc_claim_is_strong: boolean;
  /** Whether a BLS12-381 QC extension was attached and cryptographically verified on this block. */
  qc_verified: boolean;
  /** Target block height certified by the verified QC, if any. */
  qc_target_block_num: number | null;
  /** Whether the verified QC was strong (`true`), weak (`false`), or absent (`null`). */
  qc_is_strong: boolean | null;
  /** Zero-based indices of active-policy finalizers who cast strong votes in this block's QC. */
  qc_strong_signer_indices: number[];
  /** Zero-based indices of active-policy finalizers who cast weak votes in this block's QC. */
  qc_weak_signer_indices: number[];
  /** Whether this QC also carried a verified pending-policy signature (dual-policy transition). */
  qc_dual_policy: boolean;
  /** Last irreversible block before applying this block. */
  previous_lib: number;
  /** Last irreversible block after applying this block. */
  new_lib: number;
  /** `true` iff `new_lib > previous_lib`. */
  lib_advanced: boolean;
  /** Active finalizer policy generation after applying this block. */
  active_finalizer_policy_generation: number;
  /** Active proposer schedule version after applying this block. */
  active_proposer_policy_version: number;
  /** Transaction count when decoded from full `signed_block` or JSON block, if available. */
  transaction_count: number | null;
}

/** Snapshot of the current verified state of `SavannaLightClient`. */
export interface LightClientStatus {
  /** Current verified head block number. */
  head_block_num: number;
  /** Current verified head block ID (hex). */
  head_block_id: Checksum256Hex;
  /** Current verified head timestamp slot. */
  head_timestamp_slot: BlockSlot;
  /** Current verified head producer account name. */
  head_producer: string;
  /** Current verified last irreversible block number. */
  last_irreversible_block_num: number;
  /** Configured block interval in milliseconds. */
  block_interval_ms: number;
  /** Configured consecutive blocks per producer round. */
  blocks_per_round: number;
  /** Active finalizer policy summary. */
  active_finalizer_policy: FinalizerPolicySummary;
  /** Pending finalizer policy generation, if a rotation is currently in flight. */
  pending_finalizer_policy_generation: number | null;
  /** Active proposer policy schedule version. */
  active_proposer_policy_version: number;
  /** Number of producers in the active proposer schedule. */
  active_proposer_count: number;
  /** Total blocks cryptographically verified since bootstrap. */
  blocks_verified: number;
  /** Total strong BLS12-381 QCs verified since bootstrap. */
  strong_qcs_verified: number;
  /** Total weak BLS12-381 QCs verified since bootstrap. */
  weak_qcs_verified: number;
  /** Total LIB advances since bootstrap. */
  lib_advancements: number;
  /** Number of verified block entries cached for action-proof anchoring. */
  cached_verified_blocks: number;
  /** Number of BLS-certified `finality_mroot_claim` anchors cached for action-proof verification. */
  cached_certified_mroots: number;
}

/** Side of a sibling hash in a `SavannaMerkleProof` step. */
export type MerkleSide = "Left" | "Right";

/** Single bottom-up step in a `SavannaMerkleProof` from leaf to root. */
export interface MerkleProofStep {
  /** Sibling subtree digest (64-char hex). */
  sibling: Checksum256Hex;
  /** Position of `sibling` relative to the running digest. */
  sibling_side: MerkleSide;
}

/** Inclusion proof for a single leaf inside a Savanna `bit_floor` Merkle tree. */
export interface SavannaMerkleProof {
  /** Zero-based index of the proven leaf in the leaf array. */
  leaf_index: number;
  /** Total number of leaves in the committed tree (`leaf_index < leaf_count`). */
  leaf_count: number;
  /** Bottom-up sibling hashes from leaf up to root. */
  steps: MerkleProofStep[];
}

/** Savanna Finality Merkle Tree leaf (`valid_t::finality_leaf_node_t`). */
export interface FinalityLeafNode {
  /** Light-header protocol major version (`1`). */
  major_version: number;
  /** Light-header protocol minor version (`0`). */
  minor_version: number;
  /** Block number. */
  block_num: number;
  /** Block timestamp slot. */
  timestamp: BlockSlot;
  /** Parent block timestamp slot (`0` for Savanna genesis). */
  parent_timestamp: BlockSlot;
  /** Strong Savanna finality digest for this block. */
  finality_digest: Checksum256Hex;
  /** Root of the Savanna action-receipt Merkle tree executed in this block. */
  action_mroot: Checksum256Hex;
}

/** Savanna cumulative `validation_tree` incremental Merkle frontier. */
export interface IncrementalMerkleTree {
  /** Bitmask of present power-of-two subtrees (`trees.length === popcount(mask)`). */
  mask: number;
  /** Subtree roots from largest rank (`trees[0]`) to smallest rank. */
  trees: Checksum256Hex[];
}

/** Verified block metadata required to anchor a standalone `SavannaActionProof`. */
export interface SavannaActionProofContext {
  /** Target block number whose action receipt is being proven. */
  expected_block_num: number;
  /** Target block timestamp slot from the verified block header. */
  expected_timestamp: BlockSlot;
  /** Optional parent block timestamp slot (when known by the verifier). */
  expected_parent_timestamp: BlockSlot | null;
  /** Target block's verified strong Savanna finality digest. */
  expected_strong_digest: Checksum256Hex;
  /** BLS/PQ-certified `finality_mroot_claim` (`header.action_mroot` of subsequent block). */
  claimed_finality_mroot: Checksum256Hex;
}

/**
 * Complete two-step Savanna action inclusion proof anchoring an individual action
 * receipt digest all the way up to a BLS/PQ-certified `finality_mroot_claim`.
 */
export interface SavannaActionProof {
  /** Savanna Finality Merkle Tree leaf committing to `action_mroot` and `finality_digest`. */
  finality_leaf: FinalityLeafNode;
  /** Cumulative `validation_tree` frontier immediately prior to appending `finality_leaf`. */
  pre_validation_tree: IncrementalMerkleTree;
  /**
   * Savanna action leaf digest (Spring `action_trace::digest_savanna`) proven to be in
   * `finality_leaf.action_mroot`.
   */
  receipt_digest: Checksum256Hex;
  /** Savanna `bit_floor` Merkle inclusion proof inside `finality_leaf.action_mroot`. */
  action_proof: SavannaMerkleProof;
}

/** Result of end-to-end two-step `SavannaActionProof` verification against verified headers. */
export interface VerifiedActionProofSummary {
  /** Always `true` on verified return. */
  verified: boolean;
  /** `true` iff `block_num <= last_irreversible_block_num`. */
  finalized: boolean;
  /** Block height containing the proven action receipt. */
  block_num: number;
  /** Verified block ID of `block_num`. */
  block_id: Checksum256Hex;
  /** Subsequent block height whose BLS-verified header carried the `finality_mroot_claim`. */
  certified_by_block_num: number;
  /** Authenticated per-block `action_mroot` proven inside `finality_leaf`. */
  action_mroot: Checksum256Hex;
  /** BLS-certified `finality_mroot_claim` (`validation_tree.root()` after `block_num`). */
  claimed_finality_mroot: Checksum256Hex;
  /** Verified action receipt digest. */
  receipt_digest: Checksum256Hex;
  /** Zero-based index of the proven action inside the block's action-receipt tree. */
  leaf_index: number;
  /** Total action receipts in `block_num`. */
  leaf_count: number;
}

/** Dynamic LSB-first bitset serialized by `antelope_primitives::DynamicBitset`. */
export interface DynamicBitset {
  num_bits: number;
  bytes: number[];
}

/** Classical BLS12-381 QC per-policy signature record. */
export interface QcSig {
  strong_votes: DynamicBitset | null;
  weak_votes: DynamicBitset | null;
  /** 192-byte uncompressed LE affine BLS12-381 G2 signature. */
  sig: number[];
}

/** Classical Savanna BLS12-381 Quorum Certificate (`antelope_primitives::Qc`). */
export interface Qc {
  block_num: number;
  active_policy_sig: QcSig;
  pending_policy_sig: QcSig | null;
}

/** Classical BLS12-381 finalizer authority (`antelope_finality::FinalizerAuthority`). */
export interface FinalizerAuthority {
  description: string;
  weight: number;
  /** 96-byte uncompressed LE affine BLS12-381 G1 public key. */
  public_key: number[];
}

/** Classical BLS12-381 finalizer policy (`antelope_finality::FinalizerPolicy`). */
export interface FinalizerPolicy {
  generation: number;
  threshold: number;
  finalizers: FinalizerAuthority[];
}

/** Request payload for `verifyBlsQc` (`StandaloneBlsQcRequest`). */
export interface StandaloneBlsQcRequest {
  qc: Qc;
  active_policy: FinalizerPolicy;
  pending_policy?: FinalizerPolicy | null;
  target_strong_digest: Checksum256Hex;
}

/** Tagged Track P1 wire finalizer public key (`WireFinalizerPublicKey`). */
export type WireFinalizerPublicKey =
  | { Bls: number[] }
  | { MlDsa87: number[] }
  | { LmsHss: number[] };

/** Track P1 Post-Quantum finalizer authority (`antelope_finality::PqFinalizerAuthority`). */
export interface PqFinalizerAuthority {
  description: string;
  weight: number;
  public_key: WireFinalizerPublicKey;
}

/** Track P1 Post-Quantum finalizer policy (`antelope_finality::PqFinalizerPolicy`). */
export interface PqFinalizerPolicy {
  generation: number;
  threshold: number;
  finalizers: PqFinalizerAuthority[];
}

/** Cryptographic signature payload inside a `PqQcSignatureEntry`. */
export type PqQcVoteSignature =
  | { Bls: number[] }
  | { MlDsa87: number[] }
  | { LmsHss: number[] };

/** One voter signature entry in a `PqQc` deduplication table. */
export interface PqQcSignatureEntry {
  /** 32-byte `SHA-256(finalizer_public_key_bytes)` key hint. */
  key_hint: number[];
  signature: PqQcVoteSignature;
}

/** Per-policy vote bitsets and signature references inside a `PqQc`. */
export interface PqQcPolicySig {
  strong_votes: DynamicBitset | null;
  weak_votes: DynamicBitset | null;
  bls_aggregate_sig: number[] | null;
  signature_indices: number[];
}

/** Track P1 Post-Quantum Savanna Quorum Certificate (`antelope_primitives::PqQc`). */
export interface PqQc {
  block_num: number;
  active_policy_sig: PqQcPolicySig;
  pending_policy_sig: PqQcPolicySig | null;
  signatures: PqQcSignatureEntry[];
}

/** Request payload for `verifyPqQc` (`StandalonePqQcRequest`). */
export interface StandalonePqQcRequest {
  qc: PqQc;
  active_policy: PqFinalizerPolicy;
  pending_policy?: PqFinalizerPolicy | null;
  target_strong_digest: Checksum256Hex;
}

/** Result of standalone BLS12-381 or Track P1 Post-Quantum QC verification. */
export interface StandaloneQcVerifyResult {
  /** Always `true` on valid return. */
  valid: boolean;
  /** Target block height certified by the QC. */
  block_num: number;
  /** `true` for strong QC, `false` for weak QC. */
  is_strong: boolean;
  /** Whether both active and pending policies were verified. */
  dual_policy: boolean;
}

/** Genesis input for `PqSavannaLightClient.fromGenesis` (`PqGenesisInput`). */
export interface PqGenesisInput {
  block_id: Checksum256Hex;
  timestamp_slot: BlockSlot;
  finality_digest: Checksum256Hex;
  active_policy: PqFinalizerPolicy;
}

/** Block input for `PqSavannaLightClient.applyPqBlock` (`PqBlockInput`). */
export interface PqBlockInput {
  block_id: Checksum256Hex;
  timestamp_slot: BlockSlot;
  finality_digest: Checksum256Hex;
  qc?: PqQc | null;
  new_policy_proposal?: PqFinalizerPolicy | null;
}

/** Result returned when applying a block to `PqSavannaLightClient`. */
export interface PqAppliedBlockSummary {
  block_num: number;
  block_id: Checksum256Hex;
  previous_lib: number;
  new_lib: number;
  lib_advanced: boolean;
  qc_verified: boolean;
  dual_policy_qc_verified: boolean;
  policy_promoted: boolean;
  active_policy_generation: number;
  pending_policy_generation: number | null;
}

/** Status summary for `PqSavannaLightClient`. */
export interface PqLightClientStatus {
  head_block_num: number;
  head_block_id: Checksum256Hex;
  last_irreversible_block_num: number;
  active_policy_generation: number;
  active_policy_threshold: number;
  active_policy_finalizer_count: number;
  pending_policy_generation: number | null;
  blocks_verified: number;
  pq_qcs_verified: number;
  promotions_completed: number;
}

/** Portable `SavannaBootstrapState` JSON object exported/imported by `SavannaLightClient`. */
export interface SavannaBootstrapState {
  block_id: Checksum256Hex;
  header: Record<string, unknown>;
  activated_protocol_features: Checksum256Hex[];
  core: Record<string, unknown>;
  active_finalizer_policy: FinalizerPolicy;
  active_proposer_policy: Record<string, unknown>;
  latest_proposed_proposer_policy: Record<string, unknown> | null;
  latest_pending_proposer_policy: Record<string, unknown> | null;
  proposed_finalizer_policies: [number, FinalizerPolicy][];
  pending_finalizer_policy: [number, FinalizerPolicy] | null;
  latest_qc_claim_block_active_finalizer_policy: FinalizerPolicy | null;
  finalizer_policy_generation: number;
  last_pending_finalizer_policy_digest: Checksum256Hex;
  last_pending_finalizer_policy_start_timestamp: BlockSlot;
}

/** Response returned by `GET/POST /v1/chain/get_light_bootstrap` on `antelope-node`. */
export interface LightBootstrapResponse {
  /** Chain ID (64-char hex). */
  chain_id: Checksum256Hex;
  /** Block height of `bootstrap`. */
  block_num: number;
  /** Canonical block ID of `bootstrap`. */
  block_id: Checksum256Hex;
  /** Last irreversible block number at `bootstrap`. */
  last_irreversible_block_num: number;
  /** Chain timing parameters (`block_interval_ms`, `blocks_per_round`, `epoch_ms`). */
  timing_spec: TimingSpec;
  /** Complete portable Savanna bootstrap state consumable directly by `SavannaLightClient`. */
  bootstrap: SavannaBootstrapState;
}

/** Response returned by `POST /v1/chain/get_action_proof` on `antelope-node`. */
export interface ActionProofResponse extends SavannaActionProof {
  /** Block height containing the proven action receipt. */
  block_num: number;
  /** Canonical block ID of `block_num`. */
  block_id: Checksum256Hex;
  /** Per-block Savanna action-receipt Merkle root (`finality_leaf.action_mroot`). */
  action_mroot: Checksum256Hex;
  /** Savanna cumulative `validation_tree` root immediately after appending `finality_leaf`. */
  finality_mroot: Checksum256Hex;
  /** Zero-based index of the proven action inside the block's receipt tree. */
  leaf_index: number;
  /** Total action receipts committed in `block_num`. */
  leaf_count: number;
  /** Some non-onblock details in this block were not cached. Absent on older nodes.
   * This is a coverage hint, not part of the verified proof. */
  details_omitted?: boolean;
}

/** Subset of `/v1/chain/get_info` fields used by `AntelopeRpcLightSync`. */
export interface ChainInfoResponse {
  chain_id: Checksum256Hex;
  head_block_num: number;
  head_block_id: Checksum256Hex;
  head_block_time?: string;
  head_block_producer?: string;
  last_irreversible_block_num: number;
  last_irreversible_block_id?: Checksum256Hex;
  fork_db_head_block_num?: number;
  fork_db_head_block_id?: Checksum256Hex;
  earliest_available_block_num?: number;
  server_version?: string;
  server_version_string?: string;
  server_full_version_string?: string;
}

/** Minimal `fetch`-compatible function signature for Node.js, Bun, Browser, and tests. */
export type FetchLike = (input: string | URL, init?: RequestInit) => Promise<Response>;

/** Source accepted by `initLightClientWasm(wasmSource?)`. */
export type WasmInitSource =
  | string
  | URL
  | Response
  | BufferSource
  | WebAssembly.Module
  | Promise<Response | BufferSource | WebAssembly.Module>;

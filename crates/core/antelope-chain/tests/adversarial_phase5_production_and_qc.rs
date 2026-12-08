//! Independent Phase 5 adversarial verification suite for `antelope-chain`,
//! `antelope-finality`, and `antelope-crypto`.
//!
//! Derived strictly from MIT `AntelopeIO/spring` (`e6a99f68b`):
//! - `libraries/chain/block.cpp` & `block_header.cpp` (strictly ascending
//!   `header_extensions` & `block_extensions` ordering, WTMsig `additional_block_signatures`)
//! - `libraries/chain/block_header_state.cpp` & `block_header_state_utils.hpp`
//!   (2-chain LIB advancement, finalizer policy proposed -> pending -> active promotion,
//!   proposer policy round-boundary promotion)
//! - `libraries/chain/qc.cpp` (dual-policy `verify_dual_finalizers_votes` alignment,
//!   strong vs weak QC aggregation)
//! - `libraries/chain/webassembly/privileged.cpp` (`set_finalizers` format 0,
//!   `set_proposed_producers_ex` format 1)
//! - `libraries/chain/controller.cpp` (mandatory preactivated protocol features,
//!   mempool transaction failure isolation vs CPU/deadline deferrals, reversible
//!   `pop_block` unwinding down to LIB floor)
//!
//! Covers:
//! 1. WTMsig threshold-2 (`K1` + `R1`) block production with both
//!    `AdditionalBlockSignatures` (ID 2) & BLS12-381 `QuorumCertificateExtension` (ID 3),
//!    peer bit-exact agreement, failure isolation on missing keys / wrong producer,
//!    `PrivateKey` / `parse_signature_provider*` validation, and `Debug` secret redaction.
//! 2. Mandatory `preactivated_protocol_features` automatic header inclusion (`ID 0 < ID 2`)
//!    and live on-chain privileged WASM `set_finalizers(0, ...)` +
//!    `set_proposed_producers_ex(1, ...)` full dual-policy rotation (including mixed
//!    active-strong / pending-weak dual-voter alignment, dual-strong promotion to active,
//!    and new proposer round-boundary takeover).
//! 3. Mempool failure isolation (valid vs expired vs bad-sig vs duplicate `permanent = true`,
//!    tight CPU budget & past deadline deferrals `permanent = false`) and reversible
//!    `pop_head_block` rollback + `Ok(None)` LIB floor enforcement.

use std::collections::BTreeSet;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainController, ChainError, ChainPermissionRow,
    EOSIO_ACCOUNT, ProduceBlockRequest, ProtocolFeature, SavannaChainController,
    put_chain_permission, well_known_name,
};
use antelope_crypto::{
    BlockSigner, LocalKeyStore, PrivateKey, SignatureProviderEntry, bls_public_key_from_secret,
    bls_public_key_to_str, bls_secret_key_from_seed, bls_secret_key_to_str,
    format_ecdsa_public_key, parse_ecdsa_public_key_str, parse_signature_provider,
    parse_signature_provider_lines,
};
use antelope_finality::{
    AggregatingQc, BlsSecretKey, FinalityCore, FinalizerAuthority, FinalizerPolicy,
    NextHeaderBuildInput, SavannaBootstrapState, VoteIngestOutcome, VoteMessage, bls_sign_vote,
    verify_qc,
};
use antelope_primitives::codec::{FcEncode, FcWriter};
use antelope_primitives::{
    Action, BlockExtension, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot,
    ChainSpec, Checksum256, CompressionType, FinalityExtension, FinalityLeafNode, ForkExtensions,
    HeaderExtension, IdentitySpec, IncrementalMerkleTree, KeyWeight, Name, NetworkSpec,
    PackedTransaction, PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule,
    ProposerPolicy, Qc, QcClaim, SignedBlock, SignedBlockHeader, SignedTransaction, TimingSpec,
    Transaction, TransactionHeader, VarUint32, WireBlsPublicKey, WirePublicKey, WireSignature,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
    DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow, ProtocolStateRow, Ratio,
    ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{ChainState, MemBackend, ReversibleLimits, SINGLETON_KEY, StorageSlot};

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;

// =============================================================================
// Minimal Hand-Encoded MVP WASM Builder (Zero External Dependencies)
// =============================================================================

const WASM_HEADER: [u8; 8] = [0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
const SEC_TYPE: u8 = 1;
const SEC_IMPORT: u8 = 2;
const SEC_FUNCTION: u8 = 3;
const SEC_MEMORY: u8 = 5;
const SEC_EXPORT: u8 = 7;
const SEC_CODE: u8 = 10;
const SEC_DATA: u8 = 11;

const TY_I32: u8 = 0x7F;
const TY_I64: u8 = 0x7E;

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid antelope name")
}

fn push_leb_u32(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn push_leb_i32(out: &mut Vec<u8>, mut val: i32) {
    loop {
        let byte = (val & 0x7F) as u8;
        val >>= 7;
        let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
        out.push(if done { byte } else { byte | 0x80 });
        if done {
            break;
        }
    }
}

fn push_leb_i64(out: &mut Vec<u8>, mut val: i64) {
    loop {
        let byte = (val & 0x7F) as u8;
        val >>= 7;
        let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
        out.push(if done { byte } else { byte | 0x80 });
        if done {
            break;
        }
    }
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_leb_u32(out, u32::try_from(s.len()).unwrap());
    out.extend_from_slice(s.as_bytes());
}

fn push_section(wasm: &mut Vec<u8>, id: u8, body: &[u8]) {
    wasm.push(id);
    push_leb_u32(wasm, u32::try_from(body.len()).unwrap());
    wasm.extend_from_slice(body);
}

fn push_func_type(sec: &mut Vec<u8>, params: &[u8], results: &[u8]) {
    sec.push(0x60);
    push_leb_u32(sec, u32::try_from(params.len()).unwrap());
    sec.extend_from_slice(params);
    push_leb_u32(sec, u32::try_from(results.len()).unwrap());
    sec.extend_from_slice(results);
}

fn push_import_func(sec: &mut Vec<u8>, module: &str, field: &str, type_idx: u32) {
    push_str(sec, module);
    push_str(sec, field);
    sec.push(0x00); // func import
    push_leb_u32(sec, type_idx);
}

fn push_i32_const(code: &mut Vec<u8>, v: i32) {
    code.push(0x41);
    push_leb_i32(code, v);
}

fn push_i64_const(code: &mut Vec<u8>, v: i64) {
    code.push(0x42);
    push_leb_i64(code, v);
}

fn push_local_get(code: &mut Vec<u8>, idx: u32) {
    code.push(0x20);
    push_leb_u32(code, idx);
}

fn push_call(code: &mut Vec<u8>, func_idx: u32) {
    code.push(0x10);
    push_leb_u32(code, func_idx);
}

fn push_body(code_sec: &mut Vec<u8>, locals: &[(u32, u8)], ops: &[u8]) {
    let mut b = Vec::new();
    push_leb_u32(&mut b, u32::try_from(locals.len()).unwrap());
    for &(cnt, ty) in locals {
        push_leb_u32(&mut b, cnt);
        b.push(ty);
    }
    b.extend_from_slice(ops);
    b.push(0x0B); // end
    push_leb_u32(code_sec, u32::try_from(b.len()).unwrap());
    code_sec.extend_from_slice(&b);
}

fn push_data_segment(sec: &mut Vec<u8>, mem_offset: u32, payload: &[u8]) {
    sec.push(0x00); // memory 0
    push_i32_const(sec, mem_offset as i32);
    sec.push(0x0B); // end offset expr
    push_leb_u32(sec, u32::try_from(payload.len()).unwrap());
    sec.extend_from_slice(payload);
}

/// Builds a tiny valid MVP WASM contract for privileged `eosio`:
/// - When invoked with `action == trigger_action` (e.g. `rotatepol`):
///   1. Calls `env.set_finalizers(0, fin_ptr, fin_len)`
///   2. Calls `env.set_proposed_producers_ex(1, prod_ptr, prod_len)` and asserts return >= 0
///      (trapping via `unreachable` if `< 0`).
/// - For all other actions (including `eosio::onblock` and `eosio::setcode`): returns silently.
fn build_policy_rotator_wasm(
    trigger_action: Name,
    packed_finalizers_fmt0: &[u8],
    packed_producers_fmt1: &[u8],
) -> Vec<u8> {
    let fin_ptr: u32 = 256;
    let fin_len: u32 = u32::try_from(packed_finalizers_fmt0.len()).unwrap();
    let prod_ptr: u32 = 8192;
    let prod_len: u32 = u32::try_from(packed_producers_fmt1.len()).unwrap();
    assert!(fin_ptr + fin_len < prod_ptr);
    assert!(prod_ptr + prod_len < 65_536);

    let mut wasm = WASM_HEADER.to_vec();

    // Type section:
    //   0: (i64, i32, i32) -> ()        [set_finalizers]
    //   1: (i64, i32, i32) -> (i64)     [set_proposed_producers_ex]
    //   2: (i64, i64, i64) -> ()        [apply]
    let mut type_sec = Vec::new();
    push_leb_u32(&mut type_sec, 3);
    push_func_type(&mut type_sec, &[TY_I64, TY_I32, TY_I32], &[]);
    push_func_type(&mut type_sec, &[TY_I64, TY_I32, TY_I32], &[TY_I64]);
    push_func_type(&mut type_sec, &[TY_I64, TY_I64, TY_I64], &[]);
    push_section(&mut wasm, SEC_TYPE, &type_sec);

    // Import section:
    //   func 0: env.set_finalizers (type 0)
    //   func 1: env.set_proposed_producers_ex (type 1)
    let mut import_sec = Vec::new();
    push_leb_u32(&mut import_sec, 2);
    push_import_func(&mut import_sec, "env", "set_finalizers", 0);
    push_import_func(&mut import_sec, "env", "set_proposed_producers_ex", 1);
    push_section(&mut wasm, SEC_IMPORT, &import_sec);

    // Function section: func 2 = apply (type 2)
    let mut func_sec = Vec::new();
    push_leb_u32(&mut func_sec, 1);
    push_leb_u32(&mut func_sec, 2);
    push_section(&mut wasm, SEC_FUNCTION, &func_sec);

    // Memory section: 1 page (min=1, max=1)
    let mut mem_sec = Vec::new();
    push_leb_u32(&mut mem_sec, 1);
    mem_sec.push(0x01); // has max
    push_leb_u32(&mut mem_sec, 1);
    push_leb_u32(&mut mem_sec, 1);
    push_section(&mut wasm, SEC_MEMORY, &mem_sec);

    // Export section: memory ("memory"), apply (func 2)
    let mut export_sec = Vec::new();
    push_leb_u32(&mut export_sec, 2);
    push_str(&mut export_sec, "memory");
    export_sec.push(0x02); // memory
    push_leb_u32(&mut export_sec, 0);
    push_str(&mut export_sec, "apply");
    export_sec.push(0x00); // func
    push_leb_u32(&mut export_sec, 2);
    push_section(&mut wasm, SEC_EXPORT, &export_sec);

    // Code section:
    //   if local.get 2 == trigger_action.as_u64() {
    //       call set_finalizers(0, fin_ptr, fin_len);
    //       if call set_proposed_producers_ex(1, prod_ptr, prod_len) < 0 { unreachable; }
    //   }
    let mut ops = Vec::new();
    push_local_get(&mut ops, 2);
    push_i64_const(&mut ops, trigger_action.as_u64() as i64);
    ops.push(0x51); // i64.eq
    ops.push(0x04); // if
    ops.push(0x40); // void blocktype
    // set_finalizers(0, fin_ptr, fin_len)
    push_i64_const(&mut ops, 0);
    push_i32_const(&mut ops, fin_ptr as i32);
    push_i32_const(&mut ops, fin_len as i32);
    push_call(&mut ops, 0);
    // res = set_proposed_producers_ex(1, prod_ptr, prod_len)
    push_i64_const(&mut ops, 1);
    push_i32_const(&mut ops, prod_ptr as i32);
    push_i32_const(&mut ops, prod_len as i32);
    push_call(&mut ops, 1);
    push_i64_const(&mut ops, 0);
    ops.push(0x53); // i64.lt_s
    ops.push(0x04); // if
    ops.push(0x40);
    ops.push(0x00); // unreachable (fail loudly if set_proposed_producers_ex returned -1!)
    ops.push(0x0B); // end inner if
    ops.push(0x0B); // end outer if

    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 1);
    push_body(&mut code_sec, &[], &ops);
    push_section(&mut wasm, SEC_CODE, &code_sec);

    // Data section: 2 segments (finalizers @ fin_ptr, producers @ prod_ptr)
    let mut data_sec = Vec::new();
    push_leb_u32(&mut data_sec, 2);
    push_data_segment(&mut data_sec, fin_ptr, packed_finalizers_fmt0);
    push_data_segment(&mut data_sec, prod_ptr, packed_producers_fmt1);
    push_section(&mut wasm, SEC_DATA, &data_sec);

    wasm
}

/// Encodes Spring `privileged.cpp:155-163` format-0 `set_finalizers` payload:
/// `threshold: u64`, `finalizers: Vec<{ description: String, weight: u64, public_key: Vec<u8>(96) }>`.
fn encode_set_finalizers_fmt0(threshold: u64, finalizers: &[FinalizerAuthority]) -> Vec<u8> {
    let mut w = FcWriter::new();
    w.write_raw(&threshold.to_le_bytes());
    w.write_varuint32(u32::try_from(finalizers.len()).unwrap());
    for fin in finalizers {
        w.write_str(&fin.description).unwrap();
        w.write_raw(&fin.weight.to_le_bytes());
        w.write_bytes(fin.public_key.as_bytes()).unwrap();
    }
    w.into_bytes()
}

/// Encodes Spring `privileged.cpp:143-147` format-1 `set_proposed_producers_ex` payload:
/// `Vec<ProducerAuthority>`.
fn encode_set_proposed_producers_fmt1(producers: &[ProducerAuthority]) -> Vec<u8> {
    let mut w = FcWriter::new();
    w.write_varuint32(u32::try_from(producers.len()).unwrap());
    for p in producers {
        p.fc_encode(&mut w).unwrap();
    }
    w.into_bytes()
}

// =============================================================================
// Clean-Room Synthetic Savanna Chain Bootstrap Helpers
// =============================================================================

fn deterministic_scalar(tag: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag
            .wrapping_mul(17)
            .wrapping_add((i as u8).wrapping_mul(31))
            .wrapping_add(1);
    }
    s[0] &= 0x3F; // strictly < curve order for both secp256k1 & secp256r1
    s[31] |= 1; // strictly > 0
    s
}

fn deterministic_bls(tag: &str) -> BlsSecretKey {
    let seed = format!("antelope-rust-phase5-adv-bls-seed-{tag:0<32}");
    BlsSecretKey::from_seed(seed.as_bytes()).expect("valid deterministic BLS secret key")
}

fn default_test_spec(chain_tag: u8) -> ChainSpec {
    ChainSpec {
        network: NetworkSpec {
            name: "phase5-adv-chain".to_string(),
            chain_id: Checksum256::from_bytes([chain_tag; 32]),
        },
        timing: TimingSpec {
            block_interval_ms: 500,
            epoch_ms: 946_684_800_000,
            blocks_per_round: 12,
        },
        identity: IdentitySpec {
            system_account: EOSIO_ACCOUNT,
            system_account_prefix: "eosio.".to_string(),
            default_key_prefix: "EOS".to_string(),
        },
        extensions: ForkExtensions::default(),
    }
}

fn default_chain_config() -> ChainConfig {
    ChainConfig {
        max_block_net_usage: 1_048_576,
        target_block_net_usage_pct: 1000,
        max_transaction_net_usage: 524_288,
        base_per_transaction_net_usage: 12,
        net_usage_leeway: 500,
        context_free_discount_net_usage_num: 20,
        context_free_discount_net_usage_den: 100,
        max_block_cpu_usage: 200_000,
        target_block_cpu_usage_pct: 1000,
        max_transaction_cpu_usage: 150_000,
        min_transaction_cpu_usage: 100,
        max_transaction_lifetime: 3600,
        deferred_trx_expiration_window: 600,
        max_transaction_delay: 45 * 86_400,
        max_inline_action_size: 524_288,
        max_inline_action_depth: 6,
        max_authority_depth: 6,
        max_action_return_value_size: 256,
    }
}

fn single_key_auth(pk: WirePublicKey) -> Authority {
    Authority {
        threshold: 1,
        keys: vec![KeyWeight { key: pk, weight: 1 }],
        accounts: vec![],
        waits: vec![],
    }
}

fn seed_account(
    state: &mut ChainState<MemBackend>,
    name: Name,
    pk: &WirePublicKey,
    privileged: bool,
) {
    state
        .put_account(&AccountRow {
            name: name.as_u64(),
            creation_date: 1000,
            abi: vec![],
        })
        .unwrap();
    state
        .put_account_metadata(&AccountMetadataRow {
            name: name.as_u64(),
            recv_sequence: 0,
            auth_sequence: 0,
            code_sequence: 0,
            abi_sequence: 0,
            code_hash: [0u8; 32],
            last_code_update: 0,
            flags: if privileged {
                ACCOUNT_FLAG_PRIVILEGED
            } else {
                0
            },
            vm_type: 0,
            vm_version: 0,
        })
        .unwrap();
    put_chain_permission(
        state,
        &ChainPermissionRow {
            owner: name.as_u64(),
            name: well_known_name("owner").as_u64(),
            parent: 0,
            last_updated: 0,
            last_used: 0,
            auth: single_key_auth(pk.clone()),
        },
    )
    .unwrap();
    state
        .put_permission_usage(name.as_u64(), well_known_name("owner").as_u64(), 0)
        .unwrap();
    put_chain_permission(
        state,
        &ChainPermissionRow {
            owner: name.as_u64(),
            name: well_known_name("active").as_u64(),
            parent: well_known_name("owner").as_u64(),
            last_updated: 0,
            last_used: 0,
            auth: single_key_auth(pk.clone()),
        },
    )
    .unwrap();
    state
        .put_permission_usage(name.as_u64(), well_known_name("active").as_u64(), 0)
        .unwrap();
    state
        .put_resource_limits(&ResourceLimitsRow {
            owner: name.as_u64(),
            net_weight: -1,
            cpu_weight: -1,
            ram_bytes: -1,
        })
        .unwrap();
    state
        .put_resource_usage(&ResourceUsageRow {
            owner: name.as_u64(),
            net_usage: UsageAccumulator {
                last_ordinal: 0,
                value_ex: 0,
                consumed: 0,
            },
            cpu_usage: UsageAccumulator {
                last_ordinal: 0,
                value_ex: 0,
                consumed: 0,
            },
            ram_usage: 0,
        })
        .unwrap();
}

fn encode_v8_savanna_state_bytes(
    bootstrap: &SavannaBootstrapState,
    genesis_block_num: u32,
) -> Vec<u8> {
    let mut bs = FcWriter::new();
    bs.write_u8(0); // bs_l: None
    bs.write_u8(1); // bs: Some
    bootstrap.block_id.fc_encode(&mut bs).unwrap();
    bootstrap.header.fc_encode(&mut bs).unwrap();
    bs.write_u8(1); // activated_protocol_features
    bs.write_varuint32(u32::try_from(bootstrap.activated_protocol_features.len()).unwrap());
    for d in &bootstrap.activated_protocol_features {
        d.fc_encode(&mut bs).unwrap();
    }
    let links = bootstrap.core.links().to_vec();
    bs.write_varuint32(u32::try_from(links.len()).unwrap());
    for l in &links {
        bs.write_raw(&l.source_block_num.to_le_bytes());
        bs.write_raw(&l.target_block_num.to_le_bytes());
        bs.write_u8(u8::from(l.is_strong));
    }
    let refs = bootstrap.core.refs().to_vec();
    bs.write_varuint32(u32::try_from(refs.len()).unwrap());
    for r in &refs {
        r.block_id.fc_encode(&mut bs).unwrap();
        r.timestamp.fc_encode(&mut bs).unwrap();
        r.finality_digest.fc_encode(&mut bs).unwrap();
        bs.write_raw(&r.active_policy_generation.to_le_bytes());
        bs.write_raw(&r.pending_policy_generation.to_le_bytes());
    }
    bootstrap
        .core
        .genesis_timestamp()
        .fc_encode(&mut bs)
        .unwrap();

    bs.write_u8(1); // active_finalizer_policy
    bs.write_raw(&bootstrap.active_finalizer_policy.generation.to_le_bytes());
    bs.write_raw(&bootstrap.active_finalizer_policy.threshold.to_le_bytes());
    bs.write_varuint32(u32::try_from(bootstrap.active_finalizer_policy.finalizers.len()).unwrap());
    for f in &bootstrap.active_finalizer_policy.finalizers {
        bs.write_str(&f.description).unwrap();
        bs.write_raw(&f.weight.to_le_bytes());
        WireBlsPublicKey(*f.public_key.as_bytes())
            .fc_encode(&mut bs)
            .unwrap();
    }
    bs.write_u8(1); // active_proposer_policy
    bootstrap.active_proposer_policy.fc_encode(&mut bs).unwrap();
    bs.write_u8(0); // latest_proposed_proposer_policy
    bs.write_u8(0); // latest_pending_proposer_policy
    bs.write_varuint32(0); // proposed_finalizer_policies
    bs.write_u8(0); // pending_finalizer_policy
    bs.write_u8(0); // latest_qc_claim_block_active_finalizer_policy
    bs.write_raw(&bootstrap.finalizer_policy_generation.to_le_bytes());
    bootstrap
        .last_pending_finalizer_policy_digest
        .fc_encode(&mut bs)
        .unwrap();
    bootstrap
        .last_pending_finalizer_policy_start_timestamp
        .fc_encode(&mut bs)
        .unwrap();

    let mut tree = IncrementalMerkleTree::default();
    let genesis_leaf = FinalityLeafNode::new(
        genesis_block_num,
        bootstrap.header.timestamp,
        BlockSlot::new(0),
        Checksum256::ZERO,
        Checksum256::ZERO,
    );
    tree.append(genesis_leaf.digest().unwrap());
    let root = tree.root();
    bs.write_u8(1); // valid: Some
    tree.fc_encode(&mut bs).unwrap();
    bs.write_varuint32(1);
    root.fc_encode(&mut bs).unwrap();
    bs.into_bytes()
}

struct BootstrapParams {
    spec: ChainSpec,
    genesis_slot: BlockSlot,
    producers: Vec<ProducerAuthority>,
    active_finalizer_policy: FinalizerPolicy,
    activated_features: Vec<ProtocolFeature>,
    preactivated_features: Vec<ProtocolFeature>,
    accounts: Vec<(Name, WirePublicKey, bool)>,
}

fn build_controller_from_params(params: &BootstrapParams) -> SavannaChainController<MemBackend> {
    let genesis_block_num = 100u32;
    let chain_id = params.spec.network.chain_id;
    let fin_policy_digest = params.active_finalizer_policy.digest().unwrap();
    let active_proposer_policy = ProposerPolicy {
        proposal_time: params.genesis_slot,
        proposer_schedule: ProducerAuthoritySchedule {
            version: 1,
            producers: params.producers.clone(),
        },
    };
    let mut prev_99 = [0u8; 32];
    prev_99[0..4].copy_from_slice(&99u32.to_be_bytes());
    let genesis_header = BlockHeader {
        timestamp: params.genesis_slot,
        producer: params.producers[0].producer_name,
        confirmed: 0,
        previous: Checksum256::from_bytes(prev_99),
        transaction_mroot: Checksum256::ZERO,
        action_mroot: Checksum256::ZERO,
        schedule_version: PROPER_SVNN_SCHEDULE_VERSION,
        new_producers: None,
        header_extensions: vec![
            HeaderExtension::Finality(FinalityExtension {
                qc_claim: QcClaim {
                    block_num: genesis_block_num,
                    is_strong_qc: false,
                },
                new_finalizer_policy_diff: None,
                new_proposer_policy_diff: None,
            })
            .to_extension()
            .unwrap(),
        ],
    };
    let genesis_id = genesis_header.block_id().unwrap();
    let core = FinalityCore::create_for_genesis_block(genesis_id, params.genesis_slot);
    let activated_set: BTreeSet<Checksum256> = params
        .activated_features
        .iter()
        .map(|f| f.default_digest())
        .collect();
    let bootstrap = SavannaBootstrapState {
        block_id: genesis_id,
        header: genesis_header,
        activated_protocol_features: activated_set,
        core,
        active_finalizer_policy: params.active_finalizer_policy.clone(),
        active_proposer_policy,
        latest_proposed_proposer_policy: None,
        latest_pending_proposer_policy: None,
        proposed_finalizer_policies: vec![],
        pending_finalizer_policy: None,
        latest_qc_claim_block_active_finalizer_policy: None,
        finalizer_policy_generation: params.active_finalizer_policy.generation,
        last_pending_finalizer_policy_digest: fin_policy_digest,
        last_pending_finalizer_policy_start_timestamp: params.genesis_slot,
    };

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let raw_bs = encode_v8_savanna_state_bytes(&bootstrap, genesis_block_num);
    state
        .put_slot(StorageSlot::BlockState, SINGLETON_KEY.to_vec(), raw_bs)
        .unwrap();
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: antelope_state::types::ProducerAuthoritySchedule {
                version: 1,
                producers: vec![],
            },
            configuration: default_chain_config(),
            chain_id: *chain_id.as_bytes(),
            wasm_configuration: StateWasmConfig {
                max_mutable_global_bytes: 1024,
                max_table_elements: 1024,
                max_section_elements: 8192,
                max_linear_memory_init: 65_536,
                max_func_local_bytes: 8192,
                max_nested_structures: 1024,
                max_symbol_bytes: 8192,
                max_module_bytes: 20 * 1024 * 1024,
                max_code_bytes: 20 * 1024 * 1024,
                max_pages: 528,
                max_call_depth: 251,
            },
        })
        .unwrap();
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: params
                .activated_features
                .iter()
                .map(|f| ActivatedProtocolFeature {
                    feature_digest: *f.default_digest().as_bytes(),
                    activation_block_num: genesis_block_num,
                })
                .collect(),
            preactivated_protocol_features: params
                .preactivated_features
                .iter()
                .map(|f| *f.default_digest().as_bytes())
                .collect(),
            whitelisted_intrinsics: vec![],
            num_supported_key_types: 3,
        })
        .unwrap();
    state
        .put_dynamic_global_property(&DynamicGlobalPropertyRow {
            global_action_sequence: 1,
        })
        .unwrap();
    state
        .put_resource_limits_config(&ResourceLimitsConfigRow {
            cpu_limit_parameters: ElasticLimitParameters {
                target: 20_000 * 172_800,
                max: 200_000 * 172_800,
                periods: 172_800,
                max_multiplier: 1000,
                contract_rate: Ratio {
                    numerator: 99,
                    denominator: 100,
                },
                expand_rate: Ratio {
                    numerator: 1000,
                    denominator: 999,
                },
            },
            net_limit_parameters: ElasticLimitParameters {
                target: 104_857 * 172_800,
                max: 1_048_576 * 172_800,
                periods: 172_800,
                max_multiplier: 1000,
                contract_rate: Ratio {
                    numerator: 99,
                    denominator: 100,
                },
                expand_rate: Ratio {
                    numerator: 1000,
                    denominator: 999,
                },
            },
            account_cpu_usage_average_window: 172_800,
            account_net_usage_average_window: 172_800,
        })
        .unwrap();
    state
        .put_resource_limits_state(&ResourceLimitsStateRow {
            average_block_net_usage: UsageAccumulator {
                last_ordinal: genesis_block_num,
                value_ex: 0,
                consumed: 0,
            },
            average_block_cpu_usage: UsageAccumulator {
                last_ordinal: genesis_block_num,
                value_ex: 0,
                consumed: 0,
            },
            pending_net_usage: 0,
            pending_cpu_usage: 0,
            total_net_weight: 1_000_000,
            total_cpu_weight: 1_000_000,
            total_ram_bytes: 64 * 1024 * 1024,
            virtual_net_limit: 1_048_576 * 172_800,
            virtual_cpu_limit: 200_000 * 172_800,
        })
        .unwrap();
    state
        .put_block_summary(
            genesis_block_num as u16,
            &BlockSummaryRow {
                block_id: *genesis_id.as_bytes(),
            },
        )
        .unwrap();

    for (acct, pk, priv_flag) in &params.accounts {
        seed_account(&mut state, *acct, pk, *priv_flag);
    }

    SavannaChainController::from_chain_state(params.spec.clone(), state)
        .expect("init SavannaChainController")
}

fn mk_setcode_action(account: Name, wasm: &[u8], auth: PermissionLevel) -> Action {
    let mut w = FcWriter::new();
    account.fc_encode(&mut w).unwrap();
    w.write_u8(0); // vmtype
    w.write_u8(0); // vmversion
    w.write_bytes(wasm).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: well_known_name("setcode"),
        authorization: vec![auth],
        data: w.into_bytes(),
    }
}

fn mk_newaccount_action(
    creator: Name,
    new_name: Name,
    pk: WirePublicKey,
    auth: PermissionLevel,
) -> Action {
    let mut w = FcWriter::new();
    creator.fc_encode(&mut w).unwrap();
    new_name.fc_encode(&mut w).unwrap();
    single_key_auth(pk.clone()).fc_encode(&mut w).unwrap();
    single_key_auth(pk).fc_encode(&mut w).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: well_known_name("newaccount"),
        authorization: vec![auth],
        data: w.into_bytes(),
    }
}

fn build_signed_packed_tx(
    ctrl: &SavannaChainController<MemBackend>,
    spec: &ChainSpec,
    actions: Vec<Action>,
    expiration_offset_secs: i64,
    signers: &[&PrivateKey],
) -> PackedTransaction {
    let head_id = ctrl.header_state().block_id();
    let head_slot = ctrl.header_state().timestamp();
    let head_sec = spec.timing.slot_to_timestamp_ms(head_slot).unwrap() / 1000;
    let exp = u32::try_from((head_sec + expiration_offset_secs).max(0)).unwrap();
    let mut header = TransactionHeader {
        expiration: exp,
        ref_block_num: 0,
        ref_block_prefix: 0,
        max_net_usage_words: VarUint32(0),
        max_cpu_usage_ms: 0,
        delay_sec: VarUint32(0),
    };
    header.set_reference_block(&head_id);
    let trx = Transaction {
        header,
        context_free_actions: vec![],
        actions,
        transaction_extensions: vec![],
    };
    let digest = trx.sig_digest(&spec.network.chain_id, &[]).unwrap();
    let signatures: Vec<WireSignature> = signers
        .iter()
        .map(|sk| sk.sign_digest(&digest).expect("sign tx digest"))
        .collect();
    PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: trx,
            signatures,
            context_free_data: vec![],
        },
        CompressionType::None,
    )
    .expect("pack signed transaction")
}

fn aggregate_votes_for_head(
    ctrl: &SavannaChainController<MemBackend>,
    votes: &[(&BlsSecretKey, bool)],
) -> Qc {
    let hs = ctrl.header_state();
    let block_num = hs.block_num();
    let block_id = hs.block_id();
    let policies = hs
        .get_finalizer_policies(block_num)
        .expect("resolve finalizer policies for head");
    let mut agg = AggregatingQc::new(
        policies.finality_digest,
        Arc::clone(&policies.active_policy),
        policies.pending_policy.clone(),
    )
    .expect("create AggregatingQc");
    for &(sk, strong) in votes {
        let sig = bls_sign_vote(sk, &policies.finality_digest, strong).expect("sign BLS vote");
        let vm = VoteMessage {
            block_id,
            strong,
            finalizer_key: sk.public_key(),
            sig,
        };
        let out = agg.ingest_vote(&vm).expect("ingest vote");
        assert!(
            matches!(out, VoteIngestOutcome::Accepted { .. }),
            "expected valid vote accepted, got {out:?}"
        );
    }
    let qc = agg
        .get_best_qc(block_num)
        .expect("get_best_qc")
        .expect("quorum must be met");
    verify_qc(&qc, &policies).expect("verify_qc MUST pass on assembled QC");
    qc
}

// =============================================================================
// 1. WTMsig Multi-Sig Block Production, Extension Ordering & Key Provider Tests
// =============================================================================

#[test]
fn wtmsig_multisig_block_production_extension_ordering_failure_isolation_and_key_validation() {
    let spec = default_test_spec(0x51);
    let k1_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x11)).expect("valid K1 key");
    let r1_sk = PrivateKey::from_r1_bytes(deterministic_scalar(0x22)).expect("valid R1 key");
    let k1_pk = k1_sk.public_key();
    let r1_pk = r1_sk.public_key();
    let other_k1_sk =
        PrivateKey::from_k1_bytes(deterministic_scalar(0x33)).expect("valid other K1");
    let other_r1_sk =
        PrivateKey::from_r1_bytes(deterministic_scalar(0x44)).expect("valid other R1");

    // --- Part A: Key / signature-provider parsing, corruption rejection & Debug redaction ---
    let k1_wif = k1_sk.to_wif().expect("K1 WIF");
    let k1_pvt = k1_sk.to_pvt_string();
    let r1_pvt = r1_sk.to_pvt_string();
    let k1_pub_str = format_ecdsa_public_key(&k1_pk).expect("format PUB_K1");
    let r1_pub_str = format_ecdsa_public_key(&r1_pk).expect("format PUB_R1");

    assert_eq!(PrivateKey::parse_str(&k1_wif).unwrap(), k1_sk);
    assert_eq!(PrivateKey::parse_str(&k1_pvt).unwrap(), k1_sk);
    assert_eq!(PrivateKey::parse_str(&r1_pvt).unwrap(), r1_sk);
    assert!(
        r1_sk.to_wif().is_err(),
        "R1 private key MUST NOT serialize as legacy K1 WIF"
    );
    assert_eq!(parse_ecdsa_public_key_str(&k1_pub_str).unwrap(), k1_pk);
    assert_eq!(parse_ecdsa_public_key_str(&r1_pub_str).unwrap(), r1_pk);

    // Corrupted checksums in WIF, PVT_K1, PVT_R1, PUB_K1, PUB_R1 MUST fail!
    let corrupt_last_char = |s: &str| -> String {
        let mut chars: Vec<char> = s.chars().collect();
        let last = chars.last_mut().unwrap();
        *last = if *last == 'A' { 'B' } else { 'A' };
        chars.into_iter().collect()
    };
    assert!(PrivateKey::parse_str(&corrupt_last_char(&k1_wif)).is_err());
    assert!(PrivateKey::parse_str(&corrupt_last_char(&k1_pvt)).is_err());
    assert!(PrivateKey::parse_str(&corrupt_last_char(&r1_pvt)).is_err());
    assert!(parse_ecdsa_public_key_str(&corrupt_last_char(&k1_pub_str)).is_err());
    assert!(parse_ecdsa_public_key_str(&corrupt_last_char(&r1_pub_str)).is_err());

    // BLS key provider round-trip & mismatch rejection
    let bls_raw_1 = bls_secret_key_from_seed(b"phase5-adv-key-validation-bls-seed-01").unwrap();
    let bls_pk_1 = bls_public_key_from_secret(&bls_raw_1).unwrap();
    let bls_pub_1_str = bls_public_key_to_str(&bls_pk_1);
    let bls_pvt_1_str = bls_secret_key_to_str(&bls_raw_1);

    let bls_raw_2 = bls_secret_key_from_seed(b"phase5-adv-key-validation-bls-seed-02").unwrap();
    let bls_pvt_2_str = bls_secret_key_to_str(&bls_raw_2);

    let prov_k1_wif = format!("{k1_pub_str}=KEY:{k1_wif}");
    let prov_k1_pvt = format!("{k1_pub_str}=KEY:{k1_pvt}");
    let prov_r1_pvt = format!("{r1_pub_str}=KEY:{r1_pvt}");
    let prov_bls = format!("{bls_pub_1_str}=KEY:{bls_pvt_1_str}");

    let e_k1 = parse_signature_provider(&prov_k1_wif).expect("parse PUB_K1=KEY:WIF");
    assert!(
        matches!(e_k1, SignatureProviderEntry::BlockKey { ref public_key, .. } if *public_key == k1_pk)
    );
    let e_k1_pvt = parse_signature_provider(&prov_k1_pvt).expect("parse PUB_K1=KEY:PVT_K1");
    assert!(
        matches!(e_k1_pvt, SignatureProviderEntry::BlockKey { ref public_key, .. } if *public_key == k1_pk)
    );
    let e_r1 = parse_signature_provider(&prov_r1_pvt).expect("parse PUB_R1=KEY:PVT_R1");
    assert!(
        matches!(e_r1, SignatureProviderEntry::BlockKey { ref public_key, .. } if *public_key == r1_pk)
    );
    let e_bls = parse_signature_provider(&prov_bls).expect("parse PUB_BLS=KEY:PVT_BLS");
    assert!(
        matches!(e_bls, SignatureProviderEntry::FinalizerBls { public_key, .. } if public_key == bls_pk_1)
    );

    // Line-file parser with comments and blank lines
    let file_lines = format!(
        "# comment line\n\n{prov_k1_pvt}\n  # indented comment\n{prov_r1_pvt}\n{prov_bls}\n"
    );
    let parsed_entries = parse_signature_provider_lines(&file_lines).expect("parse provider lines");
    assert_eq!(parsed_entries.len(), 3);

    // Mismatched PUB / KEY pairs MUST be rejected!
    let mismatch_k1_k1 = format!("{k1_pub_str}=KEY:{}", other_k1_sk.to_pvt_string());
    let mismatch_k1_r1 = format!("{k1_pub_str}=KEY:{r1_pvt}");
    let mismatch_r1_r1 = format!("{r1_pub_str}=KEY:{}", other_r1_sk.to_pvt_string());
    let mismatch_bls = format!("{bls_pub_1_str}=KEY:{bls_pvt_2_str}");
    let corrupt_bls = format!("{bls_pub_1_str}=KEY:{}", corrupt_last_char(&bls_pvt_1_str));
    assert!(parse_signature_provider(&mismatch_k1_k1).is_err());
    assert!(parse_signature_provider(&mismatch_k1_r1).is_err());
    assert!(parse_signature_provider(&mismatch_r1_r1).is_err());
    assert!(parse_signature_provider(&mismatch_bls).is_err());
    assert!(parse_signature_provider(&corrupt_bls).is_err());

    // Debug formatting MUST redact secret material!
    let k1_hex = hex::encode(deterministic_scalar(0x11));
    let r1_hex = hex::encode(deterministic_scalar(0x22));
    let bls_hex = hex::encode(bls_raw_1);
    let mut store = LocalKeyStore::new();
    store.insert_provider_entry(e_k1);
    store.insert_provider_entry(e_r1);
    store.insert_provider_entry(e_bls);
    let debug_outputs = [
        format!("{k1_sk:?}"),
        format!("{r1_sk:?}"),
        format!("{e_k1_pvt:?}"),
        format!("{store:?}"),
    ];
    for dbg in &debug_outputs {
        assert!(!dbg.contains(&k1_wif), "Debug leaked WIF: {dbg}");
        assert!(!dbg.contains(&k1_pvt), "Debug leaked K1 PVT: {dbg}");
        assert!(!dbg.contains(&r1_pvt), "Debug leaked R1 PVT: {dbg}");
        assert!(!dbg.contains(&bls_pvt_1_str), "Debug leaked BLS PVT: {dbg}");
        assert!(!dbg.contains(&k1_hex), "Debug leaked raw K1 hex: {dbg}");
        assert!(!dbg.contains(&r1_hex), "Debug leaked raw R1 hex: {dbg}");
        assert!(!dbg.contains(&bls_hex), "Debug leaked raw BLS hex: {dbg}");
    }

    // --- Part B: Threshold-2 WTMsig (K1 + R1) + BLS QC Block Production ---
    let fin1 = deterministic_bls("wtmsig-fin-1");
    let fin2 = deterministic_bls("wtmsig-fin-2");
    let fin3 = deterministic_bls("wtmsig-fin-3");
    let active_fin_policy = FinalizerPolicy {
        generation: 1,
        threshold: 2,
        finalizers: vec![
            FinalizerAuthority {
                description: "fin1".into(),
                weight: 1,
                public_key: fin1.public_key(),
            },
            FinalizerAuthority {
                description: "fin2".into(),
                weight: 1,
                public_key: fin2.public_key(),
            },
            FinalizerAuthority {
                description: "fin3".into(),
                weight: 1,
                public_key: fin3.public_key(),
            },
        ],
    };

    let wtmsig_auth = BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
        threshold: 2,
        keys: vec![
            KeyWeight {
                key: k1_pk.clone(),
                weight: 1,
            },
            KeyWeight {
                key: r1_pk.clone(),
                weight: 1,
            },
        ],
    });
    let producer_name = n("proda");
    let params = BootstrapParams {
        spec: spec.clone(),
        genesis_slot: BlockSlot::new(1000),
        producers: vec![ProducerAuthority {
            producer_name,
            authority: wtmsig_auth.clone(),
        }],
        active_finalizer_policy: active_fin_policy,
        activated_features: ProtocolFeature::ALL.to_vec(),
        preactivated_features: vec![],
        accounts: vec![
            (EOSIO_ACCOUNT, k1_pk.clone(), true),
            (producer_name, k1_pk.clone(), false),
        ],
    };

    let mut producer = build_controller_from_params(&params);
    let mut peer = build_controller_from_params(&params);

    // Partial signer holding ONLY 1/2 WTMsig keys MUST fail cleanly with zero state mutation!
    let mut partial_signer = LocalKeyStore::new();
    partial_signer.insert_block_key(k1_sk.clone());
    assert!(
        !partial_signer.can_satisfy(&wtmsig_auth),
        "1/2 signer MUST NOT claim it can satisfy threshold-2 authority"
    );
    let head_before = producer.head();
    let dgp_before = producer
        .state()
        .get_dynamic_global_property()
        .unwrap()
        .unwrap();
    let rev_before = producer.reversible_history_len();
    let err_partial = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(1001),
                expected_producer: Some(producer_name),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &partial_signer,
            None,
        )
        .expect_err("1/2 WTMsig signer MUST fail produce_block");
    assert_eq!(
        producer.head(),
        head_before,
        "partial signer failure mutated head: {err_partial}"
    );
    assert_eq!(
        producer
            .state()
            .get_dynamic_global_property()
            .unwrap()
            .unwrap(),
        dgp_before
    );
    assert_eq!(producer.reversible_history_len(), rev_before);

    // Full threshold-2 signer (K1 + R1)
    let mut full_signer = LocalKeyStore::new();
    full_signer.insert_block_key(k1_sk.clone());
    full_signer.insert_block_key(r1_sk.clone());
    assert!(full_signer.can_satisfy(&wtmsig_auth));

    // Wrong `expected_producer` MUST fail cleanly with zero state mutation!
    let err_wrong_prod = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(1001),
                expected_producer: Some(n("notproda")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &full_signer,
            None,
        )
        .expect_err("mismatched expected_producer MUST fail produce_block");
    assert_eq!(
        producer.head(),
        head_before,
        "wrong expected_producer mutated head: {err_wrong_prod}"
    );
    assert_eq!(producer.reversible_history_len(), rev_before);

    // Produce Block 101 (WTMsig threshold-2 -> has AdditionalBlockSignatures ID 2)
    let out101 = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(1001),
                expected_producer: Some(producer_name),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &full_signer,
            None,
        )
        .expect("produce WTMsig block 101");
    let peer101 = peer
        .apply_block_detailed(&out101.raw_signed_block)
        .expect("peer applies WTMsig block 101");
    assert_eq!(peer101.outcome.block_id, out101.detailed.outcome.block_id);
    assert_eq!(peer101.strong_digest, out101.detailed.strong_digest);

    // Assemble a real BLS12-381 Strong QC over Block 101 (2/3 finalizers)
    let qc101 = aggregate_votes_for_head(&producer, &[(&fin1, true), (&fin2, true)]);
    assert!(qc101.is_strong());

    // Produce Block 102 carrying BOTH AdditionalBlockSignatures (ID 2) AND QuorumCertificate (ID 3)!
    let out102 = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(1002),
                expected_producer: Some(producer_name),
                qc: Some(qc101.clone()),
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &full_signer,
            None,
        )
        .expect("produce WTMsig + QC block 102");

    // Verify block_extensions are strictly ascending: [2, 3]!
    let ext_ids: Vec<u16> = out102
        .signed_block
        .block_extensions
        .iter()
        .map(|e| e.kind)
        .collect();
    assert_eq!(
        ext_ids,
        vec![2u16, 3u16],
        "block_extensions MUST be strictly ascending: AdditionalBlockSignatures (2), QuorumCertificate (3)"
    );
    match BlockExtension::from_extension(&out102.signed_block.block_extensions[0]).unwrap() {
        BlockExtension::AdditionalBlockSignatures(extra) => {
            assert_eq!(
                extra.signatures.len(),
                1,
                "threshold-2 WTMsig must carry 1 signature in header + 1 in AdditionalBlockSignatures"
            );
        }
        other => panic!("expected AdditionalBlockSignatures at index 0, got {other:?}"),
    }
    match BlockExtension::from_extension(&out102.signed_block.block_extensions[1]).unwrap() {
        BlockExtension::QuorumCertificate(qc_ext) => {
            assert_eq!(qc_ext.qc, qc101);
        }
        other => panic!("expected QuorumCertificate at index 1, got {other:?}"),
    }

    // Negative check: out-of-order block_extensions `[3, 2]` MUST be rejected by peer!
    let mut bad_order_block = out102.signed_block.clone();
    bad_order_block.block_extensions.swap(0, 1);
    let bad_order_raw = bad_order_block.to_fc_bytes().unwrap();
    assert!(
        peer.apply_block_detailed(&bad_order_raw).is_err(),
        "out-of-order block_extensions [3, 2] MUST be rejected by peer"
    );

    // Peer accepts canonical Block 102 and matches EVERY consensus output bit-for-bit!
    let peer102 = peer
        .apply_block_detailed(&out102.raw_signed_block)
        .expect("peer applies WTMsig + QC block 102");
    assert!(peer102.qc_verified);
    assert_eq!(peer102.outcome.block_id, out102.detailed.outcome.block_id);
    assert_eq!(peer102.strong_digest, out102.detailed.strong_digest);
    assert_eq!(
        peer102.outcome.action_mroot,
        out102.detailed.outcome.action_mroot
    );
    assert_eq!(peer102.validation_mroot, out102.detailed.validation_mroot);
    assert_eq!(peer102.finality_data, out102.detailed.finality_data);
    assert_eq!(peer102.ship_deltas, out102.detailed.ship_deltas);
}

// =============================================================================
// 2a. Mandatory Preactivated Protocol Features Header Ordering & Activation
// =============================================================================

#[test]
fn mandatory_preactivated_protocol_features_header_ordering_and_activation() {
    let spec = default_test_spec(0x52);
    let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x15)).unwrap();
    let prod_pk = prod_sk.public_key();
    let fin1 = deterministic_bls("preact-fin-1");

    // Preactivate ReplaceDeferred AND its dependent NoDuplicateDeferredId in
    // protocol_state_object.preactivated_protocol_features (Spring dependency rule:
    // ReplaceDeferred must precede NoDuplicateDeferredId!).
    let params = BootstrapParams {
        spec: spec.clone(),
        genesis_slot: BlockSlot::new(1000),
        producers: vec![ProducerAuthority {
            producer_name: EOSIO_ACCOUNT,
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: prod_pk.clone(),
                    weight: 1,
                }],
            }),
        }],
        active_finalizer_policy: FinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![FinalizerAuthority {
                description: "fin1".into(),
                weight: 1,
                public_key: fin1.public_key(),
            }],
        },
        activated_features: vec![
            ProtocolFeature::PreactivateFeature,
            ProtocolFeature::WtmsigBlockSignatures,
        ],
        preactivated_features: vec![
            ProtocolFeature::ReplaceDeferred,
            ProtocolFeature::NoDuplicateDeferredId,
        ],
        accounts: vec![(EOSIO_ACCOUNT, prod_pk, true)],
    };

    let mut producer = build_controller_from_params(&params);
    let mut peer = build_controller_from_params(&params);

    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(prod_sk);

    assert!(
        !producer
            .features()
            .is_activated(ProtocolFeature::ReplaceDeferred)
    );
    assert!(
        !producer
            .features()
            .is_activated(ProtocolFeature::NoDuplicateDeferredId)
    );

    // Request block with EMPTY `additional_protocol_feature_activations`:
    // produce_block MUST automatically include mandatory preactivated features!
    let out101 = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(1001),
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("produce block 101 activating preactivated features");

    // Verify header_extensions are strictly ascending: [0 (ProtocolFeatureActivation), 2 (Finality)]
    let hdr_ext_ids: Vec<u16> = out101
        .signed_block
        .signed_header
        .header
        .header_extensions
        .iter()
        .map(|e| e.kind)
        .collect();
    assert_eq!(
        hdr_ext_ids,
        vec![0u16, 2u16],
        "header_extensions MUST place ProtocolFeatureActivation (0) strictly before FinalityExtension (2)"
    );
    match HeaderExtension::from_extension(
        &out101.signed_block.signed_header.header.header_extensions[0],
    )
    .unwrap()
    {
        HeaderExtension::ProtocolFeatureActivation(pfa) => {
            assert_eq!(
                pfa.protocol_features,
                vec![
                    ProtocolFeature::ReplaceDeferred.default_digest(),
                    ProtocolFeature::NoDuplicateDeferredId.default_digest(),
                ]
            );
        }
        other => panic!("expected ProtocolFeatureActivation at index 0, got {other:?}"),
    }

    // Peer validates & activates identically
    let peer101 = peer
        .apply_block_detailed(&out101.raw_signed_block)
        .expect("peer applies block 101 with mandatory preactivated features");
    assert_eq!(peer101.outcome.block_id, out101.detailed.outcome.block_id);
    assert_eq!(peer101.strong_digest, out101.detailed.strong_digest);

    for (label, ctrl) in [("producer", &producer), ("peer", &peer)] {
        assert!(
            ctrl.features()
                .is_activated(ProtocolFeature::ReplaceDeferred),
            "{label} must activate ReplaceDeferred"
        );
        assert!(
            ctrl.features()
                .is_activated(ProtocolFeature::NoDuplicateDeferredId),
            "{label} must activate NoDuplicateDeferredId"
        );
        let pso = ctrl.state().get_protocol_state().unwrap().unwrap();
        assert!(
            pso.preactivated_protocol_features.is_empty(),
            "{label} must clear preactivated_protocol_features upon activation"
        );
    }
}

// =============================================================================
// 2b. On-Chain `set_finalizers` + `set_proposed_producers_ex` Dual-Policy Rotation
// =============================================================================

#[test]
fn on_chain_set_finalizers_and_set_proposed_producers_ex_dual_policy_rotation() {
    let spec = default_test_spec(0x53);

    // Genesis producer `proda` -> rotates on-chain to brand-new producer `prodb`
    let eosio_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x21)).unwrap();
    let eosio_pk = eosio_sk.public_key();
    let proda_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x22)).unwrap();
    let proda_pk = proda_sk.public_key();
    let prodb_sk = PrivateKey::from_r1_bytes(deterministic_scalar(0x23)).unwrap();
    let prodb_pk = prodb_sk.public_key();

    // Gen-1 finalizers: {F1, F2, F3} threshold 2
    // Gen-2 finalizers: {F2, F3, F4} threshold 2
    // Notice F2 and F3 are DUAL finalizers across both generations!
    let f1 = deterministic_bls("rot-fin-1");
    let f2 = deterministic_bls("rot-fin-2");
    let f3 = deterministic_bls("rot-fin-3");
    let f4 = deterministic_bls("rot-fin-4");

    let gen1_policy = FinalizerPolicy {
        generation: 1,
        threshold: 2,
        finalizers: vec![
            FinalizerAuthority {
                description: "fin1".into(),
                weight: 1,
                public_key: f1.public_key(),
            },
            FinalizerAuthority {
                description: "fin2".into(),
                weight: 1,
                public_key: f2.public_key(),
            },
            FinalizerAuthority {
                description: "fin3".into(),
                weight: 1,
                public_key: f3.public_key(),
            },
        ],
    };
    let gen2_finalizers = vec![
        FinalizerAuthority {
            description: "fin2".into(),
            weight: 1,
            public_key: f2.public_key(),
        },
        FinalizerAuthority {
            description: "fin3".into(),
            weight: 1,
            public_key: f3.public_key(),
        },
        FinalizerAuthority {
            description: "fin4".into(),
            weight: 1,
            public_key: f4.public_key(),
        },
    ];

    let proda = n("proda");
    let prodb = n("prodb");
    let proda_auth = ProducerAuthority {
        producer_name: proda,
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: proda_pk.clone(),
                weight: 1,
            }],
        }),
    };
    let prodb_auth = ProducerAuthority {
        producer_name: prodb,
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: prodb_pk.clone(),
                weight: 1,
            }],
        }),
    };

    // Start at round 83 boundary: slot 996 (83 * 12 = 996).
    let params = BootstrapParams {
        spec: spec.clone(),
        genesis_slot: BlockSlot::new(996),
        producers: vec![proda_auth],
        active_finalizer_policy: gen1_policy,
        activated_features: ProtocolFeature::ALL.to_vec(),
        preactivated_features: vec![],
        accounts: vec![
            (EOSIO_ACCOUNT, eosio_pk.clone(), true),
            (proda, proda_pk, false),
            (prodb, prodb_pk, false),
        ],
    };

    let mut producer = build_controller_from_params(&params);
    let mut peer = build_controller_from_params(&params);

    let mut proda_signer = LocalKeyStore::new();
    proda_signer.insert_block_key(proda_sk);
    let mut prodb_signer = LocalKeyStore::new();
    prodb_signer.insert_block_key(prodb_sk);

    // Step 1: Block 101 (slot 997) deploys our privileged WASM contract on `eosio`
    let rotate_act_name = n("rotatepol");
    let fin_fmt0 = encode_set_finalizers_fmt0(2, &gen2_finalizers);
    let prod_fmt1 = encode_set_proposed_producers_fmt1(&[prodb_auth]);
    let wasm = build_policy_rotator_wasm(rotate_act_name, &fin_fmt0, &prod_fmt1);
    let eosio_active = PermissionLevel {
        actor: EOSIO_ACCOUNT,
        permission: well_known_name("active"),
    };
    let tx_deploy = build_signed_packed_tx(
        &producer,
        &spec,
        vec![mk_setcode_action(EOSIO_ACCOUNT, &wasm, eosio_active)],
        300,
        &[&eosio_sk],
    );
    let out101 = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(997),
                expected_producer: Some(proda),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![tx_deploy],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &proda_signer,
            None,
        )
        .expect("produce Block 101 deploying policy rotator WASM");
    assert_eq!(out101.included_trx_ids.len(), 1);
    peer.apply_block_detailed(&out101.raw_signed_block)
        .expect("peer applies Block 101");

    // Strong QC on Block 101 (gen 1: F1 + F2)
    let qc101 = aggregate_votes_for_head(&producer, &[(&f1, true), (&f2, true)]);

    // Step 2: Block 102 (slot 998, round 83) executes `eosio::rotatepol` calling BOTH
    // `env.set_finalizers(0, ...)` AND `env.set_proposed_producers_ex(1, ...)`!
    let tx_rotate = build_signed_packed_tx(
        &producer,
        &spec,
        vec![Action {
            account: EOSIO_ACCOUNT,
            name: rotate_act_name,
            authorization: vec![eosio_active],
            data: vec![],
        }],
        300,
        &[&eosio_sk],
    );
    let out102 = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(998),
                expected_producer: Some(proda),
                qc: Some(qc101),
                qc_proof: None,
                candidate_transactions: vec![tx_rotate],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &proda_signer,
            None,
        )
        .expect("produce Block 102 invoking set_finalizers + set_proposed_producers_ex");
    assert_eq!(out102.included_trx_ids.len(), 1);

    // Assert FinalityExtension emits BOTH policy diffs!
    let fin_ext_102 = out102
        .signed_block
        .signed_header
        .header
        .header_extensions
        .iter()
        .find_map(|ext| match HeaderExtension::from_extension(ext).ok()? {
            HeaderExtension::Finality(f) => Some(f),
            _ => None,
        })
        .expect("Block 102 must carry FinalityExtension");
    assert!(
        fin_ext_102.new_finalizer_policy_diff.is_some(),
        "Block 102 FinalityExtension MUST emit new_finalizer_policy_diff"
    );
    assert!(
        fin_ext_102.new_proposer_policy_diff.is_some(),
        "Block 102 FinalityExtension MUST emit new_proposer_policy_diff"
    );

    let peer102 = peer
        .apply_block_detailed(&out102.raw_signed_block)
        .expect("peer applies Block 102 with both policy diffs");
    assert_eq!(peer102.outcome.block_id, out102.detailed.outcome.block_id);
    assert_eq!(producer.header_state().finalizer_policy_generation(), 2);
    assert_eq!(peer.header_state().finalizer_policy_generation(), 2);

    // Step 3: Block 103 (slot 999) carries Strong QC on 102 -> LIB advances to 101
    let qc102 = aggregate_votes_for_head(&producer, &[(&f1, true), (&f2, true)]);
    let out103 = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(999),
                expected_producer: Some(proda),
                qc: Some(qc102),
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &proda_signer,
            None,
        )
        .expect("produce Block 103");
    peer.apply_block_detailed(&out103.raw_signed_block)
        .expect("peer applies Block 103");
    assert_eq!(producer.head().last_irreversible_block_num, 101);
    assert!(producer.header_state().pending_finalizer_policy().is_none());

    // Step 4: Block 104 (slot 1000) carries Strong QC on 103 -> LIB advances to 102
    // -> Gen-2 finalizer policy PROMOTES TO `pending` at block 104!
    let qc103 = aggregate_votes_for_head(&producer, &[(&f1, true), (&f2, true)]);
    let out104 = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(1000),
                expected_producer: Some(proda),
                qc: Some(qc103),
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &proda_signer,
            None,
        )
        .expect("produce Block 104");
    peer.apply_block_detailed(&out104.raw_signed_block)
        .expect("peer applies Block 104");
    assert_eq!(producer.head().last_irreversible_block_num, 102);
    assert_eq!(peer.head().last_irreversible_block_num, 102);
    let (pend_bn, pend_pol) = producer
        .header_state()
        .pending_finalizer_policy()
        .expect("gen-2 finalizer policy MUST promote to pending when block 102 becomes LIB");
    assert_eq!(pend_bn, 104);
    assert_eq!(pend_pol.generation, 2);
    assert_eq!(
        peer.header_state()
            .pending_finalizer_policy()
            .unwrap()
            .1
            .generation,
        2
    );

    // Step 5 (ADVERSARIAL DUAL-POLICY MIXED ACTIVE-STRONG / PENDING-WEAK ALIGNMENT):
    // On Block 104:
    //   Active  (gen 1): {F1, F2, F3}, T=2
    //   Pending (gen 2): {F2, F3, F4}, T=2
    // Votes:
    //   F1 (active-only): STRONG
    //   F2 (dual):        STRONG  -> active hits STRONG (F1+F2 = 2)!
    //   F3 (dual):        WEAK    -> pending hits WEAK (F2 strong + F3 weak = 2)!
    // Spring `verify_dual_finalizers_votes` REQUIRES dual voter F3's vote bit to match
    // identically across BOTH `active_policy_sig` and `pending_policy_sig`!
    let policies_104 = producer
        .header_state()
        .get_finalizer_policies(104)
        .expect("policies at 104");
    assert!(policies_104.pending_policy.is_some());
    let mut agg_mixed = AggregatingQc::new(
        policies_104.finality_digest,
        Arc::clone(&policies_104.active_policy),
        policies_104.pending_policy.clone(),
    )
    .expect("create dual-policy AggregatingQc");
    for &(sk, strong) in &[(&f1, true), (&f2, true), (&f3, false)] {
        let sig = bls_sign_vote(sk, &policies_104.finality_digest, strong).unwrap();
        let outcome = agg_mixed
            .ingest_vote(&VoteMessage {
                block_id: producer.header_state().block_id(),
                strong,
                finalizer_key: sk.public_key(),
                sig,
            })
            .expect("ingest mixed dual-policy vote");
        assert!(matches!(outcome, VoteIngestOutcome::Accepted { .. }));
    }
    assert!(agg_mixed.is_quorum_met());
    assert!(
        !agg_mixed.is_strong_met(),
        "overall dual-policy QC must be weak when pending only met weak quorum"
    );
    let mixed_qc_104 = agg_mixed
        .get_best_qc(104)
        .expect("get_best_qc mixed")
        .expect("mixed dual-policy QC must be emitted");
    assert!(!mixed_qc_104.is_strong());
    assert!(mixed_qc_104.pending_policy_sig.is_some());
    verify_qc(&mixed_qc_104, &policies_104)
        .expect("mixed active-strong/pending-weak dual-policy QC MUST align dual voter F3 and pass verify_qc");

    // Produce Block 105 (slot 1001) carrying the mixed dual-policy Weak QC on 104!
    let out105 = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(1001),
                expected_producer: Some(proda),
                qc: Some(mixed_qc_104),
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &proda_signer,
            None,
        )
        .expect("produce Block 105 carrying mixed dual-policy Weak QC");
    let peer105 = peer
        .apply_block_detailed(&out105.raw_signed_block)
        .expect("peer MUST accept Block 105 with aligned mixed dual-policy Weak QC");
    assert!(peer105.qc_verified);
    assert_eq!(peer105.outcome.block_id, out105.detailed.outcome.block_id);
    // Weak QC does not advance LIB yet (still 102)
    assert_eq!(producer.head().last_irreversible_block_num, 102);

    // Step 6 (DUAL-STRONG QC & SPRING 2-CHAIN PROMOTION AT BLOCK 106):
    // On Block 105, F1 + F2 + F4 all vote STRONG ->
    // Active (F1+F2 = 2) STRONG AND Pending (F2+F4 = 2) STRONG!
    let dual_strong_105 =
        aggregate_votes_for_head(&producer, &[(&f1, true), (&f2, true), (&f4, true)]);
    assert!(dual_strong_105.is_strong());
    assert!(dual_strong_105.pending_policy_sig.is_some());

    // Block 106 (slot 1002) carries Dual-Strong QC on Block 105.
    // Per MIT Spring `finality_core.cpp:219-252` & `block_header_state.cpp:251-262`:
    // Block 105's link targets Block 104 (`105 -> weak -> 104`), and Block 106's Strong QC on
    // Block 105 (`106 -> strong -> 105 -> weak -> 104`) IMMEDIATELY advances LIB to 104!
    // Because `pending_finalizer_policy` was anchored at block 104 (`104 <= LIB 104`),
    // Gen-2 `{F2, F3, F4}` IMMEDIATELY promotes from `pending` to `active` AT Block 106!
    let out106 = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(1002),
                expected_producer: Some(proda),
                qc: Some(dual_strong_105),
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &proda_signer,
            None,
        )
        .expect("produce Block 106 promoting gen-2 finalizer policy to active");
    peer.apply_block_detailed(&out106.raw_signed_block)
        .expect("peer applies Block 106");

    for (label, ctrl) in [("producer", &producer), ("peer", &peer)] {
        assert_eq!(
            ctrl.head().last_irreversible_block_num,
            104,
            "{label} LIB must advance to 104 via 2-chain (106 -> strong 105 -> weak 104)"
        );
        assert_eq!(
            ctrl.header_state().active_finalizer_policy().generation,
            2,
            "{label} gen-2 must promote to active at Block 106"
        );
        assert!(
            ctrl.header_state().pending_finalizer_policy().is_none(),
            "{label} pending finalizer policy must clear once gen-2 is active at Block 106"
        );
    }

    // Prove retired gen-1 finalizer F1 is NOW UnknownFinalizer at Block 106 and gen-2 (F2 + F4)
    // alone forms a valid Strong QC!
    let pol_106 = producer.header_state().get_finalizer_policies(106).unwrap();
    assert!(pol_106.pending_policy.is_none());
    let mut agg_106 = AggregatingQc::new(
        pol_106.finality_digest,
        Arc::clone(&pol_106.active_policy),
        None,
    )
    .unwrap();
    let retired_f1_vote = VoteMessage {
        block_id: producer.header_state().block_id(),
        strong: true,
        finalizer_key: f1.public_key(),
        sig: bls_sign_vote(&f1, &pol_106.finality_digest, true).unwrap(),
    };
    assert_eq!(
        agg_106.ingest_vote(&retired_f1_vote).unwrap(),
        VoteIngestOutcome::UnknownFinalizer,
        "retired gen-1 finalizer F1 MUST be rejected as UnknownFinalizer at Block 106 under gen-2"
    );
    let qc106 = aggregate_votes_for_head(&producer, &[(&f2, true), (&f4, true)]);
    assert!(qc106.is_strong());
    assert!(qc106.pending_policy_sig.is_none());

    // Step 7 (PROPOSER SCHEDULE ROUND-BOUNDARY ACTIVATION: proda -> prodb):
    // Proposer policy v2 (`[prodb]`) was proposed at Block 102 (slot 998, round 83 [996..=1007]).
    // LIB is Block 104 (slot 1000 >= 998).
    // - Block 107 at first slot of round 84 (slot 1008 = 84*12):
    //   Spring `first_block_of_round(1008, 1002)` promotes `latest_proposed` -> `latest_pending`;
    //   still produced by `proda`.
    // - Block 108 at first slot of round 85 (slot 1020 = 85*12):
    //   Spring `get_active_proposer_policy_for_block_at(1020)` activates `latest_pending` (`[prodb]`)!
    let out107 = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(1008),
                expected_producer: Some(proda),
                qc: Some(qc106),
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &proda_signer,
            None,
        )
        .expect("produce Block 107 at round 84 start (proda still active, prodb becomes pending)");
    peer.apply_block_detailed(&out107.raw_signed_block)
        .expect("peer applies Block 107");

    // Verify scheduled producer for round 85 (slot 1020) is NOW `prodb`!
    let scheduled_1020 = producer
        .header_state()
        .producer_for_block_at(BlockSlot::new(1020), &spec.timing)
        .expect("scheduled producer at slot 1020");
    assert_eq!(
        scheduled_1020.producer_name, prodb,
        "prodb MUST become the active scheduled producer at round 85 boundary (slot 1020)"
    );

    // Old producer `proda` MUST fail cleanly trying to produce slot 1020!
    assert!(
        producer
            .produce_block(
                ProduceBlockRequest {
                    slot: BlockSlot::new(1020),
                    expected_producer: Some(proda),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![],
                    additional_protocol_feature_activations: vec![],
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &proda_signer,
                None,
            )
            .is_err(),
        "retired producer proda MUST NOT be allowed to produce at slot 1020"
    );

    // New producer `prodb` produces and signs Block 108 (slot 1020) cleanly on both producer & peer!
    let qc107 = aggregate_votes_for_head(&producer, &[(&f2, true), (&f4, true)]);
    let out108 = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(1020),
                expected_producer: Some(prodb),
                qc: Some(qc107),
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &prodb_signer,
            None,
        )
        .expect("new scheduled producer prodb MUST produce & sign Block 108 cleanly");
    assert_eq!(out108.signed_block.signed_header.header.producer, prodb);

    let peer108 = peer
        .apply_block_detailed(&out108.raw_signed_block)
        .expect("peer MUST accept Block 108 signed by new producer prodb");
    assert_eq!(peer108.outcome.block_id, out108.detailed.outcome.block_id);
    assert_eq!(
        peer.header_state()
            .active_proposer_policy()
            .proposer_schedule
            .producers[0]
            .producer_name,
        prodb
    );

    // Step 8 (ADVERSARIAL FORGED POLICY-DIFF SECURITY CHECK — Spring controller.cpp:3464-3480):
    // A rogue producer `prodb` signs a cryptographically valid empty block (slot 1021, ZERO
    // transactions invoking `set_finalizers` or `set_proposed_producers_ex`) that smuggles:
    //   (a) a forged `new_finalizer_policy_diff`, or
    //   (b) a forged `new_proposer_policy_diff`.
    // Both MUST be rejected by `peer.apply_block_detailed` with zero state mutation!
    let peer_head_before_forged = peer.head();
    let prodb_authority = peer
        .header_state()
        .producer_for_block_at(BlockSlot::new(1021), &spec.timing)
        .unwrap()
        .authority
        .clone();
    let base_claim = peer.header_state().latest_qc_claim();
    let base_mroot_claim = peer
        .header_state()
        .finality_mroot_claim_for(peer.valid_state(), base_claim)
        .unwrap();

    // Attack A: Forged `new_finalizer_policy_diff` (not backed by any `set_finalizers` tx)
    let rogue_fin = deterministic_bls("rogue-forged-fin");
    let forged_fin_policy = FinalizerPolicy {
        generation: 3,
        threshold: 1,
        finalizers: vec![FinalizerAuthority {
            description: "rogue".into(),
            weight: 1,
            public_key: rogue_fin.public_key(),
        }],
    };
    let forged_fin_hdr = peer
        .header_state()
        .build_next_header_state(
            NextHeaderBuildInput {
                timestamp: BlockSlot::new(1021),
                producer: prodb,
                transaction_mroot: Checksum256::ZERO,
                qc_claim: base_claim,
                finality_mroot_claim: base_mroot_claim,
                new_protocol_feature_activations: vec![],
                new_proposer_policy: None,
                new_finalizer_policy: Some(forged_fin_policy),
            },
            &spec.timing,
        )
        .expect("build cryptographically valid forged-finalizer header");
    let forged_fin_sig = prodb_signer
        .sign_block_id(&forged_fin_hdr.state.block_id(), &prodb_authority)
        .unwrap();
    let forged_fin_blk = SignedBlock {
        signed_header: SignedBlockHeader {
            header: forged_fin_hdr.state.header().clone(),
            producer_signature: forged_fin_sig[0].clone(),
        },
        transactions: vec![],
        block_extensions: vec![],
    };
    let err_forged_fin = peer
        .apply_block_detailed(&forged_fin_blk.to_fc_bytes().unwrap())
        .expect_err("forged new_finalizer_policy_diff without set_finalizers tx MUST be rejected");
    assert!(
        matches!(
            err_forged_fin,
            ChainError::ValidationFailed { block_num: 109, .. }
        ),
        "expected ValidationFailed for forged new_finalizer_policy_diff, got {err_forged_fin:?}"
    );
    assert_eq!(peer.head(), peer_head_before_forged);

    // Attack B: Forged `new_proposer_policy_diff` (not backed by any `set_proposed_producers_ex` tx)
    let forged_prop_policy = ProposerPolicy {
        proposal_time: BlockSlot::new(1021),
        proposer_schedule: ProducerAuthoritySchedule {
            version: 3,
            producers: vec![ProducerAuthority {
                producer_name: proda,
                authority: prodb_authority.clone(),
            }],
        },
    };
    let forged_prop_hdr = peer
        .header_state()
        .build_next_header_state(
            NextHeaderBuildInput {
                timestamp: BlockSlot::new(1021),
                producer: prodb,
                transaction_mroot: Checksum256::ZERO,
                qc_claim: base_claim,
                finality_mroot_claim: base_mroot_claim,
                new_protocol_feature_activations: vec![],
                new_proposer_policy: Some(forged_prop_policy),
                new_finalizer_policy: None,
            },
            &spec.timing,
        )
        .expect("build cryptographically valid forged-proposer header");
    let forged_prop_sig = prodb_signer
        .sign_block_id(&forged_prop_hdr.state.block_id(), &prodb_authority)
        .unwrap();
    let forged_prop_blk = SignedBlock {
        signed_header: SignedBlockHeader {
            header: forged_prop_hdr.state.header().clone(),
            producer_signature: forged_prop_sig[0].clone(),
        },
        transactions: vec![],
        block_extensions: vec![],
    };
    let err_forged_prop = peer
        .apply_block_detailed(&forged_prop_blk.to_fc_bytes().unwrap())
        .expect_err(
            "forged new_proposer_policy_diff without set_proposed_producers_ex tx MUST be rejected",
        );
    assert!(
        matches!(
            err_forged_prop,
            ChainError::ValidationFailed { block_num: 109, .. }
        ),
        "expected ValidationFailed for forged new_proposer_policy_diff, got {err_forged_prop:?}"
    );
    assert_eq!(peer.head(), peer_head_before_forged);
}

// =============================================================================
// 2c. Direct Dual-Policy AggregatingQc Mixed Active-Strong / Pending-Weak Alignment
// =============================================================================

#[test]
fn dual_policy_aggregating_qc_mixed_active_strong_pending_weak_alignment_and_dual_strong() {
    // Active  (gen 1): {F1, F2, F3}, T=2
    // Pending (gen 2): {F2, F3, F4}, T=2
    // Dual finalizers: F2, F3.
    let f1 = deterministic_bls("dual-agg-f1");
    let f2 = deterministic_bls("dual-agg-f2");
    let f3 = deterministic_bls("dual-agg-f3");
    let f4 = deterministic_bls("dual-agg-f4");
    let rogue = deterministic_bls("dual-agg-rogue");

    let active_policy = Arc::new(FinalizerPolicy {
        generation: 1,
        threshold: 2,
        finalizers: vec![
            FinalizerAuthority {
                description: "f1".into(),
                weight: 1,
                public_key: f1.public_key(),
            },
            FinalizerAuthority {
                description: "f2".into(),
                weight: 1,
                public_key: f2.public_key(),
            },
            FinalizerAuthority {
                description: "f3".into(),
                weight: 1,
                public_key: f3.public_key(),
            },
        ],
    });
    let pending_policy = Arc::new(FinalizerPolicy {
        generation: 2,
        threshold: 2,
        finalizers: vec![
            FinalizerAuthority {
                description: "f2".into(),
                weight: 1,
                public_key: f2.public_key(),
            },
            FinalizerAuthority {
                description: "f3".into(),
                weight: 1,
                public_key: f3.public_key(),
            },
            FinalizerAuthority {
                description: "f4".into(),
                weight: 1,
                public_key: f4.public_key(),
            },
        ],
    });
    let finality_digest = Checksum256::from_bytes([0xA5; 32]);
    let mut block_id_bytes = [0x5A; 32];
    block_id_bytes[0..4].copy_from_slice(&104u32.to_be_bytes());
    let block_id = Checksum256::from_bytes(block_id_bytes);
    let policies = antelope_finality::ResolvedFinalizerPolicies {
        finality_digest,
        active_policy: Arc::clone(&active_policy),
        pending_policy: Some(Arc::clone(&pending_policy)),
    };

    let mut agg = AggregatingQc::new(
        finality_digest,
        Arc::clone(&active_policy),
        Some(Arc::clone(&pending_policy)),
    )
    .expect("create dual-policy AggregatingQc");

    // Unknown finalizer MUST be rejected cheaply without mutating state
    let rogue_vote = VoteMessage {
        block_id,
        strong: true,
        finalizer_key: rogue.public_key(),
        sig: bls_sign_vote(&rogue, &finality_digest, true).unwrap(),
    };
    assert_eq!(
        agg.ingest_vote(&rogue_vote).unwrap(),
        VoteIngestOutcome::UnknownFinalizer
    );

    // Invalid signature from real finalizer MUST be rejected and NOT mark finalizer as voted
    let bad_sig_vote = VoteMessage {
        block_id,
        strong: true,
        finalizer_key: f1.public_key(),
        sig: bls_sign_vote(&f2, &finality_digest, true).unwrap(),
    };
    assert_eq!(
        agg.ingest_vote(&bad_sig_vote).unwrap(),
        VoteIngestOutcome::InvalidSignature
    );
    assert!(!agg.has_voted(&f1.public_key()));

    // Mixed case: F1 (strong) + F2 (strong) -> active reaches STRONG;
    // F3 (weak) -> pending reaches WEAK (F2 strong + F3 weak).
    let mk_vote = |sk: &BlsSecretKey, strong: bool| VoteMessage {
        block_id,
        strong,
        finalizer_key: sk.public_key(),
        sig: bls_sign_vote(sk, &finality_digest, strong).unwrap(),
    };
    assert!(matches!(
        agg.ingest_vote(&mk_vote(&f1, true)).unwrap(),
        VoteIngestOutcome::Accepted {
            quorum_newly_met: false,
            strong_newly_met: false
        }
    ));
    assert_eq!(
        agg.ingest_vote(&mk_vote(&f1, true)).unwrap(),
        VoteIngestOutcome::Duplicate
    );
    assert!(matches!(
        agg.ingest_vote(&mk_vote(&f2, true)).unwrap(),
        VoteIngestOutcome::Accepted {
            quorum_newly_met: false,
            strong_newly_met: false
        }
    ));
    assert!(
        !agg.is_quorum_met(),
        "pending policy has not met quorum yet"
    );
    assert!(matches!(
        agg.ingest_vote(&mk_vote(&f3, false)).unwrap(),
        VoteIngestOutcome::Accepted {
            quorum_newly_met: true,
            strong_newly_met: false
        }
    ));
    assert!(agg.is_quorum_met());
    assert!(!agg.is_strong_met());

    // Emit mixed dual-policy Weak QC -> MUST pass Spring verify_qc (including verify_dual_finalizers_votes!)
    let mixed_qc = agg.get_best_qc(104).unwrap().expect("mixed dual-policy QC");
    assert!(!mixed_qc.is_strong());
    assert!(mixed_qc.pending_policy_sig.is_some());
    verify_qc(&mixed_qc, &policies).expect(
        "mixed active-strong / pending-weak QC MUST align dual voter F3 and pass verify_qc",
    );

    // Now F4 votes STRONG -> pending ALSO reaches STRONG (F2 + F4 = 2)!
    assert!(matches!(
        agg.ingest_vote(&mk_vote(&f4, true)).unwrap(),
        VoteIngestOutcome::Accepted {
            quorum_newly_met: false,
            strong_newly_met: true
        }
    ));
    assert!(agg.is_strong_met());
    let strong_qc = agg.get_best_qc(104).unwrap().expect("dual-strong QC");
    assert!(strong_qc.is_strong());
    assert!(strong_qc.pending_policy_sig.is_some());
    verify_qc(&strong_qc, &policies).expect("dual-strong QC MUST pass verify_qc");

    // Also test reverse asymmetry: active reaches WEAK while pending reaches STRONG!
    let mut agg_rev = AggregatingQc::new(
        finality_digest,
        Arc::clone(&active_policy),
        Some(Arc::clone(&pending_policy)),
    )
    .unwrap();
    agg_rev.ingest_vote(&mk_vote(&f1, false)).unwrap(); // active weak
    agg_rev.ingest_vote(&mk_vote(&f2, true)).unwrap(); // dual strong -> active hits WEAK (F1w+F2s)
    agg_rev.ingest_vote(&mk_vote(&f4, true)).unwrap(); // pending hits STRONG (F2s+F4s)
    let rev_qc = agg_rev.get_best_qc(104).unwrap().expect("reverse mixed QC");
    assert!(!rev_qc.is_strong());
    verify_qc(&rev_qc, &policies).expect(
        "reverse active-weak / pending-strong QC MUST align dual voters and pass verify_qc",
    );

    // Also test set_received_qc upgrade: receiving weak QC then strong QC upgrades cleanly
    let mut agg_recv = AggregatingQc::new(
        finality_digest,
        Arc::clone(&active_policy),
        Some(Arc::clone(&pending_policy)),
    )
    .unwrap();
    assert!(agg_recv.set_received_qc(&mixed_qc).unwrap());
    assert!(!agg_recv.get_best_qc(104).unwrap().unwrap().is_strong());
    assert!(agg_recv.set_received_qc(&strong_qc).unwrap());
    assert!(agg_recv.get_best_qc(104).unwrap().unwrap().is_strong());
    assert!(!agg_recv.set_received_qc(&mixed_qc).unwrap());
}

// =============================================================================
// 3. Mempool Failure Isolation, Budget Deferrals & Reversible Rollback
// =============================================================================

#[test]
fn mempool_failure_isolation_budget_deferrals_and_reversible_pop_head_block() {
    let spec = default_test_spec(0x54);
    let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x31)).unwrap();
    let prod_pk = prod_sk.public_key();
    let alice_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x32)).unwrap();
    let alice_pk = alice_sk.public_key();
    let bob_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x33)).unwrap();
    let bob_pk = bob_sk.public_key();
    let fin1 = deterministic_bls("mempool-fin-1");

    let params = BootstrapParams {
        spec: spec.clone(),
        genesis_slot: BlockSlot::new(1000),
        producers: vec![ProducerAuthority {
            producer_name: EOSIO_ACCOUNT,
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: prod_pk.clone(),
                    weight: 1,
                }],
            }),
        }],
        active_finalizer_policy: FinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![FinalizerAuthority {
                description: "fin1".into(),
                weight: 1,
                public_key: fin1.public_key(),
            }],
        },
        activated_features: ProtocolFeature::ALL.to_vec(),
        preactivated_features: vec![],
        accounts: vec![
            (EOSIO_ACCOUNT, prod_pk.clone(), true),
            (n("alice"), alice_pk.clone(), false),
            (n("bob"), bob_pk.clone(), false),
        ],
    };

    let mut producer = build_controller_from_params(&params);
    let mut peer = build_controller_from_params(&params);
    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(prod_sk.clone());

    let eosio_active = PermissionLevel {
        actor: EOSIO_ACCOUNT,
        permission: well_known_name("active"),
    };

    // --- Part A: Mixed candidates in Block 101 ---
    // 1. Valid tx: creates account `acct1`
    let valid_tx = build_signed_packed_tx(
        &producer,
        &spec,
        vec![mk_newaccount_action(
            EOSIO_ACCOUNT,
            n("acct1"),
            alice_pk.clone(),
            eosio_active,
        )],
        300,
        &[&prod_sk],
    );
    let valid_id = valid_tx.id().unwrap();

    // 2. Expired tx: expiration strictly before Block 101 timestamp (negative offset -10s)
    let expired_tx = build_signed_packed_tx(
        &producer,
        &spec,
        vec![mk_newaccount_action(
            EOSIO_ACCOUNT,
            n("acctexp"),
            alice_pk.clone(),
            eosio_active,
        )],
        -10,
        &[&prod_sk],
    );
    let expired_id = expired_tx.id().unwrap();

    // 3. Bad-signature tx: requests `eosio@active` but signed with `bob_sk`!
    let bad_sig_tx = build_signed_packed_tx(
        &producer,
        &spec,
        vec![mk_newaccount_action(
            EOSIO_ACCOUNT,
            n("acctbad"),
            alice_pk.clone(),
            eosio_active,
        )],
        300,
        &[&bob_sk],
    );
    let bad_sig_id = bad_sig_tx.id().unwrap();

    // 4. Duplicate tx: exact clone of `valid_tx`
    let dup_tx = valid_tx.clone();

    let out101 = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(1001),
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![valid_tx, expired_tx, bad_sig_tx, dup_tx],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("produce Block 101 with mixed candidates");

    assert_eq!(
        out101.included_trx_ids,
        vec![valid_id],
        "only the valid tx must be included"
    );
    assert_eq!(
        out101.rejected_transactions.len(),
        3,
        "expired, bad-sig, and duplicate txs must all be reported as rejected"
    );
    for expected_perm_id in [expired_id, bad_sig_id, valid_id] {
        let rej = out101
            .rejected_transactions
            .iter()
            .find(|r| r.trx_id == expected_perm_id)
            .unwrap_or_else(|| panic!("missing rejected tx {expected_perm_id}"));
        assert!(
            rej.permanent,
            "expired/bad-sig/duplicate tx MUST have permanent = true, got {rej:?}"
        );
    }

    // Zero state leaks from rejected txs; valid tx committed identically on peer!
    assert!(
        producer
            .state()
            .get_account(n("acct1").as_u64())
            .unwrap()
            .is_some()
    );
    assert!(
        producer
            .state()
            .get_account(n("acctexp").as_u64())
            .unwrap()
            .is_none()
    );
    assert!(
        producer
            .state()
            .get_account(n("acctbad").as_u64())
            .unwrap()
            .is_none()
    );

    let peer101 = peer
        .apply_block_detailed(&out101.raw_signed_block)
        .expect("peer applies Block 101");
    assert_eq!(peer101.outcome.block_id, out101.detailed.outcome.block_id);
    assert_eq!(peer101.ship_deltas, out101.detailed.ship_deltas);
    assert!(
        peer.state()
            .get_account(n("acct1").as_u64())
            .unwrap()
            .is_some()
    );
    assert!(
        peer.state()
            .get_account(n("acctexp").as_u64())
            .unwrap()
            .is_none()
    );
    assert!(
        peer.state()
            .get_account(n("acctbad").as_u64())
            .unwrap()
            .is_none()
    );

    // Snapshot Block 101 state before producing reversible Blocks 102 & 103
    let head_101 = producer.head();
    let id_101 = producer.header_state().block_id();
    let strong_101 = producer.header_state().strong_digest();
    let valid_101 = producer.valid_state().clone();
    let features_101 = producer.features().clone();
    let dgp_101 = producer
        .state()
        .get_dynamic_global_property()
        .unwrap()
        .unwrap();
    assert_eq!(producer.reversible_history_len(), 1);

    // --- Part B: Budget-constrained & Deadline-deferred candidates (`permanent = false`) ---
    // Block 102: past `production_deadline` -> valid candidate MUST be deferred (`permanent = false`)
    // AND state must not include `acctdef1`!
    let tx_deadline = build_signed_packed_tx(
        &producer,
        &spec,
        vec![mk_newaccount_action(
            EOSIO_ACCOUNT,
            n("acctdef1"),
            alice_pk.clone(),
            eosio_active,
        )],
        300,
        &[&prod_sk],
    );
    let deadline_id = tx_deadline.id().unwrap();
    let out102 = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(1002),
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![tx_deadline],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: Some(Instant::now() - Duration::from_secs(1)),
            },
            &signer,
            None,
        )
        .expect("produce Block 102 with expired production_deadline");
    assert!(out102.included_trx_ids.is_empty());
    assert_eq!(out102.rejected_transactions.len(), 1);
    assert_eq!(out102.rejected_transactions[0].trx_id, deadline_id);
    assert!(
        !out102.rejected_transactions[0].permanent,
        "deadline-deferred tx MUST be marked permanent = false"
    );
    assert!(
        producer
            .state()
            .get_account(n("acctdef1").as_u64())
            .unwrap()
            .is_none()
    );

    // Block 103: tight `max_block_cpu_budget_us` -> first tx runs (creating `acctba`),
    // second tx exceeds tight block CPU budget and MUST be deferred (`permanent = false`)!
    let tx_103_a = build_signed_packed_tx(
        &producer,
        &spec,
        vec![mk_newaccount_action(
            EOSIO_ACCOUNT,
            n("acctba"),
            alice_pk.clone(),
            eosio_active,
        )],
        300,
        &[&prod_sk],
    );
    let tx_103_b = build_signed_packed_tx(
        &producer,
        &spec,
        vec![mk_newaccount_action(
            EOSIO_ACCOUNT,
            n("acctbb"),
            alice_pk.clone(),
            eosio_active,
        )],
        300,
        &[&prod_sk],
    );
    let id_103_a = tx_103_a.id().unwrap();
    let id_103_b = tx_103_b.id().unwrap();
    let out103 = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(1003),
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![tx_103_a, tx_103_b],
                additional_protocol_feature_activations: vec![],
                // With min_transaction_cpu_usage = 100us, a 150us block budget lets tx A execute
                // (>= 100us) or defers at least tx B with `permanent = false`!
                max_block_cpu_budget_us: Some(100),
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("produce Block 103 with tight max_block_cpu_budget_us");
    // With `min_transaction_cpu_usage = 100us` and `max_block_cpu_budget_us = 100us`, at most
    // ONE transaction can fit in the block: either tx A fits (100us) and tx B is deferred, or
    // under host CPU jitter tx A trips the 100us ceiling and is deferred (leaving tx B to either
    // fit or also defer). In every case: <= 1 tx included, >= 1 tx deferred with `permanent = false`,
    // and on-chain state strictly matches included vs deferred!
    assert!(
        out103.included_trx_ids.len() <= 1,
        "at most one tx (min 100us each) may fit under 100us block CPU budget, got {:?}",
        out103.included_trx_ids
    );
    assert!(
        !out103.rejected_transactions.is_empty(),
        "tight 100us CPU budget with 2 transactions (min 100us each) MUST defer at least one tx"
    );
    for rej in &out103.rejected_transactions {
        assert!(
            !rej.permanent,
            "budget-deferred tx MUST have permanent = false, got {rej:?}"
        );
    }
    assert_eq!(
        producer
            .state()
            .get_account(n("acctba").as_u64())
            .unwrap()
            .is_some(),
        out103.included_trx_ids.contains(&id_103_a),
    );
    assert_eq!(
        producer
            .state()
            .get_account(n("acctbb").as_u64())
            .unwrap()
            .is_some(),
        out103.included_trx_ids.contains(&id_103_b),
    );

    // --- Part C: Reversible Rollback (`pop_head_block`) & LIB Floor ---
    assert_eq!(producer.head().block_num, 103);
    assert_eq!(producer.head().last_irreversible_block_num, 100);
    assert_eq!(producer.reversible_history_len(), 3);

    let popped_103 = producer
        .pop_head_block()
        .expect("pop block 103")
        .expect("block 103 must be reversible");
    assert_eq!(popped_103, (103, out103.detailed.outcome.block_id));

    let popped_102 = producer
        .pop_head_block()
        .expect("pop block 102")
        .expect("block 102 must be reversible");
    assert_eq!(popped_102, (102, out102.detailed.outcome.block_id));

    // Exact restoration to Block 101!
    assert_eq!(producer.reversible_history_len(), 1);
    assert_eq!(producer.head(), head_101);
    assert_eq!(producer.header_state().block_id(), id_101);
    assert_eq!(producer.header_state().strong_digest(), strong_101);
    assert_eq!(*producer.valid_state(), valid_101);
    assert_eq!(*producer.features(), features_101);
    assert_eq!(
        producer
            .state()
            .get_dynamic_global_property()
            .unwrap()
            .unwrap(),
        dgp_101
    );
    assert!(
        producer
            .state()
            .get_account(n("acct1").as_u64())
            .unwrap()
            .is_some()
    );
    assert!(
        producer
            .state()
            .get_account(n("acctba").as_u64())
            .unwrap()
            .is_none()
    );

    // Advance 2-chain LIB via Strong QCs: 101 -> 102' (QC 101) -> 103' (QC 102') [LIB=101] -> 104' (QC 103') [LIB=102]
    let qc101 = aggregate_votes_for_head(&producer, &[(&fin1, true)]);
    let out102_b = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(1004),
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: Some(qc101),
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("produce Block 102'");
    let qc102_b = aggregate_votes_for_head(&producer, &[(&fin1, true)]);
    let out103_b = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(1005),
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: Some(qc102_b),
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("produce Block 103'");
    assert_eq!(producer.head().last_irreversible_block_num, 101);

    let qc103_b = aggregate_votes_for_head(&producer, &[(&fin1, true)]);
    let out104_b = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(1006),
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: Some(qc103_b),
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("produce Block 104'");
    assert_eq!(producer.head().last_irreversible_block_num, 102);

    // Unwind back to LIB (102): blocks 104' and 103' pop cleanly, then pop at LIB MUST return Ok(None)!
    assert_eq!(
        producer.pop_head_block().unwrap(),
        Some((104, out104_b.detailed.outcome.block_id))
    );
    assert_eq!(
        producer.pop_head_block().unwrap(),
        Some((103, out103_b.detailed.outcome.block_id))
    );
    assert_eq!(producer.head().block_num, 102);
    assert_eq!(producer.head().block_id, out102_b.detailed.outcome.block_id);
    assert_eq!(producer.reversible_history_len(), 0);
    assert_eq!(
        producer
            .pop_head_block()
            .expect("pop at LIB must return Ok(None)"),
        None,
        "pop_head_block MUST refuse to unwind past LIB and return Ok(None)"
    );
    assert_eq!(producer.head().block_num, 102);
}

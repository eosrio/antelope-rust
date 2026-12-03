//! Independent Audit #08 adversarial consensus, SHiP, and safety suite for `antelope-chain`.
//!
//! Derived strictly from MIT `AntelopeIO/spring` (`e6a99f68b`),
//! `alcorexchange/alcor-chain` (`v1.2.2-alcor-testnet.5`), `specs/alcor-testnet.toml`,
//! and `review/08-phase2-audit.md` (with Audit #08 Fork #1 explicitly locked as
//! refuted against `libraries/libfc/src/crypto/sha256.cpp:15-19`):
//!
//! 1. **Fork #1 Refutation Lock:** WebAuthn challenge comparison uses raw 32-byte
//!    `fc::sha256(ptr, 32)` constructor (`base64url(digest)`), NOT `sha256(preimage)`.
//! 2. **Fork #2 E2E Block Execution:** High-arity `call_indirect` (`1,000 × i32`
//!    vs `999 × i32`) through `SavannaChainController` block execution traps on
//!    mismatch and succeeds on exact type match.
//! 3. **Fork #3 (`FIX_LINKAUTH_RESTRICTION`):** `linkauth` on `othercode::updateauth`
//!    (and all 5 special names) REJECTED before activation, ACCEPTED after activation;
//!    `eosio::updateauth` rejected in both.
//! 4. **Fork #4 (Deep Permission Ancestry):** 150-level permission hierarchy
//!    (`depth > 128`) satisfies ancestor authorization cleanly, with cycle guard.
//! 5. **Fork #5 (`chain_config` Validation):** `set_parameters_packed` &
//!    `set_blockchain_parameters_packed` reject invalid Spring `chain_config`
//!    values (`context_free_discount_net_usage_den == 0`,
//!    `max_transaction_net_usage >= max_block_net_usage`, `max_authority_depth == 0`,
//!    `max_action_return_value_size` without `ACTION_RETURN_VALUE`) and accept valid ones.
//! 6. **Fork #6 (`preactivate_feature`):** Rejects unrecognized, already-activated,
//!    disabled, too-early, duplicate-preactivated, and missing-dependency digests;
//!    accepts valid ready feature and dependents once satisfied.
//! 7. **Fork #7 (Non-UTF-8 WebAuthn `rpid`):** Arbitrary non-UTF-8 `rpid` bytes
//!    round-trip through wire codec, `recover_webauthn`, `eosio::updateauth`, and
//!    v8 snapshot export/reload; empty `rpid` is rejected.
//! 8. **Fork #8 (Alcor `ED` vs `EM` Authority Validation):** Alcor `ED` accepts
//!    non-canonical & small-order 32-byte keys in `newaccount` / `updateauth`,
//!    while `EM` still rejects off-curve points (and non-Alcor rejects `ED`).
//! 9. **SHiP 3-Phase & LIFO Row Ordering:** Multi-row mixed create/update/delete
//!    block emits `modified (LIFO by first modification) -> removed (LIFO by removal)
//!    -> created (ascending ID/PK order)` (`create_deltas.cpp:117-130`,
//!    `undo_index.hpp:755-774,843-856`).
//! 10. **Safety #3 (`mod_exp` Speculative Guards):** Rejects `exp > max(base, mod)`
//!     and `5*ceil_log2(exp) + 8*ceil_log2(max) > 106` when `is_speculative_block == true`,
//!     and executes them cleanly with exact results when `is_speculative_block == false`.
//! 11. **Block-Header `protocol_feature_activation` Validation (`controller.cpp:3273-3333,3692-3754,4293-4304`):**
//!     Rejects unrecognized, already-activated, unpreactivated (when required),
//!     out-of-order dependency, and missing/partial preactivated digests in signed
//!     block headers; accepts valid dependency order and clears
//!     `protocol_state_object.preactivated_protocol_features` upon activation.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use antelope_chain::authority::EOSIO_ACCOUNT;
use antelope_chain::trx::{
    NetBillingConfig, bytes_to_net_usage_words, calculate_initial_net_usage,
};
use antelope_chain::{
    ApplyActionParams, ApplyHostBackend, AuthCheckConfig, Authority, ChainPermissionRow,
    FeatureSet, PermissionLookup, PermissionRecord, ProtocolFeature, SavannaChainController,
    check_actions_authorization, get_chain_permission, permission_satisfies, put_chain_permission,
    validate_chain_config_v0, validate_chain_config_v1, well_known_name,
};
use antelope_crypto::{
    BlsPublicKey, CanonicalCheckMode, bls_public_key_from_secret, bls_secret_key_from_seed,
    bls_sign, recover_k1, recover_r1, recover_webauthn, sha256, sign_k1_compact, sign_r1_compact,
};
use antelope_finality::{
    FinalityCore, FinalizerAuthority as FinAuthority, FinalizerPolicy as FinPolicy,
    SavannaBootstrapState,
};
use antelope_host::{HostBackend, HostRuntime};
use antelope_primitives::codec::{FcDecode, FcEncode, FcWriter};
use antelope_primitives::{
    Action, BlockExtension, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot,
    ChainSpec, Checksum256, CompressionType, DynamicBitset, FinalityExtension, ForkExtensions,
    HeaderExtension, IdentitySpec, KeyWeight, Name, NetworkSpec, PackedTransaction,
    PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule, ProposerPolicy,
    ProtocolFeatureActivation, Qc, QcClaim, QcSig, QuorumCertificateExtension, SignedBlock,
    SignedBlockHeader, SignedTransaction, TimingSpec, Transaction, TransactionHeader,
    TransactionReceipt, TransactionReceiptHeader, TransactionReceiptTrx, TransactionStatus,
    VarUint32, WireBlsPublicKey, WireBlsSignature, WirePublicKey, WireSignature,
    WireWebAuthnPublicKey, WireWebAuthnSignature,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
    DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow, ProtocolStateRow, Ratio,
    ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{
    ChainState, MemBackend, ReversibleLimits, SINGLETON_KEY, SnapshotInput, StorageSlot,
};

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;

const WASM_HEADER: [u8; 8] = [0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
const SEC_TYPE: u8 = 1;
const SEC_IMPORT: u8 = 2;
const SEC_FUNCTION: u8 = 3;
const SEC_TABLE: u8 = 4;
const SEC_MEMORY: u8 = 5;
const SEC_EXPORT: u8 = 7;
const SEC_ELEMENT: u8 = 9;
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
    sec.push(0x00);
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

fn push_i32_store(code: &mut Vec<u8>, offset: u32) {
    code.push(0x36);
    push_leb_u32(code, 2);
    push_leb_u32(code, offset);
}

fn push_call(code: &mut Vec<u8>, func_idx: u32) {
    code.push(0x10);
    push_leb_u32(code, func_idx);
}

fn push_call_indirect(code: &mut Vec<u8>, type_idx: u32) {
    code.push(0x11);
    push_leb_u32(code, type_idx);
    code.push(0x00);
}

fn push_body(code_sec: &mut Vec<u8>, locals: &[(u32, u8)], ops: &[u8]) {
    let mut b = Vec::new();
    push_leb_u32(&mut b, u32::try_from(locals.len()).unwrap());
    for &(cnt, ty) in locals {
        push_leb_u32(&mut b, cnt);
        b.push(ty);
    }
    b.extend_from_slice(ops);
    b.push(0x0B);
    push_leb_u32(code_sec, u32::try_from(b.len()).unwrap());
    code_sec.extend_from_slice(&b);
}

fn push_elem_segment(sec: &mut Vec<u8>, offset: u32, func_indices: &[u32]) {
    sec.push(0x00);
    push_i32_const(sec, offset as i32);
    sec.push(0x0B);
    push_leb_u32(sec, u32::try_from(func_indices.len()).unwrap());
    for &idx in func_indices {
        push_leb_u32(sec, idx);
    }
}

fn push_data_segment(sec: &mut Vec<u8>, mem_offset: u32, payload: &[u8]) {
    sec.push(0x00);
    push_i32_const(sec, mem_offset as i32);
    sec.push(0x0B);
    push_leb_u32(sec, u32::try_from(payload.len()).unwrap());
    sec.extend_from_slice(payload);
}

fn base64url_encode_nopad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n =
            (u32::from(input[i]) << 16) | (u32::from(input[i + 1]) << 8) | u32::from(input[i + 2]);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
        i += 3;
    }
    match input.len() - i {
        1 => {
            let n = u32::from(input[i]) << 16;
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        }
        2 => {
            let n = (u32::from(input[i]) << 16) | (u32::from(input[i + 1]) << 8);
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        }
        _ => {}
    }
    out
}

fn make_k1_keypair(seed_byte: u8) -> ([u8; 32], WirePublicKey) {
    let sk = [seed_byte; 32];
    let probe = Checksum256::from_bytes([0x01; 32]);
    let sig = sign_k1_compact(&sk, &probe).expect("sign probe");
    let pk = recover_k1(&probe, &sig, CanonicalCheckMode::EnforceCanonical).expect("recover probe");
    (sk, WirePublicKey::K1(pk))
}

fn single_key_auth(pk: WirePublicKey) -> Authority {
    Authority {
        threshold: 1,
        keys: vec![KeyWeight { key: pk, weight: 1 }],
        accounts: vec![],
        waits: vec![],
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

fn encode_v8_savanna_state_bytes(bootstrap: &SavannaBootstrapState) -> Vec<u8> {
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

    let mut tree = antelope_primitives::IncrementalMerkleTree::default();
    let genesis_leaf = antelope_primitives::FinalityLeafNode::new(
        100,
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
            flags: if privileged { 1 } else { 0 },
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

struct ChainHarness {
    spec: ChainSpec,
    chain_id: Checksum256,
    producer_name: Name,
    producer_sk: [u8; 32],
    finalizer_sk: [u8; 32],
    alice_sk: [u8; 32],
    controller: SavannaChainController<MemBackend>,
}

fn build_harness_with_spec(spec: ChainSpec) -> ChainHarness {
    build_harness_with_spec_and_features(spec, &[])
}

fn build_harness_with_spec_and_features(
    spec: ChainSpec,
    initial_features: &[ProtocolFeature],
) -> ChainHarness {
    let chain_id = spec.network.chain_id;
    let (producer_sk, producer_pk) = make_k1_keypair(0x11);
    let (alice_sk, alice_pk) = make_k1_keypair(0x22);
    let (_bob_sk, bob_pk) = make_k1_keypair(0x33);

    let producer_name = EOSIO_ACCOUNT;
    let producer_auth = ProducerAuthority {
        producer_name,
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: producer_pk.clone(),
                weight: 1,
            }],
        }),
    };

    let finalizer_sk =
        bls_secret_key_from_seed(b"audit08-consensus-finalizer-seed-0001").expect("bls sk");
    let finalizer_pk: BlsPublicKey = bls_public_key_from_secret(&finalizer_sk).expect("bls pk");
    let active_finalizer_policy = FinPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinAuthority {
            description: "fin1".to_string(),
            weight: 1,
            public_key: finalizer_pk,
        }],
    };
    let fin_policy_digest = active_finalizer_policy.digest().unwrap();

    let genesis_slot = BlockSlot::new(1000);
    let active_proposer_policy = ProposerPolicy {
        proposal_time: genesis_slot,
        proposer_schedule: ProducerAuthoritySchedule {
            version: 1,
            producers: vec![producer_auth],
        },
    };

    let mut prev_99 = [0u8; 32];
    prev_99[0..4].copy_from_slice(&99u32.to_be_bytes());
    let genesis_header = BlockHeader {
        timestamp: genesis_slot,
        producer: producer_name,
        confirmed: 0,
        previous: Checksum256::from_bytes(prev_99),
        transaction_mroot: Checksum256::ZERO,
        action_mroot: Checksum256::ZERO,
        schedule_version: PROPER_SVNN_SCHEDULE_VERSION,
        new_producers: None,
        header_extensions: vec![
            HeaderExtension::Finality(FinalityExtension {
                qc_claim: QcClaim {
                    block_num: 100,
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
    let core = FinalityCore::create_for_genesis_block(genesis_id, genesis_slot);
    let initial_feature_set: BTreeSet<Checksum256> = initial_features
        .iter()
        .map(|f| f.default_digest())
        .collect();
    let bootstrap = SavannaBootstrapState {
        block_id: genesis_id,
        header: genesis_header,
        activated_protocol_features: initial_feature_set,
        core,
        active_finalizer_policy,
        active_proposer_policy,
        latest_proposed_proposer_policy: None,
        latest_pending_proposer_policy: None,
        proposed_finalizer_policies: vec![],
        pending_finalizer_policy: None,
        latest_qc_claim_block_active_finalizer_policy: None,
        finalizer_policy_generation: 1,
        last_pending_finalizer_policy_digest: fin_policy_digest,
        last_pending_finalizer_policy_start_timestamp: genesis_slot,
    };

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let raw_bs = encode_v8_savanna_state_bytes(&bootstrap);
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
    let initial_pso_features: Vec<ActivatedProtocolFeature> = initial_features
        .iter()
        .map(|f| ActivatedProtocolFeature {
            feature_digest: *f.default_digest().as_bytes(),
            activation_block_num: 100,
        })
        .collect();
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: initial_pso_features,
            preactivated_protocol_features: vec![],
            whitelisted_intrinsics: vec![],
            num_supported_key_types: if spec.supports_key_type("ED") { 5 } else { 3 },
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
                last_ordinal: 100,
                value_ex: 0,
                consumed: 0,
            },
            average_block_cpu_usage: UsageAccumulator {
                last_ordinal: 100,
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
            100u16,
            &BlockSummaryRow {
                block_id: *genesis_id.as_bytes(),
            },
        )
        .unwrap();

    seed_account(&mut state, EOSIO_ACCOUNT, &producer_pk, true);
    seed_account(&mut state, n("alice"), &alice_pk, false);
    seed_account(&mut state, n("bob"), &bob_pk, false);

    let controller =
        SavannaChainController::from_chain_state(spec.clone(), state).expect("init controller");

    ChainHarness {
        spec,
        chain_id,
        producer_name,
        producer_sk,
        finalizer_sk,
        alice_sk,
        controller,
    }
}

fn default_test_spec() -> ChainSpec {
    ChainSpec {
        network: NetworkSpec {
            name: "audit08-test-chain".to_string(),
            chain_id: Checksum256::from_bytes([0x88; 32]),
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

impl ChainHarness {
    fn make_trx(&self, actions: Vec<Action>) -> Transaction {
        let head_id = self.controller.header_state().block_id();
        let head_slot = self.controller.header_state().timestamp();
        let head_sec =
            u32::try_from(self.spec.timing.slot_to_timestamp_ms(head_slot).unwrap() / 1000)
                .unwrap();
        let mut header = TransactionHeader {
            expiration: head_sec + 300,
            ref_block_num: 0,
            ref_block_prefix: 0,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        };
        header.set_reference_block(&head_id);
        Transaction {
            header,
            context_free_actions: vec![],
            actions,
            transaction_extensions: vec![],
        }
    }

    fn sign_receipt(&self, trx: Transaction, signer_sks: &[[u8; 32]]) -> TransactionReceipt {
        let digest = trx.sig_digest(&self.chain_id, &[]).unwrap();
        let sigs = signer_sks
            .iter()
            .map(|sk| WireSignature::K1(sign_k1_compact(sk, &digest).unwrap()))
            .collect();
        let packed = PackedTransaction::from_signed_transaction(
            &SignedTransaction {
                transaction: trx.clone(),
                signatures: sigs,
                context_free_data: vec![],
            },
            CompressionType::None,
        )
        .unwrap();
        let cfg = default_chain_config();
        let net_cfg = NetBillingConfig {
            base_per_transaction_net_usage: cfg.base_per_transaction_net_usage,
            context_free_discount_net_usage_num: cfg.context_free_discount_net_usage_num,
            context_free_discount_net_usage_den: cfg.context_free_discount_net_usage_den,
        };
        let next_bn = self.controller.header_state().block_num() + 1;
        let net_bytes = calculate_initial_net_usage(&packed, &trx, &net_cfg, next_bn).unwrap();
        let net_words = bytes_to_net_usage_words(net_bytes);
        TransactionReceipt {
            header: TransactionReceiptHeader {
                status: TransactionStatus::Executed,
                cpu_usage_us: 100,
                net_usage_words: net_words,
            },
            trx: TransactionReceiptTrx::Packed(Box::new(packed)),
        }
    }

    fn apply_block_with_receipts(
        &mut self,
        receipts: Vec<TransactionReceipt>,
    ) -> Result<antelope_chain::DetailedBlockOutcome, antelope_chain::ChainError> {
        self.apply_block_with_receipts_and_activations(receipts, vec![])
    }

    fn apply_block_with_receipts_and_activations(
        &mut self,
        receipts: Vec<TransactionReceipt>,
        activations: Vec<Checksum256>,
    ) -> Result<antelope_chain::DetailedBlockOutcome, antelope_chain::ChainError> {
        let prev = self.controller.header_state();
        let next_slot = BlockSlot::new(prev.timestamp().as_u32() + 1);
        let prev_num = prev.block_num();
        let bls_sig = bls_sign(&self.finalizer_sk, prev.strong_digest().as_bytes()).unwrap();
        let mut bits = DynamicBitset::new(1);
        bits.set(0, true);
        let qc = Qc {
            block_num: prev_num,
            active_policy_sig: QcSig {
                strong_votes: Some(bits),
                weak_votes: None,
                sig: WireBlsSignature(*bls_sig.as_bytes()),
            },
            pending_policy_sig: None,
        };
        let qc_claim = QcClaim {
            block_num: prev_num,
            is_strong_qc: true,
        };
        let next_meta = prev
            .core()
            .next_metadata(antelope_finality::QcClaim {
                block_num: qc_claim.block_num,
                is_strong: qc_claim.is_strong_qc,
            })
            .unwrap();
        let action_mroot = if prev
            .core()
            .is_genesis_block_num(next_meta.latest_qc_claim_block_num)
        {
            Checksum256::ZERO
        } else {
            self.controller
                .valid_state()
                .get_validation_mroot(
                    prev.last_final_block_num(),
                    next_meta.latest_qc_claim_block_num,
                )
                .unwrap_or(Checksum256::ZERO)
        };

        // Header extensions MUST be in strictly ascending extension ID order:
        // ID 0 (`ProtocolFeatureActivation`) before ID 2 (`Finality`).
        let mut header_extensions = Vec::new();
        if !activations.is_empty() {
            header_extensions.push(
                HeaderExtension::ProtocolFeatureActivation(ProtocolFeatureActivation {
                    protocol_features: activations,
                })
                .to_extension()
                .unwrap(),
            );
        }
        header_extensions.push(
            HeaderExtension::Finality(FinalityExtension {
                qc_claim,
                new_finalizer_policy_diff: None,
                new_proposer_policy_diff: None,
            })
            .to_extension()
            .unwrap(),
        );

        let mut blk = SignedBlock {
            signed_header: SignedBlockHeader {
                header: BlockHeader {
                    timestamp: next_slot,
                    producer: self.producer_name,
                    confirmed: 0,
                    previous: prev.block_id(),
                    transaction_mroot: Checksum256::ZERO,
                    action_mroot,
                    schedule_version: PROPER_SVNN_SCHEDULE_VERSION,
                    new_producers: None,
                    header_extensions,
                },
                producer_signature: WireSignature::K1([0u8; 65]),
            },
            transactions: receipts,
            block_extensions: vec![
                BlockExtension::QuorumCertificate(Box::new(QuorumCertificateExtension { qc }))
                    .to_extension()
                    .unwrap(),
            ],
        };
        blk.signed_header.header.transaction_mroot = blk.compute_transaction_mroot().unwrap();
        let blk_id = blk.block_id().unwrap();
        blk.signed_header.producer_signature =
            WireSignature::K1(sign_k1_compact(&self.producer_sk, &blk_id).unwrap());
        let raw = blk.to_fc_bytes().unwrap();
        self.controller.apply_block_detailed(&raw)
    }
}

fn mk_setcode_action(account: Name, wasm: &[u8], auth: PermissionLevel) -> Action {
    let mut w = FcWriter::new();
    account.fc_encode(&mut w).unwrap();
    w.write_u8(0);
    w.write_u8(0);
    w.write_bytes(wasm).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: well_known_name("setcode"),
        authorization: vec![auth],
        data: w.into_bytes(),
    }
}

fn mk_updateauth_action(
    account: Name,
    permission: Name,
    parent: Name,
    authority: &Authority,
    auth: PermissionLevel,
) -> Action {
    let mut w = FcWriter::new();
    account.fc_encode(&mut w).unwrap();
    permission.fc_encode(&mut w).unwrap();
    parent.fc_encode(&mut w).unwrap();
    authority.fc_encode(&mut w).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: well_known_name("updateauth"),
        authorization: vec![auth],
        data: w.into_bytes(),
    }
}

fn mk_newaccount_action(
    creator: Name,
    new_name: Name,
    owner: &Authority,
    active: &Authority,
    auth: PermissionLevel,
) -> Action {
    let mut w = FcWriter::new();
    creator.fc_encode(&mut w).unwrap();
    new_name.fc_encode(&mut w).unwrap();
    owner.fc_encode(&mut w).unwrap();
    active.fc_encode(&mut w).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: well_known_name("newaccount"),
        authorization: vec![auth],
        data: w.into_bytes(),
    }
}

fn mk_linkauth_action(
    account: Name,
    code: Name,
    action_type: Name,
    requirement: Name,
    auth: PermissionLevel,
) -> Action {
    let mut w = FcWriter::new();
    account.fc_encode(&mut w).unwrap();
    code.fc_encode(&mut w).unwrap();
    action_type.fc_encode(&mut w).unwrap();
    requirement.fc_encode(&mut w).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: well_known_name("linkauth"),
        authorization: vec![auth],
        data: w.into_bytes(),
    }
}

// =============================================================================
// Test 1: Audit #08 Fork #1 REFUTATION LOCK (`sha256.cpp:15-19`)
// =============================================================================

#[test]
fn audit08_fork1_webauthn_challenge_raw_32_byte_constructor_semantics_locked() {
    // Primary-source Spring `libraries/libfc/src/crypto/sha256.cpp:15-19`:
    //   `sha256::sha256(const char* data, size_t size)` checks `size == 32` and
    //   `memcpy(_hash, data, size)` — it does NOT hash `data`!
    // Therefore `elliptic_webauthn.cpp:227-228` requires `base64url_decode(challenge)`
    // to equal the raw 32-byte `digest` directly (NOT a preimage whose SHA-256 equals `digest`).
    let r1_sk = [0x29u8; 32];
    let preimage = b"spring-preimage-whose-sha256-is-digest";
    let digest = sha256(preimage);
    let rpid = b"fctesting.invalid";

    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(sha256(rpid).as_bytes());
    auth_data.push(0x01); // USER_PRESENCE_PRESENT
    auth_data.extend_from_slice(&0u32.to_be_bytes());

    let sign_for_json = |client_json: &[u8]| -> Vec<u8> {
        let client_hash = sha256(client_json);
        let mut msg = Vec::with_capacity(auth_data.len() + 32);
        msg.extend_from_slice(&auth_data);
        msg.extend_from_slice(client_hash.as_bytes());
        let signed_digest = sha256(&msg);
        let compact = sign_r1_compact(&r1_sk, &signed_digest).expect("sign R1");
        let sig = WireWebAuthnSignature {
            compact_signature: compact,
            auth_data: auth_data.clone(),
            client_json: client_json.to_vec(),
        };
        sig.to_fc_bytes().unwrap()
    };

    // 1. Challenge == base64url(raw 32-byte digest) -> MUST SUCCEED!
    let json_raw_digest = format!(
        r#"{{"origin":"https://fctesting.invalid","type":"webauthn.get","challenge":"{}"}}"#,
        base64url_encode_nopad(digest.as_bytes())
    );
    let sig_ok = sign_for_json(json_raw_digest.as_bytes());
    let recovered = recover_webauthn(&digest, &sig_ok)
        .expect("Spring raw-32B challenge == base64url(digest) MUST succeed");
    let pk = WireWebAuthnPublicKey::from_fc_bytes(&recovered).unwrap();
    assert_eq!(pk.rpid, rpid);

    // 2. Challenge == base64url(preimage) where sha256(preimage) == digest -> MUST FAIL!
    let json_preimage = format!(
        r#"{{"origin":"https://fctesting.invalid","type":"webauthn.get","challenge":"{}"}}"#,
        base64url_encode_nopad(preimage)
    );
    let sig_preimage = sign_for_json(json_preimage.as_bytes());
    assert!(
        recover_webauthn(&digest, &sig_preimage).is_err(),
        "preimage challenge MUST fail because Spring fc::sha256(ptr, len) is raw 32-byte memcpy, NOT hash"
    );

    // 3. Even a 32-byte preimage whose sha256 == digest -> MUST FAIL!
    let preimage_32 = [0x42u8; 32];
    let digest_of_32 = sha256(&preimage_32);
    let json_preimage_32 = format!(
        r#"{{"origin":"https://fctesting.invalid","type":"webauthn.get","challenge":"{}"}}"#,
        base64url_encode_nopad(&preimage_32)
    );
    let sig_preimage_32 = sign_for_json(json_preimage_32.as_bytes());
    assert!(
        recover_webauthn(&digest_of_32, &sig_preimage_32).is_err(),
        "32-byte preimage != digest MUST fail raw-32B WebAuthn challenge comparison"
    );
}

// =============================================================================
// Test 2: Audit #08 Fork #2 E2E — High-Arity `call_indirect` Through Block Execution
// =============================================================================

fn build_e2e_high_arity_call_indirect_contract() -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();

    // Types:
    //  0: (i64, i64, i64) -> ()   [apply]
    //  1: (i32, i32) -> ()        [set_action_return_value]
    //  2: (1000 x i32) -> i32     [target_1000]
    //  3: (999  x i32) -> i32     [mismatched Audit #08 PoC type]
    let mut type_sec = Vec::new();
    push_leb_u32(&mut type_sec, 4);
    push_func_type(&mut type_sec, &[TY_I64, TY_I64, TY_I64], &[]);
    push_func_type(&mut type_sec, &[TY_I32, TY_I32], &[]);
    push_func_type(&mut type_sec, &vec![TY_I32; 1_000], &[TY_I32]);
    push_func_type(&mut type_sec, &vec![TY_I32; 999], &[TY_I32]);
    push_section(&mut wasm, SEC_TYPE, &type_sec);

    let mut imp_sec = Vec::new();
    push_leb_u32(&mut imp_sec, 1);
    push_import_func(&mut imp_sec, "env", "set_action_return_value", 1);
    push_section(&mut wasm, SEC_IMPORT, &imp_sec);

    // func 1: apply, func 2: target_1000
    let mut func_sec = Vec::new();
    push_leb_u32(&mut func_sec, 2);
    push_leb_u32(&mut func_sec, 0);
    push_leb_u32(&mut func_sec, 2);
    push_section(&mut wasm, SEC_FUNCTION, &func_sec);

    let mut tbl_sec = Vec::new();
    push_leb_u32(&mut tbl_sec, 1);
    tbl_sec.push(0x70);
    tbl_sec.push(0x01);
    push_leb_u32(&mut tbl_sec, 2);
    push_leb_u32(&mut tbl_sec, 2);
    push_section(&mut wasm, SEC_TABLE, &tbl_sec);

    let mut mem_sec = Vec::new();
    push_leb_u32(&mut mem_sec, 1);
    mem_sec.push(0x01);
    push_leb_u32(&mut mem_sec, 1);
    push_leb_u32(&mut mem_sec, 1);
    push_section(&mut wasm, SEC_MEMORY, &mem_sec);

    let mut exp_sec = Vec::new();
    push_leb_u32(&mut exp_sec, 2);
    push_str(&mut exp_sec, "memory");
    exp_sec.push(0x02);
    push_leb_u32(&mut exp_sec, 0);
    push_str(&mut exp_sec, "apply");
    exp_sec.push(0x00);
    push_leb_u32(&mut exp_sec, 1);
    push_section(&mut wasm, SEC_EXPORT, &exp_sec);

    let mut elem_sec = Vec::new();
    push_leb_u32(&mut elem_sec, 1);
    push_elem_segment(&mut elem_sec, 0, &[2]);
    push_section(&mut wasm, SEC_ELEMENT, &elem_sec);

    let mut apply_ops = Vec::new();
    // "oka": matching 1000 x i32 -> stores result at offset 16 and returns 4 bytes
    push_local_get(&mut apply_ops, 2);
    push_i64_const(&mut apply_ops, n("oka").as_u64() as i64);
    apply_ops.push(0x51);
    apply_ops.push(0x04);
    apply_ops.push(0x40);
    {
        push_i32_const(&mut apply_ops, 0); // store addr base
        for i in 0..1_000u32 {
            let v = match i {
                0 => 10,
                998 => 20,
                999 => 30,
                _ => 0,
            };
            push_i32_const(&mut apply_ops, v);
        }
        push_i32_const(&mut apply_ops, 0); // table slot 0
        push_call_indirect(&mut apply_ops, 2);
        push_i32_store(&mut apply_ops, 16);
        push_i32_const(&mut apply_ops, 16);
        push_i32_const(&mut apply_ops, 4);
        push_call(&mut apply_ops, 0);
        apply_ops.push(0x0F);
    }
    apply_ops.push(0x0B);

    // "badone": Audit #08 PoC 999 x i32 targeting slot 0 (1000 x i32) -> MUST TRAP!
    push_local_get(&mut apply_ops, 2);
    push_i64_const(&mut apply_ops, n("badone").as_u64() as i64);
    apply_ops.push(0x51);
    apply_ops.push(0x04);
    apply_ops.push(0x40);
    {
        for _ in 0..999u32 {
            push_i32_const(&mut apply_ops, 1);
        }
        push_i32_const(&mut apply_ops, 0);
        push_call_indirect(&mut apply_ops, 3);
        apply_ops.push(0x1A);
        apply_ops.push(0x0F);
    }
    apply_ops.push(0x0B);

    let mut target_ops = Vec::new();
    push_local_get(&mut target_ops, 0);
    push_local_get(&mut target_ops, 998);
    target_ops.push(0x6A);
    push_local_get(&mut target_ops, 999);
    target_ops.push(0x6A);

    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 2);
    push_body(&mut code_sec, &[], &apply_ops);
    push_body(&mut code_sec, &[], &target_ops);
    push_section(&mut wasm, SEC_CODE, &code_sec);

    wasm
}

#[test]
fn audit08_fork2_high_arity_call_indirect_through_savanna_block_execution() {
    let mut h = build_harness_with_spec(default_test_spec());
    let alice = n("alice");
    let alice_active = PermissionLevel {
        actor: alice,
        permission: well_known_name("active"),
    };
    let wasm = build_e2e_high_arity_call_indirect_contract();

    // Block 101: deploy contract via `eosio::setcode`.
    let rec_deploy = h.sign_receipt(
        h.make_trx(vec![mk_setcode_action(alice, &wasm, alice_active)]),
        &[h.alice_sk],
    );
    h.apply_block_with_receipts(vec![rec_deploy])
        .expect("Block 101 deploy high-arity contract MUST succeed");

    // Block 102: exact matching 1,000 x i32 `call_indirect` MUST succeed with return value 60!
    let rec_ok = h.sign_receipt(
        h.make_trx(vec![Action {
            account: alice,
            name: n("oka"),
            authorization: vec![alice_active],
            data: vec![],
        }]),
        &[h.alice_sk],
    );
    let out102 = h
        .apply_block_with_receipts(vec![rec_ok])
        .expect("Block 102 matching 1000 x i32 call_indirect MUST succeed");
    assert_eq!(
        out102.transaction_traces[0].action_traces[0].return_value,
        60u32.to_le_bytes()
    );

    // Block 103 (negative): Audit #08 PoC 999 x i32 `call_indirect` MUST TRAP & reject block!
    let rec_bad = h.sign_receipt(
        h.make_trx(vec![Action {
            account: alice,
            name: n("badone"),
            authorization: vec![alice_active],
            data: vec![],
        }]),
        &[h.alice_sk],
    );
    assert!(
        h.apply_block_with_receipts(vec![rec_bad]).is_err(),
        "Audit #08 Fork #2: 999 x i32 call_indirect on 1000 x i32 table target MUST trap and fail block"
    );
}

// =============================================================================
// Test 3: Audit #08 Fork #3 — `FIX_LINKAUTH_RESTRICTION` Feature Gate
// =============================================================================

struct MapPermLookup {
    perms: BTreeMap<PermissionLevel, PermissionRecord>,
    links: BTreeMap<(Name, Name, Name), Name>,
}

impl PermissionLookup for MapPermLookup {
    fn find_permission(&self, level: PermissionLevel) -> Option<PermissionRecord> {
        self.perms.get(&level).cloned()
    }

    fn find_linked_permission(&self, authorizer: Name, code: Name, action: Name) -> Option<Name> {
        self.links.get(&(authorizer, code, action)).copied()
    }
}

#[test]
fn audit08_fork3_linkauth_restriction_before_and_after_fix_linkauth_restriction() {
    let alice = n("alice");
    let othercode = n("othercode");
    let owner = well_known_name("owner");
    let active = well_known_name("active");
    let custom = n("custom");
    let (_sk, pk) = make_k1_keypair(0x55);

    let mut lookup = MapPermLookup {
        perms: BTreeMap::new(),
        links: BTreeMap::new(),
    };
    lookup.perms.insert(
        PermissionLevel {
            actor: alice,
            permission: owner,
        },
        PermissionRecord {
            owner: alice,
            name: owner,
            parent: None,
            auth: single_key_auth(pk.clone()),
        },
    );
    lookup.perms.insert(
        PermissionLevel {
            actor: alice,
            permission: active,
        },
        PermissionRecord {
            owner: alice,
            name: active,
            parent: Some(owner),
            auth: single_key_auth(pk.clone()),
        },
    );
    lookup.perms.insert(
        PermissionLevel {
            actor: alice,
            permission: custom,
        },
        PermissionRecord {
            owner: alice,
            name: custom,
            parent: Some(active),
            auth: single_key_auth(pk.clone()),
        },
    );

    let mut keys = BTreeSet::new();
    keys.insert(pk);
    let alice_active = PermissionLevel {
        actor: alice,
        permission: active,
    };

    let cfg_pre = AuthCheckConfig {
        max_authority_depth: 6,
        max_transaction_delay_sec: 3600,
        provided_delay_us: 0,
        allow_unused_keys: false,
        fix_linkauth_restriction_activated: false,
        block_num: 101,
    };
    let cfg_post = AuthCheckConfig {
        fix_linkauth_restriction_activated: true,
        ..cfg_pre
    };

    // All 5 reserved special action names from Spring `authorization_manager.cpp:380-393`:
    for special in [
        "updateauth",
        "deleteauth",
        "linkauth",
        "unlinkauth",
        "canceldelay",
    ] {
        let act_other = mk_linkauth_action(alice, othercode, n(special), custom, alice_active);
        let act_eosio = mk_linkauth_action(alice, EOSIO_ACCOUNT, n(special), custom, alice_active);

        // BEFORE `FIX_LINKAUTH_RESTRICTION`: BOTH `othercode::<special>` AND `eosio::<special>` MUST FAIL!
        assert!(
            check_actions_authorization(
                &lookup,
                std::slice::from_ref(&act_other),
                &keys,
                &BTreeSet::new(),
                &BTreeSet::new(),
                &cfg_pre,
            )
            .is_err(),
            "Fork #3: pre-activation linkauth on othercode::{special} MUST be rejected"
        );
        assert!(
            check_actions_authorization(
                &lookup,
                std::slice::from_ref(&act_eosio),
                &keys,
                &BTreeSet::new(),
                &BTreeSet::new(),
                &cfg_pre,
            )
            .is_err(),
            "Fork #3: pre-activation linkauth on eosio::{special} MUST be rejected"
        );

        // AFTER `FIX_LINKAUTH_RESTRICTION`: `othercode::<special>` MUST SUCCEED, `eosio::<special>` STILL FAILS!
        check_actions_authorization(
            &lookup,
            std::slice::from_ref(&act_other),
            &keys,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &cfg_post,
        )
        .unwrap_or_else(|e| {
            panic!("Fork #3: post-activation linkauth on othercode::{special} MUST succeed: {e}")
        });
        assert!(
            check_actions_authorization(
                &lookup,
                std::slice::from_ref(&act_eosio),
                &keys,
                &BTreeSet::new(),
                &BTreeSet::new(),
                &cfg_post,
            )
            .is_err(),
            "Fork #3: post-activation linkauth on eosio::{special} MUST STILL be rejected"
        );
    }

    // Non-reserved action on `othercode` succeeds both before and after activation.
    let act_normal = mk_linkauth_action(alice, othercode, n("transfer"), custom, alice_active);
    check_actions_authorization(
        &lookup,
        std::slice::from_ref(&act_normal),
        &keys,
        &BTreeSet::new(),
        &BTreeSet::new(),
        &cfg_pre,
    )
    .expect("normal action linkauth must pass pre-activation");
}

// =============================================================================
// Test 4: Audit #08 Fork #4 — Permission Ancestry > 128 Levels Deep
// =============================================================================

#[test]
fn audit08_fork4_permission_ancestry_over_128_levels_deep_satisfies_root() {
    let alice = n("alice");
    let owner = well_known_name("owner");
    let (_sk, pk_owner) = make_k1_keypair(0x61);
    let (_sk_leaf, pk_leaf) = make_k1_keypair(0x62);

    let mut lookup = MapPermLookup {
        perms: BTreeMap::new(),
        links: BTreeMap::new(),
    };
    lookup.perms.insert(
        PermissionLevel {
            actor: alice,
            permission: owner,
        },
        PermissionRecord {
            owner: alice,
            name: owner,
            parent: None,
            auth: single_key_auth(pk_owner.clone()),
        },
    );

    // Build a 150-level deep permission chain: owner -> perm_1 -> perm_2 -> ... -> perm_150!
    // Generate unique valid Antelope names via base-32 (`a..e` + `1..5`).
    let perm_name = |depth: u32| -> Name {
        let d0 = b'a' + ((depth / 25) % 26) as u8;
        let d1 = b'a' + ((depth / 5) % 26) as u8;
        let d2 = b'1' + (depth % 5) as u8;
        let s = format!("p{}{}{}", d0 as char, d1 as char, d2 as char);
        n(&s)
    };

    let mut prev = owner;
    for d in 1..=150u32 {
        let cur = perm_name(d);
        lookup.perms.insert(
            PermissionLevel {
                actor: alice,
                permission: cur,
            },
            PermissionRecord {
                owner: alice,
                name: cur,
                parent: Some(prev),
                auth: single_key_auth(pk_leaf.clone()),
            },
        );
        prev = cur;
    }

    let p150 = perm_name(150);
    let p10 = perm_name(10);
    let owner_lvl = PermissionLevel {
        actor: alice,
        permission: owner,
    };
    let p150_lvl = PermissionLevel {
        actor: alice,
        permission: p150,
    };
    let p10_lvl = PermissionLevel {
        actor: alice,
        permission: p10,
    };

    // 150 hops (> 128!) from `p150` up to `owner` MUST satisfy!
    assert!(
        permission_satisfies(&lookup, owner_lvl, p150_lvl),
        "Fork #4: alice@owner MUST satisfy 150-level descendant alice@p150 (Spring has no 128-hop cap)"
    );
    // 140 hops (> 128!) from `p150` up to `p10` MUST satisfy!
    assert!(
        permission_satisfies(&lookup, p10_lvl, p150_lvl),
        "Fork #4: alice@p10 MUST satisfy 140-level descendant alice@p150"
    );
    // Reverse MUST be false!
    assert!(!permission_satisfies(&lookup, p150_lvl, owner_lvl));

    // Link `tok::ping` to `alice@p150` and verify `check_actions_authorization` accepts `alice@owner`!
    lookup.links.insert((alice, n("tok"), n("ping")), p150);
    let mut keys = BTreeSet::new();
    keys.insert(pk_owner);
    let cfg = AuthCheckConfig {
        max_authority_depth: 6,
        max_transaction_delay_sec: 3600,
        provided_delay_us: 0,
        allow_unused_keys: false,
        fix_linkauth_restriction_activated: true,
        block_num: 101,
    };
    let act = Action {
        account: n("tok"),
        name: n("ping"),
        authorization: vec![owner_lvl],
        data: vec![],
    };
    check_actions_authorization(
        &lookup,
        &[act],
        &keys,
        &BTreeSet::new(),
        &BTreeSet::new(),
        &cfg,
    )
    .expect("Fork #4: alice@owner must authorize action linked to 150-level deep alice@p150");

    // Corrupted cycle (`cyc1 -> cyc2 -> cyc1`) MUST terminate cleanly with `false` (visited-ID guard)!
    let cyc1 = n("cyca");
    let cyc2 = n("cycb");
    lookup.perms.insert(
        PermissionLevel {
            actor: alice,
            permission: cyc1,
        },
        PermissionRecord {
            owner: alice,
            name: cyc1,
            parent: Some(cyc2),
            auth: single_key_auth(pk_leaf.clone()),
        },
    );
    lookup.perms.insert(
        PermissionLevel {
            actor: alice,
            permission: cyc2,
        },
        PermissionRecord {
            owner: alice,
            name: cyc2,
            parent: Some(cyc1),
            auth: single_key_auth(pk_leaf),
        },
    );
    assert!(
        !permission_satisfies(
            &lookup,
            owner_lvl,
            PermissionLevel {
                actor: alice,
                permission: cyc1
            }
        ),
        "cycle guard must return false without hanging"
    );
}

// =============================================================================
// Test 5: Audit #08 Fork #5 — Privileged `chain_config` Validation
// =============================================================================

fn pack_chain_config_v0(cfg: &ChainConfig) -> Vec<u8> {
    let mut w = FcWriter::new();
    w.write_u64(cfg.max_block_net_usage);
    w.write_u32(cfg.target_block_net_usage_pct);
    w.write_u32(cfg.max_transaction_net_usage);
    w.write_u32(cfg.base_per_transaction_net_usage);
    w.write_u32(cfg.net_usage_leeway);
    w.write_u32(cfg.context_free_discount_net_usage_num);
    w.write_u32(cfg.context_free_discount_net_usage_den);
    w.write_u32(cfg.max_block_cpu_usage);
    w.write_u32(cfg.target_block_cpu_usage_pct);
    w.write_u32(cfg.max_transaction_cpu_usage);
    w.write_u32(cfg.min_transaction_cpu_usage);
    w.write_u32(cfg.max_transaction_lifetime);
    w.write_u32(cfg.deferred_trx_expiration_window);
    w.write_u32(cfg.max_transaction_delay);
    w.write_u32(cfg.max_inline_action_size);
    w.write_u16(cfg.max_inline_action_depth);
    w.write_u16(cfg.max_authority_depth);
    w.into_bytes()
}

/// Packs Spring `blockchain_parameters_t` variant list (`varuint32(count)` + `(varuint32(id), value)`).
fn pack_params_v1(entries: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut w = FcWriter::new();
    w.write_varuint32(u32::try_from(entries.len()).unwrap());
    for (id, payload) in entries {
        w.write_varuint32(*id);
        w.write_raw(payload);
    }
    w.into_bytes()
}

#[test]
fn audit08_fork5_set_parameters_packed_and_set_blockchain_parameters_packed_validation() {
    let valid_cfg = default_chain_config();
    validate_chain_config_v0(&valid_cfg, 101).expect("valid v0 config MUST pass");
    validate_chain_config_v1(&valid_cfg, 101).expect("valid v1 config MUST pass");

    // 1. Direct validator checks against Spring `chain_config.cpp:7-46`:
    let mut bad_den = valid_cfg;
    bad_den.context_free_discount_net_usage_den = 0;
    assert!(validate_chain_config_v0(&bad_den, 101).is_err());

    let mut bad_num = valid_cfg;
    bad_num.context_free_discount_net_usage_num = bad_num.context_free_discount_net_usage_den + 1;
    assert!(validate_chain_config_v0(&bad_num, 101).is_err());

    let mut bad_tx_net = valid_cfg;
    bad_tx_net.max_transaction_net_usage = bad_tx_net.max_block_net_usage as u32;
    assert!(validate_chain_config_v0(&bad_tx_net, 101).is_err());

    let mut bad_tx_cpu = valid_cfg;
    bad_tx_cpu.max_transaction_cpu_usage = bad_tx_cpu.max_block_cpu_usage;
    assert!(validate_chain_config_v0(&bad_tx_cpu, 101).is_err());

    let mut bad_auth_depth = valid_cfg;
    bad_auth_depth.max_authority_depth = 0;
    assert!(validate_chain_config_v0(&bad_auth_depth, 101).is_err());

    let mut bad_pct = valid_cfg;
    bad_pct.target_block_net_usage_pct = 10_001; // > percent_100 (10_000)
    assert!(validate_chain_config_v0(&bad_pct, 101).is_err());

    let mut bad_pct_low = valid_cfg;
    bad_pct_low.target_block_cpu_usage_pct = 9; // < percent_1 / 10 (10)
    assert!(validate_chain_config_v0(&bad_pct_low, 101).is_err());

    // 2. Host-backend enforcement in `set_blockchain_parameters_packed` & `set_parameters_packed`!
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: Default::default(),
            configuration: valid_cfg,
            chain_id: [0x11; 32],
            wasm_configuration: Default::default(),
        })
        .unwrap();

    let dummy_act = Action {
        account: EOSIO_ACCOUNT,
        name: n("setparams"),
        authorization: vec![],
        data: vec![],
    };
    let dummy_trx = Transaction {
        header: TransactionHeader {
            expiration: 10_000,
            ref_block_num: 0,
            ref_block_prefix: 0,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        },
        context_free_actions: vec![],
        actions: vec![dummy_act.clone()],
        transaction_extensions: vec![],
    };

    fn make_privileged_params<'a>(
        feats: &'a FeatureSet,
        act: &'a Action,
        trx: &'a Transaction,
    ) -> ApplyActionParams<'a> {
        ApplyActionParams {
            features: feats,
            timing: TimingSpec::ANTELOPE_500MS,
            active_producers: &[],
            last_proposed_producers: &[],
            next_proposer_version: 1,
            receiver: EOSIO_ACCOUNT,
            act,
            sender: Name::EMPTY,
            context_free: false,
            privileged: true,
            read_only: false,
            is_speculative_block: false,
            block_num: 101,
            pending_block_time_us: 1_000_000_000,
            publication_time_us: 1_000_000_000,
            trx,
            context_free_data: &[],
            max_action_return_value_size: 256,
            max_inline_action_size: 524_288,
            max_authority_depth: 6,
            max_transaction_delay_sec: 3600,
            contracts_console: false,
            already_notified: BTreeSet::new(),
        }
    }

    // 2a. `ActionReturnValue` NOT activated:
    let features_no_ret = FeatureSet::empty();

    {
        let mut backend = ApplyHostBackend::new(
            &mut state,
            make_privileged_params(&features_no_ret, &dummy_act, &dummy_trx),
        );
        // Invalid v0 configs MUST be rejected by `set_blockchain_parameters_packed`:
        assert!(
            backend
                .set_blockchain_parameters_packed(&pack_chain_config_v0(&bad_den))
                .is_err(),
            "Fork #5: context_free_discount_net_usage_den == 0 MUST be rejected"
        );
        assert!(
            backend
                .set_blockchain_parameters_packed(&pack_chain_config_v0(&bad_tx_net))
                .is_err(),
            "Fork #5: max_transaction_net_usage >= max_block_net_usage MUST be rejected"
        );
        assert!(
            backend
                .set_blockchain_parameters_packed(&pack_chain_config_v0(&bad_auth_depth))
                .is_err(),
            "Fork #5: max_authority_depth == 0 MUST be rejected"
        );

        // `set_parameters_packed` with id 6 (`context_free_discount_net_usage_den = 0`) MUST fail:
        let bad_packed_den = pack_params_v1(&[(6, 0u32.to_le_bytes().to_vec())]);
        assert!(
            backend.set_parameters_packed(&bad_packed_den).is_err(),
            "Fork #5: set_parameters_packed(den=0) MUST fail"
        );

        // `set_parameters_packed` with id 17 (`max_action_return_value_size`) WITHOUT `ACTION_RETURN_VALUE` MUST fail!
        let packed_ret_val = pack_params_v1(&[(17, 512u32.to_le_bytes().to_vec())]);
        assert!(
            backend.set_parameters_packed(&packed_ret_val).is_err(),
            "Fork #5: max_action_return_value_size (id 17) MUST be rejected when ACTION_RETURN_VALUE is inactive"
        );
    }

    // Confirm none of the rejected calls mutated `global_property_object`!
    assert_eq!(
        state
            .get_global_property()
            .unwrap()
            .unwrap()
            .configuration
            .context_free_discount_net_usage_den,
        valid_cfg.context_free_discount_net_usage_den
    );

    // 2b. With `ACTION_RETURN_VALUE` active: valid `set_blockchain_parameters_packed` AND
    //     valid `set_parameters_packed` (including id 17 = 512) MUST SUCCEED and persist!
    let features_all = FeatureSet::all_savanna_active(1);
    {
        let mut backend = ApplyHostBackend::new(
            &mut state,
            make_privileged_params(&features_all, &dummy_act, &dummy_trx),
        );
        let mut updated_v0 = valid_cfg;
        updated_v0.max_authority_depth = 8;
        backend
            .set_blockchain_parameters_packed(&pack_chain_config_v0(&updated_v0))
            .expect("valid v0 config MUST succeed");

        let packed_ret_ok = pack_params_v1(&[(17, 512u32.to_le_bytes().to_vec())]);
        backend
            .set_parameters_packed(&packed_ret_ok)
            .expect("id 17 MUST succeed once ACTION_RETURN_VALUE is active");
    }
    let persisted = state.get_global_property().unwrap().unwrap().configuration;
    assert_eq!(persisted.max_authority_depth, 8);
    assert_eq!(persisted.max_action_return_value_size, 512);
}

// =============================================================================
// Test 6: Audit #08 Fork #6 — `preactivate_feature` Spring Validation Rules
// =============================================================================

#[test]
fn audit08_fork6_preactivate_feature_validation_rules() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: vec![],
            preactivated_protocol_features: vec![],
            whitelisted_intrinsics: vec![],
            num_supported_key_types: 3,
        })
        .unwrap();

    let mut features = FeatureSet::empty();
    features
        .activate(ProtocolFeature::OnlyLinkToExistingPermission, 10)
        .unwrap();
    // Disable `GetSender` and set a future earliest-activation time on `RamRestrictions`.
    features.disable_feature(ProtocolFeature::GetSender.default_digest());
    features.set_earliest_activation_time(
        ProtocolFeature::RamRestrictions.default_digest(),
        9_999_999_999_000,
    );

    let dummy_act = Action {
        account: EOSIO_ACCOUNT,
        name: n("activate"),
        authorization: vec![],
        data: vec![],
    };
    let dummy_trx = Transaction {
        header: TransactionHeader {
            expiration: 10_000,
            ref_block_num: 0,
            ref_block_prefix: 0,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        },
        context_free_actions: vec![],
        actions: vec![dummy_act.clone()],
        transaction_extensions: vec![],
    };

    let params = ApplyActionParams {
        features: &features,
        timing: TimingSpec::ANTELOPE_500MS,
        active_producers: &[],
        last_proposed_producers: &[],
        next_proposer_version: 1,
        receiver: EOSIO_ACCOUNT,
        act: &dummy_act,
        sender: Name::EMPTY,
        context_free: false,
        privileged: true,
        read_only: false,
        is_speculative_block: false,
        block_num: 101,
        pending_block_time_us: 1_000_000_000,
        publication_time_us: 1_000_000_000,
        trx: &dummy_trx,
        context_free_data: &[],
        max_action_return_value_size: 256,
        max_inline_action_size: 524_288,
        max_authority_depth: 6,
        max_transaction_delay_sec: 3600,
        contracts_console: false,
        already_notified: BTreeSet::new(),
    };

    {
        let mut backend = ApplyHostBackend::new(&mut state, params);

        // 1. Unrecognized digest MUST be rejected!
        assert!(
            backend
                .preactivate_feature(&Checksum256::from_bytes([0xDE; 32]))
                .is_err(),
            "Fork #6: unrecognized feature digest MUST be rejected"
        );

        // 2. Already-activated feature digest MUST be rejected!
        assert!(
            backend
                .preactivate_feature(
                    &ProtocolFeature::OnlyLinkToExistingPermission.default_digest()
                )
                .is_err(),
            "Fork #6: already-activated feature digest MUST be rejected"
        );

        // 3. Disabled feature digest MUST be rejected!
        assert!(
            backend
                .preactivate_feature(&ProtocolFeature::GetSender.default_digest())
                .is_err(),
            "Fork #6: disabled feature MUST be rejected"
        );

        // 4. Too-early feature digest MUST be rejected!
        assert!(
            backend
                .preactivate_feature(&ProtocolFeature::RamRestrictions.default_digest())
                .is_err(),
            "Fork #6: too-early feature MUST be rejected"
        );

        // 5. Missing prerequisite dependency MUST be rejected!
        //    (`NoDuplicateDeferredId` depends on `ReplaceDeferred`; `DisableDeferredTrxsStage2` depends on `Stage1`)
        assert!(
            backend
                .preactivate_feature(&ProtocolFeature::NoDuplicateDeferredId.default_digest())
                .is_err(),
            "Fork #6: feature with unsatisfied dependency MUST be rejected"
        );
        assert!(
            backend
                .preactivate_feature(&ProtocolFeature::DisableDeferredTrxsStage2.default_digest())
                .is_err(),
            "Fork #6: DisableDeferredTrxsStage2 without Stage1 MUST be rejected"
        );

        // 6. Valid ready feature (`ReplaceDeferred`) MUST succeed!
        let replace_digest = ProtocolFeature::ReplaceDeferred.default_digest();
        backend
            .preactivate_feature(&replace_digest)
            .expect("Fork #6: valid ready feature ReplaceDeferred MUST succeed");

        // 7. Duplicate preactivation of the SAME digest MUST be rejected!
        assert!(
            backend.preactivate_feature(&replace_digest).is_err(),
            "Fork #6: duplicate preactivation of already-preactivated feature MUST be rejected"
        );

        // 8. Dependent feature (`NoDuplicateDeferredId`) now HAS its dependency preactivated -> MUST succeed!
        let no_dup_digest = ProtocolFeature::NoDuplicateDeferredId.default_digest();
        backend
            .preactivate_feature(&no_dup_digest)
            .expect("Fork #6: dependent feature MUST succeed once prerequisite is preactivated");
    }

    let pso = state.get_protocol_state().unwrap().unwrap();
    assert_eq!(
        pso.preactivated_protocol_features,
        vec![
            *ProtocolFeature::ReplaceDeferred.default_digest().as_bytes(),
            *ProtocolFeature::NoDuplicateDeferredId
                .default_digest()
                .as_bytes(),
        ]
    );
}

// =============================================================================
// Test 7: Audit #08 Fork #7 — Non-UTF-8 WebAuthn `rpid` End-to-End
// =============================================================================

#[test]
fn audit08_fork7_non_utf8_webauthn_rpid_wire_updateauth_snapshot_and_recovery() {
    let non_utf8_rpid: Vec<u8> = vec![0xFF, 0xFE, b'x', b'.', b't', b'e', b's', b't'];
    assert!(std::str::from_utf8(&non_utf8_rpid).is_err());

    let r1_sk = [0x37u8; 32];
    let tx_digest = Checksum256::from_bytes([0xA7; 32]);

    // 1. Build raw non-UTF-8 client_json & auth_data and verify `recover_webauthn` recovers exact non-UTF-8 `rpid`!
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(sha256(&non_utf8_rpid).as_bytes());
    auth_data.push(0x01); // USER_PRESENCE_PRESENT
    auth_data.extend_from_slice(&0u32.to_be_bytes());

    let mut client_json = Vec::new();
    client_json.extend_from_slice(br#"{"origin":"https://"#);
    client_json.extend_from_slice(&non_utf8_rpid);
    client_json.extend_from_slice(br#"","type":"webauthn.get","challenge":""#);
    client_json.extend_from_slice(base64url_encode_nopad(tx_digest.as_bytes()).as_bytes());
    client_json.extend_from_slice(br#""}"#);

    let client_hash = sha256(&client_json);
    let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
    signed_msg.extend_from_slice(&auth_data);
    signed_msg.extend_from_slice(client_hash.as_bytes());
    let signed_digest = sha256(&signed_msg);
    let compact = sign_r1_compact(&r1_sk, &signed_digest).expect("sign R1");
    let expected_r1_pk = recover_r1(&signed_digest, &compact).expect("recover R1");

    let wa_sig = WireWebAuthnSignature {
        compact_signature: compact,
        auth_data,
        client_json,
    };
    let recovered_bytes = recover_webauthn(&tx_digest, &wa_sig.to_fc_bytes().unwrap())
        .expect("recover non-UTF-8 rpid");
    let recovered_wa = WireWebAuthnPublicKey::from_fc_bytes(&recovered_bytes).unwrap();
    assert_eq!(recovered_wa.key_data, expected_r1_pk);
    assert_eq!(recovered_wa.user_verification_type, 1);
    assert_eq!(recovered_wa.rpid, non_utf8_rpid);

    // 2. Wire encode/decode round-trip for non-UTF-8 `rpid`, AND reject empty `rpid`!
    let wire_pk = WirePublicKey::WebAuthn(recovered_wa.clone());
    let encoded_pk = wire_pk.to_fc_bytes().unwrap();
    let decoded_pk = WirePublicKey::from_fc_bytes(&encoded_pk)
        .expect("Fork #7: wire decode MUST accept non-UTF-8 rpid");
    assert_eq!(decoded_pk, wire_pk);

    let empty_rpid_pk = WireWebAuthnPublicKey {
        key_data: expected_r1_pk,
        user_verification_type: 1,
        rpid: vec![],
    };
    assert!(
        WireWebAuthnPublicKey::from_fc_bytes(&empty_rpid_pk.to_fc_bytes().unwrap()).is_err(),
        "Fork #7: empty WebAuthn rpid MUST be rejected (elliptic_webauthn.cpp:276-278)"
    );

    // 3. E2E `eosio::updateauth` storing non-UTF-8 WebAuthn `rpid` inside `SavannaChainController`,
    //    then exporting to a v8 snapshot AND reloading into a fresh `ChainState`!
    let mut h = build_harness_with_spec(default_test_spec());
    let alice = n("alice");
    let active = well_known_name("active");
    let wa_perm = n("waperm");
    let rec = h.sign_receipt(
        h.make_trx(vec![mk_updateauth_action(
            alice,
            wa_perm,
            active,
            &single_key_auth(wire_pk.clone()),
            PermissionLevel {
                actor: alice,
                permission: active,
            },
        )]),
        &[h.alice_sk],
    );
    h.apply_block_with_receipts(vec![rec])
        .expect("Fork #7: updateauth with non-UTF-8 WebAuthn rpid MUST succeed");

    let stored_perm = get_chain_permission(h.controller.state(), alice.as_u64(), wa_perm.as_u64())
        .unwrap()
        .expect("waperm must exist");
    assert_eq!(stored_perm.auth.keys[0].key, wire_pk);

    // Export to Spring v8 snapshot & reload into fresh ChainState -> exact non-UTF-8 `rpid` preserved!
    let mut snap_bytes = Vec::new();
    h.controller
        .state()
        .export_to_v8_snapshot_writer(&mut snap_bytes)
        .expect("export v8 snapshot with non-UTF-8 rpid MUST succeed");

    let mut reloaded = ChainState::new_in_memory(ReversibleLimits::default());
    reloaded
        .load_from_v8_snapshot(SnapshotInput::Bytes(&snap_bytes))
        .expect("reload v8 snapshot with non-UTF-8 rpid MUST succeed");
    let reloaded_perm = get_chain_permission(&reloaded, alice.as_u64(), wa_perm.as_u64())
        .unwrap()
        .expect("reloaded waperm must exist");
    assert_eq!(
        reloaded_perm.auth.keys[0].key, wire_pk,
        "Fork #7: non-UTF-8 WebAuthn rpid must survive snapshot export/reload byte-for-byte"
    );
}

// =============================================================================
// Test 8: Audit #08 Fork #8 — Alcor `ED` Non-Canonical/Small-Order Accepted,
//         `EM` Off-Curve Rejected
// =============================================================================

#[test]
fn audit08_fork8_alcor_ed_accepts_non_canonical_and_small_order_keys_while_em_rejects_off_curve() {
    let alcor_spec = ChainSpec::from_toml_str(include_str!("../../../../specs/alcor-testnet.toml"))
        .expect("parse alcor-testnet.toml");
    let mut alcor = build_harness_with_spec(alcor_spec);

    let alice = n("alice");
    let active = well_known_name("active");
    let alice_active = PermissionLevel {
        actor: alice,
        permission: active,
    };

    // Small-order Ed25519 identity point `[0x01, 0, ...]` & non-canonical `[0xFF; 32]` (y >= p)!
    let mut small_order_ed = [0u8; 32];
    small_order_ed[0] = 0x01;
    let non_canonical_ed = [0xFFu8; 32];

    let small_ed_auth = single_key_auth(WirePublicKey::Ed(small_order_ed));
    let noncanon_ed_auth = single_key_auth(WirePublicKey::Ed(non_canonical_ed));

    // 1. `newaccount` + `updateauth` on Alcor MUST ACCEPT both small-order & non-canonical 32B `ED` keys!
    let rec_ed_ok = alcor.sign_receipt(
        alcor.make_trx(vec![
            mk_newaccount_action(
                alice,
                n("edacct1"),
                &small_ed_auth,
                &noncanon_ed_auth,
                alice_active,
            ),
            mk_updateauth_action(alice, n("edperm"), active, &noncanon_ed_auth, alice_active),
        ]),
        &[alcor.alice_sk],
    );
    alcor.apply_block_with_receipts(vec![rec_ed_ok]).expect(
        "Fork #8: Alcor ED authority storage MUST accept small-order & non-canonical 32B ED keys",
    );

    // 2. Off-curve / invalid-prefix `EM` keys MUST STILL BE REJECTED on Alcor!
    let bad_em_prefix = WirePublicKey::Em([0x04u8; 33]);
    let mut bad_em_off_curve = [0xFFu8; 33];
    bad_em_off_curve[0] = 0x02; // x = 2^256 - 1 >= secp256k1 p -> invalid curve point!
    let bad_em_off_curve = WirePublicKey::Em(bad_em_off_curve);

    for bad_em in [bad_em_prefix, bad_em_off_curve] {
        let bad_auth = single_key_auth(bad_em);
        let rec_bad_upd = alcor.sign_receipt(
            alcor.make_trx(vec![mk_updateauth_action(
                alice,
                n("emperm"),
                active,
                &bad_auth,
                alice_active,
            )]),
            &[alcor.alice_sk],
        );
        assert!(
            alcor.apply_block_with_receipts(vec![rec_bad_upd]).is_err(),
            "Fork #8: Alcor EM MUST still reject invalid/off-curve secp256k1 key in updateauth"
        );

        let rec_bad_new = alcor.sign_receipt(
            alcor.make_trx(vec![mk_newaccount_action(
                alice,
                n("emacct1"),
                &bad_auth,
                &bad_auth,
                alice_active,
            )]),
            &[alcor.alice_sk],
        );
        assert!(
            alcor.apply_block_with_receipts(vec![rec_bad_new]).is_err(),
            "Fork #8: Alcor EM MUST still reject invalid/off-curve secp256k1 key in newaccount"
        );
    }

    // 3. On a standard non-Alcor chain (ED NOT enabled in `ChainSpec`), `ED` authority MUST be rejected!
    let mut std_chain = build_harness_with_spec(default_test_spec());
    let rec_std_ed = std_chain.sign_receipt(
        std_chain.make_trx(vec![mk_updateauth_action(
            alice,
            n("edperm"),
            active,
            &small_ed_auth,
            alice_active,
        )]),
        &[std_chain.alice_sk],
    );
    assert!(
        std_chain
            .apply_block_with_receipts(vec![rec_std_ed])
            .is_err(),
        "non-Alcor chain MUST reject ED authority key when ED is not enabled in ChainSpec"
    );
}

// =============================================================================
// Test 9: SHiP 3-Phase Row Ordering (`modified -> removed -> created`)
// =============================================================================

fn build_ship_3phase_contract() -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();

    // Types:
    //  0: (i64, i64, i64) -> ()                     [apply]
    //  1: (i64, i64, i64, i64, i32, i32) -> i32     [db_store_i64]
    //  2: (i64, i64, i64, i64) -> i32               [db_find_i64]
    //  3: (i32, i64, i32, i32) -> ()                [db_update_i64]
    //  4: (i32) -> ()                               [db_remove_i64]
    let mut type_sec = Vec::new();
    push_leb_u32(&mut type_sec, 5);
    push_func_type(&mut type_sec, &[TY_I64, TY_I64, TY_I64], &[]);
    push_func_type(
        &mut type_sec,
        &[TY_I64, TY_I64, TY_I64, TY_I64, TY_I32, TY_I32],
        &[TY_I32],
    );
    push_func_type(&mut type_sec, &[TY_I64, TY_I64, TY_I64, TY_I64], &[TY_I32]);
    push_func_type(&mut type_sec, &[TY_I32, TY_I64, TY_I32, TY_I32], &[]);
    push_func_type(&mut type_sec, &[TY_I32], &[]);
    push_section(&mut wasm, SEC_TYPE, &type_sec);

    let mut imp_sec = Vec::new();
    push_leb_u32(&mut imp_sec, 4);
    push_import_func(&mut imp_sec, "env", "db_store_i64", 1); // 0
    push_import_func(&mut imp_sec, "env", "db_find_i64", 2); // 1
    push_import_func(&mut imp_sec, "env", "db_update_i64", 3); // 2
    push_import_func(&mut imp_sec, "env", "db_remove_i64", 4); // 3
    push_section(&mut wasm, SEC_IMPORT, &imp_sec);

    // func 4 = apply
    let mut func_sec = Vec::new();
    push_leb_u32(&mut func_sec, 1);
    push_leb_u32(&mut func_sec, 0);
    push_section(&mut wasm, SEC_FUNCTION, &func_sec);

    let mut mem_sec = Vec::new();
    push_leb_u32(&mut mem_sec, 1);
    mem_sec.push(0x01);
    push_leb_u32(&mut mem_sec, 1);
    push_leb_u32(&mut mem_sec, 1);
    push_section(&mut wasm, SEC_MEMORY, &mem_sec);

    let mut exp_sec = Vec::new();
    push_leb_u32(&mut exp_sec, 2);
    push_str(&mut exp_sec, "memory");
    exp_sec.push(0x02);
    push_leb_u32(&mut exp_sec, 0);
    push_str(&mut exp_sec, "apply");
    exp_sec.push(0x00);
    push_leb_u32(&mut exp_sec, 4);
    push_section(&mut wasm, SEC_EXPORT, &exp_sec);

    let tbl = n("rows").as_u64() as i64;
    let mut ops = Vec::new();

    // "seed": store pk = 10, 20, 30, 40 with "OLD!" (at offset 16)
    push_local_get(&mut ops, 2);
    push_i64_const(&mut ops, n("seed").as_u64() as i64);
    ops.push(0x51);
    ops.push(0x04);
    ops.push(0x40);
    {
        for pk in [10i64, 20, 30, 40] {
            push_local_get(&mut ops, 0);
            push_i64_const(&mut ops, tbl);
            push_local_get(&mut ops, 0);
            push_i64_const(&mut ops, pk);
            push_i32_const(&mut ops, 16);
            push_i32_const(&mut ops, 4);
            push_call(&mut ops, 0);
            ops.push(0x1A);
        }
        ops.push(0x0F);
    }
    ops.push(0x0B);

    // "mutate": verifies BOTH 3-phase ordering (`modified -> removed -> created`) AND exact
    // Spring `chainbase::undo_index` LIFO ordering (`undo_index.hpp:755-774,843-856`):
    //   1. CREATE pk = 1, then pk = 2 ("NEW!") — chronologically first, yet emitted LAST in Phase 3 (`1, 2`)
    //   2. MODIFY pk = 10 ("MOD!"), then MODIFY pk = 20 ("MOD!"), then re-MODIFY pk = 10 ("MO2!")
    //      -> Phase 1 MUST emit LIFO by FIRST modification: `20 ("MOD!"), 10 ("MO2!")`!
    //   3. REMOVE pk = 30, then REMOVE pk = 40
    //      -> Phase 2 MUST emit LIFO by removal: `40 ("OLD!"), 30 ("OLD!")`!
    push_local_get(&mut ops, 2);
    push_i64_const(&mut ops, n("mutate").as_u64() as i64);
    ops.push(0x51);
    ops.push(0x04);
    ops.push(0x40);
    {
        for pk in [1i64, 2] {
            push_local_get(&mut ops, 0);
            push_i64_const(&mut ops, tbl);
            push_local_get(&mut ops, 0);
            push_i64_const(&mut ops, pk);
            push_i32_const(&mut ops, 32); // "NEW!"
            push_i32_const(&mut ops, 4);
            push_call(&mut ops, 0);
            ops.push(0x1A);
        }
        // Modify pk = 10 ("MOD!"), then pk = 20 ("MOD!"), then re-modify pk = 10 ("MO2!")
        for (pk, val_off) in [(10i64, 48i32), (20i64, 48i32), (10i64, 64i32)] {
            push_local_get(&mut ops, 0);
            push_local_get(&mut ops, 0);
            push_i64_const(&mut ops, tbl);
            push_i64_const(&mut ops, pk);
            push_call(&mut ops, 1);
            push_local_get(&mut ops, 0);
            push_i32_const(&mut ops, val_off);
            push_i32_const(&mut ops, 4);
            push_call(&mut ops, 2);
        }
        // Remove pk = 30, then pk = 40
        for pk in [30i64, 40] {
            push_local_get(&mut ops, 0);
            push_local_get(&mut ops, 0);
            push_i64_const(&mut ops, tbl);
            push_i64_const(&mut ops, pk);
            push_call(&mut ops, 1);
            push_call(&mut ops, 3);
        }
        ops.push(0x0F);
    }
    ops.push(0x0B);

    // "remten": explicitly removes pk = 10 then pk = 20 (MUST emit LIFO: 20, 10)
    // and creates pk = 100 then pk = 200 (MUST emit ascending: 100, 200).
    push_local_get(&mut ops, 2);
    push_i64_const(&mut ops, n("remten").as_u64() as i64);
    ops.push(0x51);
    ops.push(0x04);
    ops.push(0x40);
    {
        for pk in [10i64, 20] {
            push_local_get(&mut ops, 0);
            push_local_get(&mut ops, 0);
            push_i64_const(&mut ops, tbl);
            push_i64_const(&mut ops, pk);
            push_call(&mut ops, 1);
            push_call(&mut ops, 3);
        }
        for pk in [100i64, 200] {
            push_local_get(&mut ops, 0);
            push_i64_const(&mut ops, tbl);
            push_local_get(&mut ops, 0);
            push_i64_const(&mut ops, pk);
            push_i32_const(&mut ops, 32); // "NEW!"
            push_i32_const(&mut ops, 4);
            push_call(&mut ops, 0);
            ops.push(0x1A);
        }
        ops.push(0x0F);
    }
    ops.push(0x0B);

    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 1);
    push_body(&mut code_sec, &[], &ops);
    push_section(&mut wasm, SEC_CODE, &code_sec);

    let mut data_sec = Vec::new();
    push_leb_u32(&mut data_sec, 4);
    push_data_segment(&mut data_sec, 16, b"OLD!");
    push_data_segment(&mut data_sec, 32, b"NEW!");
    push_data_segment(&mut data_sec, 48, b"MOD!");
    push_data_segment(&mut data_sec, 64, b"MO2!");
    push_section(&mut wasm, SEC_DATA, &data_sec);

    wasm
}

#[test]
fn audit08_ship_three_phase_modified_removed_created_row_order() {
    let mut h = build_harness_with_spec(default_test_spec());
    let alice = n("alice");
    let alice_active = PermissionLevel {
        actor: alice,
        permission: well_known_name("active"),
    };
    let wasm = build_ship_3phase_contract();

    // Block 101: deploy contract and seed pk = 10, 20, 30, 40.
    let rec101 = h.sign_receipt(
        h.make_trx(vec![
            mk_setcode_action(alice, &wasm, alice_active),
            Action {
                account: alice,
                name: n("seed"),
                authorization: vec![alice_active],
                data: vec![],
            },
        ]),
        &[h.alice_sk],
    );
    h.apply_block_with_receipts(vec![rec101])
        .expect("Block 101 deploy + seed MUST succeed");

    let decode_contract_rows =
        |out: &antelope_chain::DetailedBlockOutcome| -> Vec<(bool, u64, Vec<u8>)> {
            let contract_row = out
                .ship_deltas
                .tables
                .iter()
                .find(|t| t.name == "contract_row")
                .expect("block must emit contract_row SHiP delta");
            // `serialization.hpp:232-240`:
            // ver(1) | code(8) | scope(8) | table(8) | pk(8) | payer(8) | len(1) | val(4)
            contract_row
                .rows
                .iter()
                .map(|r| {
                    let pk = u64::from_le_bytes(r.data[25..33].try_into().unwrap());
                    let val_len = r.data[41] as usize;
                    let val = r.data[42..42 + val_len].to_vec();
                    (r.present, pk, val)
                })
                .collect()
        };

    // Block 102: create(1, 2), modify(10, 20, 10 again), remove(30, 40) in one block!
    let rec102 = h.sign_receipt(
        h.make_trx(vec![Action {
            account: alice,
            name: n("mutate"),
            authorization: vec![alice_active],
            data: vec![],
        }]),
        &[h.alice_sk],
    );
    let out102 = h
        .apply_block_with_receipts(vec![rec102])
        .expect("Block 102 mixed mutate MUST succeed");

    // Spring `create_deltas.cpp:117-130` & `undo_index.hpp:755-774,843-856`:
    //   Phase 1 (modified, LIFO by FIRST mod): pk=20 ("MOD!"), pk=10 ("MO2!")
    //   Phase 2 (removed,  LIFO by removal):   pk=40 ("OLD!"), pk=30 ("OLD!")
    //   Phase 3 (created,  ascending ID/PK):   pk=1  ("NEW!"), pk=2  ("NEW!")
    assert_eq!(
        decode_contract_rows(&out102),
        vec![
            (true, 20, b"MOD!".to_vec()),
            (true, 10, b"MO2!".to_vec()),
            (false, 40, b"OLD!".to_vec()),
            (false, 30, b"OLD!".to_vec()),
            (true, 1, b"NEW!".to_vec()),
            (true, 2, b"NEW!".to_vec()),
        ],
        "SHiP rows MUST follow Spring 3-phase + LIFO order (modified LIFO -> removed LIFO -> created ascending)"
    );

    // Block 103: explicitly remove pk=10 then pk=20 -> emits 20, 10; create pk=100 then pk=200 -> emits 100, 200!
    let rec103 = h.sign_receipt(
        h.make_trx(vec![Action {
            account: alice,
            name: n("remten"),
            authorization: vec![alice_active],
            data: vec![],
        }]),
        &[h.alice_sk],
    );
    let out103 = h
        .apply_block_with_receipts(vec![rec103])
        .expect("Block 103 remten MUST succeed");
    assert_eq!(
        decode_contract_rows(&out103),
        vec![
            (false, 20, b"MOD!".to_vec()),
            (false, 10, b"MO2!".to_vec()),
            (true, 100, b"NEW!".to_vec()),
            (true, 200, b"NEW!".to_vec()),
        ],
        "removing pk=10 then pk=20 MUST emit LIFO (20, 10), and creating 100 then 200 MUST emit (100, 200)"
    );
}

// =============================================================================
// Test 10: Safety #3 — `mod_exp` Speculative Guards vs. Non-Speculative Replay
// =============================================================================

#[test]
fn audit08_safety3_mod_exp_speculative_guards_vs_non_speculative_validation() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let features = FeatureSet::all_savanna_active(1);
    let dummy_act = Action {
        account: n("alice"),
        name: n("math"),
        authorization: vec![],
        data: vec![],
    };
    let dummy_trx = Transaction {
        header: TransactionHeader {
            expiration: 10_000,
            ref_block_num: 0,
            ref_block_prefix: 0,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        },
        context_free_actions: vec![],
        actions: vec![dummy_act.clone()],
        transaction_extensions: vec![],
    };

    let run_mod_exp = |state: &mut ChainState<MemBackend>,
                       speculative: bool,
                       base: &[u8],
                       exp: &[u8],
                       modulus: &[u8]|
     -> Result<(u64, Vec<u8>), antelope_host::HostError> {
        let params = ApplyActionParams {
            features: &features,
            timing: TimingSpec::ANTELOPE_500MS,
            active_producers: &[],
            last_proposed_producers: &[],
            next_proposer_version: 1,
            receiver: n("alice"),
            act: &dummy_act,
            sender: Name::EMPTY,
            context_free: false,
            privileged: false,
            read_only: false,
            is_speculative_block: speculative,
            block_num: 101,
            pending_block_time_us: 1_000_000_000,
            publication_time_us: 1_000_000_000,
            trx: &dummy_trx,
            context_free_data: &[],
            max_action_return_value_size: 256,
            max_inline_action_size: 524_288,
            max_authority_depth: 6,
            max_transaction_delay_sec: 3600,
            contracts_console: false,
            already_notified: BTreeSet::new(),
        };
        let backend = ApplyHostBackend::new(state, params).with_speculative_block(speculative);
        assert_eq!(backend.is_speculative_block(), speculative);
        let mut rt = HostRuntime::new(backend);

        let mut mem = vec![0u8; 65_536];
        let mut cursor = 64usize;
        let bp = cursor;
        mem[bp..bp + base.len()].copy_from_slice(base);
        cursor += base.len() + 16;
        let ep = cursor;
        mem[ep..ep + exp.len()].copy_from_slice(exp);
        cursor += exp.len() + 16;
        let mp = cursor;
        mem[mp..mp + modulus.len()].copy_from_slice(modulus);
        cursor += modulus.len() + 16;
        let op = cursor;
        let out_len = modulus.len();

        let rc = rt
            .dispatch(
                "mod_exp",
                &[
                    bp as u64,
                    base.len() as u64,
                    ep as u64,
                    exp.len() as u64,
                    mp as u64,
                    modulus.len() as u64,
                    op as u64,
                    out_len as u64,
                ],
                Some(&mut mem),
            )?
            .unwrap();
        Ok((rc, mem[op..op + out_len].to_vec()))
    };

    // Case 1: `exp.len() > max(base.len(), modulus.len())` (base=4B, mod=4B, exp=5B):
    //   2^(0x00_0000_0003) mod 11 == 8 (5-byte exp with leading zeros still has exp.len() == 5 > 4!).
    let base_4 = [0u8, 0, 0, 2];
    let exp_5 = [0u8, 0, 0, 0, 3];
    let mod_4 = [0u8, 0, 0, 11];
    assert!(
        run_mod_exp(&mut state, true, &base_4, &exp_5, &mod_4).is_err(),
        "Safety #3: speculative mod_exp MUST reject exp.len() > max(base.len(), mod.len())"
    );
    let (rc1, out1) = run_mod_exp(&mut state, false, &base_4, &exp_5, &mod_4).expect(
        "Safety #3: non-speculative mod_exp MUST allow exp.len() > max(base.len(), mod.len())",
    );
    assert_eq!(rc1, 0);
    assert_eq!(out1, [0u8, 0, 0, 8]);

    // Case 2: Exact `ceil_log2` boundary (`crypto.cpp:15-21,168-175`):
    //   - `base = 257B`, `mod = 257B` -> `ceil_log2(257) = 9`, `8 * 9 = 72`.
    //   - `exp = 64B` -> `ceil_log2(64) = 6`, `5 * 6 = 30` -> `30 + 72 = 102 <= 106` -> ACCEPTED when speculative!
    //   - `exp = 65B` -> `ceil_log2(65) = 7`, `5 * 7 = 35` -> `35 + 72 = 107 > 106`  -> REJECTED when speculative, ACCEPTED when non-speculative!
    let mut base_257 = vec![0u8; 257];
    base_257[256] = 2;
    let mut mod_257 = vec![0u8; 257];
    mod_257[256] = 13;
    let mut exp_64 = vec![0u8; 64];
    exp_64[63] = 5; // 2^5 mod 13 = 32 mod 13 = 6
    let mut exp_65 = vec![0u8; 65];
    exp_65[64] = 5;

    let (rc_ok, out_ok) = run_mod_exp(&mut state, true, &base_257, &exp_64, &mod_257)
        .expect("Safety #3: speculative bit_calc=102 <= 106 MUST succeed");
    assert_eq!(rc_ok, 0);
    assert_eq!(out_ok[256], 6);

    assert!(
        run_mod_exp(&mut state, true, &base_257, &exp_65, &mod_257).is_err(),
        "Safety #3: speculative bit_calc=107 > 106 MUST be rejected"
    );

    let (rc_nonspec, out_nonspec) = run_mod_exp(&mut state, false, &base_257, &exp_65, &mod_257)
        .expect("Safety #3: non-speculative bit_calc=107 MUST succeed cleanly");
    assert_eq!(rc_nonspec, 0);
    assert_eq!(out_nonspec[256], 6);
}

// =============================================================================
// Test 11: Signed-Block Header `protocol_feature_activation` Validation
//          (`controller.cpp:3273-3333,3692-3754,4293-4304`)
// =============================================================================

/// Clean-room privileged `eosio` contract: on action `"preact"`, reads the 32-byte
/// feature digest from action data into linear memory offset 0 and invokes
/// `env.preactivate_feature(0)`. All other actions (including `onblock`) are no-ops.
fn build_preactivate_feature_contract() -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();

    // Types:
    //  0: (i64, i64, i64) -> ()   [apply]
    //  1: (i32, i32) -> i32       [env.read_action_data]
    //  2: (i32) -> ()             [env.preactivate_feature]
    let mut type_sec = Vec::new();
    push_leb_u32(&mut type_sec, 3);
    push_func_type(&mut type_sec, &[TY_I64, TY_I64, TY_I64], &[]);
    push_func_type(&mut type_sec, &[TY_I32, TY_I32], &[TY_I32]);
    push_func_type(&mut type_sec, &[TY_I32], &[]);
    push_section(&mut wasm, SEC_TYPE, &type_sec);

    let mut imp_sec = Vec::new();
    push_leb_u32(&mut imp_sec, 2);
    push_import_func(&mut imp_sec, "env", "read_action_data", 1); // func 0
    push_import_func(&mut imp_sec, "env", "preactivate_feature", 2); // func 1
    push_section(&mut wasm, SEC_IMPORT, &imp_sec);

    // func 2: apply
    let mut func_sec = Vec::new();
    push_leb_u32(&mut func_sec, 1);
    push_leb_u32(&mut func_sec, 0);
    push_section(&mut wasm, SEC_FUNCTION, &func_sec);

    let mut mem_sec = Vec::new();
    push_leb_u32(&mut mem_sec, 1);
    mem_sec.push(0x01);
    push_leb_u32(&mut mem_sec, 1);
    push_leb_u32(&mut mem_sec, 1);
    push_section(&mut wasm, SEC_MEMORY, &mem_sec);

    let mut exp_sec = Vec::new();
    push_leb_u32(&mut exp_sec, 2);
    push_str(&mut exp_sec, "memory");
    exp_sec.push(0x02);
    push_leb_u32(&mut exp_sec, 0);
    push_str(&mut exp_sec, "apply");
    exp_sec.push(0x00);
    push_leb_u32(&mut exp_sec, 2);
    push_section(&mut wasm, SEC_EXPORT, &exp_sec);

    let mut ops = Vec::new();
    push_local_get(&mut ops, 2); // action
    push_i64_const(&mut ops, n("preact").as_u64() as i64);
    ops.push(0x51); // i64.eq
    ops.push(0x04); // if
    ops.push(0x40);
    {
        // Use non-null linear memory offset `64` (Spring rejects null pointer `0` for `legacy_ptr`).
        push_i32_const(&mut ops, 64);
        push_i32_const(&mut ops, 32);
        push_call(&mut ops, 0); // read_action_data(64, 32)
        ops.push(0x1A); // drop
        push_i32_const(&mut ops, 64);
        push_call(&mut ops, 1); // preactivate_feature(64)
    }
    ops.push(0x0B); // end

    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 1);
    push_body(&mut code_sec, &[], &ops);
    push_section(&mut wasm, SEC_CODE, &code_sec);

    wasm
}

#[test]
fn audit08_header_protocol_feature_activation_spring_validation_and_preactivation_flow() {
    // Seed an explicit non-empty initial activation set (`ONLY_LINK_TO_EXISTING_PERMISSION`)
    // so `SavannaChainController::from_chain_state` reconstructs the exact active `FeatureSet`
    // rather than falling back to `all_savanna_active`.
    let mut h = build_harness_with_spec_and_features(
        default_test_spec(),
        &[ProtocolFeature::OnlyLinkToExistingPermission],
    );
    let eosio_active = PermissionLevel {
        actor: EOSIO_ACCOUNT,
        permission: well_known_name("active"),
    };
    let wasm = build_preactivate_feature_contract();

    let preact_feat = ProtocolFeature::PreactivateFeature.default_digest();
    let only_link = ProtocolFeature::OnlyLinkToExistingPermission.default_digest();
    let get_sender = ProtocolFeature::GetSender.default_digest();
    let replace_def = ProtocolFeature::ReplaceDeferred.default_digest();
    let no_dup_def = ProtocolFeature::NoDuplicateDeferredId.default_digest();
    let bogus_digest = Checksum256::from_bytes([0xDE; 32]);

    assert!(
        h.controller
            .features()
            .is_activated(ProtocolFeature::OnlyLinkToExistingPermission)
    );
    assert!(
        !h.controller
            .features()
            .is_activated(ProtocolFeature::PreactivateFeature)
    );
    assert!(
        !h.controller
            .features()
            .is_activated(ProtocolFeature::ReplaceDeferred)
    );
    assert!(
        !h.controller
            .features()
            .is_activated(ProtocolFeature::NoDuplicateDeferredId)
    );

    // 1. Unrecognized digest in signed block header MUST BE REJECTED (`controller.cpp:3703-3705`).
    assert!(
        h.apply_block_with_receipts_and_activations(vec![], vec![bogus_digest])
            .is_err(),
        "block header activating unrecognized protocol feature digest MUST be rejected"
    );
    assert_eq!(h.controller.header_state().block_num(), 100);

    // 2. Already-activated digest (`ONLY_LINK_TO_EXISTING_PERMISSION`) in block header MUST BE REJECTED.
    assert!(
        h.apply_block_with_receipts_and_activations(vec![], vec![only_link])
            .is_err(),
        "block header re-activating already-activated protocol feature MUST be rejected"
    );
    assert_eq!(h.controller.header_state().block_num(), 100);

    // 3. Activating a feature that requires preactivation (`GET_SENDER`)
    //    without prior preactivation MUST BE REJECTED (`controller.cpp:3293-3296`).
    assert!(
        h.apply_block_with_receipts_and_activations(vec![], vec![get_sender])
            .is_err(),
        "block header activating preactivation-required feature without prior preactivation MUST be rejected"
    );
    assert_eq!(h.controller.header_state().block_num(), 100);

    // 4. `PREACTIVATE_FEATURE` has `preactivation_required == false` (`protocol_feature_manager.cpp:28`):
    //    Block 101 activates `PREACTIVATE_FEATURE` in its header AND deploys the `preact` contract on `eosio`!
    let rec_deploy = h.sign_receipt(
        h.make_trx(vec![mk_setcode_action(EOSIO_ACCOUNT, &wasm, eosio_active)]),
        &[h.producer_sk],
    );
    h.apply_block_with_receipts_and_activations(vec![rec_deploy], vec![preact_feat])
        .expect("Block 101 activating PREACTIVATE_FEATURE in header MUST succeed");
    assert_eq!(h.controller.header_state().block_num(), 101);
    assert!(
        h.controller
            .features()
            .is_activated(ProtocolFeature::PreactivateFeature)
    );
    assert!(
        h.controller
            .header_state()
            .activated_protocol_features()
            .contains(&preact_feat),
        "header_state must record newly activated PREACTIVATE_FEATURE"
    );
    let pso_101 = h.controller.state().get_protocol_state().unwrap().unwrap();
    assert!(
        pso_101
            .activated_protocol_features
            .iter()
            .any(|f| f.feature_digest == *preact_feat.as_bytes() && f.activation_block_num == 101),
        "protocol_state_object must record (PREACTIVATE_FEATURE, 101)"
    );

    // 5. Re-activating newly activated `PREACTIVATE_FEATURE` in Block 102 header MUST BE REJECTED (`controller.cpp:3722-3726`).
    assert!(
        h.apply_block_with_receipts_and_activations(vec![], vec![preact_feat])
            .is_err(),
        "block header re-activating already-activated PREACTIVATE_FEATURE MUST be rejected"
    );
    assert_eq!(h.controller.header_state().block_num(), 101);

    // 5. Block 102 calls `preactivate_feature` for `ReplaceDeferred` AND `NoDuplicateDeferredId`
    //    (`NoDuplicateDeferredId` depends on `ReplaceDeferred`).
    let rec_preact = h.sign_receipt(
        h.make_trx(vec![
            Action {
                account: EOSIO_ACCOUNT,
                name: n("preact"),
                authorization: vec![eosio_active],
                data: replace_def.as_bytes().to_vec(),
            },
            Action {
                account: EOSIO_ACCOUNT,
                name: n("preact"),
                authorization: vec![eosio_active],
                data: no_dup_def.as_bytes().to_vec(),
            },
        ]),
        &[h.producer_sk],
    );
    h.apply_block_with_receipts(vec![rec_preact])
        .expect("Block 102 preactivating ReplaceDeferred + NoDuplicateDeferredId MUST succeed");
    assert_eq!(h.controller.header_state().block_num(), 102);
    let pso_102 = h.controller.state().get_protocol_state().unwrap().unwrap();
    assert_eq!(
        pso_102.preactivated_protocol_features,
        vec![*replace_def.as_bytes(), *no_dup_def.as_bytes()],
        "Block 102 must persist both preactivated digests in protocol_state_object"
    );

    // 6. Block 103 negative cases while `preactivated_protocol_features` is non-empty:
    //    6a. Empty header activation list -> MUST BE REJECTED (`controller.cpp:3321-3323`)!
    assert!(
        h.apply_block_with_receipts_and_activations(vec![], vec![])
            .is_err(),
        "Block 103 with empty header activation list MUST be rejected when prior block preactivated features"
    );
    //    6b. Partial/incomplete activation list (missing `NoDuplicateDeferredId`) -> MUST BE REJECTED!
    assert!(
        h.apply_block_with_receipts_and_activations(vec![], vec![replace_def])
            .is_err(),
        "Block 103 with incomplete header activation list MUST be rejected"
    );
    //    6c. Out-of-order dependency list (`[NoDuplicateDeferredId, ReplaceDeferred]`) -> MUST BE REJECTED
    //        (`controller.cpp:3728-3740`: dependency must already be active or appear EARLIER in the list)!
    assert!(
        h.apply_block_with_receipts_and_activations(vec![], vec![no_dup_def, replace_def])
            .is_err(),
        "Block 103 with out-of-order dependencies in header MUST be rejected"
    );
    //    6d. Both preactivated digests PLUS an unrecognized digest -> MUST BE REJECTED!
    assert!(
        h.apply_block_with_receipts_and_activations(
            vec![],
            vec![replace_def, no_dup_def, bogus_digest]
        )
        .is_err(),
        "Block 103 header containing unrecognized extra digest MUST be rejected"
    );
    //    6e. Both preactivated digests PLUS an already-activated digest -> MUST BE REJECTED!
    assert!(
        h.apply_block_with_receipts_and_activations(
            vec![],
            vec![replace_def, no_dup_def, preact_feat]
        )
        .is_err(),
        "Block 103 header containing already-activated extra digest MUST be rejected"
    );
    // Verify none of the rejected Block 103 attempts mutated head or cleared preactivated features!
    assert_eq!(h.controller.header_state().block_num(), 102);
    assert_eq!(
        h.controller
            .state()
            .get_protocol_state()
            .unwrap()
            .unwrap()
            .preactivated_protocol_features
            .len(),
        2,
        "rejected Block 103 attempts must leave preactivated_protocol_features intact"
    );

    // 7. Block 103 positive case: valid dependency order `[ReplaceDeferred, NoDuplicateDeferredId]`
    //    activates ALL preactivated features -> MUST SUCCEED and clear `preactivated_protocol_features`!
    h.apply_block_with_receipts_and_activations(vec![], vec![replace_def, no_dup_def])
        .expect(
            "Block 103 activating all preactivated features in valid dependency order MUST succeed",
        );
    assert_eq!(h.controller.header_state().block_num(), 103);
    assert!(
        h.controller
            .features()
            .is_activated(ProtocolFeature::ReplaceDeferred)
    );
    assert!(
        h.controller
            .features()
            .is_activated(ProtocolFeature::NoDuplicateDeferredId)
    );
    let active_hdr = h.controller.header_state().activated_protocol_features();
    assert!(active_hdr.contains(&replace_def));
    assert!(active_hdr.contains(&no_dup_def));

    let pso_103 = h.controller.state().get_protocol_state().unwrap().unwrap();
    assert!(
        pso_103.preactivated_protocol_features.is_empty(),
        "protocol_state_object.preactivated_protocol_features MUST be cleared upon activation (controller.cpp:3327)"
    );
    assert!(
        pso_103
            .activated_protocol_features
            .iter()
            .any(|f| f.feature_digest == *replace_def.as_bytes() && f.activation_block_num == 103),
        "protocol_state_object must record (ReplaceDeferred, 103)"
    );
    assert!(
        pso_103
            .activated_protocol_features
            .iter()
            .any(|f| f.feature_digest == *no_dup_def.as_bytes() && f.activation_block_num == 103),
        "protocol_state_object must record (NoDuplicateDeferredId, 103)"
    );

    // 8. Block 104: re-activating `ReplaceDeferred` MUST fail, while an empty-activation block
    //    now succeeds cleanly because `preactivated_protocol_features` is empty!
    assert!(
        h.apply_block_with_receipts_and_activations(vec![], vec![replace_def])
            .is_err(),
        "Block 104 re-activating ReplaceDeferred MUST be rejected"
    );
    h.apply_block_with_receipts(vec![])
        .expect("Block 104 with empty activations MUST succeed once preactivated list is cleared");
    assert_eq!(h.controller.header_state().block_num(), 104);
}

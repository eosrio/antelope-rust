//! Independent Phase 2 Stage 2 adversarial verification suite for `antelope-chain`:
//!
//! 1. Layer 4 `DeltaSink` + SHiP 19-table emission & `index256` 16-byte
//!    half-reversal matching MIT `AntelopeIO/spring`
//!    `libraries/state_history/create_deltas.cpp` & `serialization.hpp`,
//!    plus `account_metadata` delta filtering, deletion (`present = false`),
//!    `to_ship_bytes`/`from_ship_bytes` wire round-trip, and `BlockFinalityData`.
//! 2. `alcor-testnet` (`200 ms` / `30` blocks/round / `epoch_ms = 1735689600000`)
//!    multi-producer slot timing across the slot 29 -> 30 round boundary, plus
//!    `EM` (Ethereum secp256k1 Keccak-256) & `ED` (Ed25519) key/signature
//!    verification — accepted when enabled in `ChainSpec.extensions.key_types`
//!    and strictly rejected when disabled or used as block signing keys.
//! 3. Live multi-block `setcode` + `setabi` + `updateauth` / `linkauth` /
//!    `unlinkauth` / `deleteauth` lifecycle (deploy WASM v1 in block 1, invoke
//!    via newly linked custom permission in block 2, upgrade to WASM v2 + unlink/
//!    delete permission, verify `code_sequence` increments 0 -> 1 -> 2, no stale
//!    WASM cache hit, `set_exact_code` rejection, and deleted permission rejection).
//! 4. Cross-action `wasmi` Store/memory-reuse isolation proof: Action A mutates
//!    4 mutable globals (`i32`/`i64`/`f32`/`f64`), overwrites 2 active data
//!    segments across pages 0 & 1, pollutes uninitialized holes, grows memory
//!    by +3 pages & writes sentinel bytes, shrinks memory (`memory.grow(-1)`),
//!    and also executes a trapping action (`trapit`); Action B on the EXACT
//!    SAME contract MUST observe pristine initial globals, exact active data
//!    segments, `memory.size == 2`, and strictly zeroed pages 0..5 across
//!    intra-tx, cross-tx, post-trap, and cross-block invocations.

use std::collections::BTreeSet;
use std::str::FromStr;

use antelope_chain::authority::{EOSIO_ACCOUNT, validate_authority_key_types_for_spec};
use antelope_chain::trx::{
    NetBillingConfig, bytes_to_net_usage_words, calculate_initial_net_usage,
};
use antelope_chain::{
    Authority, ChainController, ChainPermissionRow, SHIP_TABLE_ORDER, SavannaChainController,
    ShipBlockDeltas, put_chain_permission, recover_transaction_keys_for_spec, well_known_name,
};
use antelope_crypto::{
    BlsPublicKey, CanonicalCheckMode, ED_WIRE_SIGNATURE_LEN, EM_SIGNATURE_LEN,
    bls_public_key_from_secret, bls_secret_key_from_seed, bls_sign, ed25519_public_key_from_seed,
    recover_ed, recover_em, recover_k1, recover_tr, sign_ed_wire, sign_em_compact, sign_k1_compact,
    sign_tr_compact, validate_ed_public_key, validate_em_public_key, verify_em,
};
use antelope_finality::{
    FinalityCore, FinalizerAuthority as FinAuthority, FinalizerPolicy as FinPolicy,
    SavannaBootstrapState,
};
use antelope_primitives::codec::{FcDecode, FcEncode, FcReader, FcSha256Writer, FcWriter};
use antelope_primitives::{
    Action, BlockExtension, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot,
    ChainSpec, Checksum256, CompressionType, DynamicBitset, FinalityExtension, ForkExtensions,
    HeaderExtension, IdentitySpec, KeyWeight, Name, NetworkSpec, PackedTransaction,
    PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule, ProposerPolicy, Qc, QcClaim,
    QcSig, QuorumCertificateExtension, SignedBlock, SignedBlockHeader, SignedTransaction,
    TimingSpec, Transaction, TransactionHeader, TransactionReceipt, TransactionReceiptHeader,
    TransactionReceiptTrx, TransactionStatus, VarUint32, WireBlsPublicKey, WireBlsSignature,
    WirePublicKey, WireSignature,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, BlockSummaryRow, ChainConfig, DynamicGlobalPropertyRow,
    ElasticLimitParameters, GlobalPropertyRow, ProtocolStateRow, Ratio, ResourceLimitsConfigRow,
    ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow, UsageAccumulator,
    WasmConfig as StateWasmConfig,
};
use antelope_state::{
    BlockWriteSet, ChainState, ChainbaseTable, DeltaSink, Key256, MemBackend, ReversibleLimits,
    SINGLETON_KEY, StateError, StorageSlot,
};

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;

// =============================================================================
// Clean-Room WASM 1.0 MVP Binary Builder
// =============================================================================

const WASM_HEADER: [u8; 8] = [0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
const SEC_TYPE: u8 = 1;
const SEC_IMPORT: u8 = 2;
const SEC_FUNCTION: u8 = 3;
const SEC_MEMORY: u8 = 5;
const SEC_GLOBAL: u8 = 6;
const SEC_EXPORT: u8 = 7;
const SEC_CODE: u8 = 10;
const SEC_DATA: u8 = 11;

const TY_I32: u8 = 0x7F;
const TY_I64: u8 = 0x7E;
const TY_F32: u8 = 0x7D;
const TY_F64: u8 = 0x7C;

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

fn push_f32_const(code: &mut Vec<u8>, v: f32) {
    code.push(0x43);
    code.extend_from_slice(&v.to_le_bytes());
}

fn push_f64_const(code: &mut Vec<u8>, v: f64) {
    code.push(0x44);
    code.extend_from_slice(&v.to_le_bytes());
}

fn push_i32_load(code: &mut Vec<u8>, offset: u32) {
    code.push(0x28);
    push_leb_u32(code, 2); // align 4
    push_leb_u32(code, offset);
}

fn push_i64_load(code: &mut Vec<u8>, offset: u32) {
    code.push(0x29);
    push_leb_u32(code, 3); // align 8
    push_leb_u32(code, offset);
}

fn push_i32_store(code: &mut Vec<u8>, offset: u32) {
    code.push(0x36);
    push_leb_u32(code, 2);
    push_leb_u32(code, offset);
}

fn push_i64_store(code: &mut Vec<u8>, offset: u32) {
    code.push(0x37);
    push_leb_u32(code, 3);
    push_leb_u32(code, offset);
}

fn push_call(code: &mut Vec<u8>, func_idx: u32) {
    code.push(0x10);
    push_leb_u32(code, func_idx);
}

fn push_global_get(code: &mut Vec<u8>, idx: u32) {
    code.push(0x23);
    push_leb_u32(code, idx);
}

fn push_global_set(code: &mut Vec<u8>, idx: u32) {
    code.push(0x24);
    push_leb_u32(code, idx);
}

fn push_local_get(code: &mut Vec<u8>, idx: u32) {
    code.push(0x20);
    push_leb_u32(code, idx);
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
    sec.push(0x00); // memory index 0
    push_i32_const(sec, mem_offset as i32);
    sec.push(0x0B); // end offset expr
    push_leb_u32(sec, u32::try_from(payload.len()).unwrap());
    sec.extend_from_slice(payload);
}

// =============================================================================
// Synthetic Savanna Chain Harness
// =============================================================================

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

struct ChainHarness {
    spec: ChainSpec,
    chain_id: Checksum256,
    producer_name: Name,
    producer_sk: [u8; 32],
    finalizer_sk: [u8; 32],
    alice_sk: [u8; 32],
    controller: SavannaChainController<MemBackend>,
}

fn build_harness() -> ChainHarness {
    let chain_id = Checksum256::from_bytes([0x66; 32]);
    let timing = TimingSpec {
        block_interval_ms: 500,
        epoch_ms: 946_684_800_000,
        blocks_per_round: 12,
    };
    let spec = ChainSpec {
        network: NetworkSpec {
            name: "stage2-adv-chain".to_string(),
            chain_id,
        },
        timing,
        identity: IdentitySpec {
            system_account: EOSIO_ACCOUNT,
            system_account_prefix: "eosio.".to_string(),
            default_key_prefix: "EOS".to_string(),
        },
        extensions: ForkExtensions::default(),
    };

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
        bls_secret_key_from_seed(b"stage2-adversarial-finalizer-seed-001").expect("bls sk");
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
    let bootstrap = SavannaBootstrapState {
        block_id: genesis_id,
        header: genesis_header,
        activated_protocol_features: BTreeSet::new(),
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
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: vec![],
            preactivated_protocol_features: vec![],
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
        let next_bn = self.controller.head().block_num + 1;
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
        attach_qc: bool,
    ) -> Result<antelope_chain::DetailedBlockOutcome, antelope_chain::ChainError> {
        let prev = self.controller.header_state();
        let next_slot = BlockSlot::new(prev.timestamp().as_u32() + 1);
        let prev_num = prev.block_num();

        let (qc_claim, block_extensions) = if attach_qc {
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
            (
                QcClaim {
                    block_num: prev_num,
                    is_strong_qc: true,
                },
                vec![
                    BlockExtension::QuorumCertificate(Box::new(QuorumCertificateExtension { qc }))
                        .to_extension()
                        .unwrap(),
                ],
            )
        } else {
            (
                QcClaim {
                    block_num: prev.latest_qc_claim().block_num,
                    is_strong_qc: prev.latest_qc_claim().is_strong,
                },
                vec![],
            )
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
                    header_extensions: vec![
                        HeaderExtension::Finality(FinalityExtension {
                            qc_claim,
                            new_finalizer_policy_diff: None,
                            new_proposer_policy_diff: None,
                        })
                        .to_extension()
                        .unwrap(),
                    ],
                },
                producer_signature: WireSignature::K1([0u8; 65]),
            },
            transactions: receipts,
            block_extensions,
        };
        blk.signed_header.header.transaction_mroot = blk.compute_transaction_mroot().unwrap();
        let blk_id = blk.block_id().unwrap();
        blk.signed_header.producer_signature =
            WireSignature::K1(sign_k1_compact(&self.producer_sk, &blk_id).unwrap());
        let raw = blk.to_fc_bytes().unwrap();
        self.controller.apply_block_detailed(&raw)
    }
}

// =============================================================================
// Native `eosio::*` Action Encoders (Spring `eosio_contract.cpp`)
// =============================================================================

fn mk_setcode_action(account: Name, wasm: &[u8], auth: PermissionLevel) -> Action {
    let mut w = FcWriter::new();
    account.fc_encode(&mut w).unwrap();
    w.write_u8(0); // vmtype = 0
    w.write_u8(0); // vmversion = 0
    w.write_bytes(wasm).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: well_known_name("setcode"),
        authorization: vec![auth],
        data: w.into_bytes(),
    }
}

fn mk_setabi_action(account: Name, abi: &[u8], auth: PermissionLevel) -> Action {
    let mut w = FcWriter::new();
    account.fc_encode(&mut w).unwrap();
    w.write_bytes(abi).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: well_known_name("setabi"),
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

fn mk_unlinkauth_action(
    account: Name,
    code: Name,
    action_type: Name,
    auth: PermissionLevel,
) -> Action {
    let mut w = FcWriter::new();
    account.fc_encode(&mut w).unwrap();
    code.fc_encode(&mut w).unwrap();
    action_type.fc_encode(&mut w).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: well_known_name("unlinkauth"),
        authorization: vec![auth],
        data: w.into_bytes(),
    }
}

fn mk_deleteauth_action(account: Name, permission: Name, auth: PermissionLevel) -> Action {
    let mut w = FcWriter::new();
    account.fc_encode(&mut w).unwrap();
    permission.fc_encode(&mut w).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: well_known_name("deleteauth"),
        authorization: vec![auth],
        data: w.into_bytes(),
    }
}

// =============================================================================
// Pillar 3: Live Multi-Block `setcode` + `setabi` + `updateauth`/`linkauth`/
//           `unlinkauth`/`deleteauth` Lifecycle
// =============================================================================

/// Builds a minimal clean-room MVP contract that:
/// 1. Stores `(scope=receiver, table="vals", payer=receiver, pk=pk_id)` -> `ret_tag` via `db_store_i64`
/// 2. Stores an `index256` entry (`pk=pk_id`, 32-byte key from data segment) via `db_idx256_store`
/// 3. Calls `set_action_return_value(ret_tag)`!
fn build_versioned_contract(ret_tag: &[u8; 5], pk_id: u64, idx256_le: &[u8; 32]) -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();

    // Types:
    //  0: (i64, i64, i64) -> ()                     [apply]
    //  1: (i32, i32) -> ()                          [set_action_return_value]
    //  2: (i64, i64, i64, i64, i32, i32) -> i32     [db_store_i64]
    //  3: (i64, i64, i64, i64, i32, i32) -> i32     [db_idx256_store]
    let mut type_sec = Vec::new();
    push_leb_u32(&mut type_sec, 4);
    push_func_type(&mut type_sec, &[TY_I64, TY_I64, TY_I64], &[]);
    push_func_type(&mut type_sec, &[TY_I32, TY_I32], &[]);
    push_func_type(
        &mut type_sec,
        &[TY_I64, TY_I64, TY_I64, TY_I64, TY_I32, TY_I32],
        &[TY_I32],
    );
    push_func_type(
        &mut type_sec,
        &[TY_I64, TY_I64, TY_I64, TY_I64, TY_I32, TY_I32],
        &[TY_I32],
    );
    push_section(&mut wasm, SEC_TYPE, &type_sec);

    // Imports:
    //  func 0: env.set_action_return_value
    //  func 1: env.db_store_i64
    //  func 2: env.db_idx256_store
    let mut imp_sec = Vec::new();
    push_leb_u32(&mut imp_sec, 3);
    push_import_func(&mut imp_sec, "env", "set_action_return_value", 1);
    push_import_func(&mut imp_sec, "env", "db_store_i64", 2);
    push_import_func(&mut imp_sec, "env", "db_idx256_store", 3);
    push_section(&mut wasm, SEC_IMPORT, &imp_sec);

    // Function 3 = apply (type 0)
    let mut func_sec = Vec::new();
    push_leb_u32(&mut func_sec, 1);
    push_leb_u32(&mut func_sec, 0);
    push_section(&mut wasm, SEC_FUNCTION, &func_sec);

    // Memory: min=1, max=2
    let mut mem_sec = Vec::new();
    push_leb_u32(&mut mem_sec, 1);
    mem_sec.push(0x01);
    push_leb_u32(&mut mem_sec, 1);
    push_leb_u32(&mut mem_sec, 2);
    push_section(&mut wasm, SEC_MEMORY, &mem_sec);

    // Exports: memory + apply
    let mut exp_sec = Vec::new();
    push_leb_u32(&mut exp_sec, 2);
    push_str(&mut exp_sec, "memory");
    exp_sec.push(0x02);
    push_leb_u32(&mut exp_sec, 0);
    push_str(&mut exp_sec, "apply");
    exp_sec.push(0x00);
    push_leb_u32(&mut exp_sec, 3);
    push_section(&mut wasm, SEC_EXPORT, &exp_sec);

    // Code:
    //  offset 16: ret_tag (5 bytes)
    //  offset 64: idx256_le (32 bytes = 2 x u128 LE)
    let mut ops = Vec::new();
    // db_store_i64(scope=receiver, table="vals", payer=receiver, id=pk_id, data=16, len=5)
    push_local_get(&mut ops, 0);
    push_i64_const(&mut ops, n("vals").as_u64() as i64);
    push_local_get(&mut ops, 0);
    push_i64_const(&mut ops, pk_id as i64);
    push_i32_const(&mut ops, 16);
    push_i32_const(&mut ops, 5);
    push_call(&mut ops, 1);
    ops.push(0x1A); // drop

    // db_idx256_store(scope=receiver, table="vals", payer=receiver, id=pk_id, data=64, len=2)
    push_local_get(&mut ops, 0);
    push_i64_const(&mut ops, n("vals").as_u64() as i64);
    push_local_get(&mut ops, 0);
    push_i64_const(&mut ops, pk_id as i64);
    push_i32_const(&mut ops, 64);
    push_i32_const(&mut ops, 2); // 2 x uint128_t words
    push_call(&mut ops, 2);
    ops.push(0x1A); // drop

    // set_action_return_value(16, 5)
    push_i32_const(&mut ops, 16);
    push_i32_const(&mut ops, 5);
    push_call(&mut ops, 0);

    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 1);
    push_body(&mut code_sec, &[], &ops);
    push_section(&mut wasm, SEC_CODE, &code_sec);

    // Data segments: offset 16 = ret_tag, offset 64 = idx256_le
    let mut data_sec = Vec::new();
    push_leb_u32(&mut data_sec, 2);
    push_data_segment(&mut data_sec, 16, ret_tag);
    push_data_segment(&mut data_sec, 64, idx256_le);
    push_section(&mut wasm, SEC_DATA, &data_sec);

    wasm
}

#[test]
fn live_setcode_setabi_updateauth_linkauth_deleteauth_multi_block_lifecycle() {
    let mut h = build_harness();
    let alice = n("alice");
    let active = well_known_name("active");
    let worker = n("worker");
    let ping = n("ping");

    let (worker_sk, worker_pk) = make_k1_keypair(0x77);
    let alice_active = PermissionLevel {
        actor: alice,
        permission: active,
    };
    let alice_worker = PermissionLevel {
        actor: alice,
        permission: worker,
    };

    // Initial state: alice has NO code and NO ABI (code_sequence == 0, abi_sequence == 0).
    let meta0 = h
        .controller
        .state()
        .get_account_metadata(alice.as_u64())
        .unwrap()
        .unwrap();
    assert_eq!(meta0.code_sequence, 0);
    assert_eq!(meta0.abi_sequence, 0);
    assert_eq!(meta0.code_hash, [0u8; 32]);

    let key256_v1: [u8; 32] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
        0x1F, 0x20,
    ];
    let key256_v2: [u8; 32] = [0xAA; 32];
    let wasm_v1 = build_versioned_contract(b"V1_OK", 101, &key256_v1);
    let wasm_v2 = build_versioned_contract(b"V2_OK", 202, &key256_v2);
    let abi_v1 = b"\x0eeosio::abi/1.2\x00\x00\x00\x00\x00\x00\x00\x00".to_vec();

    let hash_v1 = *antelope_crypto::sha256(&wasm_v1).as_bytes();
    let hash_v2 = *antelope_crypto::sha256(&wasm_v2).as_bytes();

    // -------------------------------------------------------------------------
    // Block #101: deploy WASM v1 (`setcode`), set ABI (`setabi`), create custom
    //             `alice@worker` (`updateauth`), and link `alice::ping` (`linkauth`).
    // -------------------------------------------------------------------------
    let trx_deploy = h.make_trx(vec![
        mk_setcode_action(alice, &wasm_v1, alice_active),
        mk_setabi_action(alice, &abi_v1, alice_active),
        mk_updateauth_action(
            alice,
            worker,
            active,
            &single_key_auth(worker_pk),
            alice_active,
        ),
        mk_linkauth_action(alice, alice, ping, worker, alice_active),
    ]);
    let rec_deploy = h.sign_receipt(trx_deploy, &[h.alice_sk]);
    let out101 = h
        .apply_block_with_receipts(vec![rec_deploy], true)
        .expect("Block 101 deploy lifecycle MUST succeed");
    assert_eq!(out101.outcome.block_num, 101);
    assert_eq!(out101.outcome.transactions_applied, 1);

    // Verify Block 101 state transitions match Spring `eosio_contract.cpp:130-420`.
    let block101_time_us = h
        .spec
        .timing
        .slot_to_timestamp_ms(out101.outcome.slot)
        .unwrap()
        * 1_000;
    let meta1 = h
        .controller
        .state()
        .get_account_metadata(alice.as_u64())
        .unwrap()
        .unwrap();
    assert_eq!(
        meta1.code_sequence, 1,
        "setcode MUST increment code_sequence 0 -> 1"
    );
    assert_eq!(
        meta1.abi_sequence, 1,
        "setabi MUST increment abi_sequence 0 -> 1"
    );
    assert_eq!(meta1.code_hash, hash_v1);
    assert_eq!(meta1.last_code_update, block101_time_us);
    assert_eq!(
        h.controller
            .state()
            .get_account(alice.as_u64())
            .unwrap()
            .unwrap()
            .abi,
        abi_v1
    );
    let code1 = h
        .controller
        .state()
        .get_code(&hash_v1, 0, 0)
        .unwrap()
        .expect("CodeRow for wasm_v1 MUST exist");
    assert_eq!(code1.code_ref_count, 1);
    assert_eq!(code1.first_block_used, 101);
    assert_eq!(code1.code, wasm_v1);
    assert!(
        h.controller
            .state()
            .get_permission(alice.as_u64(), worker.as_u64())
            .unwrap()
            .is_some(),
        "alice@worker permission MUST exist"
    );
    assert_eq!(
        h.controller
            .state()
            .get_permission_link(alice.as_u64(), alice.as_u64(), ping.as_u64())
            .unwrap()
            .expect("alice::ping permission link MUST exist")
            .required_permission,
        worker.as_u64()
    );

    // -------------------------------------------------------------------------
    // Block #102:
    //   Tx 1: invoke `alice::ping` authorized ONLY by `alice@worker` (signed ONLY
    //         by `worker_sk`) -> executes `wasm_v1`!
    //   Tx 2: upgrade `alice` to `wasm_v2` (`setcode`), `unlinkauth`, `deleteauth`!
    // -------------------------------------------------------------------------
    let trx_call_v1 = h.make_trx(vec![Action {
        account: alice,
        name: ping,
        authorization: vec![alice_worker],
        data: vec![],
    }]);
    let rec_call_v1 = h.sign_receipt(trx_call_v1, &[worker_sk]);

    let trx_upgrade = h.make_trx(vec![
        mk_setcode_action(alice, &wasm_v2, alice_active),
        mk_unlinkauth_action(alice, alice, ping, alice_active),
        mk_deleteauth_action(alice, worker, alice_active),
    ]);
    let rec_upgrade = h.sign_receipt(trx_upgrade, &[h.alice_sk]);

    let out102 = h
        .apply_block_with_receipts(vec![rec_call_v1, rec_upgrade], true)
        .expect("Block 102 live contract call + upgrade + deleteauth MUST succeed");
    assert_eq!(out102.outcome.block_num, 102);
    assert_eq!(out102.transaction_traces.len(), 2);

    // Verify Tx 1 executed `wasm_v1` with exact `code_sequence == 1`, `abi_sequence == 1`, and persisted KV + index256!
    let ping_v1_trace = &out102.transaction_traces[0].action_traces[0];
    assert_eq!(ping_v1_trace.return_value, b"V1_OK");
    let ping_v1_receipt = ping_v1_trace.receipt.as_ref().expect("action receipt");
    assert_eq!(ping_v1_receipt.code_sequence, VarUint32(1));
    assert_eq!(ping_v1_receipt.abi_sequence, VarUint32(1));

    let kv_v1 = h
        .controller
        .state()
        .kv_get(alice.as_u64(), alice.as_u64(), n("vals").as_u64(), 101)
        .unwrap()
        .expect("wasm_v1 KV row must persist");
    assert_eq!(kv_v1.value, b"V1_OK");
    let idx256_v1 = h
        .controller
        .state()
        .idx256_find_primary(alice.as_u64(), alice.as_u64(), n("vals").as_u64(), 101)
        .unwrap()
        .expect("wasm_v1 index256 row must persist");
    assert_eq!(idx256_v1.secondary_key, Key256::from_le_bytes(key256_v1));

    // Verify Tx 2 upgraded code_sequence 1 -> 2, garbage-collected old wasm_v1 CodeRow, and removed worker permission!
    let meta2 = h
        .controller
        .state()
        .get_account_metadata(alice.as_u64())
        .unwrap()
        .unwrap();
    assert_eq!(
        meta2.code_sequence, 2,
        "second setcode MUST increment code_sequence 1 -> 2"
    );
    assert_eq!(meta2.abi_sequence, 1, "abi_sequence MUST stay 1");
    assert_eq!(meta2.code_hash, hash_v2);
    assert!(
        h.controller
            .state()
            .get_code(&hash_v1, 0, 0)
            .unwrap()
            .is_none(),
        "old CodeRow with ref_count == 1 MUST be removed on setcode replacement"
    );
    let code2 = h
        .controller
        .state()
        .get_code(&hash_v2, 0, 0)
        .unwrap()
        .expect("new CodeRow for wasm_v2 MUST exist");
    assert_eq!(code2.code_ref_count, 1);
    assert_eq!(code2.first_block_used, 102);
    assert!(
        h.controller
            .state()
            .get_permission_link(alice.as_u64(), alice.as_u64(), ping.as_u64())
            .unwrap()
            .is_none(),
        "unlinkauth MUST remove permission link"
    );
    assert!(
        h.controller
            .state()
            .get_permission(alice.as_u64(), worker.as_u64())
            .unwrap()
            .is_none(),
        "deleteauth MUST remove alice@worker permission"
    );

    // -------------------------------------------------------------------------
    // Block #103:
    //   1. Negative check: invoking with deleted `alice@worker` MUST be rejected!
    //   2. Negative check: `setcode` with identical `wasm_v2` MUST fail (`set_exact_code`)!
    //   3. Positive check: invoking `alice::ping` with `alice@active` MUST run `wasm_v2`
    //      (NOT stale cached `wasm_v1`) with `code_sequence == 2` and return `b"V2_OK"`!
    // -------------------------------------------------------------------------
    let trx_deleted_perm = h.make_trx(vec![Action {
        account: alice,
        name: ping,
        authorization: vec![alice_worker],
        data: vec![],
    }]);
    let rec_deleted_perm = h.sign_receipt(trx_deleted_perm, &[worker_sk]);
    assert!(
        h.apply_block_with_receipts(vec![rec_deleted_perm], true)
            .is_err(),
        "invoking with deleted alice@worker permission MUST fail"
    );

    let trx_same_code = h.make_trx(vec![mk_setcode_action(alice, &wasm_v2, alice_active)]);
    let rec_same_code = h.sign_receipt(trx_same_code, &[h.alice_sk]);
    assert!(
        h.apply_block_with_receipts(vec![rec_same_code], true)
            .is_err(),
        "setcode with identical code_hash MUST fail (Spring set_exact_code)"
    );
    assert_eq!(
        h.controller
            .state()
            .get_account_metadata(alice.as_u64())
            .unwrap()
            .unwrap()
            .code_sequence,
        2,
        "failed setcode MUST NOT mutate code_sequence"
    );

    let trx_call_v2 = h.make_trx(vec![Action {
        account: alice,
        name: ping,
        authorization: vec![alice_active],
        data: vec![],
    }]);
    let rec_call_v2 = h.sign_receipt(trx_call_v2, &[h.alice_sk]);
    let out103 = h
        .apply_block_with_receipts(vec![rec_call_v2], true)
        .expect("Block 103 call to upgraded wasm_v2 MUST succeed");
    assert_eq!(out103.outcome.block_num, 103);
    let ping_v2_trace = &out103.transaction_traces[0].action_traces[0];
    assert_eq!(
        ping_v2_trace.return_value, b"V2_OK",
        "contract execution MUST use newly deployed wasm_v2, not stale cached wasm_v1"
    );
    assert_eq!(
        ping_v2_trace.receipt.as_ref().unwrap().code_sequence,
        VarUint32(2)
    );
    assert_eq!(
        h.controller
            .state()
            .kv_get(alice.as_u64(), alice.as_u64(), n("vals").as_u64(), 202)
            .unwrap()
            .expect("wasm_v2 KV row must persist")
            .value,
        b"V2_OK"
    );
}

// =============================================================================
// Pillar 4: Cross-Action `wasmi` Store/Memory-Reuse Isolation Proof
// =============================================================================

const INIT_G0_I32: i32 = 0x1357_2468;
const INIT_G1_I64: i64 = 0x1122_3344_5566_7788;
const INIT_G2_F32: f32 = 3.5_f32;
const INIT_G3_F64: f64 = -42.25_f64;

const SEG0_OFFSET: u32 = 16;
const SEG0_BYTES: &[u8; 20] = b"ANTELOPE_INIT_SEG_A!";
// Keep within Spring's `max_linear_memory_init = 65_536` (64 KiB) while still
// spanning two distinct active data segments + uninitialized holes on Page 0 & Page 1.
const SEG1_OFFSET: u32 = 32_768 + 32;
const SEG1_BYTES: &[u8; 20] = b"HIGH_SEG1_SENTINEL12";

/// Builds an adversarial clean-room WASM 1.0 MVP isolation canary contract:
/// - 4 mutable globals (`i32`, `i64`, `f32`, `f64`) with non-zero initializers
/// - `(memory 2 16)` (initial = 2 pages, max = 16 pages)
/// - 2 active data segments spanning Page 0 (`offset 16`) and Page 1 (`offset 65536+32`)
/// - Uninitialized zero holes in Page 0 & Page 1
/// - Dispatches on `action`:
///   - `pollute`: overwrites all 4 globals, both data segments, zero holes, grows +3 pages & writes `0xBB`
///   - `trapit`: same pollution + grows +4 pages & writes `0xCC`, then traps (`eosio_assert(0)`)
///   - `shrinkit`: pollutes + grows +2 pages & writes `0xDD` + shrinks via `memory.grow(-1)`
///   - `verify`: asserts `memory.size == 2`, exact initial globals, exact active data segments,
///     all zero holes == 0, AND grows +4 pages asserting pages 2..5 are strictly 0x00!
fn build_wasmi_isolation_canary_contract() -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();

    // Types:
    //  0: (i64, i64, i64) -> ()   [apply]
    //  1: (i32, i32) -> ()        [set_action_return_value]
    //  2: (i32, i32) -> ()        [eosio_assert]
    let mut type_sec = Vec::new();
    push_leb_u32(&mut type_sec, 3);
    push_func_type(&mut type_sec, &[TY_I64, TY_I64, TY_I64], &[]);
    push_func_type(&mut type_sec, &[TY_I32, TY_I32], &[]);
    push_func_type(&mut type_sec, &[TY_I32, TY_I32], &[]);
    push_section(&mut wasm, SEC_TYPE, &type_sec);

    // Imports:
    //  func 0: env.set_action_return_value
    //  func 1: env.eosio_assert
    let mut imp_sec = Vec::new();
    push_leb_u32(&mut imp_sec, 2);
    push_import_func(&mut imp_sec, "env", "set_action_return_value", 1);
    push_import_func(&mut imp_sec, "env", "eosio_assert", 2);
    push_section(&mut wasm, SEC_IMPORT, &imp_sec);

    // Function 2 = apply (type 0)
    let mut func_sec = Vec::new();
    push_leb_u32(&mut func_sec, 1);
    push_leb_u32(&mut func_sec, 0);
    push_section(&mut wasm, SEC_FUNCTION, &func_sec);

    // Memory: initial = 2 pages, max = 16 pages
    let mut mem_sec = Vec::new();
    push_leb_u32(&mut mem_sec, 1);
    mem_sec.push(0x01); // has max
    push_leb_u32(&mut mem_sec, 2);
    push_leb_u32(&mut mem_sec, 16);
    push_section(&mut wasm, SEC_MEMORY, &mem_sec);

    // 4 mutable globals:
    //  g0: (mut i32) = INIT_G0_I32
    //  g1: (mut i64) = INIT_G1_I64
    //  g2: (mut f32) = INIT_G2_F32
    //  g3: (mut f64) = INIT_G3_F64
    let mut glob_sec = Vec::new();
    push_leb_u32(&mut glob_sec, 4);

    glob_sec.push(TY_I32);
    glob_sec.push(0x01); // mutable
    push_i32_const(&mut glob_sec, INIT_G0_I32);
    glob_sec.push(0x0B);

    glob_sec.push(TY_I64);
    glob_sec.push(0x01);
    push_i64_const(&mut glob_sec, INIT_G1_I64);
    glob_sec.push(0x0B);

    glob_sec.push(TY_F32);
    glob_sec.push(0x01);
    push_f32_const(&mut glob_sec, INIT_G2_F32);
    glob_sec.push(0x0B);

    glob_sec.push(TY_F64);
    glob_sec.push(0x01);
    push_f64_const(&mut glob_sec, INIT_G3_F64);
    glob_sec.push(0x0B);

    push_section(&mut wasm, SEC_GLOBAL, &glob_sec);

    // Exports: memory + apply
    let mut exp_sec = Vec::new();
    push_leb_u32(&mut exp_sec, 2);
    push_str(&mut exp_sec, "memory");
    exp_sec.push(0x02);
    push_leb_u32(&mut exp_sec, 0);
    push_str(&mut exp_sec, "apply");
    exp_sec.push(0x00);
    push_leb_u32(&mut exp_sec, 2);
    push_section(&mut wasm, SEC_EXPORT, &exp_sec);

    // Static string offsets in active data segment #2 (page 0 offset 256):
    //   256: "LEAK\0" (5 bytes)
    //   264: "TRAP\0" (5 bytes)
    //   272: "PRISTINE" (8 bytes)
    //   288: "POLLUTED" (8 bytes)
    //   304: "SHRUNK!!" (8 bytes)
    let off_leak = 256i32;
    let off_trap = 264i32;
    let off_pristine = 272i32;
    let off_polluted = 288i32;
    let off_shrunk = 304i32;

    let emit_assert = |ops: &mut Vec<u8>| {
        // Expects i32 condition on stack; asserts with message at off_leak.
        push_i32_const(ops, off_leak);
        push_call(ops, 1);
    };

    let emit_pollute_base = |ops: &mut Vec<u8>, fill_byte: u8| {
        let fill_u32 = u32::from_le_bytes([fill_byte; 4]) as i32;
        let fill_u64 = u64::from_le_bytes([fill_byte; 8]) as i64;
        // Mutate all 4 globals
        push_i32_const(ops, 0xDEAD_BEEFu32 as i32);
        push_global_set(ops, 0);
        push_i64_const(ops, 0xCAFE_BABE_FEED_FACEu64 as i64);
        push_global_set(ops, 1);
        push_f32_const(ops, 999.0_f32);
        push_global_set(ops, 2);
        push_f64_const(ops, 123_456.75_f64);
        push_global_set(ops, 3);
        // Clobber active data segments #0 and #1 (20 bytes each = 5 x i32)
        for i in 0..5u32 {
            push_i32_const(ops, 0);
            push_i32_const(ops, fill_u32);
            push_i32_store(ops, SEG0_OFFSET + i * 4);
            push_i32_const(ops, 0);
            push_i32_const(ops, fill_u32);
            push_i32_store(ops, SEG1_OFFSET + i * 4);
        }
        // Pollute uninitialized zero holes across pages 0 & 1
        for hole in [0u32, 8, 1024, 1032, 65_536 + 4096, 65_536 + 4104] {
            push_i32_const(ops, 0);
            push_i64_const(ops, fill_u64);
            push_i64_store(ops, hole);
        }
    };

    let mut ops = Vec::new();

    // Branch 1: action == "pollute" (grows memory 2 -> 5 -> tests grown-instance eviction)
    push_local_get(&mut ops, 2);
    push_i64_const(&mut ops, n("pollute").as_u64() as i64);
    ops.push(0x51); // i64.eq
    ops.push(0x04); // if void
    ops.push(0x40);
    {
        emit_pollute_base(&mut ops, 0xAA);
        // Grow by +3 pages (2 -> 5), verify old size == 2, then write 0xBB into pages 2, 3, 4!
        push_i32_const(&mut ops, 3);
        ops.push(0x40); // memory.grow 0
        ops.push(0x00);
        push_i32_const(&mut ops, 2);
        ops.push(0x46); // i32.eq
        emit_assert(&mut ops);

        let bb64 = u64::from_le_bytes([0xBB; 8]) as i64;
        for page in 2u32..5u32 {
            let base = page * 65_536;
            push_i32_const(&mut ops, 0);
            push_i64_const(&mut ops, bb64);
            push_i64_store(&mut ops, base);
            push_i32_const(&mut ops, 0);
            push_i64_const(&mut ops, bb64);
            push_i64_store(&mut ops, base + 4096);
            push_i32_const(&mut ops, 0);
            push_i64_const(&mut ops, bb64);
            push_i64_store(&mut ops, base + 65_528);
        }
        push_i32_const(&mut ops, off_polluted);
        push_i32_const(&mut ops, 8);
        push_call(&mut ops, 0);
        ops.push(0x0F); // return
    }
    ops.push(0x0B); // end if

    // Branch 1b: action == "dirty" (NO memory.grow -> stays at 2 pages so pooled Store/Instance IS REUSED!)
    push_local_get(&mut ops, 2);
    push_i64_const(&mut ops, n("dirty").as_u64() as i64);
    ops.push(0x51);
    ops.push(0x04);
    ops.push(0x40);
    {
        emit_pollute_base(&mut ops, 0xCC);
        push_i32_const(&mut ops, off_polluted);
        push_i32_const(&mut ops, 8);
        push_call(&mut ops, 0);
        ops.push(0x0F);
    }
    ops.push(0x0B);

    // Branch 1c: action == "dirtytrap" (NO memory.grow + mutates globals & pages 0..1, then TRAPS!)
    push_local_get(&mut ops, 2);
    push_i64_const(&mut ops, n("dirtytrap").as_u64() as i64);
    ops.push(0x51);
    ops.push(0x04);
    ops.push(0x40);
    {
        emit_pollute_base(&mut ops, 0x99);
        push_i32_const(&mut ops, 0);
        push_i32_const(&mut ops, off_trap);
        push_call(&mut ops, 1);
        ops.push(0x0F);
    }
    ops.push(0x0B);

    // Branch 2: action == "trapit"
    push_local_get(&mut ops, 2);
    push_i64_const(&mut ops, n("trapit").as_u64() as i64);
    ops.push(0x51);
    ops.push(0x04);
    ops.push(0x40);
    {
        emit_pollute_base(&mut ops, 0x55);
        push_i32_const(&mut ops, 4);
        ops.push(0x40); // memory.grow 0 (2 -> 6)
        ops.push(0x00);
        ops.push(0x1A); // drop
        let cc64 = u64::from_le_bytes([0xCC; 8]) as i64;
        for page in 2u32..6u32 {
            push_i32_const(&mut ops, 0);
            push_i64_const(&mut ops, cc64);
            push_i64_store(&mut ops, page * 65_536);
        }
        // Intentional trap after dirtying globals + data segments + 6 pages!
        push_i32_const(&mut ops, 0);
        push_i32_const(&mut ops, off_trap);
        push_call(&mut ops, 1);
        ops.push(0x0F);
    }
    ops.push(0x0B);

    // Branch 3: action == "shrinkit"
    push_local_get(&mut ops, 2);
    push_i64_const(&mut ops, n("shrinkit").as_u64() as i64);
    ops.push(0x51);
    ops.push(0x04);
    ops.push(0x40);
    {
        emit_pollute_base(&mut ops, 0x77);
        // Grow +2 pages (2 -> 4), dirty pages 2 & 3, then shrink -1 page (4 -> 3)
        push_i32_const(&mut ops, 2);
        ops.push(0x40);
        ops.push(0x00);
        ops.push(0x1A);
        let dd64 = u64::from_le_bytes([0xDD; 8]) as i64;
        for page in 2u32..4u32 {
            push_i32_const(&mut ops, 0);
            push_i64_const(&mut ops, dd64);
            push_i64_store(&mut ops, page * 65_536);
        }
        push_i32_const(&mut ops, -1);
        ops.push(0x40); // memory.grow(-1) -> shrink!
        ops.push(0x00);
        ops.push(0x1A);
        push_i32_const(&mut ops, off_shrunk);
        push_i32_const(&mut ops, 8);
        push_call(&mut ops, 0);
        ops.push(0x0F);
    }
    ops.push(0x0B);

    // Default / "verify" branch: assert 100% pristine initial state!
    // 1. memory.size == 2
    ops.push(0x3F); // memory.size 0
    ops.push(0x00);
    push_i32_const(&mut ops, 2);
    ops.push(0x46); // i32.eq
    emit_assert(&mut ops);

    // 2. All 4 mutable globals MUST equal their exact initializers!
    push_global_get(&mut ops, 0);
    push_i32_const(&mut ops, INIT_G0_I32);
    ops.push(0x46); // i32.eq
    emit_assert(&mut ops);

    push_global_get(&mut ops, 1);
    push_i64_const(&mut ops, INIT_G1_I64);
    ops.push(0x51); // i64.eq
    emit_assert(&mut ops);

    push_global_get(&mut ops, 2);
    ops.push(0xBC); // i32.reinterpret_f32
    push_i32_const(&mut ops, INIT_G2_F32.to_bits() as i32);
    ops.push(0x46); // i32.eq
    emit_assert(&mut ops);

    push_global_get(&mut ops, 3);
    ops.push(0xBD); // i64.reinterpret_f64
    push_i64_const(&mut ops, INIT_G3_F64.to_bits() as i64);
    ops.push(0x51); // i64.eq
    emit_assert(&mut ops);

    // 3. Active data segment #0 (page 0 offset 16) MUST match `SEG0_BYTES` byte-for-byte!
    for i in 0..5usize {
        let expected = i32::from_le_bytes(SEG0_BYTES[i * 4..(i + 1) * 4].try_into().unwrap());
        push_i32_const(&mut ops, 0);
        push_i32_load(&mut ops, SEG0_OFFSET + (i as u32) * 4);
        push_i32_const(&mut ops, expected);
        ops.push(0x46);
        emit_assert(&mut ops);
    }

    // 4. Active data segment #1 (page 1 offset 65536+32) MUST match `SEG1_BYTES` byte-for-byte!
    for i in 0..5usize {
        let expected = i32::from_le_bytes(SEG1_BYTES[i * 4..(i + 1) * 4].try_into().unwrap());
        push_i32_const(&mut ops, 0);
        push_i32_load(&mut ops, SEG1_OFFSET + (i as u32) * 4);
        push_i32_const(&mut ops, expected);
        ops.push(0x46);
        emit_assert(&mut ops);
    }

    // 5. All uninitialized zero holes in pages 0 & 1 MUST be strictly 0!
    for hole in [0u32, 8, 1024, 1032, 65_536 + 4096, 65_536 + 4104] {
        push_i32_const(&mut ops, 0);
        push_i64_load(&mut ops, hole);
        ops.push(0x50); // i64.eqz
        emit_assert(&mut ops);
    }

    // 6. If action == "verify" (not "verifyhot"), ALSO grow +4 pages (2 -> 6) and assert
    //    pages 2, 3, 4, 5 are strictly zeroed (ZERO residue from prior grown actions!).
    //    When action == "verifyhot", skip memory.grow so the pooled Store/Instance stays
    //    at initial_pages == 2 and is actively REUSED by the very next action!
    push_local_get(&mut ops, 2);
    push_i64_const(&mut ops, n("verifyhot").as_u64() as i64);
    ops.push(0x52); // i64.ne
    ops.push(0x04); // if void
    ops.push(0x40);
    {
        push_i32_const(&mut ops, 4);
        ops.push(0x40); // memory.grow 0
        ops.push(0x00);
        push_i32_const(&mut ops, 2);
        ops.push(0x46);
        emit_assert(&mut ops);

        for page in 2u32..6u32 {
            let base = page * 65_536;
            for off in [base, base + 4096, base + 65_528] {
                push_i32_const(&mut ops, 0);
                push_i64_load(&mut ops, off);
                ops.push(0x50); // i64.eqz
                emit_assert(&mut ops);
            }
        }
    }
    ops.push(0x0B);

    // All checks passed -> return "PRISTINE"!
    push_i32_const(&mut ops, off_pristine);
    push_i32_const(&mut ops, 8);
    push_call(&mut ops, 0);

    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 1);
    push_body(&mut code_sec, &[], &ops);
    push_section(&mut wasm, SEC_CODE, &code_sec);

    // Data section: 3 active segments (SEG0 on page 0, SEG1 on page 1, string table at offset 256)
    let mut strings = vec![0u8; 56];
    strings[0..5].copy_from_slice(b"LEAK\0");
    strings[8..13].copy_from_slice(b"TRAP\0");
    strings[16..24].copy_from_slice(b"PRISTINE");
    strings[32..40].copy_from_slice(b"POLLUTED");
    strings[48..56].copy_from_slice(b"SHRUNK!!");

    let mut data_sec = Vec::new();
    push_leb_u32(&mut data_sec, 3);
    push_data_segment(&mut data_sec, SEG0_OFFSET, SEG0_BYTES);
    push_data_segment(&mut data_sec, SEG1_OFFSET, SEG1_BYTES);
    push_data_segment(&mut data_sec, 256, &strings);
    push_section(&mut wasm, SEC_DATA, &data_sec);

    wasm
}

#[test]
fn cross_action_wasmi_store_and_memory_reuse_isolation_zero_leakage() {
    let mut h = build_harness();
    let alice = n("alice");
    let alice_active = PermissionLevel {
        actor: alice,
        permission: well_known_name("active"),
    };

    let canary_wasm = build_wasmi_isolation_canary_contract();

    // Block 101: deploy isolation canary contract onto `alice`.
    let trx_deploy = h.make_trx(vec![mk_setcode_action(alice, &canary_wasm, alice_active)]);
    let rec_deploy = h.sign_receipt(trx_deploy, &[h.alice_sk]);
    h.apply_block_with_receipts(vec![rec_deploy], true)
        .expect("deploying isolation canary contract MUST succeed");

    let mk_call = |action_name: &str| Action {
        account: alice,
        name: n(action_name),
        authorization: vec![alice_active],
        data: vec![],
    };

    // Block 102: HOT-PATH pooled Store/Instance reuse (`dirty` -> `verifyhot` -> `dirty` -> `verifyhot`)
    //            interleaved with grown/shrunk paths (`pollute` -> `verify` -> `shrinkit` -> `verify`)!
    let rec1 = h.sign_receipt(
        h.make_trx(vec![
            mk_call("dirty"),
            mk_call("verifyhot"),
            mk_call("dirty"),
            mk_call("verifyhot"),
            mk_call("pollute"),
            mk_call("verify"),
            mk_call("shrinkit"),
            mk_call("verify"),
        ]),
        &[h.alice_sk],
    );
    let rec2 = h.sign_receipt(
        h.make_trx(vec![
            mk_call("verifyhot"),
            mk_call("dirty"),
            mk_call("verifyhot"),
            mk_call("pollute"),
            mk_call("verify"),
        ]),
        &[h.alice_sk],
    );
    let out102 = h
        .apply_block_with_receipts(vec![rec1, rec2], true)
        .expect("intra-tx and cross-tx pooled & grown isolation MUST pass with zero leakage");
    assert_eq!(
        out102.transaction_traces[0].action_traces[0].return_value,
        b"POLLUTED"
    );
    assert_eq!(
        out102.transaction_traces[0].action_traces[1].return_value,
        b"PRISTINE"
    );
    assert_eq!(
        out102.transaction_traces[0].action_traces[2].return_value,
        b"POLLUTED"
    );
    assert_eq!(
        out102.transaction_traces[0].action_traces[3].return_value,
        b"PRISTINE"
    );
    assert_eq!(
        out102.transaction_traces[0].action_traces[4].return_value,
        b"POLLUTED"
    );
    assert_eq!(
        out102.transaction_traces[0].action_traces[5].return_value,
        b"PRISTINE"
    );
    assert_eq!(
        out102.transaction_traces[0].action_traces[6].return_value,
        b"SHRUNK!!"
    );
    assert_eq!(
        out102.transaction_traces[0].action_traces[7].return_value,
        b"PRISTINE"
    );
    assert_eq!(
        out102.transaction_traces[1].action_traces[0].return_value,
        b"PRISTINE"
    );
    assert_eq!(
        out102.transaction_traces[1].action_traces[1].return_value,
        b"POLLUTED"
    );
    assert_eq!(
        out102.transaction_traces[1].action_traces[2].return_value,
        b"PRISTINE"
    );
    assert_eq!(
        out102.transaction_traces[1].action_traces[3].return_value,
        b"POLLUTED"
    );
    assert_eq!(
        out102.transaction_traces[1].action_traces[4].return_value,
        b"PRISTINE"
    );

    // Failed block attempts: BOTH `dirtytrap` (no memory.grow, hits pooled reset path!)
    // AND `trapit` (grows to 6 pages, then traps) MUST NEVER poison subsequent `verifyhot`/`verify`!
    let rec_dirty_trap = h.sign_receipt(h.make_trx(vec![mk_call("dirtytrap")]), &[h.alice_sk]);
    assert!(
        h.apply_block_with_receipts(vec![rec_dirty_trap], true)
            .is_err(),
        "dirtytrap action MUST trap and reject block"
    );
    let rec_after_dirty_trap =
        h.sign_receipt(h.make_trx(vec![mk_call("verifyhot")]), &[h.alice_sk]);
    let out_after_dirty_trap = h
        .apply_block_with_receipts(vec![rec_after_dirty_trap], true)
        .expect("post-dirtytrap pooled action MUST observe pristine Store/memory");
    assert_eq!(
        out_after_dirty_trap.transaction_traces[0].action_traces[0].return_value,
        b"PRISTINE"
    );

    let rec_trap = h.sign_receipt(h.make_trx(vec![mk_call("trapit")]), &[h.alice_sk]);
    assert!(
        h.apply_block_with_receipts(vec![rec_trap], true).is_err(),
        "trapit action MUST trap and reject block"
    );

    // Block immediately after grown trap: `verify` MUST still observe 100% pristine state!
    let rec_after_trap = h.sign_receipt(h.make_trx(vec![mk_call("verify")]), &[h.alice_sk]);
    let out103 = h
        .apply_block_with_receipts(vec![rec_after_trap], true)
        .expect("post-trap action MUST observe pristine Store/memory");
    assert_eq!(
        out103.transaction_traces[0].action_traces[0].return_value,
        b"PRISTINE"
    );

    // 12 consecutive cross-block alternating rounds covering hot reuse (`dirty`->`verifyhot`),
    // grown (`pollute`->`verify`), shrunk (`shrinkit`->`verify`), and traps!
    for round in 0..12u32 {
        if round % 3 == 0 {
            let trap_act = if round % 2 == 0 {
                "dirtytrap"
            } else {
                "trapit"
            };
            let rec_bad = h.sign_receipt(h.make_trx(vec![mk_call(trap_act)]), &[h.alice_sk]);
            assert!(h.apply_block_with_receipts(vec![rec_bad], true).is_err());
        }
        let (mutator, verifier) = match round % 3 {
            0 => ("dirty", "verifyhot"),
            1 => ("pollute", "verify"),
            _ => ("shrinkit", "verify"),
        };
        let rec = h.sign_receipt(
            h.make_trx(vec![mk_call(mutator), mk_call(verifier)]),
            &[h.alice_sk],
        );
        let out = h
            .apply_block_with_receipts(vec![rec], true)
            .unwrap_or_else(|e| panic!("round {round} isolation failed: {e}"));
        assert_eq!(
            out.transaction_traces[0].action_traces[1].return_value, b"PRISTINE",
            "round {round} leaked state between actions"
        );
    }
}

// =============================================================================
// Pillar 1: Layer 4 `DeltaSink` + SHiP 19-Table Emission & `index256` Half-Reversal
// =============================================================================

#[derive(Default)]
struct CapturingDeltaSink {
    write_sets: Vec<BlockWriteSet>,
}

impl DeltaSink for CapturingDeltaSink {
    fn on_block_deltas(&mut self, write_set: &BlockWriteSet) -> Result<(), StateError> {
        self.write_sets.push(write_set.clone());
        Ok(())
    }
}

/// Builds a clean-room MVP contract that inserts or erases rows across ALL 6
/// Antelope contract database tables (`kv`, `idx64`, `idx128`, `idx256`,
/// `idx_double`, `idx_long_double`) under `(code=receiver, scope=receiver, table="idxtbl")`.
fn build_all_6_contract_tables_wasm(idx256_le: &[u8; 32]) -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();

    // Types:
    //  0: (i64, i64, i64) -> ()                     [apply]
    //  1: (i64, i64, i64, i64, i32, i32) -> i32     [db_store_i64, db_idx256_store]
    //  2: (i64, i64, i64, i64, i32) -> i32          [db_idx{64,128,double,long_double}_store]
    //  3: (i64, i64, i64, i64) -> i32               [db_find_i64]
    //  4: (i64, i64, i64, i32, i64) -> i32          [db_idx{64,128,double,long_double}_find_primary]
    //  5: (i64, i64, i64, i32, i32, i64) -> i32     [db_idx256_find_primary]
    //  6: (i32) -> ()                               [db_*_remove]
    let mut type_sec = Vec::new();
    push_leb_u32(&mut type_sec, 7);
    push_func_type(&mut type_sec, &[TY_I64, TY_I64, TY_I64], &[]);
    push_func_type(
        &mut type_sec,
        &[TY_I64, TY_I64, TY_I64, TY_I64, TY_I32, TY_I32],
        &[TY_I32],
    );
    push_func_type(
        &mut type_sec,
        &[TY_I64, TY_I64, TY_I64, TY_I64, TY_I32],
        &[TY_I32],
    );
    push_func_type(&mut type_sec, &[TY_I64, TY_I64, TY_I64, TY_I64], &[TY_I32]);
    push_func_type(
        &mut type_sec,
        &[TY_I64, TY_I64, TY_I64, TY_I32, TY_I64],
        &[TY_I32],
    );
    push_func_type(
        &mut type_sec,
        &[TY_I64, TY_I64, TY_I64, TY_I32, TY_I32, TY_I64],
        &[TY_I32],
    );
    push_func_type(&mut type_sec, &[TY_I32], &[]);
    push_section(&mut wasm, SEC_TYPE, &type_sec);

    // Imports (18 funcs: 0..17):
    //   0: db_store_i64              1: db_idx64_store           2: db_idx128_store
    //   3: db_idx256_store           4: db_idx_double_store      5: db_idx_long_double_store
    //   6: db_find_i64               7: db_idx64_find_primary    8: db_idx128_find_primary
    //   9: db_idx256_find_primary   10: db_idx_double_find_primary 11: db_idx_long_double_find_primary
    //  12: db_remove_i64            13: db_idx64_remove         14: db_idx128_remove
    //  15: db_idx256_remove         16: db_idx_double_remove    17: db_idx_long_double_remove
    let mut imp_sec = Vec::new();
    push_leb_u32(&mut imp_sec, 18);
    push_import_func(&mut imp_sec, "env", "db_store_i64", 1);
    push_import_func(&mut imp_sec, "env", "db_idx64_store", 2);
    push_import_func(&mut imp_sec, "env", "db_idx128_store", 2);
    push_import_func(&mut imp_sec, "env", "db_idx256_store", 1);
    push_import_func(&mut imp_sec, "env", "db_idx_double_store", 2);
    push_import_func(&mut imp_sec, "env", "db_idx_long_double_store", 2);
    push_import_func(&mut imp_sec, "env", "db_find_i64", 3);
    push_import_func(&mut imp_sec, "env", "db_idx64_find_primary", 4);
    push_import_func(&mut imp_sec, "env", "db_idx128_find_primary", 4);
    push_import_func(&mut imp_sec, "env", "db_idx256_find_primary", 5);
    push_import_func(&mut imp_sec, "env", "db_idx_double_find_primary", 4);
    push_import_func(&mut imp_sec, "env", "db_idx_long_double_find_primary", 4);
    push_import_func(&mut imp_sec, "env", "db_remove_i64", 6);
    push_import_func(&mut imp_sec, "env", "db_idx64_remove", 6);
    push_import_func(&mut imp_sec, "env", "db_idx128_remove", 6);
    push_import_func(&mut imp_sec, "env", "db_idx256_remove", 6);
    push_import_func(&mut imp_sec, "env", "db_idx_double_remove", 6);
    push_import_func(&mut imp_sec, "env", "db_idx_long_double_remove", 6);
    push_section(&mut wasm, SEC_IMPORT, &imp_sec);

    // Function 18 = apply (type 0)
    let mut func_sec = Vec::new();
    push_leb_u32(&mut func_sec, 1);
    push_leb_u32(&mut func_sec, 0);
    push_section(&mut wasm, SEC_FUNCTION, &func_sec);

    // Memory: min=1, max=2
    let mut mem_sec = Vec::new();
    push_leb_u32(&mut mem_sec, 1);
    mem_sec.push(0x01);
    push_leb_u32(&mut mem_sec, 1);
    push_leb_u32(&mut mem_sec, 2);
    push_section(&mut wasm, SEC_MEMORY, &mem_sec);

    // Exports: memory + apply
    let mut exp_sec = Vec::new();
    push_leb_u32(&mut exp_sec, 2);
    push_str(&mut exp_sec, "memory");
    exp_sec.push(0x02);
    push_leb_u32(&mut exp_sec, 0);
    push_str(&mut exp_sec, "apply");
    exp_sec.push(0x00);
    push_leb_u32(&mut exp_sec, 18);
    push_section(&mut wasm, SEC_EXPORT, &exp_sec);

    // Memory layout (active data segments):
    //   offset 16 (8B):  KV payload "SHIPROW!"
    //   offset 32 (8B):  idx64 = 0x1122334455667788
    //   offset 48 (16B): idx128 = 0x0102..10 LE
    //   offset 64 (32B): idx256_le
    //   offset 112 (8B): idx_double = 3.25_f64 LE
    //   offset 128 (16B): idx_long_double = +2.0_f128 (0x4000_0000... LE)
    //   offset 256 (64B): scratch output buffer for find_primary
    let tbl_raw = n("idxtbl").as_u64() as i64;
    let pk_raw = 777i64;

    let mut ops = Vec::new();

    // if action == "insert"
    push_local_get(&mut ops, 2);
    push_i64_const(&mut ops, n("insert").as_u64() as i64);
    ops.push(0x51);
    ops.push(0x04);
    ops.push(0x40);
    {
        // db_store_i64(scope=recv, table=idxtbl, payer=recv, pk=777, ptr=16, len=8)
        push_local_get(&mut ops, 0);
        push_i64_const(&mut ops, tbl_raw);
        push_local_get(&mut ops, 0);
        push_i64_const(&mut ops, pk_raw);
        push_i32_const(&mut ops, 16);
        push_i32_const(&mut ops, 8);
        push_call(&mut ops, 0);
        ops.push(0x1A);

        // db_idx64_store(..., ptr=32)
        push_local_get(&mut ops, 0);
        push_i64_const(&mut ops, tbl_raw);
        push_local_get(&mut ops, 0);
        push_i64_const(&mut ops, pk_raw);
        push_i32_const(&mut ops, 32);
        push_call(&mut ops, 1);
        ops.push(0x1A);

        // db_idx128_store(..., ptr=48)
        push_local_get(&mut ops, 0);
        push_i64_const(&mut ops, tbl_raw);
        push_local_get(&mut ops, 0);
        push_i64_const(&mut ops, pk_raw);
        push_i32_const(&mut ops, 48);
        push_call(&mut ops, 2);
        ops.push(0x1A);

        // db_idx256_store(..., ptr=64, len=2)
        push_local_get(&mut ops, 0);
        push_i64_const(&mut ops, tbl_raw);
        push_local_get(&mut ops, 0);
        push_i64_const(&mut ops, pk_raw);
        push_i32_const(&mut ops, 64);
        push_i32_const(&mut ops, 2);
        push_call(&mut ops, 3);
        ops.push(0x1A);

        // db_idx_double_store(..., ptr=112)
        push_local_get(&mut ops, 0);
        push_i64_const(&mut ops, tbl_raw);
        push_local_get(&mut ops, 0);
        push_i64_const(&mut ops, pk_raw);
        push_i32_const(&mut ops, 112);
        push_call(&mut ops, 4);
        ops.push(0x1A);

        // db_idx_long_double_store(..., ptr=128)
        push_local_get(&mut ops, 0);
        push_i64_const(&mut ops, tbl_raw);
        push_local_get(&mut ops, 0);
        push_i64_const(&mut ops, pk_raw);
        push_i32_const(&mut ops, 128);
        push_call(&mut ops, 5);
        ops.push(0x1A);

        ops.push(0x0F); // return
    }
    ops.push(0x0B);

    // if action == "erase"
    push_local_get(&mut ops, 2);
    push_i64_const(&mut ops, n("erase").as_u64() as i64);
    ops.push(0x51);
    ops.push(0x04);
    ops.push(0x40);
    {
        // db_remove_i64(db_find_i64(recv, recv, idxtbl, 777))
        push_local_get(&mut ops, 0);
        push_local_get(&mut ops, 0);
        push_i64_const(&mut ops, tbl_raw);
        push_i64_const(&mut ops, pk_raw);
        push_call(&mut ops, 6);
        push_call(&mut ops, 12);

        // db_idx64_remove(db_idx64_find_primary(recv, recv, idxtbl, 256, 777))
        for (find_fn, rem_fn) in [(7u32, 13u32), (8, 14), (10, 16), (11, 17)] {
            push_local_get(&mut ops, 0);
            push_local_get(&mut ops, 0);
            push_i64_const(&mut ops, tbl_raw);
            push_i32_const(&mut ops, 256);
            push_i64_const(&mut ops, pk_raw);
            push_call(&mut ops, find_fn);
            push_call(&mut ops, rem_fn);
        }

        // db_idx256_remove(db_idx256_find_primary(recv, recv, idxtbl, 256, 2, 777))
        push_local_get(&mut ops, 0);
        push_local_get(&mut ops, 0);
        push_i64_const(&mut ops, tbl_raw);
        push_i32_const(&mut ops, 256);
        push_i32_const(&mut ops, 2);
        push_i64_const(&mut ops, pk_raw);
        push_call(&mut ops, 9);
        push_call(&mut ops, 15);
    }
    ops.push(0x0B);

    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 1);
    push_body(&mut code_sec, &[], &ops);
    push_section(&mut wasm, SEC_CODE, &code_sec);

    let f128_two: [u8; 16] = 0x4000_0000_0000_0000_0000_0000_0000_0000_u128.to_le_bytes();
    let idx128_bytes: [u8; 16] = [
        0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7,
        0xB8,
    ];
    let mut data_sec = Vec::new();
    push_leb_u32(&mut data_sec, 6);
    push_data_segment(&mut data_sec, 16, b"SHIPROW!");
    push_data_segment(&mut data_sec, 32, &0x1122_3344_5566_7788_u64.to_le_bytes());
    push_data_segment(&mut data_sec, 48, &idx128_bytes);
    push_data_segment(&mut data_sec, 64, idx256_le);
    push_data_segment(&mut data_sec, 112, &3.25_f64.to_le_bytes());
    push_data_segment(&mut data_sec, 128, &f128_two);
    push_section(&mut wasm, SEC_DATA, &data_sec);

    wasm
}

#[test]
fn layer4_delta_sink_ship_19_tables_and_index256_half_reversal() {
    // 1. Verify exact 19-table SHiP order matching Spring `create_deltas.cpp:160-184`.
    let expected_ship_names = [
        "account",
        "account_metadata",
        "code",
        "contract_table",
        "contract_row",
        "contract_index64",
        "contract_index128",
        "contract_index256",
        "contract_index_double",
        "contract_index_long_double",
        "global_property",
        "generated_transaction",
        "protocol_state",
        "permission",
        "permission_link",
        "resource_limits",
        "resource_usage",
        "resource_limits_state",
        "resource_limits_config",
    ];
    assert_eq!(SHIP_TABLE_ORDER.len(), 19);
    let actual_names: Vec<&str> = SHIP_TABLE_ORDER
        .iter()
        .map(|t| t.ship_table_name().expect("all 19 SHiP tables have names"))
        .collect();
    assert_eq!(actual_names, expected_ship_names);

    // Confirm the 6 non-SHiP Chainbase tables are NEVER in SHIP_TABLE_ORDER.
    for omitted in [
        ChainbaseTable::AccountRamCorrection,
        ChainbaseTable::DynamicGlobalProperty,
        ChainbaseTable::BlockSummary,
        ChainbaseTable::Transaction,
        ChainbaseTable::PermissionUsage,
        ChainbaseTable::DatabaseHeader,
    ] {
        assert!(!SHIP_TABLE_ORDER.contains(&omitted));
    }

    // 2. Drive multi-block execution through `apply_block_with_sink` and verify:
    //    - `DeltaSink` receives every block's exact `BlockWriteSet`
    //    - `ShipBlockDeltas` emits tables in exact Spring order
    //    - `contract_index256` applies Spring's 16-byte half-reversal (`serialization.hpp:263-271`)
    //    - `account_metadata` filter suppresses sequence-only changes (`create_deltas.cpp:40-48`)
    //    - Deletions emit `present == false` rows with pre-delete payload
    //    - `to_ship_bytes()` / `from_ship_bytes()` and `BlockFinalityData` round-trip cleanly.
    let mut h = build_harness();
    let alice = n("alice");
    let alice_active = PermissionLevel {
        actor: alice,
        permission: well_known_name("active"),
    };

    let raw_idx256_le: [u8; 32] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
        0x1F, 0x20,
    ];
    let expected_ship_idx256: [u8; 32] = [
        // First 16-byte half reversed:
        0x10, 0x0F, 0x0E, 0x0D, 0x0C, 0x0B, 0x0A, 0x09, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02,
        0x01, // Second 16-byte half reversed:
        0x20, 0x1F, 0x1E, 0x1D, 0x1C, 0x1B, 0x1A, 0x19, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12,
        0x11,
    ];
    let mut full_reversed_wrong = raw_idx256_le;
    full_reversed_wrong.reverse();

    let wasm = build_all_6_contract_tables_wasm(&raw_idx256_le);
    let (_, perm_pk) = make_k1_keypair(0x88);
    let mut sink = CapturingDeltaSink::default();

    // Helper: build and apply a block through `apply_block_with_sink`
    let build_raw_block = |harness: &ChainHarness, receipts: Vec<TransactionReceipt>| -> Vec<u8> {
        let prev = harness.controller.header_state();
        let next_slot = BlockSlot::new(prev.timestamp().as_u32() + 1);
        let prev_num = prev.block_num();
        let bls_sig = bls_sign(&harness.finalizer_sk, prev.strong_digest().as_bytes()).unwrap();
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
            harness
                .controller
                .valid_state()
                .get_validation_mroot(
                    prev.last_final_block_num(),
                    next_meta.latest_qc_claim_block_num,
                )
                .unwrap_or(Checksum256::ZERO)
        };
        let mut blk = SignedBlock {
            signed_header: SignedBlockHeader {
                header: BlockHeader {
                    timestamp: next_slot,
                    producer: harness.producer_name,
                    confirmed: 0,
                    previous: prev.block_id(),
                    transaction_mroot: Checksum256::ZERO,
                    action_mroot,
                    schedule_version: PROPER_SVNN_SCHEDULE_VERSION,
                    new_producers: None,
                    header_extensions: vec![
                        HeaderExtension::Finality(FinalityExtension {
                            qc_claim,
                            new_finalizer_policy_diff: None,
                            new_proposer_policy_diff: None,
                        })
                        .to_extension()
                        .unwrap(),
                    ],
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
            WireSignature::K1(sign_k1_compact(&harness.producer_sk, &blk_id).unwrap());
        blk.to_fc_bytes().unwrap()
    };

    // Block 101: setcode + setabi + updateauth + linkauth -> emits account, account_metadata, code, permission, permission_link!
    let rec101 = h.sign_receipt(
        h.make_trx(vec![
            mk_setcode_action(alice, &wasm, alice_active),
            mk_setabi_action(alice, b"abi-v1", alice_active),
            mk_updateauth_action(
                alice,
                n("ops"),
                well_known_name("active"),
                &single_key_auth(perm_pk),
                alice_active,
            ),
            mk_linkauth_action(alice, alice, n("insert"), n("ops"), alice_active),
        ]),
        &[h.alice_sk],
    );
    let raw101 = build_raw_block(&h, vec![rec101]);
    let out101 = h
        .controller
        .apply_block_with_sink(&raw101, Some(&mut sink))
        .expect("Block 101 apply_block_with_sink");
    assert_eq!(sink.write_sets.len(), 1);
    assert_eq!(sink.write_sets[0].block_num, 101);
    assert_eq!(sink.write_sets[0].block_id, out101.outcome.block_id);
    assert_eq!(
        sink.write_sets[0].mutations.len(),
        out101.write_set.mutations.len()
    );

    let names101: Vec<&str> = out101
        .ship_deltas
        .tables
        .iter()
        .map(|t| t.name.as_str())
        .collect();
    for required in [
        "account",
        "account_metadata",
        "code",
        "permission",
        "permission_link",
    ] {
        assert!(
            names101.contains(&required),
            "Block 101 SHiP deltas must contain `{required}`, got {names101:?}"
        );
    }
    // Verify strictly increasing Spring `SHIP_TABLE_ORDER`!
    let mut last_pos = None;
    for name in &names101 {
        let pos = expected_ship_names
            .iter()
            .position(|e| e == name)
            .unwrap_or_else(|| panic!("unexpected SHiP table `{name}`"));
        if let Some(prev_pos) = last_pos {
            assert!(
                pos > prev_pos,
                "SHiP tables out of Spring order: {names101:?}"
            );
        }
        last_pos = Some(pos);
    }

    // Verify `BlockFinalityData` consistency & serialization.
    assert_eq!(
        out101.finality_data.action_mroot,
        out101.outcome.action_mroot
    );
    assert_eq!(out101.finality_data.strong_digest, out101.strong_digest);
    assert!(
        !out101
            .finality_data
            .to_ship_finality_data_bytes()
            .expect("serialize BlockFinalityData")
            .is_empty(),
        "BlockFinalityData SHiP serialization must be non-empty"
    );

    // Block 102: insert into ALL 6 contract tables!
    let rec102 = h.sign_receipt(
        h.make_trx(vec![Action {
            account: alice,
            name: n("insert"),
            authorization: vec![alice_active],
            data: vec![],
        }]),
        &[h.alice_sk],
    );
    let raw102 = build_raw_block(&h, vec![rec102]);
    let out102 = h
        .controller
        .apply_block_with_sink(&raw102, Some(&mut sink))
        .expect("Block 102 insert all 6 contract tables");
    assert_eq!(sink.write_sets.len(), 2);

    let names102: Vec<&str> = out102
        .ship_deltas
        .tables
        .iter()
        .map(|t| t.name.as_str())
        .collect();
    for expected_tbl in [
        "contract_table",
        "contract_row",
        "contract_index64",
        "contract_index128",
        "contract_index256",
        "contract_index_double",
        "contract_index_long_double",
    ] {
        assert!(
            names102.contains(&expected_tbl),
            "Block 102 SHiP deltas must emit `{expected_tbl}`, got {names102:?}"
        );
    }
    // Spring `create_deltas.cpp:40-48`: `account_metadata` MUST NOT be emitted for sequence-only increments!
    assert!(
        !names102.contains(&"account_metadata"),
        "sequence-only action MUST NOT emit account_metadata SHiP delta (Spring create_deltas.cpp:40-48)"
    );

    // Verify `contract_index256` binary wire layout & EXACT 16-byte half-reversal!
    let idx256_tbl = out102
        .ship_deltas
        .tables
        .iter()
        .find(|t| t.name == "contract_index256")
        .expect("contract_index256 table delta");
    assert_eq!(idx256_tbl.rows.len(), 1);
    let row = &idx256_tbl.rows[0];
    assert!(
        row.present,
        "inserted index256 row MUST have present == true"
    );
    assert_eq!(
        row.data.len(),
        1 + 5 * 8 + 32,
        "contract_index256 v0 row must be 73 bytes (ver + code + scope + table + pk + payer + key256)"
    );
    assert_eq!(row.data[0], 0u8, "struct_version == 0");
    assert_eq!(
        u64::from_le_bytes(row.data[1..9].try_into().unwrap()),
        alice.as_u64()
    );
    assert_eq!(
        u64::from_le_bytes(row.data[9..17].try_into().unwrap()),
        alice.as_u64()
    );
    assert_eq!(
        u64::from_le_bytes(row.data[17..25].try_into().unwrap()),
        n("idxtbl").as_u64()
    );
    assert_eq!(
        u64::from_le_bytes(row.data[25..33].try_into().unwrap()),
        777u64
    );
    assert_eq!(
        u64::from_le_bytes(row.data[33..41].try_into().unwrap()),
        alice.as_u64()
    );
    let emitted_key256 = &row.data[41..73];
    assert_eq!(
        emitted_key256, &expected_ship_idx256,
        "SHiP contract_index256 MUST reverse each 16-byte half independently (Spring serialization.hpp:263-271)"
    );
    assert_ne!(emitted_key256, &raw_idx256_le);
    assert_ne!(emitted_key256, &full_reversed_wrong);

    // Verify binary `to_ship_bytes()` / `from_ship_bytes()` wire framing matches `create_deltas.cpp`!
    let ship_wire = out102
        .ship_deltas
        .to_ship_bytes()
        .expect("serialize ShipBlockDeltas");
    let decoded = ShipBlockDeltas::from_ship_bytes(&ship_wire)
        .expect("ShipBlockDeltas::from_ship_bytes round-trip");
    assert_eq!(decoded.tables.len(), out102.ship_deltas.tables.len());
    for (orig, dec) in out102.ship_deltas.tables.iter().zip(decoded.tables.iter()) {
        assert_eq!(orig.name, dec.name);
        assert_eq!(orig.rows.len(), dec.rows.len());
        for (r1, r2) in orig.rows.iter().zip(dec.rows.iter()) {
            assert_eq!(r1.present, r2.present);
            assert_eq!(r1.data, r2.data);
        }
    }
    // Check leading FC wire header: varuint32(num_tables), then variant 0 + string(name)
    let mut reader = FcReader::new(&ship_wire);
    let wire_num_tables = reader.read_varuint32().unwrap();
    assert_eq!(wire_num_tables as usize, out102.ship_deltas.tables.len());
    assert_eq!(reader.read_varuint32().unwrap(), 0, "table_delta_v0 tag 0");
    let first_name = reader.read_string().unwrap();
    assert_eq!(first_name, out102.ship_deltas.tables[0].name);

    // Block 103: erase all 6 rows -> emits `present == false` deletions for all 7 contract SHiP tables!
    let rec103 = h.sign_receipt(
        h.make_trx(vec![Action {
            account: alice,
            name: n("erase"),
            authorization: vec![alice_active],
            data: vec![],
        }]),
        &[h.alice_sk],
    );
    let raw103 = build_raw_block(&h, vec![rec103]);
    let out103 = h
        .controller
        .apply_block_with_sink(&raw103, Some(&mut sink))
        .expect("Block 103 erase all 6 contract tables");
    assert_eq!(sink.write_sets.len(), 3);

    for expected_del in [
        "contract_table",
        "contract_row",
        "contract_index64",
        "contract_index128",
        "contract_index256",
        "contract_index_double",
        "contract_index_long_double",
    ] {
        let tbl = out103
            .ship_deltas
            .tables
            .iter()
            .find(|t| t.name == expected_del)
            .unwrap_or_else(|| panic!("Block 103 must emit deleted `{expected_del}` delta"));
        assert!(
            tbl.rows.iter().any(|r| !r.present),
            "Block 103 `{expected_del}` must contain a present == false deletion row"
        );
    }
    let del_idx256 = out103
        .ship_deltas
        .tables
        .iter()
        .find(|t| t.name == "contract_index256")
        .unwrap();
    let del_row = del_idx256.rows.iter().find(|r| !r.present).unwrap();
    assert_eq!(
        &del_row.data[41..73],
        &expected_ship_idx256,
        "deleted contract_index256 row must preserve exact 16-byte half-reversed key bytes"
    );

    // Bonus hot-path streaming Sha256 parity check (`FcSha256Writer` vs `FcWriter + sha256`)!
    let mut w_buf = FcWriter::new();
    let mut w_hash = FcSha256Writer::new();
    w_buf.write_varuint32(300);
    w_hash.write_varuint32(300);
    w_buf.write_str("antelope-stage2-stream").unwrap();
    w_hash.write_str("antelope-stage2-stream").unwrap();
    w_buf.write_bytes(&raw_idx256_le).unwrap();
    w_hash.write_bytes(&raw_idx256_le).unwrap();
    w_buf.write_u64(0xDEAD_BEEF_CAFE_BABE);
    w_hash.write_u64(0xDEAD_BEEF_CAFE_BABE);
    assert_eq!(
        w_hash.finalize(),
        antelope_crypto::sha256(&w_buf.into_bytes()),
        "FcSha256Writer streaming hash must match buffered FcWriter + sha256 byte-for-byte"
    );
}

// =============================================================================
// Pillar 2: `alcor-testnet` 200ms / 30-Block-Round Timing + `EM`/`ED` Key Gating
// =============================================================================

fn load_alcor_testnet_spec() -> ChainSpec {
    ChainSpec::from_toml_str(include_str!("../../../../specs/alcor-testnet.toml"))
        .expect("specs/alcor-testnet.toml must parse cleanly")
}

struct MultiProducerChain {
    spec: ChainSpec,
    chain_id: Checksum256,
    finalizer_sk: [u8; 32],
    controller: SavannaChainController<MemBackend>,
}

fn build_multi_producer_chain(
    spec: ChainSpec,
    producers: &[(Name, WirePublicKey)],
    extra_accounts: &[(Name, WirePublicKey)],
    genesis_slot: BlockSlot,
) -> MultiProducerChain {
    let chain_id = spec.network.chain_id;
    let producer_authorities: Vec<ProducerAuthority> = producers
        .iter()
        .map(|(name, pk)| ProducerAuthority {
            producer_name: *name,
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: pk.clone(),
                    weight: 1,
                }],
            }),
        })
        .collect();

    let finalizer_sk =
        bls_secret_key_from_seed(b"alcor-stage2-finalizer-seed-0001").expect("bls sk");
    let finalizer_pk: BlsPublicKey = bls_public_key_from_secret(&finalizer_sk).expect("bls pk");
    let active_finalizer_policy = FinPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinAuthority {
            description: "alcor-fin1".to_string(),
            weight: 1,
            public_key: finalizer_pk,
        }],
    };
    let fin_policy_digest = active_finalizer_policy.digest().unwrap();

    let active_proposer_policy = ProposerPolicy {
        proposal_time: genesis_slot,
        proposer_schedule: ProducerAuthoritySchedule {
            version: 1,
            producers: producer_authorities,
        },
    };

    let mut prev_99 = [0u8; 32];
    prev_99[0..4].copy_from_slice(&99u32.to_be_bytes());
    let genesis_header = BlockHeader {
        timestamp: genesis_slot,
        producer: producers[0].0,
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
    let bootstrap = SavannaBootstrapState {
        block_id: genesis_id,
        header: genesis_header,
        activated_protocol_features: BTreeSet::new(),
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
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: vec![],
            preactivated_protocol_features: vec![],
            whitelisted_intrinsics: vec![],
            num_supported_key_types: if spec.supports_key_type("TR") {
                11
            } else if spec.supports_key_type("ED") {
                5
            } else {
                3
            },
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

    // Seed eosio + all producers + extra accounts
    let (_, eosio_pk) = make_k1_keypair(0x09);
    seed_account(&mut state, EOSIO_ACCOUNT, &eosio_pk, true);
    for (name, pk) in producers {
        if *name != EOSIO_ACCOUNT {
            seed_account(&mut state, *name, pk, false);
        }
    }
    for (name, pk) in extra_accounts {
        seed_account(&mut state, *name, pk, false);
    }

    let controller =
        SavannaChainController::from_chain_state(spec.clone(), state).expect("init multi-prod");
    MultiProducerChain {
        spec,
        chain_id,
        finalizer_sk,
        controller,
    }
}

impl MultiProducerChain {
    fn build_block_signed_with(
        &self,
        slot: BlockSlot,
        producer: Name,
        receipts: Vec<TransactionReceipt>,
        sign_fn: impl FnOnce(&Checksum256) -> WireSignature,
    ) -> Vec<u8> {
        let prev = self.controller.header_state();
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
        let mut blk = SignedBlock {
            signed_header: SignedBlockHeader {
                header: BlockHeader {
                    timestamp: slot,
                    producer,
                    confirmed: 0,
                    previous: prev.block_id(),
                    transaction_mroot: Checksum256::ZERO,
                    action_mroot,
                    schedule_version: PROPER_SVNN_SCHEDULE_VERSION,
                    new_producers: None,
                    header_extensions: vec![
                        HeaderExtension::Finality(FinalityExtension {
                            qc_claim,
                            new_finalizer_policy_diff: None,
                            new_proposer_policy_diff: None,
                        })
                        .to_extension()
                        .unwrap(),
                    ],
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
        blk.signed_header.producer_signature = sign_fn(&blk_id);
        blk.to_fc_bytes().unwrap()
    }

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

    fn wrap_signed_trx(
        &self,
        trx: Transaction,
        signatures: Vec<WireSignature>,
    ) -> TransactionReceipt {
        let packed = PackedTransaction::from_signed_transaction(
            &SignedTransaction {
                transaction: trx.clone(),
                signatures,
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
        let next_bn = self.controller.head().block_num + 1;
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
}

#[test]
fn alcor_testnet_200ms_30_blocks_per_round_timing_and_producer_rotation() {
    let alcor = load_alcor_testnet_spec();
    assert_eq!(alcor.network.name, "alcor-testnet");
    assert_eq!(alcor.timing.block_interval_ms, 200);
    assert_eq!(alcor.timing.epoch_ms, 1_735_689_600_000);
    assert_eq!(alcor.timing.blocks_per_round, 30);
    assert_eq!(
        alcor
            .timing
            .slot_to_timestamp_ms(BlockSlot::new(0))
            .unwrap(),
        1_735_689_600_000
    );
    assert_eq!(
        alcor
            .timing
            .slot_to_timestamp_ms(BlockSlot::new(5))
            .unwrap(),
        1_735_689_601_000
    );
    assert_eq!(
        alcor
            .timing
            .slot_to_timestamp_ms(BlockSlot::new(30))
            .unwrap(),
        1_735_689_606_000
    );

    let (prod1_sk, prod1_pk) = make_k1_keypair(0xA1);
    let (prod2_sk, prod2_pk) = make_k1_keypair(0xA2);
    let prod1 = n("prod1");
    let prod2 = n("prod2");

    let mut chain = build_multi_producer_chain(
        alcor,
        &[(prod1, prod1_pk), (prod2, prod2_pk)],
        &[],
        BlockSlot::new(0),
    );

    // Slots 1..=28: `prod1` MUST be accepted across the entire 30-block Alcor round
    // (explicitly surpassing standard Antelope's 12 blocks/round!).
    for slot_num in 1..=28u32 {
        let raw = chain.build_block_signed_with(BlockSlot::new(slot_num), prod1, vec![], |id| {
            WireSignature::K1(sign_k1_compact(&prod1_sk, id).unwrap())
        });
        let out = chain
            .controller
            .apply_block_detailed(&raw)
            .unwrap_or_else(|e| panic!("Alcor slot {slot_num} for prod1 MUST pass: {e}"));
        assert_eq!(out.outcome.slot, BlockSlot::new(slot_num));
    }

    // Slot 29 (last slot of round 0): `prod2` MUST be rejected, `prod1` MUST be accepted!
    let wrong_slot29 = chain.build_block_signed_with(BlockSlot::new(29), prod2, vec![], |id| {
        WireSignature::K1(sign_k1_compact(&prod2_sk, id).unwrap())
    });
    assert!(
        chain
            .controller
            .apply_block_detailed(&wrong_slot29)
            .is_err(),
        "Alcor slot 29 still belongs to prod1 (30 blocks/round); prod2 MUST be rejected"
    );

    let ok_slot29 = chain.build_block_signed_with(BlockSlot::new(29), prod1, vec![], |id| {
        WireSignature::K1(sign_k1_compact(&prod1_sk, id).unwrap())
    });
    chain
        .controller
        .apply_block_detailed(&ok_slot29)
        .expect("Alcor slot 29 for prod1 MUST succeed");

    // Slot 30 (first slot of round 1): `prod1` MUST be rejected, `prod2` MUST be accepted!
    let wrong_slot30 = chain.build_block_signed_with(BlockSlot::new(30), prod1, vec![], |id| {
        WireSignature::K1(sign_k1_compact(&prod1_sk, id).unwrap())
    });
    assert!(
        chain
            .controller
            .apply_block_detailed(&wrong_slot30)
            .is_err(),
        "Alcor slot 30 switches to prod2 (30 blocks/round); prod1 MUST be rejected"
    );

    let ok_slot30 = chain.build_block_signed_with(BlockSlot::new(30), prod2, vec![], |id| {
        WireSignature::K1(sign_k1_compact(&prod2_sk, id).unwrap())
    });
    let out30 = chain
        .controller
        .apply_block_detailed(&ok_slot30)
        .expect("Alcor slot 30 for prod2 MUST succeed");
    assert_eq!(out30.outcome.block_num, 130);
    assert_eq!(out30.outcome.slot, BlockSlot::new(30));
}

#[test]
fn alcor_em_and_ed_keys_accepted_when_enabled_and_rejected_when_disabled_in_chain_spec() {
    let alcor_spec = load_alcor_testnet_spec();
    let mut standard_spec = alcor_spec.clone();
    standard_spec.network.name = "standard-no-em-ed".to_string();
    standard_spec.extensions = ForkExtensions::default(); // ONLY ["K1", "R1", "WA", "BLS"]

    assert!(alcor_spec.supports_key_type("EM"));
    assert!(alcor_spec.supports_key_type("ED"));
    assert!(!standard_spec.supports_key_type("EM"));
    assert!(!standard_spec.supports_key_type("ED"));

    // 1. Construct real EM (Ethereum secp256k1 Keccak-256) and ED (Ed25519) keypairs.
    let em_sk = [0x42u8; 32];
    let probe = Checksum256::from_bytes([0x19u8; 32]);
    let em_probe_sig = sign_em_compact(&em_sk, &probe).expect("sign_em_compact");
    assert_eq!(em_probe_sig.len(), EM_SIGNATURE_LEN);
    assert!(
        em_probe_sig[64] == 27 || em_probe_sig[64] == 28,
        "EM signature v byte must be 27 or 28, got {}",
        em_probe_sig[64]
    );
    let em_pk_bytes = recover_em(&probe, &em_probe_sig).expect("recover_em");
    validate_em_public_key(&em_pk_bytes).expect("valid EM pubkey");
    assert!(verify_em(&em_pk_bytes, &probe, &em_probe_sig).expect("verify_em"));
    let em_wire_pk = WirePublicKey::Em(em_pk_bytes);
    assert_eq!(em_wire_pk.key_type_tag(), 3);
    assert_eq!(em_wire_pk.key_type_name(), "EM");

    let ed_seed = [0x73u8; 32];
    let ed_pk_bytes = ed25519_public_key_from_seed(&ed_seed);
    validate_ed_public_key(&ed_pk_bytes).expect("valid ED pubkey");
    let ed_probe_sig = sign_ed_wire(&ed_seed, &probe);
    assert_eq!(ed_probe_sig.len(), ED_WIRE_SIGNATURE_LEN);
    assert_eq!(&ed_probe_sig[..32], &ed_pk_bytes);
    assert_eq!(
        recover_ed(&probe, &ed_probe_sig).expect("recover_ed"),
        ed_pk_bytes
    );
    let ed_wire_pk = WirePublicKey::Ed(ed_pk_bytes);
    assert_eq!(ed_wire_pk.key_type_tag(), 4);
    assert_eq!(ed_wire_pk.key_type_name(), "ED");

    // Verify FC wire encode/decode round-trip for EM & ED public keys and signatures!
    let em_wire_sig_probe = WireSignature::Em(em_probe_sig);
    let ed_wire_sig_probe = WireSignature::Ed(ed_probe_sig);
    assert_eq!(em_wire_sig_probe.key_type_tag(), 3);
    assert_eq!(ed_wire_sig_probe.key_type_tag(), 4);
    assert_eq!(
        WirePublicKey::from_fc_bytes(&em_wire_pk.to_fc_bytes().unwrap()).unwrap(),
        em_wire_pk
    );
    assert_eq!(
        WirePublicKey::from_fc_bytes(&ed_wire_pk.to_fc_bytes().unwrap()).unwrap(),
        ed_wire_pk
    );
    assert_eq!(
        WireSignature::from_fc_bytes(&em_wire_sig_probe.to_fc_bytes().unwrap()).unwrap(),
        em_wire_sig_probe
    );
    assert_eq!(
        WireSignature::from_fc_bytes(&ed_wire_sig_probe.to_fc_bytes().unwrap()).unwrap(),
        ed_wire_sig_probe
    );

    // 2. Build TWO identical controllers differing ONLY in `ChainSpec.extensions.key_types`:
    //    - `alcor_chain`: EM & ED enabled (`specs/alcor-testnet.toml`)
    //    - `std_chain`:   EM & ED NOT enabled (`ForkExtensions::default()`)
    let (prod_sk, prod_pk) = make_k1_keypair(0x51);
    let prod = n("prod1");
    let alice = n("alice");
    let bob = n("bob");

    let mut alcor_chain = build_multi_producer_chain(
        alcor_spec.clone(),
        &[(prod, prod_pk.clone())],
        &[(alice, em_wire_pk.clone()), (bob, ed_wire_pk.clone())],
        BlockSlot::new(100),
    );
    let mut std_chain = build_multi_producer_chain(
        standard_spec.clone(),
        &[(prod, prod_pk)],
        &[(alice, em_wire_pk.clone()), (bob, ed_wire_pk.clone())],
        BlockSlot::new(100),
    );

    // Prepare a real `alice` action (EM-signed) and `bob` action (ED-signed).
    let trx_em = alcor_chain.make_trx(vec![mk_setabi_action(
        alice,
        b"em-signed-abi",
        PermissionLevel {
            actor: alice,
            permission: well_known_name("active"),
        },
    )]);
    let digest_em = trx_em.sig_digest(&alcor_chain.chain_id, &[]).unwrap();
    let sig_em = WireSignature::Em(sign_em_compact(&em_sk, &digest_em).unwrap());

    let trx_ed = alcor_chain.make_trx(vec![mk_setabi_action(
        bob,
        b"ed-signed-abi",
        PermissionLevel {
            actor: bob,
            permission: well_known_name("active"),
        },
    )]);
    let digest_ed = trx_ed.sig_digest(&alcor_chain.chain_id, &[]).unwrap();
    let sig_ed = WireSignature::Ed(sign_ed_wire(&ed_seed, &digest_ed));

    // 2a. Direct `recover_transaction_keys_for_spec` gating checks:
    let rec_em_ok = recover_transaction_keys_for_spec(
        &trx_em,
        std::slice::from_ref(&sig_em),
        &alcor_chain.chain_id,
        &[],
        false,
        &alcor_spec,
        101,
    )
    .expect("Alcor spec MUST accept EM signature");
    assert!(rec_em_ok.contains(&em_wire_pk));

    let rec_ed_ok = recover_transaction_keys_for_spec(
        &trx_ed,
        std::slice::from_ref(&sig_ed),
        &alcor_chain.chain_id,
        &[],
        false,
        &alcor_spec,
        101,
    )
    .expect("Alcor spec MUST accept ED signature");
    assert!(rec_ed_ok.contains(&ed_wire_pk));

    // Non-Alcor spec MUST reject BOTH EM and ED signatures!
    assert!(
        recover_transaction_keys_for_spec(
            &trx_em,
            std::slice::from_ref(&sig_em),
            &alcor_chain.chain_id,
            &[],
            false,
            &standard_spec,
            101,
        )
        .is_err(),
        "EM signature MUST be rejected when EM is absent from ChainSpec.extensions.key_types"
    );
    assert!(
        recover_transaction_keys_for_spec(
            &trx_ed,
            std::slice::from_ref(&sig_ed),
            &alcor_chain.chain_id,
            &[],
            false,
            &standard_spec,
            101,
        )
        .is_err(),
        "ED signature MUST be rejected when ED is absent from ChainSpec.extensions.key_types"
    );

    // Tampered EM & ED signatures MUST be rejected even under Alcor spec!
    let mut bad_em_bytes = match sig_em {
        WireSignature::Em(b) => b,
        _ => unreachable!(),
    };
    bad_em_bytes[64] = 29; // invalid Ethereum recovery id
    assert!(
        recover_transaction_keys_for_spec(
            &trx_em,
            &[WireSignature::Em(bad_em_bytes)],
            &alcor_chain.chain_id,
            &[],
            false,
            &alcor_spec,
            101,
        )
        .is_err(),
        "EM signature with invalid v=29 MUST be rejected"
    );

    let mut bad_ed_bytes = match sig_ed {
        WireSignature::Ed(b) => b,
        _ => unreachable!(),
    };
    bad_ed_bytes[40] ^= 0x01; // flip 1 bit inside Ed25519 signature body
    assert!(
        recover_transaction_keys_for_spec(
            &trx_ed,
            &[WireSignature::Ed(bad_ed_bytes)],
            &alcor_chain.chain_id,
            &[],
            false,
            &alcor_spec,
            101,
        )
        .is_err(),
        "ED signature with flipped bit MUST be rejected"
    );

    // 2b. Full E2E `SavannaChainController` execution:
    //     - Alcor chain accepts BOTH EM-signed (`alice`) & ED-signed (`bob`) transactions!
    let rec_em = alcor_chain.wrap_signed_trx(trx_em.clone(), vec![sig_em.clone()]);
    let rec_ed = alcor_chain.wrap_signed_trx(trx_ed.clone(), vec![sig_ed.clone()]);
    let raw_alcor_blk = alcor_chain.build_block_signed_with(
        BlockSlot::new(101),
        prod,
        vec![rec_em.clone(), rec_ed.clone()],
        |id| WireSignature::K1(sign_k1_compact(&prod_sk, id).unwrap()),
    );
    let out_alcor = alcor_chain
        .controller
        .apply_block_detailed(&raw_alcor_blk)
        .expect("Alcor chain MUST execute EM-signed and ED-signed transactions cleanly");
    assert_eq!(out_alcor.outcome.transactions_applied, 2);
    assert_eq!(
        alcor_chain
            .controller
            .state()
            .get_account(alice.as_u64())
            .unwrap()
            .unwrap()
            .abi,
        b"em-signed-abi"
    );
    assert_eq!(
        alcor_chain
            .controller
            .state()
            .get_account(bob.as_u64())
            .unwrap()
            .unwrap()
            .abi,
        b"ed-signed-abi"
    );

    //     - Non-Alcor chain REJECTS EM-signed block AND REJECTS ED-signed block!
    let raw_std_em =
        std_chain.build_block_signed_with(BlockSlot::new(101), prod, vec![rec_em], |id| {
            WireSignature::K1(sign_k1_compact(&prod_sk, id).unwrap())
        });
    assert!(
        std_chain
            .controller
            .apply_block_detailed(&raw_std_em)
            .is_err(),
        "non-Alcor SavannaChainController MUST reject EM-signed transaction"
    );

    let raw_std_ed =
        std_chain.build_block_signed_with(BlockSlot::new(101), prod, vec![rec_ed], |id| {
            WireSignature::K1(sign_k1_compact(&prod_sk, id).unwrap())
        });
    assert!(
        std_chain
            .controller
            .apply_block_detailed(&raw_std_ed)
            .is_err(),
        "non-Alcor SavannaChainController MUST reject ED-signed transaction"
    );

    // 2c. EM and ED signatures MUST be rejected as block producer signing keys even on Alcor!
    let raw_em_prod_blk =
        alcor_chain.build_block_signed_with(BlockSlot::new(102), prod, vec![], |id| {
            WireSignature::Em(sign_em_compact(&em_sk, id).unwrap())
        });
    assert!(
        alcor_chain
            .controller
            .apply_block_detailed(&raw_em_prod_blk)
            .is_err(),
        "EM signature MUST NOT be accepted as block producer signature"
    );

    let raw_ed_prod_blk =
        alcor_chain.build_block_signed_with(BlockSlot::new(102), prod, vec![], |id| {
            WireSignature::Ed(sign_ed_wire(&ed_seed, id))
        });
    assert!(
        alcor_chain
            .controller
            .apply_block_detailed(&raw_ed_prod_blk)
            .is_err(),
        "ED signature MUST NOT be accepted as block producer signature"
    );
}

#[test]
fn tron_keys_work_only_on_chains_whose_spec_names_tr() {
    let plain_spec = ChainSpec::from_toml_str(include_str!("../../../../specs/vaulta.toml"))
        .expect("specs/vaulta.toml must parse cleanly");
    let mut tron_spec = plain_spec.clone();
    tron_spec.network.name = "tron-keys".to_string();
    tron_spec.extensions.key_types = ["K1", "R1", "WA", "TR"].map(String::from).to_vec();
    assert!(tron_spec.supports_key_type("TR"));
    assert!(!tron_spec.supports_key_type("EM"));
    assert!(!plain_spec.supports_key_type("TR"));

    let tr_sk = [0x42u8; 32];
    let probe = Checksum256::from_bytes([0x19u8; 32]);
    let tr_pk = recover_tr(&probe, &sign_tr_compact(&tr_sk, &probe).unwrap()).unwrap();
    let tr_wire_pk = WirePublicKey::Tr(tr_pk);
    assert_eq!(tr_wire_pk.key_type_tag(), 10);
    assert_eq!(tr_wire_pk.key_type_name(), "TR");
    assert_eq!(
        WirePublicKey::from_fc_bytes(&tr_wire_pk.to_fc_bytes().unwrap()).unwrap(),
        tr_wire_pk
    );

    // `updateauth` and account creation store a TR key only where the spec names TR, and
    // only if it is a point on the curve.
    let authority_with = |key: WirePublicKey| Authority {
        threshold: 1,
        keys: vec![KeyWeight { key, weight: 1 }],
        accounts: vec![],
        waits: vec![],
    };
    validate_authority_key_types_for_spec(&authority_with(tr_wire_pk.clone()), &tron_spec, 101)
        .expect("a spec naming TR stores a TR key");
    assert!(
        validate_authority_key_types_for_spec(
            &authority_with(tr_wire_pk.clone()),
            &plain_spec,
            101
        )
        .is_err()
    );
    let mut off_curve = tr_pk;
    off_curve[1..].fill(0xff);
    assert!(
        validate_authority_key_types_for_spec(
            &authority_with(WirePublicKey::Tr(off_curve)),
            &tron_spec,
            101
        )
        .is_err()
    );

    let (prod_sk, prod_pk) = make_k1_keypair(0x51);
    let prod = n("prod1");
    let alice = n("alice");
    let mut tron_chain = build_multi_producer_chain(
        tron_spec.clone(),
        &[(prod, prod_pk.clone())],
        &[(alice, tr_wire_pk.clone())],
        BlockSlot::new(100),
    );
    let mut plain_chain = build_multi_producer_chain(
        plain_spec.clone(),
        &[(prod, prod_pk)],
        &[(alice, tr_wire_pk.clone())],
        BlockSlot::new(100),
    );

    let trx = tron_chain.make_trx(vec![mk_setabi_action(
        alice,
        b"tr-signed-abi",
        PermissionLevel {
            actor: alice,
            permission: well_known_name("active"),
        },
    )]);
    let digest = trx.sig_digest(&tron_chain.chain_id, &[]).unwrap();
    let tr_sig = sign_tr_compact(&tr_sk, &digest).unwrap();
    let sig = WireSignature::Tr(tr_sig);
    assert_eq!(
        WireSignature::from_fc_bytes(&sig.to_fc_bytes().unwrap()).unwrap(),
        sig
    );

    let recovered = recover_transaction_keys_for_spec(
        &trx,
        std::slice::from_ref(&sig),
        &tron_chain.chain_id,
        &[],
        false,
        &tron_spec,
        101,
    )
    .expect("a spec naming TR accepts a TR signature");
    assert!(recovered.contains(&tr_wire_pk));
    assert!(
        recover_transaction_keys_for_spec(
            &trx,
            std::slice::from_ref(&sig),
            &tron_chain.chain_id,
            &[],
            false,
            &plain_spec,
            101,
        )
        .is_err(),
        "a spec without TR rejects a TR signature"
    );
    // The same bytes sent as an EM signature recover another key, so they authorize nothing.
    let mut em_and_tr_spec = tron_spec.clone();
    em_and_tr_spec.extensions.key_types.push("EM".to_string());
    let as_em = recover_transaction_keys_for_spec(
        &trx,
        &[WireSignature::Em(tr_sig)],
        &tron_chain.chain_id,
        &[],
        false,
        &em_and_tr_spec,
        101,
    );
    assert!(as_em.is_ok_and(|keys| !keys.contains(&WirePublicKey::Em(tr_pk))));

    let signed = tron_chain.wrap_signed_trx(trx, vec![sig]);
    let block =
        tron_chain.build_block_signed_with(BlockSlot::new(101), prod, vec![signed.clone()], |id| {
            WireSignature::K1(sign_k1_compact(&prod_sk, id).unwrap())
        });
    let out = tron_chain
        .controller
        .apply_block_detailed(&block)
        .expect("a chain whose spec names TR executes a TR-signed transaction");
    assert_eq!(out.outcome.transactions_applied, 1);
    assert_eq!(
        tron_chain
            .controller
            .state()
            .get_account(alice.as_u64())
            .unwrap()
            .unwrap()
            .abi,
        b"tr-signed-abi"
    );

    let plain_block =
        plain_chain.build_block_signed_with(BlockSlot::new(101), prod, vec![signed], |id| {
            WireSignature::K1(sign_k1_compact(&prod_sk, id).unwrap())
        });
    assert!(
        plain_chain
            .controller
            .apply_block_detailed(&plain_block)
            .is_err(),
        "a chain whose spec does not name TR rejects a TR-signed transaction"
    );

    // A TR key can sign transactions, never blocks.
    let tr_signed_block =
        tron_chain.build_block_signed_with(BlockSlot::new(102), prod, vec![], |id| {
            WireSignature::Tr(sign_tr_compact(&tr_sk, id).unwrap())
        });
    assert!(
        tron_chain
            .controller
            .apply_block_detailed(&tr_signed_block)
            .is_err(),
        "a TR signature is not a block producer signature"
    );
}

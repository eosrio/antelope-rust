//! Independent Spring-derived adversarial tests for `antelope-chain`:
//! - **Fork #7:** Authority with zero-weight key/account ACCEPTED; authority with
//!   first wait `0s` REJECTED (`authority.hpp:309-353`).
//! - **Fork #8:** `alice@active` or `alice@custom` attempting `updateauth` /
//!   `deleteauth` / `linkauth` / `unlinkauth` / `canceldelay` on `alice@owner`
//!   (or any higher permission) MUST BE REJECTED (`authorization_manager.cpp:329-472`).
//! - **Fork #9:** Notification receivers share the enclosing `apply_context`
//!   iterator cache (do NOT clobber/reset handles); `get_sender()` returns exact
//!   Spring `creator_trace.receiver` inside chained notifications; `set_finalizers`
//!   accepts >21 finalizers up to Spring's 65,536 cap (`apply_context.cpp:206-213,1078-1085`).
//! - **Fork #12:** CPU/NET limit exceeded rejected, empty/no-authorization
//!   transaction rejected, context-free native actions run native handlers and are
//!   checked, `deleteauth` with active linked permissions OR child permissions
//!   REJECTED (`eosio_contract.cpp:343-360`, `authorization_manager.cpp:240-253`,
//!   `apply_context.cpp:84-94`, `transaction_context.cpp`).
//! - **Fork #5 (E2E execution):** Adversarial contract exporting
//!   `__antelope_set_max_depth`, `__antelope_memory`, `__antelope_depth_cur`,
//!   `__antelope_mem_bytes` deploys and executes cleanly end-to-end inside
//!   `SavannaChainController` + `WasmiEngine`.
//!
//! Derived directly from MIT `AntelopeIO/spring` (`e6a99f68b`).

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use antelope_chain::authority::EOSIO_ACCOUNT;
use antelope_chain::trx::{
    NetBillingConfig, bytes_to_net_usage_words, calculate_initial_net_usage,
};
use antelope_chain::{
    ApplyActionParams, ApplyHostBackend, AuthCheckConfig, Authority, FeatureSet, MAX_FINALIZERS,
    NativeActionCtx, PermissionLevelWeight, PermissionLookup, PermissionRecord,
    SavannaChainController, StatePermissionLookup, WaitWeight, check_actions_authorization,
    dispatch_native_action, validate_authority, validate_transaction_cpu_net_limits,
    well_known_name,
};
use antelope_crypto::{
    BlsPublicKey, CanonicalCheckMode, bls_public_key_from_secret, bls_secret_key_from_seed,
    bls_sign, recover_k1, sign_k1_compact,
};
use antelope_finality::{
    FinalityCore, FinalizerAuthority as FinAuthority, FinalizerPolicy as FinPolicy,
    SavannaBootstrapState,
};
use antelope_host::HostBackend;
use antelope_primitives::codec::{FcEncode, FcWriter};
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
    AccountMetadataRow, AccountRow, Authority as StateAuthority, BlockSummaryRow, ChainConfig,
    DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow,
    KeyWeight as StateKeyWeight, PermissionRow, ProtocolStateRow, PublicKey as StatePublicKey,
    Ratio, ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{ChainState, MemBackend, ReversibleLimits, SINGLETON_KEY, StorageSlot};

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid antelope name")
}

fn make_k1_keypair(seed_byte: u8) -> ([u8; 32], WirePublicKey) {
    let sk = [seed_byte; 32];
    let probe = Checksum256::from_bytes([0x01; 32]);
    let sig = sign_k1_compact(&sk, &probe).expect("sign probe");
    let pk = recover_k1(&probe, &sig, CanonicalCheckMode::EnforceCanonical).expect("recover probe");
    (sk, WirePublicKey::K1(pk))
}

fn wire_pk_to_state(pk: &WirePublicKey) -> StatePublicKey {
    match pk {
        WirePublicKey::K1(bytes) => StatePublicKey::K1(*bytes),
        WirePublicKey::R1(bytes) => StatePublicKey::R1(*bytes),
        _ => panic!("unexpected non-K1/R1 key in helper"),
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

fn single_key_state_auth(pk: &WirePublicKey) -> StateAuthority {
    StateAuthority {
        threshold: 1,
        keys: vec![StateKeyWeight {
            key: wire_pk_to_state(pk),
            weight: 1,
        }],
        accounts: vec![],
        waits: vec![],
    }
}

// ---------------------------------------------------------------------------
// Minimal clean-room WASM 1.0 MVP binary encoder for Fork #9 & Fork #5 contracts
// ---------------------------------------------------------------------------

const WASM_HEADER: [u8; 8] = [0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
const SEC_TYPE: u8 = 1;
const SEC_IMPORT: u8 = 2;
const SEC_FUNCTION: u8 = 3;
const SEC_MEMORY: u8 = 5;
const SEC_GLOBAL: u8 = 6;
const SEC_EXPORT: u8 = 7;
const SEC_CODE: u8 = 10;
const SEC_DATA: u8 = 11;

const VAL_I32: u8 = 0x7F;
const VAL_I64: u8 = 0x7E;

fn push_leb_u32(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn push_leb_i32(out: &mut Vec<u8>, mut v: i32) {
    loop {
        let byte = (v & 0x7F) as u8;
        v >>= 7;
        let done = (v == 0 && (byte & 0x40) == 0) || (v == -1 && (byte & 0x40) != 0);
        if done {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn push_leb_i64(out: &mut Vec<u8>, mut v: i64) {
    loop {
        let byte = (v & 0x7F) as u8;
        v >>= 7;
        let done = (v == 0 && (byte & 0x40) == 0) || (v == -1 && (byte & 0x40) != 0);
        if done {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    push_leb_u32(out, u32::try_from(payload.len()).unwrap());
    out.extend_from_slice(payload);
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_leb_u32(out, u32::try_from(s.len()).unwrap());
    out.extend_from_slice(s.as_bytes());
}

fn push_func_type(out: &mut Vec<u8>, params: &[u8], results: &[u8]) {
    out.push(0x60);
    push_leb_u32(out, u32::try_from(params.len()).unwrap());
    out.extend_from_slice(params);
    push_leb_u32(out, u32::try_from(results.len()).unwrap());
    out.extend_from_slice(results);
}

fn push_i32_const(code: &mut Vec<u8>, v: i32) {
    code.push(0x41);
    push_leb_i32(code, v);
}

fn push_i64_const(code: &mut Vec<u8>, v: i64) {
    code.push(0x42);
    push_leb_i64(code, v);
}

fn push_call(code: &mut Vec<u8>, func_idx: u32) {
    code.push(0x10);
    push_leb_u32(code, func_idx);
}

fn push_i32_store(code: &mut Vec<u8>, offset: u32) {
    code.push(0x36); // i32.store
    push_leb_u32(code, 2); // align 4
    push_leb_u32(code, offset);
}

fn push_i64_store(code: &mut Vec<u8>, offset: u32) {
    code.push(0x37); // i64.store
    push_leb_u32(code, 3); // align 8
    push_leb_u32(code, offset);
}

fn push_body(code_sec: &mut Vec<u8>, locals: &[(u32, u8)], body_ops: &[u8]) {
    let mut b = Vec::new();
    push_leb_u32(&mut b, u32::try_from(locals.len()).unwrap());
    for &(cnt, ty) in locals {
        push_leb_u32(&mut b, cnt);
        b.push(ty);
    }
    b.extend_from_slice(body_ops);
    b.push(0x0B);
    push_leb_u32(code_sec, u32::try_from(b.len()).unwrap());
    code_sec.extend_from_slice(&b);
}

// ---------------------------------------------------------------------------
// Full SavannaChainController harness for end-to-end block execution tests
// ---------------------------------------------------------------------------

struct ChainHarness {
    spec: ChainSpec,
    chain_id: Checksum256,
    producer_name: Name,
    producer_sk: [u8; 32],
    finalizer_sk: [u8; 32],
    alice_sk: [u8; 32],
    bob_sk: [u8; 32],
    controller: SavannaChainController<MemBackend>,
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

    // active_finalizer_policy
    bs.write_u8(1);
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
    // valid: Some(valid_t { validation_tree, validation_mroots })
    // Matches Spring `block_state.hpp:42-50` & `block_state.cpp:317-323`:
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
    bs.write_varuint32(1); // validation_mroots.len() == 1
    root.fc_encode(&mut bs).unwrap();
    bs.into_bytes()
}

fn seed_account(
    state: &mut ChainState<MemBackend>,
    name: Name,
    pk: &WirePublicKey,
    privileged: bool,
    ram_bytes: i64,
    net_weight: i64,
    cpu_weight: i64,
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
    state
        .put_permission(&PermissionRow {
            owner: name.as_u64(),
            name: well_known_name("owner").as_u64(),
            parent: 0,
            last_updated: 0,
            last_used: 0,
            auth: single_key_state_auth(pk),
        })
        .unwrap();
    state
        .put_permission_usage(name.as_u64(), well_known_name("owner").as_u64(), 0)
        .unwrap();
    state
        .put_permission(&PermissionRow {
            owner: name.as_u64(),
            name: well_known_name("active").as_u64(),
            parent: well_known_name("owner").as_u64(),
            last_updated: 0,
            last_used: 0,
            auth: single_key_state_auth(pk),
        })
        .unwrap();
    state
        .put_permission_usage(name.as_u64(), well_known_name("active").as_u64(), 0)
        .unwrap();
    state
        .put_resource_limits(&ResourceLimitsRow {
            owner: name.as_u64(),
            net_weight,
            cpu_weight,
            ram_bytes,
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

fn default_state_wasm_config() -> StateWasmConfig {
    StateWasmConfig {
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
    }
}

fn default_resource_limits_config() -> ResourceLimitsConfigRow {
    ResourceLimitsConfigRow {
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
    }
}

fn default_resource_limits_state() -> ResourceLimitsStateRow {
    ResourceLimitsStateRow {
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
    }
}

fn build_harness() -> ChainHarness {
    let chain_id = Checksum256::from_bytes([0x55; 32]);
    let timing = TimingSpec {
        block_interval_ms: 500,
        epoch_ms: 946_684_800_000,
        blocks_per_round: 12,
    };
    let spec = ChainSpec {
        network: NetworkSpec {
            name: "adv-chain-test".to_string(),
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
    let (bob_sk, bob_pk) = make_k1_keypair(0x33);
    let (_carol_sk, carol_pk) = make_k1_keypair(0x44);

    let producer_name = n("eosio");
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
        bls_secret_key_from_seed(b"adversarial-chain-finalizer-seed-0001").expect("bls sk");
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
            wasm_configuration: default_state_wasm_config(),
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
        .put_resource_limits_config(&default_resource_limits_config())
        .unwrap();
    state
        .put_resource_limits_state(&default_resource_limits_state())
        .unwrap();
    state
        .put_block_summary(
            100u16,
            &BlockSummaryRow {
                block_id: *genesis_id.as_bytes(),
            },
        )
        .unwrap();

    // Seed accounts: eosio (privileged, unlimited), alice, bob, carol
    seed_account(&mut state, EOSIO_ACCOUNT, &producer_pk, true, -1, -1, -1);
    seed_account(&mut state, n("alice"), &alice_pk, false, -1, -1, -1);
    seed_account(&mut state, n("bob"), &bob_pk, false, -1, -1, -1);
    seed_account(&mut state, n("carol"), &carol_pk, false, -1, -1, -1);

    let controller =
        SavannaChainController::from_chain_state(spec.clone(), state).expect("init controller");

    ChainHarness {
        spec,
        chain_id,
        producer_name,
        producer_sk,
        finalizer_sk,
        alice_sk,
        bob_sk,
        controller,
    }
}

impl ChainHarness {
    fn sign_trx(&self, trx: Transaction, signer_sks: &[[u8; 32]]) -> PackedTransaction {
        let digest = trx.sig_digest(&self.chain_id, &[]).unwrap();
        let sigs = signer_sks
            .iter()
            .map(|sk| WireSignature::K1(sign_k1_compact(sk, &digest).unwrap()))
            .collect();
        PackedTransaction::from_signed_transaction(
            &SignedTransaction {
                transaction: trx,
                signatures: sigs,
                context_free_data: vec![],
            },
            CompressionType::None,
        )
        .unwrap()
    }

    fn make_trx_header(&self, max_net_words: u32, max_cpu_ms: u8) -> TransactionHeader {
        let head_id = self.controller.header_state().block_id();
        let head_slot = self.controller.header_state().timestamp();
        let head_sec =
            u32::try_from(self.spec.timing.slot_to_timestamp_ms(head_slot).unwrap() / 1000)
                .unwrap();
        let mut h = TransactionHeader {
            expiration: head_sec + 300,
            ref_block_num: 0,
            ref_block_prefix: 0,
            max_net_usage_words: VarUint32(max_net_words),
            max_cpu_usage_ms: max_cpu_ms,
            delay_sec: VarUint32(0),
        };
        h.set_reference_block(&head_id);
        h
    }

    fn build_next_block(&self, receipts: Vec<TransactionReceipt>, attach_qc: bool) -> Vec<u8> {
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
        blk.to_fc_bytes().unwrap()
    }

    fn apply_single_trx(
        &mut self,
        trx: Transaction,
        signer_sks: &[[u8; 32]],
        cpu_usage_us: u32,
    ) -> Result<antelope_chain::DetailedBlockOutcome, antelope_chain::ChainError> {
        let packed = self.sign_trx(trx.clone(), signer_sks);
        let cfg = default_chain_config();
        let net_cfg = NetBillingConfig {
            base_per_transaction_net_usage: cfg.base_per_transaction_net_usage,
            context_free_discount_net_usage_num: cfg.context_free_discount_net_usage_num,
            context_free_discount_net_usage_den: cfg.context_free_discount_net_usage_den,
        };
        let net_bytes = calculate_initial_net_usage(&packed, &trx, &net_cfg, 101).unwrap();
        let net_words = bytes_to_net_usage_words(net_bytes);
        let receipt = TransactionReceipt {
            header: TransactionReceiptHeader {
                status: TransactionStatus::Executed,
                cpu_usage_us,
                net_usage_words: net_words,
            },
            trx: TransactionReceiptTrx::Packed(Box::new(packed)),
        };
        let raw = self.build_next_block(vec![receipt], false);
        self.controller.apply_block_detailed(&raw)
    }

    fn deploy_code(&mut self, account: Name, account_sk: [u8; 32], wasm: &[u8]) {
        let mut data = FcWriter::new();
        account.fc_encode(&mut data).unwrap();
        data.write_u8(0); // vmtype
        data.write_u8(0); // vmversion
        data.write_bytes(wasm).unwrap();

        let act = Action {
            account: EOSIO_ACCOUNT,
            name: well_known_name("setcode"),
            authorization: vec![PermissionLevel {
                actor: account,
                permission: well_known_name("active"),
            }],
            data: data.into_bytes(),
        };
        let trx = Transaction {
            header: self.make_trx_header(0, 0),
            context_free_actions: vec![],
            actions: vec![act],
            transaction_extensions: vec![],
        };
        self.apply_single_trx(trx, &[account_sk], 500)
            .expect("deploy_code must succeed");
    }
}

// ============================================================================
// Fork #7: Zero-weight key/account ACCEPTED; first wait 0s REJECTED
// ============================================================================

#[test]
fn fork7_authority_accepts_zero_weight_and_rejects_zero_first_wait() {
    let (_sk1, pk1) = make_k1_keypair(0x01);
    let (_sk2, pk2) = make_k1_keypair(0x02);
    let (k_lo, k_hi) = if pk1 < pk2 { (pk1, pk2) } else { (pk2, pk1) };

    // 1. Authority with a zero-weight key alongside a satisfying key -> ACCEPTED (`authority.hpp:327-331`).
    let zero_weight_key_auth = Authority {
        threshold: 1,
        keys: vec![
            KeyWeight {
                key: k_lo.clone(),
                weight: 0,
            },
            KeyWeight {
                key: k_hi.clone(),
                weight: 1,
            },
        ],
        accounts: vec![],
        waits: vec![],
    };
    validate_authority(&zero_weight_key_auth, 1).expect(
        "Fork #7: Spring ACCEPTS authority with zero-weight key when total_weight >= threshold",
    );

    // 2. Authority with a zero-weight account permission alongside a satisfying key -> ACCEPTED.
    let zero_weight_acct_auth = Authority {
        threshold: 1,
        keys: vec![KeyWeight {
            key: k_lo.clone(),
            weight: 1,
        }],
        accounts: vec![PermissionLevelWeight {
            permission: PermissionLevel {
                actor: n("bob"),
                permission: well_known_name("active"),
            },
            weight: 0,
        }],
        waits: vec![],
    };
    validate_authority(&zero_weight_acct_auth, 1).expect(
        "Fork #7: Spring ACCEPTS authority with zero-weight account when total_weight >= threshold",
    );

    // 3. Authority with zero-weight wait (wait_sec > 0) alongside a satisfying key -> ACCEPTED.
    let zero_weight_wait_auth = Authority {
        threshold: 1,
        keys: vec![KeyWeight {
            key: k_lo.clone(),
            weight: 1,
        }],
        accounts: vec![],
        waits: vec![WaitWeight {
            wait_sec: 10,
            weight: 0,
        }],
    };
    validate_authority(&zero_weight_wait_auth, 1).expect(
        "Fork #7: Spring ACCEPTS wait_sec > 0 with weight 0 when total_weight >= threshold",
    );

    // 4. Authority with first wait `wait_sec == 0` -> REJECTED (`authority.hpp:343-344`),
    //    even if a key already satisfies threshold!
    let zero_first_wait_auth = Authority {
        threshold: 1,
        keys: vec![KeyWeight {
            key: k_lo.clone(),
            weight: 10,
        }],
        accounts: vec![],
        waits: vec![WaitWeight {
            wait_sec: 0,
            weight: 1,
        }],
    };
    assert!(
        validate_authority(&zero_first_wait_auth, 1).is_err(),
        "Fork #7: Spring MUST REJECT authority whose first wait has wait_sec == 0"
    );

    // 5. Same zero-first-wait rule even when wait_sec == 0 has weight 0.
    let zero_first_wait_zero_weight = Authority {
        threshold: 1,
        keys: vec![KeyWeight {
            key: k_lo.clone(),
            weight: 1,
        }],
        accounts: vec![],
        waits: vec![
            WaitWeight {
                wait_sec: 0,
                weight: 0,
            },
            WaitWeight {
                wait_sec: 5,
                weight: 1,
            },
        ],
    };
    assert!(
        validate_authority(&zero_first_wait_zero_weight, 1).is_err(),
        "Fork #7: waits[0].wait_sec == 0 MUST always be rejected"
    );

    // 6. Verify through `eosio::newaccount` native action dispatch as well!
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let features = FeatureSet::all_savanna_active(1);
    seed_account(&mut state, EOSIO_ACCOUNT, &k_lo, true, -1, -1, -1);
    seed_account(&mut state, n("bob"), &k_hi, false, -1, -1, -1);
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: antelope_state::types::ProducerAuthoritySchedule {
                version: 1,
                producers: vec![],
            },
            configuration: default_chain_config(),
            chain_id: [0u8; 32],
            wasm_configuration: default_state_wasm_config(),
        })
        .unwrap();

    let encode_newaccount = |new_name: Name, owner: &Authority, active: &Authority| -> Action {
        let mut w = FcWriter::new();
        EOSIO_ACCOUNT.fc_encode(&mut w).unwrap();
        new_name.fc_encode(&mut w).unwrap();
        owner.fc_encode(&mut w).unwrap();
        active.fc_encode(&mut w).unwrap();
        Action {
            account: EOSIO_ACCOUNT,
            name: well_known_name("newaccount"),
            authorization: vec![PermissionLevel {
                actor: EOSIO_ACCOUNT,
                permission: well_known_name("active"),
            }],
            data: w.into_bytes(),
        }
    };

    let mut ctx = NativeActionCtx {
        state: &mut state,
        features: &features,
        block_num: 101,
        pending_block_time_us: 1_000_000,
        pending_block_slot: 1001,
        wasm_validator: None,
    };

    // Zero-weight key & account in newaccount MUST SUCCEED!
    let ok_newacct = encode_newaccount(n("zerowt"), &zero_weight_key_auth, &zero_weight_acct_auth);
    dispatch_native_action(&mut ctx, EOSIO_ACCOUNT, &ok_newacct)
        .expect("Fork #7: newaccount with zero-weight key/account MUST succeed");

    // wait_sec == 0 in newaccount MUST FAIL!
    let bad_newacct = encode_newaccount(n("badwait"), &zero_first_wait_auth, &zero_weight_key_auth);
    assert!(
        dispatch_native_action(&mut ctx, EOSIO_ACCOUNT, &bad_newacct).is_err(),
        "Fork #7: newaccount with wait_sec == 0 MUST fail"
    );
}

// ============================================================================
// Fork #8: Special-case system actions MUST enforce minimum-permission hierarchy
// ============================================================================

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
fn fork8_active_or_custom_cannot_update_delete_link_unlink_canceldelay_owner() {
    let (_sk_owner, pk_owner) = make_k1_keypair(0x51);
    let (_sk_active, pk_active) = make_k1_keypair(0x52);
    let (_sk_custom, pk_custom) = make_k1_keypair(0x53);
    let (_sk_bob, pk_bob) = make_k1_keypair(0x54);

    let alice = n("alice");
    let bob = n("bob");
    let tok = n("tok");
    let owner = well_known_name("owner");
    let active = well_known_name("active");
    let custom = n("custom");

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
    lookup.perms.insert(
        PermissionLevel {
            actor: alice,
            permission: active,
        },
        PermissionRecord {
            owner: alice,
            name: active,
            parent: Some(owner),
            auth: single_key_auth(pk_active.clone()),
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
            auth: single_key_auth(pk_custom.clone()),
        },
    );
    lookup.perms.insert(
        PermissionLevel {
            actor: bob,
            permission: active,
        },
        PermissionRecord {
            owner: bob,
            name: active,
            parent: None,
            auth: single_key_auth(pk_bob.clone()),
        },
    );
    // Link `tok::admin` to `alice@owner` so unlinkauth/linkauth requires `alice@owner`!
    lookup.links.insert((alice, tok, n("admin")), owner);

    let cfg = AuthCheckConfig {
        max_authority_depth: 6,
        max_transaction_delay_sec: 3600,
        provided_delay_us: 0,
        allow_unused_keys: false,
        fix_linkauth_restriction_activated: true,
        block_num: 101,
    };

    let check = |act: Action, key: &WirePublicKey| {
        let mut keys = BTreeSet::new();
        keys.insert(key.clone());
        check_actions_authorization(
            &lookup,
            &[act],
            &keys,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &cfg,
        )
    };

    // Helper encoders matching Spring's eosio native action structs
    let mk_updateauth =
        |account: Name, perm: Name, parent: Name, auth: &Authority, authz: Vec<PermissionLevel>| {
            let mut w = FcWriter::new();
            account.fc_encode(&mut w).unwrap();
            perm.fc_encode(&mut w).unwrap();
            parent.fc_encode(&mut w).unwrap();
            auth.fc_encode(&mut w).unwrap();
            Action {
                account: EOSIO_ACCOUNT,
                name: well_known_name("updateauth"),
                authorization: authz,
                data: w.into_bytes(),
            }
        };
    let mk_deleteauth = |account: Name, perm: Name, authz: Vec<PermissionLevel>| {
        let mut w = FcWriter::new();
        account.fc_encode(&mut w).unwrap();
        perm.fc_encode(&mut w).unwrap();
        Action {
            account: EOSIO_ACCOUNT,
            name: well_known_name("deleteauth"),
            authorization: authz,
            data: w.into_bytes(),
        }
    };
    let mk_linkauth =
        |account: Name, code: Name, ty: Name, req: Name, authz: Vec<PermissionLevel>| {
            let mut w = FcWriter::new();
            account.fc_encode(&mut w).unwrap();
            code.fc_encode(&mut w).unwrap();
            ty.fc_encode(&mut w).unwrap();
            req.fc_encode(&mut w).unwrap();
            Action {
                account: EOSIO_ACCOUNT,
                name: well_known_name("linkauth"),
                authorization: authz,
                data: w.into_bytes(),
            }
        };
    let mk_unlinkauth = |account: Name, code: Name, ty: Name, authz: Vec<PermissionLevel>| {
        let mut w = FcWriter::new();
        account.fc_encode(&mut w).unwrap();
        code.fc_encode(&mut w).unwrap();
        ty.fc_encode(&mut w).unwrap();
        Action {
            account: EOSIO_ACCOUNT,
            name: well_known_name("unlinkauth"),
            authorization: authz,
            data: w.into_bytes(),
        }
    };
    let mk_canceldelay =
        |canceling_auth: PermissionLevel, trx_id: Checksum256, authz: Vec<PermissionLevel>| {
            let mut w = FcWriter::new();
            canceling_auth.fc_encode(&mut w).unwrap();
            trx_id.fc_encode(&mut w).unwrap();
            Action {
                account: EOSIO_ACCOUNT,
                name: well_known_name("canceldelay"),
                authorization: authz,
                data: w.into_bytes(),
            }
        };

    let attacker_auth = single_key_auth(pk_bob.clone());

    // 1. updateauth: alice@active and alice@custom MUST NOT update alice@owner!
    assert!(
        check(
            mk_updateauth(
                alice,
                owner,
                Name::EMPTY,
                &attacker_auth,
                vec![PermissionLevel {
                    actor: alice,
                    permission: active
                }]
            ),
            &pk_active
        )
        .is_err(),
        "Fork #8: alice@active MUST NOT be allowed to updateauth alice@owner"
    );
    assert!(
        check(
            mk_updateauth(
                alice,
                owner,
                Name::EMPTY,
                &attacker_auth,
                vec![PermissionLevel {
                    actor: alice,
                    permission: custom
                }]
            ),
            &pk_custom
        )
        .is_err(),
        "Fork #8: alice@custom MUST NOT be allowed to updateauth alice@owner"
    );
    // alice@custom also MUST NOT update alice@active or create a new sibling under alice@active!
    assert!(
        check(
            mk_updateauth(
                alice,
                active,
                owner,
                &attacker_auth,
                vec![PermissionLevel {
                    actor: alice,
                    permission: custom
                }]
            ),
            &pk_custom
        )
        .is_err(),
        "Fork #8: alice@custom MUST NOT updateauth alice@active"
    );
    assert!(
        check(
            mk_updateauth(
                alice,
                n("newperm"),
                active,
                &attacker_auth,
                vec![PermissionLevel {
                    actor: alice,
                    permission: custom
                }]
            ),
            &pk_custom
        )
        .is_err(),
        "Fork #8: alice@custom MUST NOT create new permission under parent alice@active"
    );
    // Two declared authorizations on updateauth MUST be rejected.
    assert!(
        check(
            mk_updateauth(
                alice,
                owner,
                Name::EMPTY,
                &attacker_auth,
                vec![
                    PermissionLevel {
                        actor: alice,
                        permission: owner
                    },
                    PermissionLevel {
                        actor: bob,
                        permission: active
                    },
                ]
            ),
            &pk_owner
        )
        .is_err(),
        "Fork #8: updateauth with >1 declared authorizations MUST be rejected"
    );
    // Control: alice@owner updating alice@owner MUST SUCCEED.
    check(
        mk_updateauth(
            alice,
            owner,
            Name::EMPTY,
            &attacker_auth,
            vec![PermissionLevel {
                actor: alice,
                permission: owner,
            }],
        ),
        &pk_owner,
    )
    .expect("alice@owner MUST be allowed to updateauth alice@owner");

    // 2. deleteauth: alice@active & alice@custom MUST NOT deleteauth alice@owner!
    for (perm, pk) in [(active, &pk_active), (custom, &pk_custom)] {
        assert!(
            check(
                mk_deleteauth(
                    alice,
                    owner,
                    vec![PermissionLevel {
                        actor: alice,
                        permission: perm
                    }]
                ),
                pk
            )
            .is_err(),
            "Fork #8: alice@{perm} MUST NOT deleteauth alice@owner"
        );
    }
    assert!(
        check(
            mk_deleteauth(
                alice,
                active,
                vec![PermissionLevel {
                    actor: alice,
                    permission: custom
                }]
            ),
            &pk_custom
        )
        .is_err(),
        "Fork #8: alice@custom MUST NOT deleteauth alice@active"
    );

    // 3. linkauth: alice@active & alice@custom MUST NOT linkauth `tok::admin` (currently requires alice@owner)!
    for (perm, pk) in [(active, &pk_active), (custom, &pk_custom)] {
        assert!(
            check(
                mk_linkauth(
                    alice,
                    tok,
                    n("admin"),
                    custom,
                    vec![PermissionLevel {
                        actor: alice,
                        permission: perm
                    }]
                ),
                pk
            )
            .is_err(),
            "Fork #8: alice@{perm} MUST NOT linkauth an action linked to alice@owner"
        );
    }
    // Cannot linkauth any of the 5 special system actions (`eosio::updateauth` etc.) even with owner!
    for special in [
        "updateauth",
        "deleteauth",
        "linkauth",
        "unlinkauth",
        "canceldelay",
    ] {
        assert!(
            check(
                mk_linkauth(
                    alice,
                    EOSIO_ACCOUNT,
                    well_known_name(special),
                    custom,
                    vec![PermissionLevel {
                        actor: alice,
                        permission: owner
                    }]
                ),
                &pk_owner
            )
            .is_err(),
            "Fork #8: MUST NOT allow linkauth on eosio::{special}"
        );
    }
    // Control: alice@owner CAN linkauth `tok::admin`.
    check(
        mk_linkauth(
            alice,
            tok,
            n("admin"),
            custom,
            vec![PermissionLevel {
                actor: alice,
                permission: owner,
            }],
        ),
        &pk_owner,
    )
    .expect("alice@owner MUST be allowed to linkauth owner-linked action");

    // 4. unlinkauth: alice@active & alice@custom MUST NOT unlinkauth `tok::admin` (linked to alice@owner)!
    for (perm, pk) in [(active, &pk_active), (custom, &pk_custom)] {
        assert!(
            check(
                mk_unlinkauth(
                    alice,
                    tok,
                    n("admin"),
                    vec![PermissionLevel {
                        actor: alice,
                        permission: perm
                    }]
                ),
                pk
            )
            .is_err(),
            "Fork #8: alice@{perm} MUST NOT unlinkauth an action linked to alice@owner"
        );
    }
    // Control: alice@owner CAN unlinkauth `tok::admin`.
    check(
        mk_unlinkauth(
            alice,
            tok,
            n("admin"),
            vec![PermissionLevel {
                actor: alice,
                permission: owner,
            }],
        ),
        &pk_owner,
    )
    .expect("alice@owner MUST be allowed to unlinkauth owner-linked action");

    // 5. canceldelay: alice@active & alice@custom MUST NOT canceldelay for `alice@owner`!
    let dummy_trx_id = Checksum256::from_bytes([0x99; 32]);
    for (perm, pk) in [(active, &pk_active), (custom, &pk_custom)] {
        assert!(
            check(
                mk_canceldelay(
                    PermissionLevel {
                        actor: alice,
                        permission: owner
                    },
                    dummy_trx_id,
                    vec![PermissionLevel {
                        actor: alice,
                        permission: perm
                    }]
                ),
                pk
            )
            .is_err(),
            "Fork #8: alice@{perm} MUST NOT canceldelay for canceling_auth=alice@owner"
        );
    }
}

// ============================================================================
// Fork #9a: Shared iterator cache across notifications + exact Spring get_sender()
// ============================================================================

/// Build a WASM contract for the Fork #9 notification chain:
/// - `alice` (role=0): stores row id=1 ("ALIC", 0x43494c41) in table `t` under scope `alice`,
///   reads `db_end_i64(alice, alice, t)`, calls `get_sender()`, notifies `bob`, and emits
///   `[itr: i32, end_itr: i32, sender: u64]` (16 bytes) via `set_action_return_value`.
/// - `bob` (role=1): stores row id=1 ("BOB!", 0x21424f42) in table `t` under scope `bob`
///   (MUST receive handle `1`, NOT `0`!), calls `db_get_i64(0, ...)` (MUST read alice's `"ALIC"`!),
///   calls `db_end_i64(alice, alice, t)` (MUST be `-2`) and `db_end_i64(bob, bob, t)` (MUST be `-3`),
///   calls `get_sender()` (MUST be `alice`), notifies `carol`, and emits
///   `[bob_itr: i32, alice_end: i32, bob_end: i32, alice_data: u32, sender: u64]` (24 bytes).
/// - `carol` (role=2): stores row id=1 ("CARO") under scope `carol` (MUST receive handle `2`!),
///   calls `get_sender()` (MUST be `bob`!), emits `[carol_itr: i32, sender: u64]` (12 bytes).
fn build_fork9_notify_contract(
    role: u8,
    alice: Name,
    bob: Name,
    carol: Name,
    tbl: Name,
) -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();

    // Types:
    //  0: (i64, i64, i64) -> ()                     apply
    //  1: (i64, i64, i64, i64, i32, i32) -> (i32)   db_store_i64
    //  2: (i32, i32, i32) -> (i32)                  db_get_i64
    //  3: (i64, i64, i64) -> (i32)                  db_end_i64
    //  4: () -> (i64)                               get_sender
    //  5: (i64) -> ()                               require_recipient
    //  6: (i32, i32) -> ()                          set_action_return_value
    let mut ty = Vec::new();
    push_leb_u32(&mut ty, 7);
    push_func_type(&mut ty, &[VAL_I64, VAL_I64, VAL_I64], &[]);
    push_func_type(
        &mut ty,
        &[VAL_I64, VAL_I64, VAL_I64, VAL_I64, VAL_I32, VAL_I32],
        &[VAL_I32],
    );
    push_func_type(&mut ty, &[VAL_I32, VAL_I32, VAL_I32], &[VAL_I32]);
    push_func_type(&mut ty, &[VAL_I64, VAL_I64, VAL_I64], &[VAL_I32]);
    push_func_type(&mut ty, &[], &[VAL_I64]);
    push_func_type(&mut ty, &[VAL_I64], &[]);
    push_func_type(&mut ty, &[VAL_I32, VAL_I32], &[]);
    push_section(&mut wasm, SEC_TYPE, &ty);

    // Imports (indices 0..=5):
    //  0: env.db_store_i64 (type 1)
    //  1: env.db_get_i64 (type 2)
    //  2: env.db_end_i64 (type 3)
    //  3: env.get_sender (type 4)
    //  4: env.require_recipient (type 5)
    //  5: env.set_action_return_value (type 6)
    let mut imp = Vec::new();
    push_leb_u32(&mut imp, 6);
    for (name, tidx) in [
        ("db_store_i64", 1u32),
        ("db_get_i64", 2),
        ("db_end_i64", 3),
        ("get_sender", 4),
        ("require_recipient", 5),
        ("set_action_return_value", 6),
    ] {
        push_str(&mut imp, "env");
        push_str(&mut imp, name);
        imp.push(0x00); // func import
        push_leb_u32(&mut imp, tidx);
    }
    push_section(&mut wasm, SEC_IMPORT, &imp);

    // Function 6: apply (type 0)
    let mut funcs = Vec::new();
    push_leb_u32(&mut funcs, 1);
    push_leb_u32(&mut funcs, 0);
    push_section(&mut wasm, SEC_FUNCTION, &funcs);

    // Memory: 1 page
    let mut mem = Vec::new();
    push_leb_u32(&mut mem, 1);
    mem.push(0x00);
    push_leb_u32(&mut mem, 1);
    push_section(&mut wasm, SEC_MEMORY, &mem);

    // Exports: apply (func 6), memory (mem 0)
    let mut exp = Vec::new();
    push_leb_u32(&mut exp, 2);
    push_str(&mut exp, "apply");
    exp.push(0x00);
    push_leb_u32(&mut exp, 6);
    push_str(&mut exp, "memory");
    exp.push(0x02);
    push_leb_u32(&mut exp, 0);
    push_section(&mut wasm, SEC_EXPORT, &exp);

    // Code for apply:
    let mut body = Vec::new();
    match role {
        0 => {
            // Alice:
            // mem[0..4] = "ALIC" (0x43494c41)
            // itr = db_store_i64(alice, tbl, alice, 1, 0, 4) -> store at mem[64..68]
            push_i32_const(&mut body, 64);
            push_i64_const(&mut body, alice.as_u64() as i64);
            push_i64_const(&mut body, tbl.as_u64() as i64);
            push_i64_const(&mut body, alice.as_u64() as i64);
            push_i64_const(&mut body, 1);
            push_i32_const(&mut body, 0);
            push_i32_const(&mut body, 4);
            push_call(&mut body, 0); // db_store_i64
            push_i32_store(&mut body, 0);

            // end_itr = db_end_i64(alice, alice, tbl) -> store at mem[68..72]
            push_i32_const(&mut body, 68);
            push_i64_const(&mut body, alice.as_u64() as i64);
            push_i64_const(&mut body, alice.as_u64() as i64);
            push_i64_const(&mut body, tbl.as_u64() as i64);
            push_call(&mut body, 2); // db_end_i64
            push_i32_store(&mut body, 0);

            // sender = get_sender() -> store at mem[72..80]
            push_i32_const(&mut body, 72);
            push_call(&mut body, 3); // get_sender
            push_i64_store(&mut body, 0);

            // require_recipient(bob)
            push_i64_const(&mut body, bob.as_u64() as i64);
            push_call(&mut body, 4); // require_recipient

            // set_action_return_value(64, 16)
            push_i32_const(&mut body, 64);
            push_i32_const(&mut body, 16);
            push_call(&mut body, 5);
        }
        1 => {
            // Bob (notified by Alice):
            // 1. bob_itr = db_store_i64(bob, tbl, bob, 1, 0, 4) -> store at mem[64..68]
            push_i32_const(&mut body, 64);
            push_i64_const(&mut body, bob.as_u64() as i64);
            push_i64_const(&mut body, tbl.as_u64() as i64);
            push_i64_const(&mut body, bob.as_u64() as i64);
            push_i64_const(&mut body, 1);
            push_i32_const(&mut body, 0);
            push_i32_const(&mut body, 4);
            push_call(&mut body, 0); // db_store_i64
            push_i32_store(&mut body, 0);

            // 2. alice_end = db_end_i64(alice, alice, tbl) -> mem[68..72]
            push_i32_const(&mut body, 68);
            push_i64_const(&mut body, alice.as_u64() as i64);
            push_i64_const(&mut body, alice.as_u64() as i64);
            push_i64_const(&mut body, tbl.as_u64() as i64);
            push_call(&mut body, 2);
            push_i32_store(&mut body, 0);

            // 3. bob_end = db_end_i64(bob, bob, tbl) -> mem[72..76]
            push_i32_const(&mut body, 72);
            push_i64_const(&mut body, bob.as_u64() as i64);
            push_i64_const(&mut body, bob.as_u64() as i64);
            push_i64_const(&mut body, tbl.as_u64() as i64);
            push_call(&mut body, 2);
            push_i32_store(&mut body, 0);

            // 4. db_get_i64(0, 76, 4) -> reads Alice's row from handle 0 directly into mem[76..80]!
            push_i32_const(&mut body, 0); // handle 0 (Alice's row in shared cache!)
            push_i32_const(&mut body, 76);
            push_i32_const(&mut body, 4);
            push_call(&mut body, 1); // db_get_i64
            body.push(0x1A); // drop byte count

            // 5. sender = get_sender() -> mem[80..88]
            push_i32_const(&mut body, 80);
            push_call(&mut body, 3);
            push_i64_store(&mut body, 0);

            // 6. require_recipient(carol)
            push_i64_const(&mut body, carol.as_u64() as i64);
            push_call(&mut body, 4);

            // 7. set_action_return_value(64, 24)
            push_i32_const(&mut body, 64);
            push_i32_const(&mut body, 24);
            push_call(&mut body, 5);
        }
        2 => {
            // Carol (notified by Bob):
            // 1. carol_itr = db_store_i64(carol, tbl, carol, 1, 0, 4) -> mem[64..68]
            push_i32_const(&mut body, 64);
            push_i64_const(&mut body, carol.as_u64() as i64);
            push_i64_const(&mut body, tbl.as_u64() as i64);
            push_i64_const(&mut body, carol.as_u64() as i64);
            push_i64_const(&mut body, 1);
            push_i32_const(&mut body, 0);
            push_i32_const(&mut body, 4);
            push_call(&mut body, 0);
            push_i32_store(&mut body, 0);

            // 2. sender = get_sender() -> mem[68..76]
            push_i32_const(&mut body, 68);
            push_call(&mut body, 3);
            push_i64_store(&mut body, 0);

            // 3. set_action_return_value(64, 12)
            push_i32_const(&mut body, 64);
            push_i32_const(&mut body, 12);
            push_call(&mut body, 5);
        }
        _ => unreachable!(),
    }

    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 1);
    push_body(&mut code_sec, &[], &body);
    push_section(&mut wasm, SEC_CODE, &code_sec);

    // Data segment: mem[0..4] = role tag bytes
    let tag: &[u8; 4] = match role {
        0 => b"ALIC",
        1 => b"BOB!",
        2 => b"CARO",
        _ => unreachable!(),
    };
    let mut data_sec = Vec::new();
    push_leb_u32(&mut data_sec, 1);
    push_leb_u32(&mut data_sec, 0); // mem 0
    push_i32_const(&mut data_sec, 0);
    data_sec.push(0x0B);
    push_leb_u32(&mut data_sec, 4);
    data_sec.extend_from_slice(tag);
    push_section(&mut wasm, SEC_DATA, &data_sec);

    wasm
}

#[test]
fn fork9_notifications_share_iterator_cache_and_report_exact_spring_get_sender() {
    let mut h = build_harness();
    let alice = n("alice");
    let bob = n("bob");
    let carol = n("carol");
    let tbl = n("records");

    let alice_wasm = build_fork9_notify_contract(0, alice, bob, carol, tbl);
    let bob_wasm = build_fork9_notify_contract(1, alice, bob, carol, tbl);
    let carol_wasm = build_fork9_notify_contract(2, alice, bob, carol, tbl);
    let (carol_sk, _) = make_k1_keypair(0x44);

    h.deploy_code(alice, h.alice_sk, &alice_wasm);
    h.deploy_code(bob, h.bob_sk, &bob_wasm);
    h.deploy_code(carol, carol_sk, &carol_wasm);

    // Execute top-level action on `alice`, which notifies `bob`, which notifies `carol`.
    let act = Action {
        account: alice,
        name: n("run"),
        authorization: vec![
            PermissionLevel {
                actor: alice,
                permission: well_known_name("active"),
            },
            PermissionLevel {
                actor: bob,
                permission: well_known_name("active"),
            },
            PermissionLevel {
                actor: carol,
                permission: well_known_name("active"),
            },
        ],
        data: vec![],
    };
    let trx = Transaction {
        header: h.make_trx_header(0, 0),
        context_free_actions: vec![],
        actions: vec![act],
        transaction_extensions: vec![],
    };

    let detailed = h
        .apply_single_trx(trx, &[h.alice_sk, h.bob_sk, carol_sk], 500)
        .expect("Fork #9 chained notification transaction MUST succeed");

    let traces = &detailed.transaction_traces[0].action_traces;
    assert_eq!(
        traces.len(),
        3,
        "expected 3 action traces (alice primary + bob notify + carol notify)"
    );

    // 1. Alice (primary): itr == 0, end == -2, sender == Name::EMPTY (0)
    assert_eq!(traces[0].receiver, alice);
    assert_eq!(traces[0].return_value.len(), 16);
    let alice_itr = i32::from_le_bytes(traces[0].return_value[0..4].try_into().unwrap());
    let alice_end = i32::from_le_bytes(traces[0].return_value[4..8].try_into().unwrap());
    let alice_sender = u64::from_le_bytes(traces[0].return_value[8..16].try_into().unwrap());
    assert_eq!(
        alice_itr, 0,
        "Alice primary db_store_i64 must allocate handle 0"
    );
    assert_eq!(
        alice_end, -2,
        "Alice first cached table end iterator must be -2"
    );
    assert_eq!(
        alice_sender, 0,
        "top-level action get_sender() must be empty (0)"
    );

    // 2. Bob (notified by Alice):
    //    - bob_itr MUST be 1 (NOT 0 — shared iterator cache, NOT rebuilt!)
    //    - alice_end MUST be -2, bob_end MUST be -3 (NOT -2!)
    //    - db_get_i64(0) MUST return "ALIC" (handle 0 NOT clobbered!)
    //    - get_sender() MUST be `alice`!
    assert_eq!(traces[1].receiver, bob);
    assert_eq!(traces[1].return_value.len(), 24);
    let bob_itr = i32::from_le_bytes(traces[1].return_value[0..4].try_into().unwrap());
    let bob_seen_alice_end = i32::from_le_bytes(traces[1].return_value[4..8].try_into().unwrap());
    let bob_end = i32::from_le_bytes(traces[1].return_value[8..12].try_into().unwrap());
    let bob_read_handle0 = &traces[1].return_value[12..16];
    let bob_sender = u64::from_le_bytes(traces[1].return_value[16..24].try_into().unwrap());
    assert_eq!(
        bob_itr, 1,
        "Fork #9: Bob's db_store_i64 inside notification MUST get handle 1 (shared cache), NOT 0!"
    );
    assert_eq!(
        bob_seen_alice_end, -2,
        "Bob must see Alice's cached end iterator -2"
    );
    assert_eq!(
        bob_end, -3,
        "Bob's new table must get end iterator -3 (NOT clobber -2)"
    );
    assert_eq!(
        bob_read_handle0, b"ALIC",
        "Fork #9: handle 0 must still point to Alice's row inside Bob's notification!"
    );
    assert_eq!(
        bob_sender,
        alice.as_u64(),
        "Fork #9: get_sender() inside Bob (notified by Alice) MUST return Alice"
    );

    // 3. Carol (notified by Bob):
    //    - carol_itr MUST be 2 (shared iterator cache across all notified receivers!)
    //    - get_sender() MUST be `bob` (creator_trace.receiver, NOT alice and NOT empty!)
    assert_eq!(traces[2].receiver, carol);
    assert_eq!(traces[2].return_value.len(), 12);
    let carol_itr = i32::from_le_bytes(traces[2].return_value[0..4].try_into().unwrap());
    let carol_sender = u64::from_le_bytes(traces[2].return_value[4..12].try_into().unwrap());
    assert_eq!(
        carol_itr, 2,
        "Fork #9: Carol's db_store_i64 inside chained notification MUST get handle 2"
    );
    assert_eq!(
        carol_sender,
        bob.as_u64(),
        "Fork #9: get_sender() inside Carol (notified by Bob) MUST return Bob"
    );
}

// ============================================================================
// Fork #9b: `set_finalizers` accepts > 21 finalizers (up to Spring cap 65,536)
// ============================================================================

#[test]
fn fork9_set_finalizers_accepts_more_than_21_finalizers_up_to_spring_cap() {
    assert_eq!(
        MAX_FINALIZERS, 65_536,
        "Spring config::max_finalizers is 65,536 (64 * 1024)"
    );

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let features = FeatureSet::all_savanna_active(1);
    let dummy_act = Action {
        account: EOSIO_ACCOUNT,
        name: n("setfin"),
        authorization: vec![PermissionLevel {
            actor: EOSIO_ACCOUNT,
            permission: well_known_name("active"),
        }],
        data: vec![],
    };
    let dummy_trx = Transaction {
        header: TransactionHeader {
            expiration: 1000,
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

    // Pack 30 valid unique BLS12-381 G1 finalizers (> old hardcoded 21 cap!).
    // Format (`privileged.cpp:155-163`):
    //   threshold: u64
    //   finalizers: Vec<{ description: String, weight: u64, public_key: Vec<u8>(96) }>
    const NUM_FINS: usize = 30;
    let mut w = FcWriter::new();
    w.write_raw(&21u64.to_le_bytes()); // threshold = 21 (> 30 / 2 = 15, <= 30)
    w.write_varuint32(NUM_FINS as u32);
    for i in 0..NUM_FINS {
        let seed = format!("spring-fork9-finalizer-key-seed-{i:04}");
        let sk = bls_secret_key_from_seed(seed.as_bytes()).expect("bls sk");
        let pk = bls_public_key_from_secret(&sk).expect("bls pk");
        w.write_str(&format!("fin-{i}")).unwrap();
        w.write_raw(&1u64.to_le_bytes());
        w.write_bytes(pk.as_bytes()).unwrap();
    }
    let packed = w.into_bytes();

    let params = ApplyActionParams {
        features: &features,
        timing: TimingSpec {
            block_interval_ms: 500,
            epoch_ms: 946_684_800_000,
            blocks_per_round: 12,
        },
        active_producers: &[],
        last_proposed_producers: &[],
        next_proposer_version: 2,
        receiver: EOSIO_ACCOUNT,
        act: &dummy_act,
        sender: Name::EMPTY,
        context_free: false,
        privileged: true,
        read_only: false,
        is_speculative_block: false,
        block_num: 101,
        pending_block_time_us: 1_000_000,
        publication_time_us: 1_000_000,
        trx: &dummy_trx,
        context_free_data: &[],
        max_action_return_value_size: 256,
        max_inline_action_size: 524_288,
        max_authority_depth: 6,
        max_transaction_delay_sec: 3600,
        contracts_console: false,
        already_notified: BTreeSet::new(),
    };

    let mut backend = ApplyHostBackend::new(&mut state, params);
    backend
        .set_finalizers(0, &packed)
        .expect("Fork #9: set_finalizers MUST accept 30 finalizers (> 21)");
    let outputs = backend.into_outputs();
    let policy = outputs
        .proposed_finalizers
        .expect("proposed_finalizers must be populated");
    assert_eq!(policy.finalizers.len(), NUM_FINS);
    assert_eq!(policy.threshold, 21);
}

// ============================================================================
// Fork #12a: `deleteauth` rejects active linked permissions & child permissions
// ============================================================================

#[test]
fn fork12_deleteauth_rejects_active_links_and_child_permissions() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let features = FeatureSet::all_savanna_active(1);
    let (_sk, pk) = make_k1_keypair(0x66);
    let alice = n("alice");
    let tok = n("tok");
    let active = well_known_name("active");
    let p_linked = n("linkedp");
    let p_parent = n("parentp");
    let p_child = n("childp");

    seed_account(&mut state, EOSIO_ACCOUNT, &pk, true, -1, -1, -1);
    seed_account(&mut state, alice, &pk, false, -1, -1, -1);
    seed_account(&mut state, tok, &pk, false, -1, -1, -1);
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: antelope_state::types::ProducerAuthoritySchedule {
                version: 1,
                producers: vec![],
            },
            configuration: default_chain_config(),
            chain_id: [0u8; 32],
            wasm_configuration: default_state_wasm_config(),
        })
        .unwrap();

    let auth = single_key_auth(pk.clone());

    let mk_update = |perm: Name, parent: Name| {
        let mut w = FcWriter::new();
        alice.fc_encode(&mut w).unwrap();
        perm.fc_encode(&mut w).unwrap();
        parent.fc_encode(&mut w).unwrap();
        auth.fc_encode(&mut w).unwrap();
        Action {
            account: EOSIO_ACCOUNT,
            name: well_known_name("updateauth"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: active,
            }],
            data: w.into_bytes(),
        }
    };
    let mk_delete = |perm: Name| {
        let mut w = FcWriter::new();
        alice.fc_encode(&mut w).unwrap();
        perm.fc_encode(&mut w).unwrap();
        Action {
            account: EOSIO_ACCOUNT,
            name: well_known_name("deleteauth"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: active,
            }],
            data: w.into_bytes(),
        }
    };
    let mk_link = |code: Name, ty: Name, req: Name| {
        let mut w = FcWriter::new();
        alice.fc_encode(&mut w).unwrap();
        code.fc_encode(&mut w).unwrap();
        ty.fc_encode(&mut w).unwrap();
        req.fc_encode(&mut w).unwrap();
        Action {
            account: EOSIO_ACCOUNT,
            name: well_known_name("linkauth"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: active,
            }],
            data: w.into_bytes(),
        }
    };
    let mk_unlink = |code: Name, ty: Name| {
        let mut w = FcWriter::new();
        alice.fc_encode(&mut w).unwrap();
        code.fc_encode(&mut w).unwrap();
        ty.fc_encode(&mut w).unwrap();
        Action {
            account: EOSIO_ACCOUNT,
            name: well_known_name("unlinkauth"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: active,
            }],
            data: w.into_bytes(),
        }
    };

    let mut ctx = NativeActionCtx {
        state: &mut state,
        features: &features,
        block_num: 101,
        pending_block_time_us: 1_000_000,
        pending_block_slot: 1001,
        wasm_validator: None,
    };

    // Case 1: Active linked permission blocks `deleteauth` (`eosio_contract.cpp:343-349`).
    dispatch_native_action(&mut ctx, EOSIO_ACCOUNT, &mk_update(p_linked, active)).unwrap();
    dispatch_native_action(
        &mut ctx,
        EOSIO_ACCOUNT,
        &mk_link(tok, n("transfer"), p_linked),
    )
    .unwrap();
    assert!(
        dispatch_native_action(&mut ctx, EOSIO_ACCOUNT, &mk_delete(p_linked)).is_err(),
        "Fork #12: deleteauth MUST reject deleting a permission with an active permission_link"
    );
    // Once unlinked, deleteauth MUST succeed.
    dispatch_native_action(&mut ctx, EOSIO_ACCOUNT, &mk_unlink(tok, n("transfer"))).unwrap();
    dispatch_native_action(&mut ctx, EOSIO_ACCOUNT, &mk_delete(p_linked))
        .expect("deleteauth must succeed after unlinking");

    // Case 2: Child permission blocks `deleteauth` (`authorization_manager.cpp:240-245`).
    dispatch_native_action(&mut ctx, EOSIO_ACCOUNT, &mk_update(p_parent, active)).unwrap();
    dispatch_native_action(&mut ctx, EOSIO_ACCOUNT, &mk_update(p_child, p_parent)).unwrap();
    assert!(
        dispatch_native_action(&mut ctx, EOSIO_ACCOUNT, &mk_delete(p_parent)).is_err(),
        "Fork #12: deleteauth MUST reject deleting a permission that has child permissions"
    );
    // Delete child first, then parent succeeds.
    dispatch_native_action(&mut ctx, EOSIO_ACCOUNT, &mk_delete(p_child)).unwrap();
    dispatch_native_action(&mut ctx, EOSIO_ACCOUNT, &mk_delete(p_parent))
        .expect("deleteauth must succeed after removing child permission");
    let _ = StatePermissionLookup(ctx.state);
}

// ============================================================================
// Fork #12b: CPU/NET limits, empty/no-authorization, context-free native actions
// ============================================================================

#[test]
fn fork12_cpu_net_limits_empty_auth_and_context_free_native_actions() {
    // --- A. Direct CPU/NET limit enforcement checks ---
    {
        let mut h = build_harness();
        let alice = n("alice");
        let cfg = default_chain_config();
        let trx = Transaction {
            header: h.make_trx_header(10, 1), // max_net_usage_words = 10 (80 B), max_cpu_usage_ms = 1 (1,000 us)
            context_free_actions: vec![],
            actions: vec![Action {
                account: alice,
                name: n("noop"),
                authorization: vec![PermissionLevel {
                    actor: alice,
                    permission: well_known_name("active"),
                }],
                data: vec![],
            }],
            transaction_extensions: vec![],
        };

        // 1. NET usage exceeding trx header `max_net_usage_words * 8` (80 B) -> REJECTED!
        assert!(
            validate_transaction_cpu_net_limits(
                h.controller.state(),
                &cfg,
                &trx,
                &[alice],
                200,
                true,
                160, // > 80 bytes!
                1001,
                101,
            )
            .is_err(),
            "Fork #12: NET usage > trx.header.max_net_usage_words*8 MUST be rejected"
        );

        // 2. CPU usage exceeding trx header `max_cpu_usage_ms * 1000` (1,000 us) -> REJECTED!
        assert!(
            validate_transaction_cpu_net_limits(
                h.controller.state(),
                &cfg,
                &trx,
                &[alice],
                2_000, // > 1,000 us!
                true,
                64,
                1001,
                101,
            )
            .is_err(),
            "Fork #12: CPU usage > trx.header.max_cpu_usage_ms*1000 MUST be rejected"
        );

        // 3. CPU usage exceeding chain `max_transaction_cpu_usage` (150,000 us) -> REJECTED!
        let unlimited_hdr_trx = Transaction {
            header: h.make_trx_header(0, 0),
            ..trx.clone()
        };
        assert!(
            validate_transaction_cpu_net_limits(
                h.controller.state(),
                &cfg,
                &unlimited_hdr_trx,
                &[alice],
                200_000, // > 150,000 us!
                true,
                64,
                1001,
                101,
            )
            .is_err(),
            "Fork #12: CPU usage > max_transaction_cpu_usage MUST be rejected"
        );

        // 4. Account with zero CPU/NET weight (not -1 unlimited) -> REJECTED when billed > 0!
        h.controller
            .state_mut()
            .put_resource_limits(&ResourceLimitsRow {
                owner: alice.as_u64(),
                net_weight: 0,
                cpu_weight: 0,
                ram_bytes: -1,
            })
            .unwrap();
        assert!(
            validate_transaction_cpu_net_limits(
                h.controller.state(),
                &cfg,
                &unlimited_hdr_trx,
                &[alice],
                500,
                true,
                64,
                1001,
                101,
            )
            .is_err(),
            "Fork #12: account with 0 CPU/NET weight MUST fail resource limits check"
        );
    }

    // --- B. End-to-end block execution: CPU/NET exceeded in receipt rejected ---
    {
        let mut h = build_harness();
        let alice = n("alice");
        // Transaction declaring max_cpu_usage_ms = 1 (1,000 us), receipt bills 5,000 us -> MUST FAIL!
        let trx_cpu = Transaction {
            header: h.make_trx_header(0, 1),
            context_free_actions: vec![],
            actions: vec![Action {
                account: alice,
                name: n("noop"),
                authorization: vec![PermissionLevel {
                    actor: alice,
                    permission: well_known_name("active"),
                }],
                data: vec![],
            }],
            transaction_extensions: vec![],
        };
        let err_cpu = h
            .apply_single_trx(trx_cpu, &[h.alice_sk], 5_000)
            .expect_err("Fork #12: block with tx billed CPU > max_cpu_usage_ms MUST be rejected");
        assert!(
            !err_cpu.to_string().contains("net_usage_words mismatch"),
            "must fail due to CPU limit, not net_usage_words mismatch: {err_cpu}"
        );

        // Transaction declaring max_net_usage_words = 1 (8 bytes) while packed tx > 8 bytes -> MUST FAIL!
        let trx_net = Transaction {
            header: h.make_trx_header(1, 0),
            context_free_actions: vec![],
            actions: vec![Action {
                account: alice,
                name: n("noop"),
                authorization: vec![PermissionLevel {
                    actor: alice,
                    permission: well_known_name("active"),
                }],
                data: vec![0xAA; 128],
            }],
            transaction_extensions: vec![],
        };
        let err_net = h
            .apply_single_trx(trx_net, &[h.alice_sk], 200)
            .expect_err("Fork #12: block with tx NET usage > max_net_usage_words MUST be rejected");
        assert!(
            !err_net.to_string().contains("net_usage_words mismatch"),
            "must fail due to NET limit, not net_usage_words mismatch: {err_net}"
        );
    }

    // --- C. Empty / no-authorization transaction REJECTED (`tx_no_auths`) ---
    {
        let mut h = build_harness();
        let alice = n("alice");

        // C1. Non-empty action with empty `authorization: vec![]` -> REJECTED!
        let no_auth_action_trx = Transaction {
            header: h.make_trx_header(0, 0),
            context_free_actions: vec![],
            actions: vec![Action {
                account: alice,
                name: n("noop"),
                authorization: vec![],
                data: vec![],
            }],
            transaction_extensions: vec![],
        };
        let err_no_auth = h.apply_single_trx(no_auth_action_trx, &[], 200).expect_err(
            "Fork #12: transaction whose actions have zero authorizations MUST be rejected",
        );
        assert!(
            !err_no_auth.to_string().contains("net_usage_words mismatch"),
            "must fail due to missing authorization, not net_usage_words mismatch: {err_no_auth}"
        );

        // C2. Transaction with zero actions at all -> REJECTED!
        let empty_actions_trx = Transaction {
            header: h.make_trx_header(0, 0),
            context_free_actions: vec![],
            actions: vec![],
            transaction_extensions: vec![],
        };
        let err_empty = h.apply_single_trx(empty_actions_trx, &[], 200).expect_err(
            "Fork #12: transaction with zero actions / zero authorizations MUST be rejected",
        );
        assert!(
            !err_empty.to_string().contains("net_usage_words mismatch"),
            "must fail due to empty/no-auth transaction, not net_usage_words mismatch: {err_empty}"
        );
    }

    // --- D. Context-free native action MUST run native handler & be checked (`apply_context.cpp:84-94`) ---
    {
        let mut h = build_harness();
        let alice = n("alice");

        // Put `eosio::deleteauth` (targeting `alice@owner` with empty auths, as required for CFAs)
        // in `context_free_actions`, paired with a normal authorized action so `tx_no_auths` passes.
        // If context-free actions skipped native handlers, `eosio::deleteauth` would silently no-op
        // and the block would succeed! In Spring, native handler runs and REJECTS it!
        let mut del_payload = FcWriter::new();
        alice.fc_encode(&mut del_payload).unwrap();
        well_known_name("owner")
            .fc_encode(&mut del_payload)
            .unwrap();

        let cfa_native_trx = Transaction {
            header: h.make_trx_header(0, 0),
            context_free_actions: vec![Action {
                account: EOSIO_ACCOUNT,
                name: well_known_name("deleteauth"),
                authorization: vec![],
                data: del_payload.into_bytes(),
            }],
            actions: vec![Action {
                account: alice,
                name: n("noop"),
                authorization: vec![PermissionLevel {
                    actor: alice,
                    permission: well_known_name("active"),
                }],
                data: vec![],
            }],
            transaction_extensions: vec![],
        };
        let err_cfa = h
            .apply_single_trx(cfa_native_trx, &[h.alice_sk], 200)
            .expect_err(
                "Fork #12: context-free native action (eosio::deleteauth) MUST run native handler and fail!",
            );
        assert!(
            !err_cfa.to_string().contains("net_usage_words mismatch"),
            "must fail inside CFA native handler, not net_usage_words mismatch: {err_cfa}"
        );
    }
}

// ============================================================================
// Fork #5 (E2E execution): Adversarial reserved-export contract executes in wasmi
// ============================================================================

#[test]
fn fork5_e2e_adversarial_reserved_exports_contract_executes_in_wasmi() {
    let mut h = build_harness();
    let alice = n("alice");

    // Build an adversarial contract that exports ALL of:
    //   apply, memory, __antelope_memory, __antelope_set_max_depth,
    //   __antelope_depth_cur, __antelope_mem_bytes
    // AND invokes `memory.grow(1)` + `f64.add(1.5, 2.5)` -> stores bit pattern `4.0f64`
    // and returns it via `set_action_return_value`!
    let mut wasm = WASM_HEADER.to_vec();

    // Types:
    //  0: (i32, i32) -> ()        env.set_action_return_value
    //  1: (i64, i64, i64) -> ()   apply
    //  2: (i32) -> ()             decoy __antelope_set_max_depth
    let mut ty = Vec::new();
    push_leb_u32(&mut ty, 3);
    push_func_type(&mut ty, &[VAL_I32, VAL_I32], &[]);
    push_func_type(&mut ty, &[VAL_I64, VAL_I64, VAL_I64], &[]);
    push_func_type(&mut ty, &[VAL_I32], &[]);
    push_section(&mut wasm, SEC_TYPE, &ty);

    // Import 0: env.set_action_return_value (type 0)
    let mut imp = Vec::new();
    push_leb_u32(&mut imp, 1);
    push_str(&mut imp, "env");
    push_str(&mut imp, "set_action_return_value");
    imp.push(0x00);
    push_leb_u32(&mut imp, 0);
    push_section(&mut wasm, SEC_IMPORT, &imp);

    // Funcs: func 1 = apply (type 1), func 2 = decoy __antelope_set_max_depth (type 2)
    let mut funcs = Vec::new();
    push_leb_u32(&mut funcs, 2);
    push_leb_u32(&mut funcs, 1);
    push_leb_u32(&mut funcs, 2);
    push_section(&mut wasm, SEC_FUNCTION, &funcs);

    // Memory: initial 1, max 4
    let mut mem = Vec::new();
    push_leb_u32(&mut mem, 1);
    mem.push(0x01);
    push_leb_u32(&mut mem, 1);
    push_leb_u32(&mut mem, 4);
    push_section(&mut wasm, SEC_MEMORY, &mem);

    // Globals:
    //  0: mut i32 = 999  (decoy __antelope_depth_cur)
    //  1: mut i64 = 777  (decoy __antelope_mem_bytes)
    let mut globs = Vec::new();
    push_leb_u32(&mut globs, 2);
    globs.push(VAL_I32);
    globs.push(0x01);
    push_i32_const(&mut globs, 999);
    globs.push(0x0B);
    globs.push(VAL_I64);
    globs.push(0x01);
    push_i64_const(&mut globs, 777);
    globs.push(0x0B);
    push_section(&mut wasm, SEC_GLOBAL, &globs);

    // Exports: all colliding engine names + apply + memory
    let mut exp = Vec::new();
    push_leb_u32(&mut exp, 6);
    for (name, kind, idx) in [
        ("apply", 0x00u8, 1u32),
        ("memory", 0x02, 0),
        ("__antelope_memory", 0x02, 0),
        ("__antelope_set_max_depth", 0x00, 2),
        ("__antelope_depth_cur", 0x03, 0),
        ("__antelope_mem_bytes", 0x03, 1),
    ] {
        push_str(&mut exp, name);
        exp.push(kind);
        push_leb_u32(&mut exp, idx);
    }
    push_section(&mut wasm, SEC_EXPORT, &exp);

    // Code:
    //  func 1 (apply):
    //    grow memory by 1 page (drops old size = 1)
    //    compute f64.add(1.5, 2.5) = 4.0 -> f64.store at mem[16]
    //    call set_action_return_value(16, 8)
    let mut apply_ops = Vec::new();
    push_i32_const(&mut apply_ops, 1);
    apply_ops.push(0x40); // memory.grow
    apply_ops.push(0x00);
    apply_ops.push(0x1A); // drop
    push_i32_const(&mut apply_ops, 16);
    apply_ops.push(0x44); // f64.const 1.5
    apply_ops.extend_from_slice(&1.5_f64.to_le_bytes());
    apply_ops.push(0x44); // f64.const 2.5
    apply_ops.extend_from_slice(&2.5_f64.to_le_bytes());
    apply_ops.push(0xA0); // f64.add
    apply_ops.push(0x39); // f64.store
    push_leb_u32(&mut apply_ops, 3);
    push_leb_u32(&mut apply_ops, 0);
    push_i32_const(&mut apply_ops, 16);
    push_i32_const(&mut apply_ops, 8);
    push_call(&mut apply_ops, 0); // set_action_return_value

    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 2);
    push_body(&mut code_sec, &[], &apply_ops);
    push_body(&mut code_sec, &[], &[0x01]); // decoy __antelope_set_max_depth -> nop
    push_section(&mut wasm, SEC_CODE, &code_sec);

    h.deploy_code(alice, h.alice_sk, &wasm);

    let act = Action {
        account: alice,
        name: n("run"),
        authorization: vec![PermissionLevel {
            actor: alice,
            permission: well_known_name("active"),
        }],
        data: vec![],
    };
    let trx = Transaction {
        header: h.make_trx_header(0, 0),
        context_free_actions: vec![],
        actions: vec![act],
        transaction_extensions: vec![],
    };

    let detailed = h.apply_single_trx(trx, &[h.alice_sk], 500).expect(
        "Fork #5 E2E: adversarial contract exporting __antelope_* names MUST execute cleanly",
    );
    assert_eq!(
        detailed.transaction_traces[0].action_traces[0].return_value,
        4.0_f64.to_le_bytes(),
        "adversarial contract must compute exact SoftFloat 1.5 + 2.5 = 4.0 and return it"
    );
}

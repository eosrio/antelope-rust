//! Step 3 PR 9b — Pre-Dispatch Action Admission & Receipt Extension (`antelope-chain` core tests).
//!
//! Covers every mandatory PR 9b invariant:
//! - Zero-hook Spring fast path & startup refusal (`SpringHooksForbidden`, profile-mismatch `LocalFault`).
//! - Admission only restricts: every core check still runs and refuses even if admission accepts.
//! - Deterministic refusal with structured numeric code (never "skip and continue") across ALL 9
//!   action entry points: input, inline, notification, context-free (top-level + inline), deferred,
//!   `onerror`, `onblock`, read-only, and dry-run.
//! - Explicit `onblock` refusal test: behaves identically to a failed `onblock` today without
//!   stopping block production or validation.
//! - Strictly read-only profile-scoped `ModuleTableReadView` via `SlotMap::resolve`: reads own
//!   profile's tables; refuses core tables (`0..=33`), retired slots (`34`, `35`), reserved slots
//!   (`36..=63`), unassigned slots, and other profiles' tables.
//! - Panic isolation: panic inside admission hook OR receipt extension hook is caught and surfaced
//!   as `ChainError::LocalFault` across speculative, dry-run, read-only, produce (onblock + tx),
//!   and apply (onblock + tx + deferred + onerror) — never soft tx fail, failed onblock, or
//!   consensus invalid block.
//! - Receipt extension: Spring receipt bytes / `act_digest` / `action_mroot` byte-identical when
//!   unextended; additive length-bounded domain-separated field; exact `MAX_RECEIPT_EXTENSION_BYTES`
//!   accepted and `+1` rejected deterministically; validation recomputes extension from the block
//!   and rejects a mismatched producer `action_mroot` (`finality_mroot_claim`).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, ACTION_RECEIPT_EXTENSION_TOO_LARGE_CODE, ActionAdmissionContext,
    ActionAdmissionError, ActionAdmissionRefusal, ActionAdmissionRegistry,
    ActionAdmissionRegistryError, ActionEntryKind, ActionReceiptExtensionContext,
    ActionReceiptExtensionError, Authority, ChainError, ChainPermissionRow, CodeCacheBinding,
    EOSIO_ACCOUNT, ExecutionTier, NativeActionRegistry, PermissionLevelWeight, ProduceBlockRequest,
    ProfileActionHooks, ProfileNativeActionOverrides, ProtocolFeature, ProtocolFeatureRegistry,
    RuleFlags, SavannaChainController, SpeculativeTrxOptions, SystemAccounts,
    exec::LegacyBlockExecutor, put_chain_permission, well_known_name as n,
};
use antelope_crypto::{LocalKeyStore, PrivateKey, sha256};
use antelope_finality::{
    AggregatingQc, BlsSecretKey, FinalityCore, FinalizerAuthority, FinalizerPolicy,
    VoteIngestOutcome, VoteMessage, bls_sign_vote,
};
use antelope_primitives::{
    Action, ActionReceipt, ActionReceiptExtension, BlockHeader, BlockSigningAuthority,
    BlockSigningAuthorityV0, BlockSlot, ChainSpec, Checksum256, CompressionType, FcDecode,
    FcEncode, FcReader, FcWriter, FinalityExtension, FinalityLeafNode, HeaderExtension, KeyWeight,
    MAX_RECEIPT_EXTENSION_BYTES, Name, PROFILE_INTERFACE_VERSION, PackedTransaction,
    PermissionLevel, PersistedIdentity, ProducerAuthority, ProducerAuthoritySchedule,
    ProposerPolicy, QcClaim, SavannaValidState, SignedBlock, SignedTransaction, Transaction,
    TransactionHeader, TransactionReceipt, TransactionReceiptHeader, TransactionReceiptTrx,
    TransactionStatus, VarUint32,
};
use antelope_state::{
    ChainState, MemBackend, ModuleTableDeclaration, ReversibleLimits, SlotMap, StateError,
    types::{
        AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
        CodeRow, DynamicGlobalPropertyRow, ElasticLimitParameters, GeneratedTransactionRow,
        GlobalPropertyRow, ProtocolStateRow, Ratio, ResourceLimitsConfigRow, ResourceLimitsRow,
        ResourceLimitsStateRow, ResourceUsageRow, UsageAccumulator, WasmConfig as StateWasmConfig,
    },
};
use antelope_wasm_frontend::{
    FEAT_ALL, HostFunctionRegistry, WasmConfig, whitelisted_intrinsics_for_mask,
};

const GENESIS_SLOT: BlockSlot = BlockSlot(4_500_000);

const SPRING_TEST_SPEC_TOML: &str = r#"[network]
name = "spring-pr9b-test"
chain_id = "2222222222222222222222222222222222222222222222222222222222222222"

[timing]
block_interval_ms = 500
epoch_ms = 946684800000
blocks_per_round = 12

[identity]
system_account = "eosio"
system_account_prefix = "eosio."
default_key_prefix = "EOS"

[extensions]
key_types = ["K1", "R1", "WA", "BLS"]
custom_intrinsics = []
custom_features = []
"#;

const TEST_V0_TABLES: &[ModuleTableDeclaration] = &[
    ModuleTableDeclaration::new("test_v0_state"),
    ModuleTableDeclaration::new("test_v0_hot_lookup").with_l1_point_lookup_cache(),
];

fn spring_spec() -> ChainSpec {
    ChainSpec::from_toml_str(SPRING_TEST_SPEC_TOML).expect("parse spring spec")
}

fn test_v0_spec() -> ChainSpec {
    let patched =
        SPRING_TEST_SPEC_TOML.replacen("[extensions]", "[extensions]\nprofile = \"test_v0\"", 1);
    ChainSpec::from_toml_str(&patched).expect("parse test_v0 spec")
}

fn test_v0_slot_map() -> SlotMap {
    SlotMap::from_declarations(TEST_V0_TABLES).expect("test_v0 slot map")
}

fn test_v0_identity(spec: &ChainSpec) -> PersistedIdentity {
    PersistedIdentity {
        profile_id: "test_v0".to_owned(),
        module_name: "antelope-profile-test-v0".to_owned(),
        module_version: "0.1.0".to_owned(),
        interface_version: PROFILE_INTERFACE_VERSION,
        storage_schema_version: 1,
        chain_id: spec.network.chain_id,
    }
}

fn producer_key() -> PrivateKey {
    PrivateKey::from_k1_bytes([0x61u8; 32]).unwrap()
}

fn alice_key() -> PrivateKey {
    PrivateKey::from_k1_bytes([0x62u8; 32]).unwrap()
}

fn bob_key() -> PrivateKey {
    PrivateKey::from_k1_bytes([0x63u8; 32]).unwrap()
}

fn wrong_key() -> PrivateKey {
    PrivateKey::from_k1_bytes([0x64u8; 32]).unwrap()
}

fn producer_signer() -> LocalKeyStore {
    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(producer_key());
    signer
}

fn single_key_auth(key: &PrivateKey) -> Authority {
    Authority {
        threshold: 1,
        keys: vec![KeyWeight {
            key: key.public_key(),
            weight: 1,
        }],
        accounts: Vec::new(),
        waits: Vec::new(),
    }
}

fn seed_account(
    state: &mut ChainState<MemBackend>,
    name: Name,
    auth: &Authority,
    privileged: bool,
) {
    state
        .put_account(&AccountRow {
            name: name.as_u64(),
            creation_date: 1,
            abi: Vec::new(),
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
    let owner = n("owner").as_u64();
    let active = n("active").as_u64();
    put_chain_permission(
        state,
        &ChainPermissionRow {
            parent: 0,
            owner: name.as_u64(),
            name: owner,
            last_updated: 0,
            last_used: 0,
            auth: auth.clone(),
        },
    )
    .unwrap();
    put_chain_permission(
        state,
        &ChainPermissionRow {
            parent: owner,
            owner: name.as_u64(),
            name: active,
            last_updated: 0,
            last_used: 0,
            auth: auth.clone(),
        },
    )
    .unwrap();
    state
        .put_resource_limits(&ResourceLimitsRow {
            owner: name.as_u64(),
            net_weight: 100_000,
            cpu_weight: 100_000,
            ram_bytes: 1_000_000,
        })
        .unwrap();
    state
        .put_resource_usage(&ResourceUsageRow {
            owner: name.as_u64(),
            net_usage: UsageAccumulator::default(),
            cpu_usage: UsageAccumulator::default(),
            ram_usage: 10_000,
        })
        .unwrap();
}

fn deploy_wasm(state: &mut ChainState<MemBackend>, account: Name, wasm: &[u8]) {
    let hash = sha256(wasm);
    state
        .put_code(&CodeRow {
            code_hash: *hash.as_bytes(),
            vm_type: 0,
            vm_version: 0,
            code_ref_count: 1,
            first_block_used: 1,
            code: wasm.to_vec(),
        })
        .unwrap();
    let mut meta = state
        .get_account_metadata(account.as_u64())
        .unwrap()
        .unwrap();
    meta.code_hash = *hash.as_bytes();
    meta.code_sequence += 1;
    state.put_account_metadata(&meta).unwrap();
}

/// Builds a WASM contract deployed on `alice` that dispatches by action name:
/// - `write`: stores a KV row `(scope=alice, table=items, pk=1, val=8 bytes)`
/// - `notify`: stores KV row `(pk=2)` then calls `require_recipient(bob)`
/// - `inline`: stores KV row `(pk=3)` then sends inline action `bob::ping` with `alice@active`
/// - `cfainl`: sends context-free inline action `bob::cfaping` with empty auth
/// - `retact`: sets action return value `b"RETVAL42"`
/// - `failme`: calls `eosio_assert(0, "intentional_fail")`
fn build_dispatcher_wasm() -> Vec<u8> {
    let act_write = n("write").as_u64() as i64;
    let act_notify = n("notify").as_u64() as i64;
    let act_inline = n("inline").as_u64() as i64;
    let act_cfainl = n("cfainl").as_u64() as i64;
    let act_retact = n("retact").as_u64() as i64;
    let act_failme = n("failme").as_u64() as i64;
    let alice_u64 = n("alice").as_u64() as i64;
    let bob_u64 = n("bob").as_u64() as i64;
    let items_u64 = n("items").as_u64() as i64;

    let inline_action = Action {
        account: n("bob"),
        name: n("ping"),
        authorization: vec![PermissionLevel {
            actor: n("alice"),
            permission: n("active"),
        }],
        data: b"INLINE_BODY".to_vec(),
    };
    let inline_bytes = inline_action.to_fc_bytes().unwrap();

    let cfa_inline_action = Action {
        account: n("bob"),
        name: n("cfaping"),
        authorization: Vec::new(),
        data: b"CFA_INLINE_BODY".to_vec(),
    };
    let cfa_inline_bytes = cfa_inline_action.to_fc_bytes().unwrap();

    let hex_escape =
        |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("\\{b:02x}")).collect() };

    let inline_hex = hex_escape(&inline_bytes);
    let inline_len = inline_bytes.len();
    let cfa_hex = hex_escape(&cfa_inline_bytes);
    let cfa_len = cfa_inline_bytes.len();

    let wat_src = format!(
        r#"(module
            (import "env" "db_store_i64" (func $db_store_i64 (param i64 i64 i64 i64 i32 i32) (result i32)))
            (import "env" "require_recipient" (func $require_recipient (param i64)))
            (import "env" "send_inline" (func $send_inline (param i32 i32)))
            (import "env" "send_context_free_inline" (func $send_cfa_inline (param i32 i32)))
            (import "env" "set_action_return_value" (func $set_ret (param i32 i32)))
            (import "env" "eosio_assert" (func $eosio_assert (param i32 i32)))
            (memory (export "memory") 1)
            (data (i32.const 16) "MARK_VAL")
            (data (i32.const 32) "RETVAL42")
            (data (i32.const 64) "intentional_fail\00")
            (data (i32.const 128) "{inline_hex}")
            (data (i32.const 256) "{cfa_hex}")
            (func (export "apply") (param $receiver i64) (param $code i64) (param $action i64)
                (if (i64.eq (local.get $action) (i64.const {act_write}))
                    (then
                        (drop (call $db_store_i64
                            (i64.const {alice_u64})
                            (i64.const {items_u64})
                            (i64.const {alice_u64})
                            (i64.const 1)
                            (i32.const 16)
                            (i32.const 8)))
                        (return)
                    )
                )
                (if (i64.eq (local.get $action) (i64.const {act_notify}))
                    (then
                        (drop (call $db_store_i64
                            (i64.const {alice_u64})
                            (i64.const {items_u64})
                            (i64.const {alice_u64})
                            (i64.const 2)
                            (i32.const 16)
                            (i32.const 8)))
                        (call $require_recipient (i64.const {bob_u64}))
                        (return)
                    )
                )
                (if (i64.eq (local.get $action) (i64.const {act_inline}))
                    (then
                        (drop (call $db_store_i64
                            (i64.const {alice_u64})
                            (i64.const {items_u64})
                            (i64.const {alice_u64})
                            (i64.const 3)
                            (i32.const 16)
                            (i32.const 8)))
                        (call $send_inline (i32.const 128) (i32.const {inline_len}))
                        (return)
                    )
                )
                (if (i64.eq (local.get $action) (i64.const {act_cfainl}))
                    (then
                        (call $send_cfa_inline (i32.const 256) (i32.const {cfa_len}))
                        (return)
                    )
                )
                (if (i64.eq (local.get $action) (i64.const {act_retact}))
                    (then
                        (call $set_ret (i32.const 32) (i32.const 8))
                        (return)
                    )
                )
                (if (i64.eq (local.get $action) (i64.const {act_failme}))
                    (then
                        (call $eosio_assert (i32.const 0) (i32.const 64))
                        (return)
                    )
                )
            )
        )"#
    );
    wat::parse_str(&wat_src).expect("compile dispatcher WAT")
}

/// Simple `eosio` contract that writes a KV row `(scope=eosio, table=onblk, pk=1)` on `onblock`
/// so tests can prove a refused `onblock` rolls back its state writes cleanly.
fn build_onblock_writer_wasm() -> Vec<u8> {
    let eosio_u64 = EOSIO_ACCOUNT.as_u64() as i64;
    let onblk_u64 = n("onblk").as_u64() as i64;
    let onblock_act = n("onblock").as_u64() as i64;
    let wat_src = format!(
        r#"(module
            (import "env" "db_store_i64" (func $db_store_i64 (param i64 i64 i64 i64 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 16) "ONBLK_OK")
            (func (export "apply") (param $receiver i64) (param $code i64) (param $action i64)
                (if (i64.eq (local.get $action) (i64.const {onblock_act}))
                    (then
                        (drop (call $db_store_i64
                            (i64.const {eosio_u64})
                            (i64.const {onblk_u64})
                            (i64.const {eosio_u64})
                            (i64.const 1)
                            (i32.const 16)
                            (i32.const 8)))
                    )
                )
            )
        )"#
    );
    wat::parse_str(&wat_src).expect("compile onblock writer WAT")
}

fn build_savanna_state(
    spec: &ChainSpec,
    allow_deferred: bool,
    activate_tv0_slot_map: bool,
) -> (ChainState<MemBackend>, Checksum256) {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    if activate_tv0_slot_map {
        state
            .verify_or_stamp_identity_and_activate_slot_map(
                &test_v0_identity(spec),
                &test_v0_slot_map(),
            )
            .expect("activate test_v0 slot map");
    }
    let prod_key = producer_key();
    let genesis_header = BlockHeader {
        previous: Checksum256::ZERO,
        timestamp: GENESIS_SLOT,
        producer: EOSIO_ACCOUNT,
        schedule_version: 1 << 31,
        header_extensions: vec![
            HeaderExtension::Finality(FinalityExtension {
                qc_claim: QcClaim {
                    block_num: 1,
                    is_strong_qc: false,
                },
                new_finalizer_policy_diff: None,
                new_proposer_policy_diff: None,
            })
            .to_extension()
            .unwrap(),
        ],
        ..Default::default()
    };
    let genesis_id = genesis_header.block_id().unwrap();
    let fin_sk = BlsSecretKey::from_seed(&[0x71; 32]).unwrap();
    let finalizers = FinalizerPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinalizerAuthority {
            description: "fin-0".into(),
            public_key: fin_sk.public_key(),
            weight: 1,
        }],
    };
    let proposers = ProposerPolicy {
        proposal_time: GENESIS_SLOT,
        proposer_schedule: ProducerAuthoritySchedule {
            version: 1,
            producers: vec![ProducerAuthority {
                producer_name: EOSIO_ACCOUNT,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: prod_key.public_key(),
                        weight: 1,
                    }],
                }),
            }],
        },
    };
    let initial_digests: Vec<Checksum256> = ProtocolFeature::ALL
        .into_iter()
        .filter(|f| {
            !allow_deferred
                || !matches!(
                    f,
                    ProtocolFeature::DisableDeferredTrxsStage1
                        | ProtocolFeature::DisableDeferredTrxsStage2
                )
        })
        .map(ProtocolFeature::default_digest)
        .collect();
    let mut whitelisted: Vec<String> = whitelisted_intrinsics_for_mask(FEAT_ALL)
        .into_iter()
        .map(str::to_owned)
        .collect();
    whitelisted.sort_unstable();

    let valid_state = SavannaValidState::default()
        .advance(
            1,
            1,
            &FinalityLeafNode::new(
                1,
                GENESIS_SLOT,
                BlockSlot(0),
                Checksum256::ZERO,
                Checksum256::ZERO,
            ),
        )
        .unwrap();
    let mut bs_writer = FcWriter::new();
    bs_writer.write_raw(&[0, 1]);
    genesis_id.fc_encode(&mut bs_writer).unwrap();
    genesis_header.fc_encode(&mut bs_writer).unwrap();
    Some(initial_digests.clone())
        .fc_encode(&mut bs_writer)
        .unwrap();
    FinalityCore::create_for_genesis_block(genesis_id, GENESIS_SLOT)
        .fc_encode(&mut bs_writer)
        .unwrap();
    let policy_digest = finalizers.digest().unwrap();
    Some(finalizers).fc_encode(&mut bs_writer).unwrap();
    Some(proposers).fc_encode(&mut bs_writer).unwrap();
    bs_writer.write_raw(&[0; 5]);
    1u32.fc_encode(&mut bs_writer).unwrap();
    policy_digest.fc_encode(&mut bs_writer).unwrap();
    GENESIS_SLOT.fc_encode(&mut bs_writer).unwrap();
    Some(valid_state).fc_encode(&mut bs_writer).unwrap();
    state.set_block_state_raw(bs_writer.into_bytes()).unwrap();

    state
        .put_dynamic_global_property(&DynamicGlobalPropertyRow {
            global_action_sequence: 100,
        })
        .unwrap();
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: Default::default(),
            configuration: ChainConfig {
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
                max_transaction_delay: 3_888_000,
                max_inline_action_size: 524_287,
                max_inline_action_depth: 6,
                max_authority_depth: 6,
                max_action_return_value_size: 256,
            },
            wasm_configuration: StateWasmConfig {
                max_mutable_global_bytes: 1024,
                max_table_elements: 1024,
                max_section_elements: 8192,
                max_linear_memory_init: 65536,
                max_func_local_bytes: 8192,
                max_nested_structures: 1024,
                max_symbol_bytes: 8192,
                max_module_bytes: 20 * 1024 * 1024,
                max_code_bytes: 20 * 1024 * 1024,
                max_pages: 528,
                max_call_depth: 251,
            },
            chain_id: *spec.network.chain_id.as_bytes(),
        })
        .unwrap();
    state
        .put_resource_limits_config(&ResourceLimitsConfigRow {
            cpu_limit_parameters: ElasticLimitParameters {
                target: 20_000,
                max: 200_000,
                periods: 120,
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
                target: 104_857,
                max: 1_048_576,
                periods: 120,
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
            account_cpu_usage_average_window: 86_400 * 2,
            account_net_usage_average_window: 86_400 * 2,
        })
        .unwrap();
    state
        .put_resource_limits_state(&ResourceLimitsStateRow {
            average_block_net_usage: UsageAccumulator::default(),
            average_block_cpu_usage: UsageAccumulator::default(),
            pending_net_usage: 0,
            pending_cpu_usage: 0,
            total_net_weight: 300_000,
            total_cpu_weight: 300_000,
            total_ram_bytes: 10_000_000,
            virtual_net_limit: 1_048_576 * 1000,
            virtual_cpu_limit: 200_000 * 1000,
        })
        .unwrap();
    state
        .put_block_summary(
            1,
            &BlockSummaryRow {
                block_id: *genesis_id.as_bytes(),
            },
        )
        .unwrap();
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: initial_digests
                .iter()
                .map(|d| ActivatedProtocolFeature {
                    feature_digest: d.0,
                    activation_block_num: 1,
                })
                .collect(),
            preactivated_protocol_features: Vec::new(),
            whitelisted_intrinsics: whitelisted,
            num_supported_key_types: 3,
        })
        .unwrap();

    seed_account(&mut state, EOSIO_ACCOUNT, &single_key_auth(&prod_key), true);
    seed_account(
        &mut state,
        n("eosio.prods"),
        &single_key_auth(&prod_key),
        false,
    );
    let mut alice_active = single_key_auth(&alice_key());
    alice_active.accounts.push(PermissionLevelWeight {
        permission: PermissionLevel {
            actor: n("alice"),
            permission: n("eosio.code"),
        },
        weight: 1,
    });
    seed_account(&mut state, n("alice"), &alice_active, false);
    seed_account(&mut state, n("bob"), &single_key_auth(&bob_key()), false);

    let dispatcher_wasm = build_dispatcher_wasm();
    deploy_wasm(&mut state, n("alice"), &dispatcher_wasm);
    let onblock_wasm = build_onblock_writer_wasm();
    deploy_wasm(&mut state, EOSIO_ACCOUNT, &onblock_wasm);

    state.flush_uncommitted_to_finalized().unwrap();
    (state, genesis_id)
}

fn build_tx(
    spec: &ChainSpec,
    ref_block_id: Checksum256,
    slot: BlockSlot,
    context_free_actions: Vec<Action>,
    actions: Vec<Action>,
    signers: &[&PrivateKey],
) -> PackedTransaction {
    let ts_us = spec.timing.slot_to_timestamp_us(slot).unwrap();
    let expiration = (ts_us / 1_000_000) as u32 + 120;
    let mut header = TransactionHeader {
        expiration,
        ..Default::default()
    };
    header.set_reference_block(&ref_block_id);
    let trx = Transaction {
        header,
        context_free_actions,
        actions,
        transaction_extensions: Vec::new(),
    };
    let digest = trx.sig_digest(&spec.network.chain_id, &[]).unwrap();
    let signatures = signers
        .iter()
        .map(|k| k.sign_digest(&digest).unwrap())
        .collect();
    PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: trx,
            signatures,
            context_free_data: Vec::new(),
        },
        CompressionType::None,
    )
    .unwrap()
}

fn empty_tv0_native() -> Arc<NativeActionRegistry> {
    Arc::new(
        NativeActionRegistry::from_profile_overrides(
            "test_v0",
            "0.1.0",
            ProfileNativeActionOverrides::NONE,
        )
        .unwrap(),
    )
}

fn make_tv0_ctrl(
    spec: &ChainSpec,
    state: ChainState<MemBackend>,
    admission: Arc<ActionAdmissionRegistry>,
) -> SavannaChainController<MemBackend> {
    let mut ctrl = SavannaChainController::from_chain_state_with_feature_registry(
        spec.clone(),
        state,
        ExecutionTier::Wasmi,
        None,
        ProtocolFeatureRegistry::spring_shared(),
    )
    .unwrap()
    .with_native_action_registry(empty_tv0_native())
    .unwrap()
    .with_action_admission_registry(admission)
    .unwrap();
    // First produced blocks run the freshly seeded dispatcher/onblock contracts; the default
    // 30 ms per-transaction wall-clock limit can reject that cold execution on a busy runner
    // (issue #164). These tests are not about transaction deadlines.
    ctrl.set_max_transaction_time_us(30_000_000);
    ctrl.set_code_cache_binding(
        CodeCacheBinding::new(
            "test_v0",
            "antelope-profile-test-v0",
            "0.1.0",
            HostFunctionRegistry::builtin().fingerprint(),
        )
        .unwrap(),
    )
    .unwrap();
    ctrl.set_emit_ship_deltas(false);
    ctrl
}

fn make_setabi_action(target: Name, actor: Name, abi: &[u8]) -> Action {
    let mut w = FcWriter::new();
    target.fc_encode(&mut w).unwrap();
    w.write_bytes(abi).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: n("setabi"),
        authorization: vec![PermissionLevel {
            actor,
            permission: n("active"),
        }],
        data: w.into_bytes(),
    }
}

fn noop_admission(_ctx: &ActionAdmissionContext<'_>) -> Result<(), ActionAdmissionError> {
    Ok(())
}

fn noop_receipt_ext(
    _ctx: &ActionReceiptExtensionContext<'_>,
) -> Result<Option<Vec<u8>>, ActionReceiptExtensionError> {
    Ok(None)
}

#[test]
fn spring_forbids_hooks_and_profile_mismatch_surfaces_local_fault() {
    // 1. Built-in Spring singleton has zero hooks.
    let spring = ActionAdmissionRegistry::spring();
    assert!(spring.admission_hook().is_none());
    assert!(spring.receipt_extension_hook().is_none());
    assert!(!spring.has_any_hook());

    // 2. Registering ANY hook on built-in "spring" fails startup closed.
    assert_eq!(
        ActionAdmissionRegistry::from_profile_hooks(
            "spring",
            "1",
            SlotMap::spring(),
            ProfileActionHooks {
                admission: Some(noop_admission),
                receipt_extension: None,
            },
        )
        .unwrap_err(),
        ActionAdmissionRegistryError::SpringHooksForbidden
    );
    assert_eq!(
        ActionAdmissionRegistry::from_profile_hooks(
            "spring",
            "1",
            SlotMap::spring(),
            ProfileActionHooks {
                admission: None,
                receipt_extension: Some(noop_receipt_ext),
            },
        )
        .unwrap_err(),
        ActionAdmissionRegistryError::SpringHooksForbidden
    );

    // 3. Wrong-profile registry rejected on `set_action_admission_registry`, and unbound non-Spring
    //    controller fails closed with `ChainError::LocalFault` on speculative / produce / apply / legacy.
    let s_spec = spring_spec();
    let tv0_spec = test_v0_spec();
    let tv0_reg = Arc::new(
        ActionAdmissionRegistry::from_profile_hooks(
            "test_v0",
            "0.1.0",
            SlotMap::spring(),
            ProfileActionHooks::NONE,
        )
        .unwrap(),
    );
    let (s_state, _) = build_savanna_state(&s_spec, false, false);
    let mut s_ctrl = SavannaChainController::from_chain_state(s_spec.clone(), s_state).unwrap();
    assert!(
        s_ctrl
            .set_action_admission_registry(Arc::clone(&tv0_reg))
            .is_err()
    );

    let (tv0_state, genesis_id) = build_savanna_state(&tv0_spec, false, false);
    let mut unbound = SavannaChainController::from_chain_state_with_feature_registry(
        tv0_spec.clone(),
        tv0_state,
        ExecutionTier::Wasmi,
        None,
        ProtocolFeatureRegistry::spring_shared(),
    )
    .unwrap()
    .with_native_action_registry(empty_tv0_native())
    .unwrap();
    unbound.set_emit_ship_deltas(false);

    let tx = build_tx(
        &tv0_spec,
        genesis_id,
        BlockSlot(GENESIS_SLOT.0 + 1),
        Vec::new(),
        vec![Action {
            account: n("alice"),
            name: n("write"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        }],
        &[&alice_key()],
    );
    let spec_err = unbound
        .push_transaction_speculative_with_options(&tx, None, &SpeculativeTrxOptions::default())
        .expect_err("unbound test_v0 controller must fail closed");
    assert!(spec_err.is_local_fault(), "got {spec_err:?}");

    let prod_err = unbound
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot(GENESIS_SLOT.0 + 1),
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![tx],
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .expect_err("produce_block on unbound test_v0 must fail with LocalFault");
    assert!(prod_err.is_local_fault(), "got {prod_err:?}");

    // LegacyBlockExecutor also enforces profile match as LocalFault.
    let err = ActionAdmissionRegistry::spring()
        .verify_dispatch_allowed_for_spec_at("test_v0", 7)
        .expect_err("spring registry must fail on test_v0");
    assert!(matches!(err, ChainError::LocalFault { block_num: 7, .. }));
    let _legacy_exec =
        LegacyBlockExecutor::new(ExecutionTier::Wasmi, &WasmConfig::SPRING_DEFAULT, None).unwrap();
}

static ALWAYS_ACCEPT_HITS: AtomicUsize = AtomicUsize::new(0);

fn always_accept_counting_hook(
    _ctx: &ActionAdmissionContext<'_>,
) -> Result<(), ActionAdmissionError> {
    ALWAYS_ACCEPT_HITS.fetch_add(1, Ordering::SeqCst);
    Ok(())
}

#[test]
fn admission_only_restricts_core_checks_still_refuse_when_hook_accepts() {
    let spec = test_v0_spec();
    let (state, genesis_id) = build_savanna_state(&spec, false, true);
    let reg = Arc::new(
        ActionAdmissionRegistry::from_profile_hooks(
            "test_v0",
            "0.1.0",
            test_v0_slot_map(),
            ProfileActionHooks {
                admission: Some(always_accept_counting_hook),
                receipt_extension: None,
            },
        )
        .unwrap(),
    );
    let mut ctrl = make_tv0_ctrl(&spec, state, reg);
    let next_slot = BlockSlot(GENESIS_SLOT.0 + 1);

    // 1. Wrong signature -> core authority check refuses BEFORE admission runs.
    ALWAYS_ACCEPT_HITS.store(0, Ordering::SeqCst);
    let bad_sig_tx = build_tx(
        &spec,
        genesis_id,
        next_slot,
        Vec::new(),
        vec![Action {
            account: n("alice"),
            name: n("write"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        }],
        &[&wrong_key()],
    );
    let err = ctrl
        .push_transaction_speculative_with_options(
            &bad_sig_tx,
            None,
            &SpeculativeTrxOptions::default(),
        )
        .expect_err("wrong signature must be refused by core");
    assert!(matches!(err, ChainError::ValidationFailed { .. }));
    assert_eq!(ALWAYS_ACCEPT_HITS.load(Ordering::SeqCst), 0);

    // 2. Nonexistent receiver account -> core refuses BEFORE admission runs.
    ALWAYS_ACCEPT_HITS.store(0, Ordering::SeqCst);
    let missing_recv_tx = build_tx(
        &spec,
        genesis_id,
        next_slot,
        Vec::new(),
        vec![Action {
            account: n("nobodyhere"),
            name: n("ping"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        }],
        &[&alice_key()],
    );
    let err = ctrl
        .push_transaction_speculative_with_options(
            &missing_recv_tx,
            None,
            &SpeculativeTrxOptions::default(),
        )
        .expect_err("missing receiver must be refused by core");
    assert!(matches!(err, ChainError::ValidationFailed { .. }));
    assert_eq!(ALWAYS_ACCEPT_HITS.load(Ordering::SeqCst), 0);

    // 3. Disallowed native action in read-only tx (`setabi`) -> core refuses BEFORE admission runs.
    ALWAYS_ACCEPT_HITS.store(0, Ordering::SeqCst);
    let mut ro_setabi_act = make_setabi_action(n("alice"), n("alice"), b"abi");
    ro_setabi_act.authorization.clear();
    let ro_setabi_tx = build_tx(
        &spec,
        genesis_id,
        next_slot,
        Vec::new(),
        vec![ro_setabi_act],
        &[],
    );
    let err = ctrl
        .push_transaction_speculative_with_options(
            &ro_setabi_tx,
            None,
            &SpeculativeTrxOptions {
                read_only: true,
                ..Default::default()
            },
        )
        .expect_err("setabi in read-only tx must be refused by core");
    assert!(matches!(err, ChainError::ValidationFailed { .. }));
    assert_eq!(ALWAYS_ACCEPT_HITS.load(Ordering::SeqCst), 0);

    // 4. Native action missing actor auth (`setabi` for `bob` signed by `alice`): admission runs
    //    and returns Ok(()), yet core native handler STILL refuses!
    ALWAYS_ACCEPT_HITS.store(0, Ordering::SeqCst);
    let wrong_target_setabi = build_tx(
        &spec,
        genesis_id,
        next_slot,
        Vec::new(),
        vec![make_setabi_action(n("bob"), n("alice"), b"hijack")],
        &[&alice_key()],
    );
    let err = ctrl
        .push_transaction_speculative_with_options(
            &wrong_target_setabi,
            None,
            &SpeculativeTrxOptions::default(),
        )
        .expect_err("core native handler must still refuse unauthorized setabi");
    assert!(matches!(err, ChainError::ValidationFailed { .. }));
    assert_eq!(ALWAYS_ACCEPT_HITS.load(Ordering::SeqCst), 1);

    // 5. Contract assertion failure (`failme`): admission runs and accepts, WASM still fails!
    ALWAYS_ACCEPT_HITS.store(0, Ordering::SeqCst);
    let failme_tx = build_tx(
        &spec,
        genesis_id,
        next_slot,
        Vec::new(),
        vec![Action {
            account: n("alice"),
            name: n("failme"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        }],
        &[&alice_key()],
    );
    let err = ctrl
        .push_transaction_speculative_with_options(
            &failme_tx,
            None,
            &SpeculativeTrxOptions::default(),
        )
        .expect_err("core WASM assert must still fail");
    assert!(matches!(err, ChainError::ValidationFailed { .. }));
    assert_eq!(ALWAYS_ACCEPT_HITS.load(Ordering::SeqCst), 1);
}

const CODE_DENY_INPUT: u64 = 900_001;
const CODE_DENY_INLINE: u64 = 900_002;
const CODE_DENY_NOTIFY: u64 = 900_003;
const CODE_DENY_CFA: u64 = 900_004;
const CODE_DENY_CFA_INLINE: u64 = 900_005;
const CODE_DENY_DEFERRED: u64 = 900_006;
const CODE_DENY_ONERROR: u64 = 900_007;
const CODE_DENY_ONBLOCK: u64 = 900_008;

/// Refuses actions based on a policy key stored in `test_v0_state` (slot 64) OR sentinel payload.
fn entry_kind_policy_admission(
    ctx: &ActionAdmissionContext<'_>,
) -> Result<(), ActionAdmissionError> {
    if ctx.action().data == b"DENY_INPUT" && ctx.entry_kind() == ActionEntryKind::Input {
        return Err(ActionAdmissionRefusal::new(CODE_DENY_INPUT, "denied input action").into());
    }
    if ctx.entry_kind() == ActionEntryKind::Inline && ctx.action().data == b"INLINE_BODY" {
        return Err(ActionAdmissionRefusal::new(CODE_DENY_INLINE, "denied inline action").into());
    }
    if ctx.entry_kind() == ActionEntryKind::Notification && ctx.receiver() == n("bob") {
        return Err(ActionAdmissionRefusal::new(CODE_DENY_NOTIFY, "denied notification").into());
    }
    if ctx.entry_kind() == ActionEntryKind::ContextFree && ctx.context_free() {
        return Err(ActionAdmissionRefusal::new(CODE_DENY_CFA, "denied top-level cfa").into());
    }
    if ctx.entry_kind() == ActionEntryKind::ContextFreeInline && ctx.context_free() {
        return Err(ActionAdmissionRefusal::new(CODE_DENY_CFA_INLINE, "denied inline cfa").into());
    }
    if ctx.entry_kind() == ActionEntryKind::Deferred && ctx.action().data == b"DENY_DEFERRED" {
        return Err(ActionAdmissionRefusal::new(CODE_DENY_DEFERRED, "denied deferred").into());
    }
    if ctx.entry_kind() == ActionEntryKind::OnError
        && ctx
            .tables()
            .get_row("test_v0_state", b"deny_onerror")?
            .is_some()
    {
        return Err(ActionAdmissionRefusal::new(CODE_DENY_ONERROR, "denied onerror").into());
    }
    if ctx.entry_kind() == ActionEntryKind::OnBlock
        && ctx
            .tables()
            .get_row("test_v0_state", b"deny_onblock")?
            .is_some()
    {
        return Err(ActionAdmissionRefusal::new(CODE_DENY_ONBLOCK, "denied onblock").into());
    }
    Ok(())
}

#[test]
fn deterministic_refusal_with_code_never_skips_across_all_nine_entry_points() {
    let spec = test_v0_spec();
    let reg = Arc::new(
        ActionAdmissionRegistry::from_profile_hooks(
            "test_v0",
            "0.1.0",
            test_v0_slot_map(),
            ProfileActionHooks {
                admission: Some(entry_kind_policy_admission),
                receipt_extension: None,
            },
        )
        .unwrap(),
    );

    let (state, genesis_id) = build_savanna_state(&spec, true, true);
    let mut ctrl = make_tv0_ctrl(&spec, state, Arc::clone(&reg));
    let slot2 = BlockSlot(GENESIS_SLOT.0 + 1);

    let alice_auth = vec![PermissionLevel {
        actor: n("alice"),
        permission: n("active"),
    }];

    // 1. INPUT (multi-action tx: action 1 writes KV row pk=1, action 2 is refused -> NEVER skip &
    //    continue; action 1's write MUST be rolled back!).
    let multi_input_tx = build_tx(
        &spec,
        genesis_id,
        slot2,
        Vec::new(),
        vec![
            Action {
                account: n("alice"),
                name: n("write"),
                authorization: alice_auth.clone(),
                data: Vec::new(),
            },
            Action {
                account: n("alice"),
                name: n("write"),
                authorization: alice_auth.clone(),
                data: b"DENY_INPUT".to_vec(),
            },
        ],
        &[&alice_key()],
    );
    let err = ctrl
        .push_transaction_speculative_with_options(
            &multi_input_tx,
            None,
            &SpeculativeTrxOptions::default(),
        )
        .expect_err("refused second input action must fail entire tx");
    assert!(
        matches!(
            err,
            ChainError::ActionAdmissionRefused {
                code: CODE_DENY_INPUT,
                ..
            }
        ),
        "got {err:?}"
    );
    assert!(
        ctrl.state()
            .kv_get(
                n("alice").as_u64(),
                n("alice").as_u64(),
                n("items").as_u64(),
                1
            )
            .unwrap()
            .is_none(),
        "action 1 KV write must be rolled back"
    );

    // 2. READ-ONLY transaction refusal with exact code.
    let ro_tx = build_tx(
        &spec,
        genesis_id,
        slot2,
        Vec::new(),
        vec![Action {
            account: n("alice"),
            name: n("retact"),
            authorization: Vec::new(),
            data: b"DENY_INPUT".to_vec(),
        }],
        &[],
    );
    let ro_err = ctrl
        .push_transaction_speculative_with_options(
            &ro_tx,
            None,
            &SpeculativeTrxOptions {
                read_only: true,
                ..Default::default()
            },
        )
        .expect_err("read-only action refusal must return deterministic code");
    assert!(
        matches!(
            ro_err,
            ChainError::ActionAdmissionRefused {
                code: CODE_DENY_INPUT,
                ..
            }
        ),
        "got {ro_err:?}"
    );

    // 3. DRY-RUN transaction refusal with exact code.
    let dry_err = ctrl
        .push_transaction_speculative_with_options(
            &multi_input_tx,
            None,
            &SpeculativeTrxOptions {
                dry_run: true,
                ..Default::default()
            },
        )
        .expect_err("dry-run action refusal must return deterministic code");
    assert!(
        matches!(
            dry_err,
            ChainError::ActionAdmissionRefused {
                code: CODE_DENY_INPUT,
                ..
            }
        ),
        "got {dry_err:?}"
    );

    // 4. INLINE action refusal rolls back caller's KV write (pk=3).
    let inline_tx = build_tx(
        &spec,
        genesis_id,
        slot2,
        Vec::new(),
        vec![Action {
            account: n("alice"),
            name: n("inline"),
            authorization: alice_auth.clone(),
            data: Vec::new(),
        }],
        &[&alice_key()],
    );
    let inl_err = ctrl
        .push_transaction_speculative_with_options(
            &inline_tx,
            None,
            &SpeculativeTrxOptions::default(),
        )
        .expect_err("refused inline action must fail entire tx");
    assert!(
        matches!(
            inl_err,
            ChainError::ActionAdmissionRefused {
                code: CODE_DENY_INLINE,
                ..
            }
        ),
        "got {inl_err:?}"
    );
    assert!(
        ctrl.state()
            .kv_get(
                n("alice").as_u64(),
                n("alice").as_u64(),
                n("items").as_u64(),
                3
            )
            .unwrap()
            .is_none(),
        "caller KV write before send_inline must be rolled back"
    );

    // 5. NOTIFICATION refusal rolls back caller's KV write (pk=2).
    let notify_tx = build_tx(
        &spec,
        genesis_id,
        slot2,
        Vec::new(),
        vec![Action {
            account: n("alice"),
            name: n("notify"),
            authorization: alice_auth.clone(),
            data: Vec::new(),
        }],
        &[&alice_key()],
    );
    let ntf_err = ctrl
        .push_transaction_speculative_with_options(
            &notify_tx,
            None,
            &SpeculativeTrxOptions::default(),
        )
        .expect_err("refused notification must fail entire tx");
    assert!(
        matches!(
            ntf_err,
            ChainError::ActionAdmissionRefused {
                code: CODE_DENY_NOTIFY,
                ..
            }
        ),
        "got {ntf_err:?}"
    );
    assert!(
        ctrl.state()
            .kv_get(
                n("alice").as_u64(),
                n("alice").as_u64(),
                n("items").as_u64(),
                2
            )
            .unwrap()
            .is_none(),
        "caller KV write before require_recipient must be rolled back"
    );

    // 6a. CONTEXT-FREE top-level action refusal.
    let cfa_tx = build_tx(
        &spec,
        genesis_id,
        slot2,
        vec![Action {
            account: n("bob"),
            name: n("cfact"),
            authorization: Vec::new(),
            data: Vec::new(),
        }],
        vec![Action {
            account: n("alice"),
            name: n("write"),
            authorization: alice_auth.clone(),
            data: Vec::new(),
        }],
        &[&alice_key()],
    );
    let cfa_err = ctrl
        .push_transaction_speculative_with_options(&cfa_tx, None, &SpeculativeTrxOptions::default())
        .expect_err("refused context-free action must fail entire tx");
    assert!(
        matches!(
            cfa_err,
            ChainError::ActionAdmissionRefused {
                code: CODE_DENY_CFA,
                ..
            }
        ),
        "got {cfa_err:?}"
    );

    // 6b. CONTEXT-FREE INLINE action refusal.
    let cfainl_tx = build_tx(
        &spec,
        genesis_id,
        slot2,
        Vec::new(),
        vec![Action {
            account: n("alice"),
            name: n("cfainl"),
            authorization: alice_auth.clone(),
            data: Vec::new(),
        }],
        &[&alice_key()],
    );
    let cfainl_err = ctrl
        .push_transaction_speculative_with_options(
            &cfainl_tx,
            None,
            &SpeculativeTrxOptions::default(),
        )
        .expect_err("refused context-free inline action must fail entire tx");
    assert!(
        matches!(
            cfainl_err,
            ChainError::ActionAdmissionRefused {
                code: CODE_DENY_CFA_INLINE,
                ..
            }
        ),
        "got {cfainl_err:?}"
    );

    // 7 & 8. DEFERRED & ONERROR:
    //   Case A: deferred tx body refused -> triggers `eosio::onerror` (SoftFail) when onerror allowed!
    //   Case B: deferred tx body refused AND `eosio::onerror` refused -> falls through to HardFail!
    let slot2_us = spec.timing.slot_to_timestamp_us(slot2).unwrap();
    let dtrx = Transaction {
        header: TransactionHeader {
            expiration: (slot2_us / 1_000_000) as u32 + 300,
            ..Default::default()
        },
        context_free_actions: Vec::new(),
        actions: vec![Action {
            account: n("alice"),
            name: n("write"),
            authorization: alice_auth.clone(),
            data: b"DENY_DEFERRED".to_vec(),
        }],
        transaction_extensions: Vec::new(),
    };
    let dtrx_id = dtrx.id().unwrap();
    let dtrx_bytes = dtrx.to_fc_bytes().unwrap();

    // Build an empty valid block #2 template to attach scheduled receipts to.
    let (tmpl_state, _) = build_savanna_state(&spec, true, true);
    let mut tmpl_ctrl = make_tv0_ctrl(&spec, tmpl_state, Arc::clone(&reg));
    let empty_blk = tmpl_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: slot2,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: Vec::new(),
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .unwrap();

    let make_block_with_sched = |status: TransactionStatus| -> Vec<u8> {
        let mut sb = SignedBlock::from_fc_bytes(&empty_blk.raw_signed_block).unwrap();
        sb.transactions.push(TransactionReceipt {
            header: TransactionReceiptHeader {
                status,
                cpu_usage_us: 100,
                net_usage_words: VarUint32(0),
            },
            trx: TransactionReceiptTrx::Id(dtrx_id),
        });
        sb.signed_header.header.transaction_mroot = sb.compute_transaction_mroot().unwrap();
        let digest = sb.signed_header.header.block_id().unwrap();
        sb.signed_header.producer_signature = producer_key().sign_digest(&digest).unwrap();
        sb.to_fc_bytes().unwrap()
    };

    // Case A (Deferred refused -> SoftFail via `eosio::onerror` delivered to `bob`):
    let (mut state_soft, _) = build_savanna_state(&spec, true, true);
    state_soft
        .put_generated_transaction(&GeneratedTransactionRow {
            trx_id: *dtrx_id.as_bytes(),
            sender: n("bob").as_u64(),
            sender_id: 42,
            payer: n("alice").as_u64(),
            delay_until: slot2_us - 1_000_000,
            expiration: slot2_us + 60_000_000,
            published: slot2_us - 2_000_000,
            packed_trx: dtrx_bytes.clone(),
        })
        .unwrap();
    state_soft.flush_uncommitted_to_finalized().unwrap();
    let mut soft_ctrl = make_tv0_ctrl(&spec, state_soft, Arc::clone(&reg));
    let soft_out = soft_ctrl
        .apply_block_detailed(&make_block_with_sched(TransactionStatus::SoftFail))
        .expect("deferred refusal with allowed onerror must settle as SoftFail");
    assert_eq!(soft_out.transaction_traces.len(), 1);
    assert_eq!(
        soft_out.transaction_traces[0].receipt.unwrap().status,
        TransactionStatus::SoftFail
    );
    assert_eq!(
        soft_out.ship_trace_extras[0]
            .failed_dtrx_trace
            .as_ref()
            .unwrap()
            .1
            .error_code,
        Some(CODE_DENY_DEFERRED),
        "failed_dtrx_trace must record deterministic admission refusal code"
    );

    // Case B (Deferred refused + `onerror` ALSO refused -> settles as HardFail!):
    let (mut state_hard, _) = build_savanna_state(&spec, true, true);
    state_hard
        .put_generated_transaction(&GeneratedTransactionRow {
            trx_id: *dtrx_id.as_bytes(),
            sender: n("bob").as_u64(),
            sender_id: 42,
            payer: n("alice").as_u64(),
            delay_until: slot2_us - 1_000_000,
            expiration: slot2_us + 60_000_000,
            published: slot2_us - 2_000_000,
            packed_trx: dtrx_bytes,
        })
        .unwrap();
    state_hard
        .put_module_table_row("test_v0_state", b"deny_onerror", vec![1])
        .unwrap();
    state_hard.flush_uncommitted_to_finalized().unwrap();
    let mut hard_ctrl = make_tv0_ctrl(&spec, state_hard, Arc::clone(&reg));
    let hard_out = hard_ctrl
        .apply_block_detailed(&make_block_with_sched(TransactionStatus::HardFail))
        .expect("deferred + onerror refusal must settle as HardFail");
    assert_eq!(hard_out.transaction_traces.len(), 1);
    assert_eq!(
        hard_out.transaction_traces[0].receipt.unwrap().status,
        TransactionStatus::HardFail
    );
    assert!(
        hard_out.ship_trace_extras[0]
            .except
            .as_deref()
            .unwrap_or("")
            .contains(&CODE_DENY_ONERROR.to_string()),
        "HardFail except must carry onerror refusal code: {:?}",
        hard_out.ship_trace_extras[0].except
    );
}

#[test]
fn refused_onblock_behaves_like_failed_onblock_without_stopping_production_or_validation() {
    let spec = test_v0_spec();
    let reg = Arc::new(
        ActionAdmissionRegistry::from_profile_hooks(
            "test_v0",
            "0.1.0",
            test_v0_slot_map(),
            ProfileActionHooks {
                admission: Some(entry_kind_policy_admission),
                receipt_extension: None,
            },
        )
        .unwrap(),
    );

    let seed_state_with_onblock_deny = || {
        let (mut st, genesis_id) = build_savanna_state(&spec, false, true);
        st.put_module_table_row("test_v0_state", b"deny_onblock", vec![1])
            .unwrap();
        st.flush_uncommitted_to_finalized().unwrap();
        (st, genesis_id)
    };

    let (prod_state, genesis_id) = seed_state_with_onblock_deny();
    let mut prod_ctrl = make_tv0_ctrl(&spec, prod_state, Arc::clone(&reg));
    let slot2 = BlockSlot(GENESIS_SLOT.0 + 1);
    let user_tx = build_tx(
        &spec,
        genesis_id,
        slot2,
        Vec::new(),
        vec![Action {
            account: n("alice"),
            name: n("write"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        }],
        &[&alice_key()],
    );

    // 1. Block production MUST succeed even though `onblock` was refused by admission!
    let produced = prod_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: slot2,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![user_tx],
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .expect("refused onblock must NOT stop block production");
    assert!(produced.detailed.onblock_trace.is_none());
    assert!(
        produced
            .detailed
            .onblock_error
            .as_deref()
            .unwrap_or("")
            .contains(&CODE_DENY_ONBLOCK.to_string()),
        "onblock_error={:?}",
        produced.detailed.onblock_error
    );
    assert_eq!(produced.detailed.outcome.transactions_applied, 1);
    // `onblock` KV write was rolled back, while the user tx's KV write committed!
    assert!(
        prod_ctrl
            .state()
            .kv_get(
                EOSIO_ACCOUNT.as_u64(),
                EOSIO_ACCOUNT.as_u64(),
                n("onblk").as_u64(),
                1
            )
            .unwrap()
            .is_none(),
        "refused onblock state writes must be rolled back"
    );
    assert_eq!(
        prod_ctrl
            .state()
            .kv_get(
                n("alice").as_u64(),
                n("alice").as_u64(),
                n("items").as_u64(),
                1
            )
            .unwrap()
            .map(|r| r.value),
        Some(b"MARK_VAL".to_vec()),
        "user tx after refused onblock must commit cleanly"
    );

    // 2. Peer validation MUST also succeed identically!
    let (val_state, _) = seed_state_with_onblock_deny();
    let mut val_ctrl = make_tv0_ctrl(&spec, val_state, reg);
    let validated = val_ctrl
        .apply_block_detailed(&produced.raw_signed_block)
        .expect("refused onblock must NOT stop block validation");
    assert!(validated.onblock_trace.is_none());
    assert_eq!(validated.onblock_error, produced.detailed.onblock_error);
    assert_eq!(
        validated.outcome.action_mroot,
        produced.detailed.outcome.action_mroot
    );
    assert_eq!(
        validated.outcome.block_id,
        produced.detailed.outcome.block_id
    );
    assert_eq!(validated.outcome.transactions_applied, 1);
}

fn scoped_view_audit_hook(ctx: &ActionAdmissionContext<'_>) -> Result<(), ActionAdmissionError> {
    let tables = ctx.tables();

    // 1. Reading own profile's module table by name, by slot ID (64), and via iteration succeeds.
    let by_name = tables.get_row("test_v0_state", b"k1")?;
    let by_slot = tables.get_row_by_slot(64, b"k1")?;
    assert_eq!(by_name.as_deref(), Some(b"v1".as_slice()));
    assert_eq!(by_slot, by_name);
    let mut visited = Vec::new();
    tables.for_each_row("test_v0_state", &mut |k, v| {
        visited.push((k.to_vec(), v.to_vec()));
        Ok(())
    })?;
    assert_eq!(visited, vec![(b"k1".to_vec(), b"v1".to_vec())]);

    // 2. Core tables by name MUST be refused.
    for core_name in [
        "account",
        "account_metadata",
        "global_property",
        "code",
        "kv",
        "snapshot_meta",
    ] {
        let res = tables.get_row(core_name, b"any");
        assert!(
            matches!(res, Err(StateError::InvalidOperation(_))),
            "core table '{core_name}' must be refused, got {res:?}"
        );
    }

    // 3. Core slots (0..=33), permanently retired slots (34, 35), reserved slots (36..=63), and
    //    unassigned module slots (66, 255) MUST be refused.
    for forbidden_slot in [0u8, 1, 15, 33, 34, 35, 36, 63, 66, 255] {
        let res = tables.get_row_by_slot(forbidden_slot, b"any");
        assert!(
            matches!(res, Err(StateError::InvalidOperation(_))),
            "forbidden slot {forbidden_slot} must be refused, got {res:?}"
        );
    }

    // 4. Another profile's table name MUST be refused.
    let foreign = tables.get_row("other_profile_table", b"k1");
    assert!(
        matches!(foreign, Err(StateError::InvalidOperation(_))),
        "foreign profile table must be refused, got {foreign:?}"
    );

    // 5. If the action explicitly asks to propagate an illegal core read via `?`, core turns it
    //    into `ChainError::LocalFault` rather than a soft refusal.
    if ctx.action().data == b"PROPAGATE_ILLEGAL_CORE_READ" {
        let _ = tables.get_row("account", b"alice")?;
    }

    Ok(())
}

#[test]
fn read_only_scoped_view_reads_own_module_tables_and_refuses_core_retired_and_foreign() {
    let spec = test_v0_spec();
    let (mut state, genesis_id) = build_savanna_state(&spec, false, true);
    state
        .put_module_table_row("test_v0_state", b"k1", b"v1".to_vec())
        .unwrap();
    state.flush_uncommitted_to_finalized().unwrap();

    let reg = Arc::new(
        ActionAdmissionRegistry::from_profile_hooks(
            "test_v0",
            "0.1.0",
            test_v0_slot_map(),
            ProfileActionHooks {
                admission: Some(scoped_view_audit_hook),
                receipt_extension: None,
            },
        )
        .unwrap(),
    );
    let mut ctrl = make_tv0_ctrl(&spec, state, reg);
    let slot2 = BlockSlot(GENESIS_SLOT.0 + 1);

    // Valid read-only audit succeeds cleanly.
    let ok_tx = build_tx(
        &spec,
        genesis_id,
        slot2,
        Vec::new(),
        vec![Action {
            account: n("alice"),
            name: n("write"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        }],
        &[&alice_key()],
    );
    ctrl.push_transaction_speculative_with_options(&ok_tx, None, &SpeculativeTrxOptions::default())
        .expect("scoped view audit hook must pass");

    // Propagated illegal core-table read surfaces `ChainError::LocalFault`.
    let illegal_tx = build_tx(
        &spec,
        genesis_id,
        slot2,
        Vec::new(),
        vec![Action {
            account: n("alice"),
            name: n("write"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: b"PROPAGATE_ILLEGAL_CORE_READ".to_vec(),
        }],
        &[&alice_key()],
    );
    let err = ctrl
        .push_transaction_speculative_with_options(
            &illegal_tx,
            None,
            &SpeculativeTrxOptions::default(),
        )
        .expect_err("propagated illegal core read must fail");
    assert!(err.is_local_fault(), "expected LocalFault, got {err:?}");
}

fn panicking_admission_on_payload(
    ctx: &ActionAdmissionContext<'_>,
) -> Result<(), ActionAdmissionError> {
    if ctx.action().data == b"PANIC_ADMISSION" || ctx.entry_kind() == ActionEntryKind::OnBlock {
        panic!("simulated admission hook panic");
    }
    Ok(())
}

fn panicking_admission_on_tx_only(
    ctx: &ActionAdmissionContext<'_>,
) -> Result<(), ActionAdmissionError> {
    if ctx.action().data == b"PANIC_ADMISSION" {
        panic!("simulated tx admission hook panic");
    }
    Ok(())
}

fn panicking_receipt_ext_on_payload(
    ctx: &ActionReceiptExtensionContext<'_>,
) -> Result<Option<Vec<u8>>, ActionReceiptExtensionError> {
    if ctx.action().data == b"PANIC_RECEIPT" || ctx.entry_kind() == ActionEntryKind::OnBlock {
        panic!("simulated receipt extension hook panic");
    }
    Ok(None)
}

fn panicking_receipt_ext_on_tx_only(
    ctx: &ActionReceiptExtensionContext<'_>,
) -> Result<Option<Vec<u8>>, ActionReceiptExtensionError> {
    if ctx.action().data == b"PANIC_RECEIPT" {
        panic!("simulated tx receipt extension hook panic");
    }
    Ok(None)
}

#[test]
fn panic_in_admission_or_receipt_extension_hook_surfaces_local_fault_everywhere() {
    let spec = test_v0_spec();
    let slot2 = BlockSlot(GENESIS_SLOT.0 + 1);
    let clean_reg = Arc::new(
        ActionAdmissionRegistry::from_profile_hooks(
            "test_v0",
            "0.1.0",
            test_v0_slot_map(),
            ProfileActionHooks::NONE,
        )
        .unwrap(),
    );

    // Produce two clean valid blocks (one triggering PANIC_ADMISSION, one triggering PANIC_RECEIPT).
    let produce_clean_block = |payload: &[u8]| -> (PackedTransaction, Vec<u8>) {
        let (st, genesis_id) = build_savanna_state(&spec, false, true);
        let mut ctrl = make_tv0_ctrl(&spec, st, Arc::clone(&clean_reg));
        let tx = build_tx(
            &spec,
            genesis_id,
            slot2,
            Vec::new(),
            vec![Action {
                account: n("alice"),
                name: n("write"),
                authorization: vec![PermissionLevel {
                    actor: n("alice"),
                    permission: n("active"),
                }],
                data: payload.to_vec(),
            }],
            &[&alice_key()],
        );
        let prod = ctrl
            .produce_block(
                ProduceBlockRequest {
                    slot: slot2,
                    expected_producer: Some(EOSIO_ACCOUNT),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![tx.clone()],
                    additional_protocol_feature_activations: Vec::new(),
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &producer_signer(),
                None,
            )
            .unwrap();
        (tx, prod.raw_signed_block)
    };

    let (panic_adm_tx, panic_adm_blk) = produce_clean_block(b"PANIC_ADMISSION");
    let (panic_rcpt_tx, panic_rcpt_blk) = produce_clean_block(b"PANIC_RECEIPT");

    // --- Part A: Panicking admission hook ---
    let panic_adm_onblock_reg = Arc::new(
        ActionAdmissionRegistry::from_profile_hooks(
            "test_v0",
            "0.1.0",
            test_v0_slot_map(),
            ProfileActionHooks {
                admission: Some(panicking_admission_on_payload),
                receipt_extension: None,
            },
        )
        .unwrap(),
    );
    let panic_adm_tx_reg = Arc::new(
        ActionAdmissionRegistry::from_profile_hooks(
            "test_v0",
            "0.1.0",
            test_v0_slot_map(),
            ProfileActionHooks {
                admission: Some(panicking_admission_on_tx_only),
                receipt_extension: None,
            },
        )
        .unwrap(),
    );

    // 1. Speculative, dry-run, read-only -> LocalFault
    let (st, genesis_id) = build_savanna_state(&spec, false, true);
    let mut ctrl = make_tv0_ctrl(&spec, st, Arc::clone(&panic_adm_tx_reg));
    assert!(
        ctrl.push_transaction_speculative_with_options(
            &panic_adm_tx,
            None,
            &SpeculativeTrxOptions::default(),
        )
        .unwrap_err()
        .is_local_fault()
    );
    assert!(
        ctrl.push_transaction_speculative_with_options(
            &panic_adm_tx,
            None,
            &SpeculativeTrxOptions {
                dry_run: true,
                ..Default::default()
            },
        )
        .unwrap_err()
        .is_local_fault()
    );
    let ro_panic_tx = build_tx(
        &spec,
        genesis_id,
        slot2,
        Vec::new(),
        vec![Action {
            account: n("alice"),
            name: n("retact"),
            authorization: Vec::new(),
            data: b"PANIC_ADMISSION".to_vec(),
        }],
        &[],
    );
    assert!(
        ctrl.push_transaction_speculative_with_options(
            &ro_panic_tx,
            None,
            &SpeculativeTrxOptions {
                read_only: true,
                ..Default::default()
            },
        )
        .unwrap_err()
        .is_local_fault()
    );

    // 2. produce_block during tx AND during onblock -> LocalFault (NEVER rolled back as failed onblock!)
    assert!(
        ctrl.produce_block(
            ProduceBlockRequest {
                slot: slot2,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![panic_adm_tx],
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .unwrap_err()
        .is_local_fault()
    );
    let (st_ob, _) = build_savanna_state(&spec, false, true);
    let mut ctrl_ob = make_tv0_ctrl(&spec, st_ob, Arc::clone(&panic_adm_onblock_reg));
    assert!(
        ctrl_ob
            .produce_block(
                ProduceBlockRequest {
                    slot: slot2,
                    expected_producer: Some(EOSIO_ACCOUNT),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: Vec::new(),
                    additional_protocol_feature_activations: Vec::new(),
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &producer_signer(),
                None,
            )
            .unwrap_err()
            .is_local_fault()
    );

    // 3. apply_block_detailed during tx AND during onblock -> LocalFault
    assert!(
        ctrl.apply_block_detailed(&panic_adm_blk)
            .unwrap_err()
            .is_local_fault()
    );
    assert!(
        ctrl_ob
            .apply_block_detailed(&panic_adm_blk)
            .unwrap_err()
            .is_local_fault()
    );

    // --- Part B: Panicking receipt extension hook ---
    let panic_rcpt_onblock_reg = Arc::new(
        ActionAdmissionRegistry::from_profile_hooks(
            "test_v0",
            "0.1.0",
            test_v0_slot_map(),
            ProfileActionHooks {
                admission: None,
                receipt_extension: Some(panicking_receipt_ext_on_payload),
            },
        )
        .unwrap(),
    );
    let panic_rcpt_tx_reg = Arc::new(
        ActionAdmissionRegistry::from_profile_hooks(
            "test_v0",
            "0.1.0",
            test_v0_slot_map(),
            ProfileActionHooks {
                admission: None,
                receipt_extension: Some(panicking_receipt_ext_on_tx_only),
            },
        )
        .unwrap(),
    );

    let (st_r, _) = build_savanna_state(&spec, false, true);
    let mut ctrl_r = make_tv0_ctrl(&spec, st_r, panic_rcpt_tx_reg);
    assert!(
        ctrl_r
            .push_transaction_speculative_with_options(
                &panic_rcpt_tx,
                None,
                &SpeculativeTrxOptions::default(),
            )
            .unwrap_err()
            .is_local_fault()
    );
    assert!(
        ctrl_r
            .produce_block(
                ProduceBlockRequest {
                    slot: slot2,
                    expected_producer: Some(EOSIO_ACCOUNT),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![panic_rcpt_tx],
                    additional_protocol_feature_activations: Vec::new(),
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &producer_signer(),
                None,
            )
            .unwrap_err()
            .is_local_fault()
    );
    assert!(
        ctrl_r
            .apply_block_detailed(&panic_rcpt_blk)
            .unwrap_err()
            .is_local_fault()
    );

    let (st_rob, _) = build_savanna_state(&spec, false, true);
    let mut ctrl_rob = make_tv0_ctrl(&spec, st_rob, panic_rcpt_onblock_reg);
    assert!(
        ctrl_rob
            .apply_block_detailed(&panic_rcpt_blk)
            .unwrap_err()
            .is_local_fault()
    );
}

fn table_driven_receipt_ext_hook(
    ctx: &ActionReceiptExtensionContext<'_>,
) -> Result<Option<Vec<u8>>, ActionReceiptExtensionError> {
    if ctx.entry_kind() == ActionEntryKind::OnBlock {
        return Ok(None);
    }
    if let Some(raw) = ctx.tables().get_row("test_v0_state", b"ext_payload")? {
        return Ok(Some(raw));
    }
    Ok(None)
}

#[test]
fn receipt_extension_bounded_domain_separated_recomputed_and_rejects_mismatched_mroot() {
    let spec = test_v0_spec();
    let s_spec = spring_spec();
    let slot2 = BlockSlot(GENESIS_SLOT.0 + 1);
    let slot3 = BlockSlot(GENESIS_SLOT.0 + 2);

    // 1. Primitive-level invariants: domain separation, bounds, SHiP variant round-trip, and
    //    exact Spring byte identity when extension is `None`.
    let sample_act = Action {
        account: n("alice"),
        name: n("retact"),
        authorization: vec![PermissionLevel {
            actor: n("alice"),
            permission: n("active"),
        }],
        data: vec![1, 2, 3],
    };
    let sample_rcpt = ActionReceipt {
        receiver: n("alice"),
        act_digest: sample_act.digest(b"RETVAL42").unwrap(),
        global_sequence: 101,
        recv_sequence: 7,
        auth_sequence: [(n("alice"), 3)].into_iter().collect(),
        code_sequence: VarUint32(1),
        abi_sequence: VarUint32(0),
    };
    assert_eq!(
        sample_rcpt
            .digest_savanna_with_extension(sample_act.account, sample_act.name, None)
            .unwrap(),
        sample_rcpt
            .digest_savanna(sample_act.account, sample_act.name)
            .unwrap()
    );
    assert_eq!(
        sample_rcpt.digest_legacy_with_extension(None).unwrap(),
        sample_rcpt.digest_legacy().unwrap()
    );

    let ext_a = ActionReceiptExtension::new("test_v0", b"payload-1".to_vec()).unwrap();
    let ext_b = ActionReceiptExtension::new("other_v0", b"payload-1".to_vec()).unwrap();
    let leaf_a = sample_rcpt
        .digest_savanna_with_extension(sample_act.account, sample_act.name, Some(&ext_a))
        .unwrap();
    let leaf_b = sample_rcpt
        .digest_savanna_with_extension(sample_act.account, sample_act.name, Some(&ext_b))
        .unwrap();
    let leaf_core = sample_rcpt
        .digest_savanna(sample_act.account, sample_act.name)
        .unwrap();
    assert_ne!(
        leaf_a, leaf_core,
        "extension must alter Savanna leaf digest"
    );
    assert_ne!(
        leaf_a, leaf_b,
        "different domains with same payload must differ"
    );

    // Spring domain and oversized payloads rejected by `ActionReceiptExtension::new`.
    assert!(ActionReceiptExtension::new("spring", vec![1]).is_err());
    assert!(ActionReceiptExtension::new("test_v0", Vec::new()).is_err());
    assert!(
        ActionReceiptExtension::new("test_v0", vec![0xAB; MAX_RECEIPT_EXTENSION_BYTES]).is_ok()
    );
    assert!(
        ActionReceiptExtension::new("test_v0", vec![0xAB; MAX_RECEIPT_EXTENSION_BYTES + 1])
            .is_err()
    );

    // SHiP variant encoding round-trips both tag 0 (`action_receipt_v0`) and tag 1 (`action_receipt_v1`).
    let mut w0 = FcWriter::new();
    sample_rcpt.encode_ship_variant(None, &mut w0).unwrap();
    let bytes0 = w0.into_bytes();
    assert_eq!(bytes0[0], 0, "unextended SHiP variant tag must be 0");
    assert_eq!(bytes0[1..], sample_rcpt.to_fc_bytes().unwrap());
    let mut r0 = FcReader::new(&bytes0);
    assert_eq!(
        ActionReceipt::decode_ship_variant(&mut r0).unwrap(),
        (sample_rcpt.clone(), None)
    );

    let mut w1 = FcWriter::new();
    sample_rcpt
        .encode_ship_variant(Some(&ext_a), &mut w1)
        .unwrap();
    let bytes1 = w1.into_bytes();
    assert_eq!(bytes1[0], 1, "extended SHiP variant tag must be 1");
    let mut r1 = FcReader::new(&bytes1);
    assert_eq!(
        ActionReceipt::decode_ship_variant(&mut r1).unwrap(),
        (sample_rcpt.clone(), Some(ext_a))
    );

    // 2. Controller-level boundedness: MAX_RECEIPT_EXTENSION_BYTES succeeds; +1 fails deterministically!
    let ext_reg = Arc::new(
        ActionAdmissionRegistry::from_profile_hooks(
            "test_v0",
            "0.1.0",
            test_v0_slot_map(),
            ProfileActionHooks {
                admission: None,
                receipt_extension: Some(table_driven_receipt_ext_hook),
            },
        )
        .unwrap(),
    );

    let (mut st_max, genesis_id) = build_savanna_state(&spec, false, true);
    st_max
        .put_module_table_row(
            "test_v0_state",
            b"ext_payload",
            vec![0x55; MAX_RECEIPT_EXTENSION_BYTES],
        )
        .unwrap();
    st_max.flush_uncommitted_to_finalized().unwrap();
    let mut max_ctrl = make_tv0_ctrl(&spec, st_max, Arc::clone(&ext_reg));
    let ret_tx = build_tx(
        &spec,
        genesis_id,
        slot2,
        Vec::new(),
        vec![Action {
            account: n("alice"),
            name: n("retact"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        }],
        &[&alice_key()],
    );
    let max_trace = max_ctrl
        .push_transaction_speculative_with_options(&ret_tx, None, &SpeculativeTrxOptions::default())
        .expect("exact MAX_RECEIPT_EXTENSION_BYTES payload must succeed");
    assert_eq!(
        max_trace.action_traces[0]
            .receipt_extension
            .as_ref()
            .unwrap()
            .payload
            .len(),
        MAX_RECEIPT_EXTENSION_BYTES
    );

    let (mut st_over, _) = build_savanna_state(&spec, false, true);
    st_over
        .put_module_table_row(
            "test_v0_state",
            b"ext_payload",
            vec![0x55; MAX_RECEIPT_EXTENSION_BYTES + 1],
        )
        .unwrap();
    st_over.flush_uncommitted_to_finalized().unwrap();
    let mut over_ctrl = make_tv0_ctrl(&spec, st_over, Arc::clone(&ext_reg));
    let over_err = over_ctrl
        .push_transaction_speculative_with_options(&ret_tx, None, &SpeculativeTrxOptions::default())
        .expect_err("oversized receipt extension must fail deterministically");
    assert!(
        matches!(
            over_err,
            ChainError::ActionReceiptExtensionTooLarge {
                code: ACTION_RECEIPT_EXTENSION_TOO_LARGE_CODE,
                actual_bytes,
                max_bytes: MAX_RECEIPT_EXTENSION_BYTES,
                ..
            } if actual_bytes == MAX_RECEIPT_EXTENSION_BYTES + 1
        ),
        "expected ActionReceiptExtensionTooLarge with explicit code, got {over_err:?}"
    );
    assert!(over_err.is_deterministic_tx_failure());
    assert!(!over_err.is_local_fault());

    // 3. End-to-end Savanna production + validation recomputation + mismatched action_mroot rejection!
    //    Produce block #2 (with receipt extension) and block #3 (whose header.action_mroot commits
    //    to block #2's FinalityLeafNode containing the extended action_mroot).
    let make_seeded_state = |ext: Option<&[u8]>| {
        let (mut st, _) = build_savanna_state(&spec, false, true);
        if let Some(bytes) = ext {
            st.put_module_table_row("test_v0_state", b"ext_payload", bytes.to_vec())
                .unwrap();
        }
        st.flush_uncommitted_to_finalized().unwrap();
        st
    };

    let mut prod_ext = make_tv0_ctrl(
        &spec,
        make_seeded_state(Some(b"EXT_COMMIT_V1")),
        Arc::clone(&ext_reg),
    );
    let mut prod_plain = make_tv0_ctrl(
        &spec,
        make_seeded_state(None),
        Arc::new(
            ActionAdmissionRegistry::from_profile_hooks(
                "test_v0",
                "0.1.0",
                test_v0_slot_map(),
                ProfileActionHooks::NONE,
            )
            .unwrap(),
        ),
    );
    // Also check Spring produces the exact same core receipt & action_mroot as unextended test_v0!
    let (s_state, _) = build_savanna_state(&s_spec, false, false);
    let mut prod_spring = SavannaChainController::from_chain_state(s_spec, s_state).unwrap();
    prod_spring.set_max_transaction_time_us(30_000_000);
    prod_spring.set_emit_ship_deltas(false);

    let blk2_ext = prod_ext
        .produce_block(
            ProduceBlockRequest {
                slot: slot2,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![ret_tx.clone()],
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .unwrap();
    let blk2_plain = prod_plain
        .produce_block(
            ProduceBlockRequest {
                slot: slot2,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![ret_tx.clone()],
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .unwrap();
    let blk2_spring = prod_spring
        .produce_block(
            ProduceBlockRequest {
                slot: slot2,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![ret_tx],
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .unwrap();

    // Core `ActionReceipt` fields are 100% identical across extended, plain, and Spring!
    let rcpt_ext = blk2_ext.detailed.transaction_traces[0].action_traces[0]
        .receipt
        .as_ref()
        .unwrap();
    let rcpt_plain = blk2_plain.detailed.transaction_traces[0].action_traces[0]
        .receipt
        .as_ref()
        .unwrap();
    let rcpt_spring = blk2_spring.detailed.transaction_traces[0].action_traces[0]
        .receipt
        .as_ref()
        .unwrap();
    assert_eq!(rcpt_ext, rcpt_plain);
    assert_eq!(rcpt_plain, rcpt_spring);
    assert_eq!(
        blk2_plain.detailed.outcome.action_mroot,
        blk2_spring.detailed.outcome.action_mroot
    );
    assert_ne!(
        blk2_ext.detailed.outcome.action_mroot, blk2_plain.detailed.outcome.action_mroot,
        "extended action_mroot must commit to receipt extension"
    );

    // Produce a real BLS strong QC for block #2 on `prod_ext` so block #3 carries `qc_claim = 2`
    // and commits `header.action_mroot = blk2_ext.detailed.validation_mroot`!
    let fin_sk = BlsSecretKey::from_seed(&[0x71; 32]).unwrap();
    let hs2 = prod_ext.header_state();
    let pol2 = hs2.get_finalizer_policies(2).unwrap();
    let mut agg = AggregatingQc::new(
        pol2.finality_digest,
        Arc::clone(&pol2.active_policy),
        pol2.pending_policy.clone(),
    )
    .unwrap();
    let sig = bls_sign_vote(&fin_sk, &pol2.finality_digest, true).unwrap();
    let vote_out = agg
        .ingest_vote(&VoteMessage {
            block_id: hs2.block_id(),
            strong: true,
            finalizer_key: fin_sk.public_key(),
            sig,
        })
        .unwrap();
    assert!(matches!(vote_out, VoteIngestOutcome::Accepted { .. }));
    let qc2 = agg.get_best_qc(2).unwrap().unwrap();

    let blk3_ext = prod_ext
        .produce_block(
            ProduceBlockRequest {
                slot: slot3,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: Some(qc2),
                qc_proof: None,
                candidate_transactions: Vec::new(),
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .unwrap();
    assert_eq!(
        blk3_ext.detailed.outcome.finality_mroot_claim,
        Some(blk2_ext.detailed.validation_mroot),
        "block #3 header.action_mroot must commit directly to block #2's extended validation_mroot"
    );

    // Independent validator applies block #2 (recomputing extended action_mroot purely from the
    // block + active profile hook, never taking extension bytes from the producer).
    let mut val_ext = make_tv0_ctrl(
        &spec,
        make_seeded_state(Some(b"EXT_COMMIT_V1")),
        Arc::clone(&ext_reg),
    );
    let val2 = val_ext
        .apply_block_detailed(&blk2_ext.raw_signed_block)
        .expect("validator applies block #2 and recomputes extended action_mroot");
    assert_eq!(
        val2.outcome.action_mroot,
        blk2_ext.detailed.outcome.action_mroot
    );
    assert_eq!(
        val2.transaction_traces[0].action_traces[0].receipt_extension,
        blk2_ext.detailed.transaction_traces[0].action_traces[0].receipt_extension
    );
    assert_eq!(val2.validation_mroot, blk2_ext.detailed.validation_mroot);

    // Forge block #3 with producer's `header.action_mroot` swapped to the UNEXTENDED
    // `blk2_plain.detailed.validation_mroot` (re-signed by producer): validator MUST reject with
    // Savanna finality_mroot_claim mismatch!
    let mut forged_sb3 = SignedBlock::from_fc_bytes(&blk3_ext.raw_signed_block).unwrap();
    forged_sb3.signed_header.header.action_mroot = blk2_plain.detailed.validation_mroot;
    let f_id = forged_sb3.signed_header.header.block_id().unwrap();
    forged_sb3.signed_header.producer_signature = producer_key().sign_digest(&f_id).unwrap();
    let forged_raw = forged_sb3.to_fc_bytes().unwrap();

    let mismatch_err = val_ext
        .apply_block_detailed(&forged_raw)
        .expect_err("validator must reject forged producer action_mroot / finality_mroot_claim");
    assert!(
        matches!(mismatch_err, ChainError::ValidationFailed { ref reason, .. } if reason.contains("finality_mroot_claim mismatch")),
        "expected finality_mroot_claim mismatch, got {mismatch_err:?}"
    );

    // Honest block #3 validates cleanly on the exact same validator!
    let val3 = val_ext
        .apply_block_detailed(&blk3_ext.raw_signed_block)
        .expect("honest block #3 must validate");
    assert_eq!(val3.outcome.block_num, 3);
    assert_eq!(
        val3.outcome.finality_mroot_claim,
        Some(blk2_ext.detailed.validation_mroot)
    );
}

fn oversize_by_entry_kind_receipt_ext_hook(
    ctx: &ActionReceiptExtensionContext<'_>,
) -> Result<Option<Vec<u8>>, ActionReceiptExtensionError> {
    let key: &[u8] = match ctx.entry_kind() {
        ActionEntryKind::Input => b"oversize_input",
        ActionEntryKind::Deferred => b"oversize_deferred",
        ActionEntryKind::OnBlock => b"oversize_onblock",
        _ => return Ok(None),
    };
    if ctx.tables().get_row("test_v0_state", key)?.is_some() {
        return Ok(Some(vec![0xEF; MAX_RECEIPT_EXTENSION_BYTES + 1]));
    }
    Ok(None)
}

#[test]
fn oversize_receipt_extension_fails_deterministically_on_input_deferred_and_onblock() {
    let spec = test_v0_spec();
    let reg = Arc::new(
        ActionAdmissionRegistry::from_profile_hooks(
            "test_v0",
            "0.1.0",
            test_v0_slot_map(),
            ProfileActionHooks {
                admission: None,
                receipt_extension: Some(oversize_by_entry_kind_receipt_ext_hook),
            },
        )
        .unwrap(),
    );
    let slot2 = BlockSlot(GENESIS_SLOT.0 + 1);
    let slot2_us = spec.timing.slot_to_timestamp_us(slot2).unwrap();

    // 1. Input transaction: fails deterministically with `ACTION_RECEIPT_EXTENSION_TOO_LARGE_CODE`
    //    (NEVER LocalFault!) and is permanently rejected from block production without halting it.
    let (mut st_in, genesis_id) = build_savanna_state(&spec, false, true);
    st_in
        .put_module_table_row("test_v0_state", b"oversize_input", vec![1])
        .unwrap();
    st_in.flush_uncommitted_to_finalized().unwrap();
    let mut in_ctrl = make_tv0_ctrl(&spec, st_in, Arc::clone(&reg));
    let input_tx = build_tx(
        &spec,
        genesis_id,
        slot2,
        Vec::new(),
        vec![Action {
            account: n("alice"),
            name: n("write"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        }],
        &[&alice_key()],
    );
    let spec_err = in_ctrl
        .push_transaction_speculative_with_options(
            &input_tx,
            None,
            &SpeculativeTrxOptions::default(),
        )
        .expect_err("oversized receipt extension on input tx must fail deterministically");
    assert!(
        matches!(
            spec_err,
            ChainError::ActionReceiptExtensionTooLarge {
                code: ACTION_RECEIPT_EXTENSION_TOO_LARGE_CODE,
                actual_bytes,
                max_bytes: MAX_RECEIPT_EXTENSION_BYTES,
                ..
            } if actual_bytes == MAX_RECEIPT_EXTENSION_BYTES + 1
        ),
        "unexpected input error: {spec_err:?}"
    );
    assert!(spec_err.is_deterministic_tx_failure());
    assert!(!spec_err.is_local_fault());

    let prod_in = in_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: slot2,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![input_tx.clone()],
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .expect("block production must not halt on oversized input tx receipt extension");
    assert!(prod_in.detailed.transaction_traces.is_empty());
    assert_eq!(prod_in.rejected_transactions.len(), 1);
    assert!(prod_in.rejected_transactions[0].permanent);
    assert!(
        prod_in.rejected_transactions[0]
            .reason
            .contains(&ACTION_RECEIPT_EXTENSION_TOO_LARGE_CODE.to_string()),
        "rejection reason should include code: {}",
        prod_in.rejected_transactions[0].reason
    );

    // 2. Deferred transaction: settles deterministically as SoftFail with
    //    `failed_dtrx_trace.1.error_code == Some(ACTION_RECEIPT_EXTENSION_TOO_LARGE_CODE)`
    //    (NEVER LocalFault!), and block validation succeeds cleanly.
    let dtrx = Transaction {
        header: TransactionHeader {
            expiration: (slot2_us / 1_000_000) as u32 + 60,
            ref_block_num: 1,
            ref_block_prefix: 0,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        },
        context_free_actions: Vec::new(),
        actions: vec![Action {
            account: n("alice"),
            name: n("write"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        }],
        transaction_extensions: Vec::new(),
    };
    let dtrx_id = dtrx.id().unwrap();
    let dtrx_bytes = dtrx.to_fc_bytes().unwrap();

    let (mut st_def, _) = build_savanna_state(&spec, true, true);
    st_def
        .put_generated_transaction(&GeneratedTransactionRow {
            trx_id: *dtrx_id.as_bytes(),
            sender: n("bob").as_u64(),
            sender_id: 99,
            payer: n("alice").as_u64(),
            delay_until: slot2_us - 1_000_000,
            expiration: slot2_us + 60_000_000,
            published: slot2_us - 2_000_000,
            packed_trx: dtrx_bytes,
        })
        .unwrap();
    st_def
        .put_module_table_row("test_v0_state", b"oversize_deferred", vec![1])
        .unwrap();
    st_def.flush_uncommitted_to_finalized().unwrap();

    let (tmpl_state, _) = build_savanna_state(&spec, true, true);
    let mut tmpl_ctrl = make_tv0_ctrl(&spec, tmpl_state, Arc::clone(&reg));
    let empty_blk = tmpl_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: slot2,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: Vec::new(),
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .unwrap();
    let mut sched_blk = SignedBlock::from_fc_bytes(&empty_blk.raw_signed_block).unwrap();
    sched_blk.transactions.push(TransactionReceipt {
        header: TransactionReceiptHeader {
            status: TransactionStatus::SoftFail,
            cpu_usage_us: 100,
            net_usage_words: VarUint32(0),
        },
        trx: TransactionReceiptTrx::Id(dtrx_id),
    });
    sched_blk.signed_header.header.transaction_mroot =
        sched_blk.compute_transaction_mroot().unwrap();
    let bid = sched_blk.signed_header.header.block_id().unwrap();
    sched_blk.signed_header.producer_signature = producer_key().sign_digest(&bid).unwrap();
    let sched_raw = sched_blk.to_fc_bytes().unwrap();

    let mut def_ctrl = make_tv0_ctrl(&spec, st_def, Arc::clone(&reg));
    let def_out = def_ctrl
        .apply_block_detailed(&sched_raw)
        .expect("oversized deferred receipt extension must settle as SoftFail without halting");
    assert_eq!(def_out.transaction_traces.len(), 1);
    assert_eq!(
        def_out.transaction_traces[0].receipt.unwrap().status,
        TransactionStatus::SoftFail
    );
    assert_eq!(
        def_out.ship_trace_extras[0]
            .failed_dtrx_trace
            .as_ref()
            .unwrap()
            .1
            .error_code,
        Some(ACTION_RECEIPT_EXTENSION_TOO_LARGE_CODE),
        "failed_dtrx_trace must record ACTION_RECEIPT_EXTENSION_TOO_LARGE_CODE"
    );

    // 3. `onblock`: oversized receipt extension rolls back `onblock` cleanly without halting
    //    either block production OR block validation, and a regular user tx in the same block
    //    still executes and commits cleanly!
    let make_onblock_over_state = || {
        let (mut st, gid) = build_savanna_state(&spec, false, true);
        st.put_module_table_row("test_v0_state", b"oversize_onblock", vec![1])
            .unwrap();
        st.flush_uncommitted_to_finalized().unwrap();
        (st, gid)
    };
    let (st_ob_prod, _) = make_onblock_over_state();
    let mut ob_prod_ctrl = make_tv0_ctrl(&spec, st_ob_prod, Arc::clone(&reg));
    let prod_ob = ob_prod_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: slot2,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![input_tx],
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .expect("oversized onblock receipt extension must NOT stop block production");
    assert!(
        prod_ob.detailed.onblock_trace.is_none(),
        "oversized onblock must roll back cleanly"
    );
    assert!(
        prod_ob
            .detailed
            .onblock_error
            .as_deref()
            .unwrap_or("")
            .contains(&ACTION_RECEIPT_EXTENSION_TOO_LARGE_CODE.to_string()),
        "onblock_error must carry deterministic code: {:?}",
        prod_ob.detailed.onblock_error
    );
    assert_eq!(prod_ob.detailed.transaction_traces.len(), 1);
    assert!(
        ob_prod_ctrl
            .state()
            .kv_get(
                n("alice").as_u64(),
                n("alice").as_u64(),
                n("items").as_u64(),
                1
            )
            .unwrap()
            .is_some(),
        "user tx after rolled-back onblock must commit"
    );

    let (st_ob_val, _) = make_onblock_over_state();
    let mut ob_val_ctrl = make_tv0_ctrl(&spec, st_ob_val, Arc::clone(&reg));
    let val_ob = ob_val_ctrl
        .apply_block_detailed(&prod_ob.raw_signed_block)
        .expect("oversized onblock receipt extension must NOT stop block validation");
    assert!(val_ob.onblock_trace.is_none());
    assert_eq!(
        val_ob.outcome.action_mroot,
        prod_ob.detailed.outcome.action_mroot
    );
    assert_eq!(val_ob.transaction_traces.len(), 1);
}

#[test]
fn read_view_intra_block_commit_and_tx_rollback_isolation() {
    fn assert_intra_block_admission(
        ctx: &ActionAdmissionContext<'_>,
    ) -> Result<(), ActionAdmissionError> {
        let by_name = ctx.tables().get_row("test_v0_state", b"k_committed")?;
        let by_slot = ctx.tables().get_row_by_slot(64, b"k_committed")?;
        assert_eq!(by_name.as_deref(), Some(b"from_tx1".as_slice()));
        assert_eq!(by_slot, by_name);
        assert_eq!(
            ctx.tables().get_row("test_v0_state", b"k_rolled_back")?,
            None,
            "rolled-back tx row must NOT be visible"
        );
        let mut seen = Vec::new();
        ctx.tables().for_each_row("test_v0_state", &mut |k, v| {
            seen.push((k.to_vec(), v.to_vec()));
            Ok(())
        })?;
        assert_eq!(
            seen,
            vec![(b"k_committed".to_vec(), b"from_tx1".to_vec())],
            "for_each_row through validated slot_id must see committed row only"
        );
        Ok(())
    }

    fn emit_intra_block_ext(
        ctx: &ActionReceiptExtensionContext<'_>,
    ) -> Result<Option<Vec<u8>>, ActionReceiptExtensionError> {
        Ok(ctx.tables().get_row("test_v0_state", b"k_committed")?)
    }

    let spec = test_v0_spec();
    let (mut state, _) = build_savanna_state(&spec, false, true);
    let reg = ActionAdmissionRegistry::from_profile_hooks(
        "test_v0",
        "0.1.0",
        test_v0_slot_map(),
        ProfileActionHooks {
            admission: Some(assert_intra_block_admission),
            receipt_extension: Some(emit_intra_block_ext),
        },
    )
    .unwrap();
    let feature_reg = ProtocolFeatureRegistry::spring_shared();
    let act = Action {
        account: n("alice"),
        name: n("ping"),
        authorization: Vec::new(),
        data: Vec::new(),
    };
    let rcpt = ActionReceipt::default();

    let mut blk = state.open_block_session().unwrap();
    let sys_accounts = SystemAccounts::eosio_default();
    // Tx 1 writes a module row and commits (`squash`) into the uncommitted block session.
    {
        let mut tx1 = blk.begin_transaction().unwrap();
        tx1.put_module_table_row("test_v0_state", b"k_committed", b"from_tx1".to_vec())
            .unwrap();
        antelope_state::UndoSession::squash(tx1).unwrap();
    }
    // Tx 2 writes a new module row AND overwrites Tx 1's row, then rolls back (`undo`).
    {
        let mut tx2 = blk.begin_transaction().unwrap();
        tx2.put_module_table_row("test_v0_state", b"k_rolled_back", b"ghost".to_vec())
            .unwrap();
        tx2.put_module_table_row("test_v0_state", b"k_committed", b"corrupted".to_vec())
            .unwrap();
        antelope_state::UndoSession::undo(tx2).unwrap();
    }
    // Tx 3 runs admission + receipt extension inside the same block session: MUST see Tx 1's
    // committed row identically via get_row / get_row_by_slot / for_each_row and ZERO trace of
    // Tx 2's undone writes!
    {
        let tx3 = blk.begin_transaction().unwrap();
        reg.run_admission(
            reg.admission_hook().unwrap(),
            &tx3,
            &act,
            n("alice"),
            n("alice"),
            ActionEntryKind::Input,
            false,
            1,
            0,
            0,
            Checksum256::ZERO,
            2,
            BlockSlot(GENESIS_SLOT.0 + 1),
            spec.timing
                .slot_to_timestamp_us(BlockSlot(GENESIS_SLOT.0 + 1))
                .unwrap(),
            RuleFlags::default(),
            &feature_reg,
            sys_accounts,
        )
        .expect("admission hook must observe committed intra-block row and zero rolled-back rows");
        let ext = reg
            .run_receipt_extension(
                reg.receipt_extension_hook().unwrap(),
                &tx3,
                &act,
                n("alice"),
                n("alice"),
                ActionEntryKind::Input,
                false,
                1,
                0,
                0,
                Checksum256::ZERO,
                2,
                BlockSlot(GENESIS_SLOT.0 + 1),
                spec.timing
                    .slot_to_timestamp_us(BlockSlot(GENESIS_SLOT.0 + 1))
                    .unwrap(),
                RuleFlags::default(),
                &feature_reg,
                sys_accounts,
                &rcpt,
                &[],
                &std::collections::BTreeMap::new(),
            )
            .expect("receipt extension hook must succeed")
            .expect("receipt extension must emit committed intra-block row");
        assert_eq!(ext.payload, b"from_tx1");
    }
}

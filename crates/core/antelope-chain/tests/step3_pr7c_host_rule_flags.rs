//! Step 3 PR 7c — Per-host-call `RuleFlags` sites, single-lookup `is_feature_activated`,
//! multi-engine parity (`Wasmi`, `Winch`, `Cranelift`), and profile-feature token gating.

use std::sync::Arc;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE, ApplyActionParams,
    ApplyHostBackend, Authority, ChainController, ChainPermissionRow, EOSIO_ACCOUNT, ExecutionTier,
    FeatureSet, MODERN_CRYPTO_V2_CUSTOM_FEATURE, ProduceBlockRequest, ProtocolFeature,
    ProtocolFeatureRegistration, ProtocolFeatureRegistry, RuleFlags, SavannaChainController,
    alcor_mldsa_verify_feature_digest, eos_percent, legacy_dpos::LegacyReplayState,
    put_chain_permission, well_known_name as n,
};
use antelope_crypto::{
    LocalKeyStore, PrivateKey, bls_public_key_from_secret, bls_secret_key_from_seed, sha256,
};
use antelope_finality::{FinalityCore, FinalizerAuthority, FinalizerPolicy};
use antelope_host::HostRuntime;
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FcDecode, FcEncode, FcReader, FcWriter, FinalityExtension,
    FinalityLeafNode, HeaderExtension, KeyWeight, Name, PackedTransaction, PermissionLevel,
    ProducerAuthority, ProducerAuthoritySchedule, ProposerPolicy, QcClaim, SavannaValidState,
    SignedBlockHeader, SignedTransaction, TimingSpec, Transaction, TransactionHeader, VarUint32,
};
use antelope_state::{
    ChainState, FinalizedCheckpoint, META_CHECKPOINT_KEY, MemBackend, ReversibleLimits,
    tables::StorageSlot,
    types::{
        AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
        CodeRow, DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow,
        ProtocolStateRow, Ratio, ResourceLimitsConfigRow, ResourceLimitsRow,
        ResourceLimitsStateRow, ResourceUsageRow, UsageAccumulator, WasmConfig as StateWasmConfig,
    },
};
use antelope_wasm_engine::{ApplyInvocation, ExecutionOutcome, WasmEngine};
use antelope_wasm_frontend::{
    FEAT_ALL, ValidationMode, WasmConfig, WasmFrontend, whitelisted_intrinsics_for_mask,
};
use antelope_wasm_wasmi::{WasmiEngine, WasmiEngineConfig};
use antelope_wasm_wasmtime::WasmtimeEngine;

const BASE_GENESIS_SLOT: BlockSlot = BlockSlot(2_000_000);

fn test_key() -> PrivateKey {
    PrivateKey::from_k1_bytes([0x7cu8; 32]).unwrap()
}

fn spring_test_spec() -> ChainSpec {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../specs/vaulta.toml");
    ChainSpec::from_toml_file(&path).expect("load spring spec")
}

fn name_i64(name: &str) -> i64 {
    n(name).as_u64() as i64
}

/// Privileged `eosio` probe contract exercising Step 3 PR 7c host-call sites:
/// - `preact`: calls `preactivate_feature(32B digest)`
/// - `chkfeat`: reads `(expected: i32, digest: [u8; 32])`, asserts
///   `is_feature_activated(digest) == expected`
/// - `getparam`: calls `get_parameters_packed([1, 17])` (gated by `ACTION_RETURN_VALUE`)
/// - `setemp`: calls `set_proposed_producers([0])` (empty schedule; gated by
///   `DISALLOW_EMPTY_PRODUCER_SCHEDULE`)
fn probe_eosio_wasm() -> Vec<u8> {
    let wat = format!(
        r#"
(module
  (import "env" "read_action_data" (func $read (param i32 i32) (result i32)))
  (import "env" "preactivate_feature" (func $preact (param i32)))
  (import "env" "is_feature_activated" (func $is_act (param i32) (result i32)))
  (import "env" "get_parameters_packed" (func $getp (param i32 i32 i32 i32) (result i32)))
  (import "env" "set_proposed_producers" (func $setp (param i32 i32) (result i64)))
  (import "env" "eosio_assert" (func $assert (param i32 i32)))
  (memory 1)
  (data (i32.const 0) "is_feature_activated mismatch\00")
  (data (i32.const 32) "\01\11")
  (data (i32.const 40) "\00")
  (func (export "apply") (param $recv i64) (param $code i64) (param $act i64)
    (if (i64.eq (local.get $act) (i64.const {preact}))
      (then
        (drop (call $read (i32.const 64) (i32.const 32)))
        (call $preact (i32.const 64))))
    (if (i64.eq (local.get $act) (i64.const {chkfeat}))
      (then
        (drop (call $read (i32.const 64) (i32.const 36)))
        (call $assert
          (i32.eq (call $is_act (i32.const 68)) (i32.load (i32.const 64)))
          (i32.const 0))))
    (if (i64.eq (local.get $act) (i64.const {getparam}))
      (then
        (drop (call $getp (i32.const 32) (i32.const 2) (i32.const 128) (i32.const 64)))))
    (if (i64.eq (local.get $act) (i64.const {setemp}))
      (then
        (drop (call $setp (i32.const 40) (i32.const 1)))))))
"#,
        preact = name_i64("preact"),
        chkfeat = name_i64("chkfeat"),
        getparam = name_i64("getparam"),
        setemp = name_i64("setemp"),
    );
    wat::parse_str(&wat).expect("compile pr7c probe wasm")
}

fn build_controller(
    tier: ExecutionTier,
    registry: Arc<ProtocolFeatureRegistry>,
    initial_digests: &[Checksum256],
) -> (SavannaChainController<MemBackend>, LocalKeyStore, ChainSpec) {
    let spec = spring_test_spec();
    let k1 = test_key();
    let k1_pub = k1.public_key();
    let bls_sk = bls_secret_key_from_seed(&[0x55u8; 32]).unwrap();
    let bls_pk = bls_public_key_from_secret(&bls_sk).unwrap();

    let mut ks = LocalKeyStore::new();
    ks.insert_block_key(k1.clone());

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());

    let genesis_header = BlockHeader {
        timestamp: BASE_GENESIS_SLOT,
        producer: EOSIO_ACCOUNT,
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
    let finalizers = FinalizerPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinalizerAuthority {
            description: "spring-test-fin-0".into(),
            public_key: bls_pk,
            weight: 1,
        }],
    };
    let proposers = ProposerPolicy {
        proposal_time: BASE_GENESIS_SLOT,
        proposer_schedule: ProducerAuthoritySchedule {
            version: 1,
            producers: vec![ProducerAuthority {
                producer_name: EOSIO_ACCOUNT,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: k1_pub.clone(),
                        weight: 1,
                    }],
                }),
            }],
        },
    };
    let valid = SavannaValidState::default()
        .advance(
            1,
            1,
            &FinalityLeafNode::new(
                1,
                BASE_GENESIS_SLOT,
                BlockSlot(0),
                Checksum256::ZERO,
                Checksum256::ZERO,
            ),
        )
        .unwrap();

    let mut w = FcWriter::new();
    w.write_raw(&[0, 1]);
    genesis_id.fc_encode(&mut w).unwrap();
    genesis_header.fc_encode(&mut w).unwrap();
    Some(initial_digests.to_vec()).fc_encode(&mut w).unwrap();
    FinalityCore::create_for_genesis_block(genesis_id, BASE_GENESIS_SLOT)
        .fc_encode(&mut w)
        .unwrap();
    let policy_digest = finalizers.digest().unwrap();
    Some(finalizers).fc_encode(&mut w).unwrap();
    Some(proposers).fc_encode(&mut w).unwrap();
    w.write_raw(&[0; 5]);
    1u32.fc_encode(&mut w).unwrap();
    policy_digest.fc_encode(&mut w).unwrap();
    BASE_GENESIS_SLOT.fc_encode(&mut w).unwrap();
    Some(valid).fc_encode(&mut w).unwrap();
    state.set_block_state_raw(w.into_bytes()).unwrap();

    state
        .put_block_summary(
            1,
            &BlockSummaryRow {
                block_id: genesis_id.0,
            },
        )
        .unwrap();
    state
        .put_dynamic_global_property(&DynamicGlobalPropertyRow {
            global_action_sequence: 10,
        })
        .unwrap();

    let mut wl: Vec<String> = whitelisted_intrinsics_for_mask(FEAT_ALL)
        .into_iter()
        .map(str::to_owned)
        .collect();
    wl.sort_unstable();
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: initial_digests
                .iter()
                .map(|d| ActivatedProtocolFeature {
                    feature_digest: d.0,
                    activation_block_num: 1,
                })
                .collect(),
            preactivated_protocol_features: vec![],
            whitelisted_intrinsics: wl,
            num_supported_key_types: 3,
        })
        .unwrap();

    let cfg = ChainConfig {
        max_block_net_usage: 1_048_576,
        target_block_net_usage_pct: 1_000,
        max_transaction_net_usage: 524_288,
        base_per_transaction_net_usage: 12,
        net_usage_leeway: 500,
        context_free_discount_net_usage_num: 20,
        context_free_discount_net_usage_den: 100,
        max_block_cpu_usage: 200_000,
        target_block_cpu_usage_pct: 1_000,
        max_transaction_cpu_usage: 150_000,
        min_transaction_cpu_usage: 100,
        max_transaction_lifetime: 3600,
        deferred_trx_expiration_window: 600,
        max_transaction_delay: 3_888_000,
        max_inline_action_size: 524_288,
        max_inline_action_depth: 10,
        max_authority_depth: 6,
        max_action_return_value_size: 256,
    };
    let wcfg = WasmConfig::SPRING_DEFAULT;
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: Default::default(),
            configuration: cfg,
            chain_id: spec.network.chain_id.0,
            wasm_configuration: StateWasmConfig {
                max_mutable_global_bytes: wcfg.max_mutable_global_bytes,
                max_table_elements: wcfg.max_table_elements,
                max_section_elements: wcfg.max_section_elements,
                max_linear_memory_init: wcfg.max_linear_memory_init,
                max_func_local_bytes: wcfg.max_func_local_bytes,
                max_nested_structures: wcfg.max_nested_structures,
                max_symbol_bytes: wcfg.max_symbol_bytes,
                max_module_bytes: wcfg.max_module_bytes,
                max_code_bytes: wcfg.max_code_bytes,
                max_pages: wcfg.max_pages,
                max_call_depth: wcfg.max_call_depth,
            },
        })
        .unwrap();

    let rl_cfg = ResourceLimitsConfigRow {
        cpu_limit_parameters: ElasticLimitParameters {
            target: eos_percent(200_000, 1_000),
            max: 200_000,
            periods: 120,
            max_multiplier: 1_000,
            contract_rate: Ratio {
                numerator: 99,
                denominator: 100,
            },
            expand_rate: Ratio {
                numerator: 1_000,
                denominator: 999,
            },
        },
        net_limit_parameters: ElasticLimitParameters {
            target: eos_percent(1_048_576, 1_000),
            max: 1_048_576,
            periods: 120,
            max_multiplier: 1_000,
            contract_rate: Ratio {
                numerator: 99,
                denominator: 100,
            },
            expand_rate: Ratio {
                numerator: 1_000,
                denominator: 999,
            },
        },
        account_cpu_usage_average_window: 172_800,
        account_net_usage_average_window: 172_800,
    };
    state.put_resource_limits_config(&rl_cfg).unwrap();
    state
        .put_resource_limits_state(&ResourceLimitsStateRow {
            virtual_net_limit: rl_cfg.net_limit_parameters.max,
            virtual_cpu_limit: rl_cfg.cpu_limit_parameters.max,
            average_block_net_usage: UsageAccumulator::default(),
            average_block_cpu_usage: UsageAccumulator::default(),
            pending_net_usage: 0,
            pending_cpu_usage: 0,
            total_net_weight: 0,
            total_cpu_weight: 0,
            total_ram_bytes: 0,
        })
        .unwrap();

    let wasm = probe_eosio_wasm();
    let code_hash = sha256(&wasm);
    let updated_us = spec.timing.slot_to_timestamp_us(BASE_GENESIS_SLOT).unwrap();
    state
        .put_code(&CodeRow {
            code_hash: code_hash.0,
            vm_type: 0,
            vm_version: 0,
            code_ref_count: 1,
            first_block_used: 1,
            code: wasm,
        })
        .unwrap();
    state
        .put_account(&AccountRow {
            name: EOSIO_ACCOUNT.as_u64(),
            creation_date: BASE_GENESIS_SLOT.as_u32(),
            abi: vec![],
        })
        .unwrap();
    state
        .put_account_metadata(&AccountMetadataRow {
            name: EOSIO_ACCOUNT.as_u64(),
            recv_sequence: 0,
            auth_sequence: 0,
            code_sequence: 1,
            abi_sequence: 0,
            code_hash: code_hash.0,
            last_code_update: updated_us,
            flags: ACCOUNT_FLAG_PRIVILEGED,
            vm_type: 0,
            vm_version: 0,
        })
        .unwrap();
    let auth = Authority {
        threshold: 1,
        keys: vec![KeyWeight {
            key: k1_pub,
            weight: 1,
        }],
        accounts: vec![],
        waits: vec![],
    };
    for perm in [n("owner"), n("active")] {
        put_chain_permission(
            &mut state,
            &ChainPermissionRow {
                owner: EOSIO_ACCOUNT.as_u64(),
                name: perm.as_u64(),
                parent: if perm == n("owner") {
                    Name::EMPTY.as_u64()
                } else {
                    n("owner").as_u64()
                },
                auth: auth.clone(),
                last_updated: 0,
                last_used: 0,
            },
        )
        .unwrap();
    }
    state
        .put_resource_limits(&ResourceLimitsRow {
            owner: EOSIO_ACCOUNT.as_u64(),
            net_weight: -1,
            cpu_weight: -1,
            ram_bytes: -1,
        })
        .unwrap();
    state
        .put_resource_usage(&ResourceUsageRow {
            owner: EOSIO_ACCOUNT.as_u64(),
            net_usage: UsageAccumulator::default(),
            cpu_usage: UsageAccumulator::default(),
            ram_usage: 0,
        })
        .unwrap();

    state.flush_uncommitted_to_finalized().unwrap();
    state.set_committed_lib_block_num(1);

    let mut ctrl = SavannaChainController::from_chain_state_with_feature_registry(
        spec.clone(),
        state,
        tier,
        None,
        registry,
    )
    .expect("construct controller");
    // The default wall-clock limit for one transaction is 30 ms. A debug build on a busy CI
    // runner can exceed that when the first block runs the freshly seeded eosio probe contract
    // (issue #164). These tests are not about transaction deadlines.
    ctrl.set_max_transaction_time_us(30_000_000);
    (ctrl, ks, spec)
}

fn sign_eosio_tx(
    spec: &ChainSpec,
    head_id: Checksum256,
    slot: BlockSlot,
    nonce: u32,
    actions: Vec<Action>,
) -> PackedTransaction {
    let now_sec = (spec.timing.slot_to_timestamp_us(slot).unwrap() / 1_000_000) as u32;
    let mut header = TransactionHeader {
        expiration: now_sec + 600 + nonce,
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
    let sig = test_key().sign_digest(&digest).unwrap();
    PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: trx,
            signatures: vec![sig],
            context_free_data: vec![],
        },
        CompressionType::None,
    )
    .unwrap()
}

fn eosio_action(name: &str, data: Vec<u8>) -> Action {
    Action {
        account: EOSIO_ACCOUNT,
        name: n(name),
        authorization: vec![PermissionLevel {
            actor: EOSIO_ACCOUNT,
            permission: n("active"),
        }],
        data,
    }
}

fn chkfeat_data(expected: i32, digest: Checksum256) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&expected.to_le_bytes());
    out.extend_from_slice(digest.as_bytes());
    out
}

/// Verifies `is_feature_activated` (known inactive -> preactivate -> active ON the activation
/// block itself, plus unknown digest == 0) across all three execution tiers: `Wasmi`, `Winch`,
/// and `Cranelift`, AND verifies `get_parameters_packed` id 17 flips cleanly on the exact
/// activation block.
#[test]
fn host_call_is_feature_activated_and_rules_flip_on_activation_block_all_tiers() {
    let target_digest = ProtocolFeature::ActionReturnValue.default_digest();
    let unknown_digest = Checksum256::from_bytes([0xde; 32]);
    let initial: Vec<Checksum256> = [
        ProtocolFeature::PreactivateFeature,
        ProtocolFeature::BlockchainParameters,
    ]
    .into_iter()
    .map(ProtocolFeature::default_digest)
    .collect();

    for tier in [
        ExecutionTier::Wasmi,
        ExecutionTier::Winch,
        ExecutionTier::Cranelift,
    ] {
        let registry = ProtocolFeatureRegistry::spring_shared();
        let (mut prod, ks, spec) = build_controller(tier, Arc::clone(&registry), &initial);
        let (mut foll, _, _) = build_controller(tier, Arc::clone(&registry), &initial);

        // Block #2 (N - 1): preactivate ACTION_RETURN_VALUE; inside the same block,
        // `is_feature_activated(target)` MUST be 0, `is_feature_activated(unknown)` MUST be 0,
        // and `getparam` MUST be rejected!
        let slot2 = BlockSlot(BASE_GENESIS_SLOT.as_u32() + 1);
        let tx_preact_and_chk = sign_eosio_tx(
            &spec,
            prod.head().block_id,
            slot2,
            1,
            vec![
                eosio_action("preact", target_digest.as_bytes().to_vec()),
                eosio_action("chkfeat", chkfeat_data(0, target_digest)),
                eosio_action("chkfeat", chkfeat_data(0, unknown_digest)),
            ],
        );
        let tx_getparam_before = sign_eosio_tx(
            &spec,
            prod.head().block_id,
            slot2,
            2,
            vec![eosio_action("getparam", vec![])],
        );
        let out2 = prod
            .produce_block(
                ProduceBlockRequest {
                    slot: slot2,
                    expected_producer: Some(EOSIO_ACCOUNT),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![tx_preact_and_chk, tx_getparam_before],
                    additional_protocol_feature_activations: vec![],
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &ks,
                None,
            )
            .expect("produce block #2");
        assert_eq!(out2.detailed.outcome.transactions_applied, 1, "{tier:?}");
        assert_eq!(
            out2.rejected_transactions.len(),
            1,
            "{tier:?}: getparam before activation must fail"
        );
        let foll2 = foll
            .apply_block_detailed(&out2.raw_signed_block)
            .expect("follower block #2");
        assert_eq!(foll2.rule_flags, out2.detailed.rule_flags, "{tier:?}");
        assert!(!foll2.rule_flags.action_return_value_enabled(), "{tier:?}");

        // Block #3 (N): producer auto-activates the preactivated `ACTION_RETURN_VALUE` in header.
        // Inside block #3 itself, `is_feature_activated(target)` MUST return 1,
        // `is_feature_activated(unknown)` MUST return 0, and `getparam` MUST succeed!
        let slot3 = BlockSlot(BASE_GENESIS_SLOT.as_u32() + 2);
        let tx_after = sign_eosio_tx(
            &spec,
            prod.head().block_id,
            slot3,
            3,
            vec![
                eosio_action("chkfeat", chkfeat_data(1, target_digest)),
                eosio_action("chkfeat", chkfeat_data(0, unknown_digest)),
                eosio_action("getparam", vec![]),
            ],
        );
        let out3 = prod
            .produce_block(
                ProduceBlockRequest {
                    slot: slot3,
                    expected_producer: Some(EOSIO_ACCOUNT),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![tx_after],
                    additional_protocol_feature_activations: vec![],
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &ks,
                None,
            )
            .expect("produce block #3");
        assert_eq!(out3.detailed.outcome.transactions_applied, 1, "{tier:?}");
        assert!(
            out3.rejected_transactions.is_empty(),
            "{tier:?}: {:?}",
            out3.rejected_transactions
        );
        let foll3 = foll
            .apply_block_detailed(&out3.raw_signed_block)
            .expect("follower block #3");
        assert_eq!(foll3.rule_flags, out3.detailed.rule_flags, "{tier:?}");
        assert!(foll3.rule_flags.action_return_value_enabled(), "{tier:?}");

        // Independent shadow-style verification from committed `protocol_state_object`.
        let ps = foll.state().get_protocol_state().unwrap().unwrap();
        let state_digests: Vec<Checksum256> = ps
            .activated_protocol_features
            .iter()
            .map(|f| Checksum256::from_bytes(f.feature_digest))
            .collect();
        let recomputed =
            RuleFlags::compute_from_digests(foll.feature_registry(), &state_digests, &[]).unwrap();
        assert_eq!(recomputed, foll3.rule_flags, "{tier:?}");
    }
}

/// Verifies `set_proposed_producers` empty-schedule gating flips cleanly on the exact activation
/// block of `DISALLOW_EMPTY_PRODUCER_SCHEDULE`, and verifies a profile-registered feature digest
/// flips `is_feature_activated` + `RuleFlagToken` cleanly across competing forks at the same height.
#[test]
fn disallow_empty_schedule_and_profile_feature_competing_forks() {
    let disallow_digest = ProtocolFeature::DisallowEmptyProducerSchedule.default_digest();
    let profile_digest = Checksum256::from_bytes([0x6b; 32]);

    let mut builder = ProtocolFeatureRegistry::builder();
    let profile_token = builder
        .register(ProtocolFeatureRegistration::new(
            profile_digest,
            "PR7C_PROFILE_FEATURE",
        ))
        .expect("register profile feature");
    let registry = Arc::new(builder.build().expect("build registry"));

    let initial = [ProtocolFeature::PreactivateFeature.default_digest()];
    let (mut fork_a, ks, spec) =
        build_controller(ExecutionTier::Wasmi, Arc::clone(&registry), &initial);
    let (mut fork_b, _, _) =
        build_controller(ExecutionTier::Wasmi, Arc::clone(&registry), &initial);

    // Block #2: preactivate both `DISALLOW_EMPTY_PRODUCER_SCHEDULE` and `profile_digest` on fork_a,
    // verify empty producer schedule is STILL allowed (`setemp` succeeds) and `profile_digest` is
    // still inactive (`is_feature_activated == 0`).
    let slot2 = BlockSlot(BASE_GENESIS_SLOT.as_u32() + 1);
    let tx2 = sign_eosio_tx(
        &spec,
        fork_a.head().block_id,
        slot2,
        1,
        vec![
            eosio_action("preact", disallow_digest.as_bytes().to_vec()),
            eosio_action("preact", profile_digest.as_bytes().to_vec()),
            eosio_action("setemp", vec![]),
            eosio_action("chkfeat", chkfeat_data(0, profile_digest)),
        ],
    );
    let out_a2 = fork_a
        .produce_block(
            ProduceBlockRequest {
                slot: slot2,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![tx2],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &ks,
            None,
        )
        .expect("produce fork_a block #2");
    assert_eq!(out_a2.detailed.outcome.transactions_applied, 1);
    assert!(!out_a2.detailed.rule_flags.is_token_active(profile_token));
    assert!(
        !out_a2
            .detailed
            .rule_flags
            .disallow_empty_producer_schedule_enabled()
    );

    // Block #3 on fork_a activates both digests -> `profile_digest` returns 1 and `setemp` FAILS!
    let slot3 = BlockSlot(BASE_GENESIS_SLOT.as_u32() + 2);
    let tx_a3_chk = sign_eosio_tx(
        &spec,
        fork_a.head().block_id,
        slot3,
        2,
        vec![eosio_action("chkfeat", chkfeat_data(1, profile_digest))],
    );
    let tx_a3_empty = sign_eosio_tx(
        &spec,
        fork_a.head().block_id,
        slot3,
        3,
        vec![eosio_action("setemp", vec![])],
    );
    let out_a3 = fork_a
        .produce_block(
            ProduceBlockRequest {
                slot: slot3,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![tx_a3_chk, tx_a3_empty],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &ks,
            None,
        )
        .expect("produce fork_a block #3");
    assert_eq!(out_a3.detailed.outcome.transactions_applied, 1);
    assert_eq!(out_a3.rejected_transactions.len(), 1);
    assert!(out_a3.detailed.rule_flags.is_token_active(profile_token));
    assert!(
        out_a3
            .detailed
            .rule_flags
            .disallow_empty_producer_schedule_enabled()
    );

    // Competing fork_b at the EXACT same heights (#2 and #3) never activates either feature:
    // at height #3, `is_feature_activated(profile_digest) == 0` and `setemp` STILL succeeds!
    let out_b2 = fork_b
        .produce_block(
            ProduceBlockRequest {
                slot: slot2,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &ks,
            None,
        )
        .expect("produce fork_b block #2");
    assert_eq!(out_b2.detailed.outcome.block_num, 2);

    let tx_b3 = sign_eosio_tx(
        &spec,
        fork_b.head().block_id,
        slot3,
        4,
        vec![
            eosio_action("chkfeat", chkfeat_data(0, profile_digest)),
            eosio_action("setemp", vec![]),
        ],
    );
    let out_b3 = fork_b
        .produce_block(
            ProduceBlockRequest {
                slot: slot3,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![tx_b3],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &ks,
            None,
        )
        .expect("produce fork_b block #3");
    assert_eq!(out_b3.detailed.outcome.block_num, 3);
    assert_eq!(out_b3.detailed.outcome.transactions_applied, 1);
    assert!(out_b3.rejected_transactions.is_empty());
    assert!(!out_b3.detailed.rule_flags.is_token_active(profile_token));
    assert!(
        !out_b3
            .detailed
            .rule_flags
            .disallow_empty_producer_schedule_enabled()
    );
}

fn build_state_for_spec(
    spec: &ChainSpec,
    initial_digests: &[Checksum256],
) -> ChainState<MemBackend> {
    let k1 = test_key();
    let k1_pub = k1.public_key();
    let bls_sk = bls_secret_key_from_seed(&[0x55u8; 32]).unwrap();
    let bls_pk = bls_public_key_from_secret(&bls_sk).unwrap();

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let genesis_header = BlockHeader {
        timestamp: BASE_GENESIS_SLOT,
        producer: EOSIO_ACCOUNT,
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
    let finalizers = FinalizerPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinalizerAuthority {
            description: "spring-test-fin-0".into(),
            public_key: bls_pk,
            weight: 1,
        }],
    };
    let proposers = ProposerPolicy {
        proposal_time: BASE_GENESIS_SLOT,
        proposer_schedule: ProducerAuthoritySchedule {
            version: 1,
            producers: vec![ProducerAuthority {
                producer_name: EOSIO_ACCOUNT,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: k1_pub,
                        weight: 1,
                    }],
                }),
            }],
        },
    };
    let valid = SavannaValidState::default()
        .advance(
            1,
            1,
            &FinalityLeafNode::new(
                1,
                BASE_GENESIS_SLOT,
                BlockSlot(0),
                Checksum256::ZERO,
                Checksum256::ZERO,
            ),
        )
        .unwrap();

    let mut w = FcWriter::new();
    w.write_raw(&[0, 1]);
    genesis_id.fc_encode(&mut w).unwrap();
    genesis_header.fc_encode(&mut w).unwrap();
    Some(initial_digests.to_vec()).fc_encode(&mut w).unwrap();
    FinalityCore::create_for_genesis_block(genesis_id, BASE_GENESIS_SLOT)
        .fc_encode(&mut w)
        .unwrap();
    let policy_digest = finalizers.digest().unwrap();
    Some(finalizers).fc_encode(&mut w).unwrap();
    Some(proposers).fc_encode(&mut w).unwrap();
    w.write_raw(&[0; 5]);
    1u32.fc_encode(&mut w).unwrap();
    policy_digest.fc_encode(&mut w).unwrap();
    BASE_GENESIS_SLOT.fc_encode(&mut w).unwrap();
    Some(valid).fc_encode(&mut w).unwrap();
    state.set_block_state_raw(w.into_bytes()).unwrap();

    let mut wl: Vec<String> = whitelisted_intrinsics_for_mask(FEAT_ALL)
        .into_iter()
        .map(str::to_owned)
        .collect();
    wl.sort_unstable();
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: initial_digests
                .iter()
                .map(|d| ActivatedProtocolFeature {
                    feature_digest: d.0,
                    activation_block_num: 1,
                })
                .collect(),
            preactivated_protocol_features: vec![],
            whitelisted_intrinsics: wl,
            num_supported_key_types: 3,
        })
        .unwrap();
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: Default::default(),
            configuration: ChainConfig::default(),
            chain_id: spec.network.chain_id.0,
            wasm_configuration: StateWasmConfig::default(),
        })
        .unwrap();
    state.flush_uncommitted_to_finalized().unwrap();
    state.set_committed_lib_block_num(1);
    state
}

/// Verifies BOTH (a) and (b) for gated protocol features (`ALCOR_MLDSA_VERIFY`,
/// `MODERN_CRYPTO_V2`, and a custom-gated profile-slot feature) across all three execution tiers
/// (`Wasmi`, `Winch`, `Cranelift`):
///
/// (a) When a gated digest is activated in `RuleFlags` while its `custom_features` gate is OFF,
///     `env.is_feature_activated(digest)` returns `1` across all 3 tiers (strictly answering from
///     the activated bit), while rule accessors (`is_alcor_mldsa_verify_activated()`,
///     `is_modern_crypto_v2_activated()`, `is_token_active(profile_token)`) stay `false`.
/// (b) Loading existing state / constructing a `SavannaChainController` when state already has a
///     gated digest active while its `custom_features` gate is OFF (or has an unrecognized digest)
///     refuses startup with a clear `registry/spec mismatch` error naming the digest hex (and the
///     missing custom gate).
#[test]
fn gated_digest_host_activation_semantics_and_startup_refusal_all_tiers() {
    let mldsa_digest = alcor_mldsa_verify_feature_digest();
    let v2_digest = ProtocolFeature::ModernCryptoV2.default_digest();
    let profile_gated_digest = Checksum256::from_bytes([0x6c; 32]);
    let unknown_digest = Checksum256::from_bytes([0xfa; 32]);

    let mut builder = ProtocolFeatureRegistry::builder();
    let mut reg = ProtocolFeatureRegistration::new(profile_gated_digest, "PR7C_GATED_PROFILE");
    reg.custom_feature_gate = Some("pr7c_profile_gate".to_owned());
    let profile_token = builder.register(reg).expect("register gated profile");
    let registry = Arc::new(builder.build().expect("build registry"));

    // (a) Activate all three gated digests in `RuleFlags` while their custom gates remain OFF.
    let mut fs = FeatureSet::from_registry(Arc::clone(&registry));
    fs.activate_digest_at(mldsa_digest, 1).unwrap();
    fs.activate_digest_at(v2_digest, 1).unwrap();
    fs.activate_digest_at(profile_gated_digest, 1).unwrap();
    let flags = fs.rule_flags();
    assert!(!flags.is_alcor_mldsa_verify_activated());
    assert!(!flags.is_modern_crypto_v2_activated());
    assert!(!flags.is_token_active(profile_token));

    let wasm = probe_eosio_wasm();
    let code_hash = sha256(&wasm);
    let cfg = WasmConfig::SPRING_DEFAULT;
    let wl = whitelisted_intrinsics_for_mask(FEAT_ALL);
    let wasmi_fe = WasmFrontend::for_wasmi();
    let compiled_fe = WasmFrontend::for_native_compiled();
    let rw_wasmi = wasmi_fe
        .validate_and_rewrite(code_hash, &wasm, ValidationMode::Apply, &cfg, &wl)
        .expect("wasmi rewrite");
    let rw_compiled = compiled_fe
        .validate_and_rewrite(code_hash, &wasm, ValidationMode::Apply, &cfg, &wl)
        .expect("compiled rewrite");

    let wasmi = WasmiEngine::new(WasmiEngineConfig::default(), &cfg).expect("wasmi");
    let wasmi_mod = wasmi.prepare(&rw_wasmi).expect("wasmi prepare");
    let winch = WasmtimeEngine::winch(&cfg).expect("winch");
    let winch_mod = winch.prepare(&rw_compiled).expect("winch prepare");
    let cl = WasmtimeEngine::cranelift(&cfg).expect("cranelift");
    let cl_mod = cl.prepare(&rw_compiled).expect("cranelift prepare");
    assert!(
        !cl_mod.fell_back_to_winch(),
        "Cranelift must compile without Winch fallback"
    );

    let trx = Transaction {
        header: TransactionHeader {
            expiration: 1_800_000_000,
            ref_block_num: 0,
            ref_block_prefix: 0,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        },
        context_free_actions: vec![],
        actions: vec![],
        transaction_extensions: vec![],
    };
    let inv = ApplyInvocation {
        receiver: EOSIO_ACCOUNT,
        code: EOSIO_ACCOUNT,
        action: n("chkfeat"),
        max_pages: cfg.max_pages,
        max_call_depth: cfg.max_call_depth,
        deadline_us: 10_000_000,
    };

    for (label, digest, expected) in [
        ("ALCOR_MLDSA_VERIFY", mldsa_digest, 1i32),
        ("MODERN_CRYPTO_V2", v2_digest, 1i32),
        ("PR7C_GATED_PROFILE", profile_gated_digest, 1i32),
        ("UNKNOWN", unknown_digest, 0i32),
    ] {
        let act = eosio_action("chkfeat", chkfeat_data(expected, digest));
        #[allow(clippy::too_many_arguments)]
        fn run_on<E: WasmEngine>(
            tier_name: &str,
            label: &str,
            expected: i32,
            engine: &E,
            module: &E::Module,
            inv: &ApplyInvocation,
            fs: &FeatureSet,
            flags: RuleFlags,
            act: &Action,
            trx: &Transaction,
        ) {
            let mut state = ChainState::new_in_memory(ReversibleLimits::default());
            let backend = ApplyHostBackend::new(
                &mut state,
                ApplyActionParams {
                    features: fs,
                    timing: TimingSpec {
                        block_interval_ms: 500,
                        epoch_ms: 946_684_800_000,
                        blocks_per_round: 12,
                    },
                    active_producers: &[],
                    last_proposed_producers: &[],
                    next_proposer_version: 1,
                    receiver: EOSIO_ACCOUNT,
                    act,
                    sender: Name::EMPTY,
                    context_free: false,
                    privileged: true,
                    read_only: true,
                    block_num: 2,
                    pending_block_time_us: 1_000_000,
                    publication_time_us: 1_000_000,
                    trx,
                    context_free_data: &[],
                    max_action_return_value_size: 256,
                    max_inline_action_size: 524_288,
                    max_authority_depth: 6,
                    max_transaction_delay_sec: 3_888_000,
                    contracts_console: false,
                    is_speculative_block: false,
                    already_notified: std::collections::BTreeSet::new(),
                },
            )
            .with_rule_flags(flags);
            let mut rt = HostRuntime::new(backend);
            assert_eq!(
                engine.execute(module, inv, &mut rt).unwrap(),
                ExecutionOutcome::Completed,
                "{tier_name}: is_feature_activated({label}) must equal {expected}"
            );
        }
        run_on(
            "Wasmi", label, expected, &wasmi, &wasmi_mod, &inv, &fs, flags, &act, &trx,
        );
        run_on(
            "Winch", label, expected, &winch, &winch_mod, &inv, &fs, flags, &act, &trx,
        );
        run_on(
            "Cranelift",
            label,
            expected,
            &cl,
            &cl_mod,
            &inv,
            &fs,
            flags,
            &act,
            &trx,
        );
    }

    // (b) Controller startup refuses state containing gated digests when spec gate is OFF, AND
    //     refuses state containing an unrecognized digest — naming both mismatch and hex digest.
    let spec = spring_test_spec();
    for (digest, missing_gate) in [
        (mldsa_digest, ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE),
        (v2_digest, MODERN_CRYPTO_V2_CUSTOM_FEATURE),
        (profile_gated_digest, "pr7c_profile_gate"),
    ] {
        let state = build_state_for_spec(&spec, &[digest]);
        let err = SavannaChainController::from_chain_state_with_feature_registry(
            spec.clone(),
            state,
            ExecutionTier::Wasmi,
            None,
            Arc::clone(&registry),
        )
        .err()
        .expect("startup must refuse gated digest with disabled gate");
        let msg = err.to_string();
        assert!(msg.contains("registry/spec mismatch"), "{msg}");
        assert!(msg.contains(&digest.to_string()), "{msg}");
        assert!(msg.contains(missing_gate), "{msg}");
    }

    let bad_state = build_state_for_spec(&spec, &[unknown_digest]);
    let err = SavannaChainController::from_chain_state_with_feature_registry(
        spec.clone(),
        bad_state,
        ExecutionTier::Wasmi,
        None,
        Arc::clone(&registry),
    )
    .err()
    .expect("startup must refuse unrecognized digest");
    let msg = err.to_string();
    assert!(msg.contains("registry/spec mismatch"), "{msg}");
    assert!(msg.contains(&unknown_digest.to_string()), "{msg}");

    // Legacy replay startup also refuses BOTH an unrecognized digest AND a gate-disabled digest
    // with explicit `registry/spec mismatch` wording naming the digest hex (and missing gate).
    let waxtest_spec = ChainSpec::from_toml_file(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../specs/wax-testnet.toml"),
    )
    .expect("load wax-testnet spec");
    let waxtest_raw = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/waxtest_442192036_block_state.fc"),
    )
    .expect("read waxtest legacy block_state fixture");
    let replace_bytes = |haystack: &[u8], needle: &[u8; 32], replacement: &[u8; 32]| -> Vec<u8> {
        let pos = haystack
            .windows(32)
            .position(|w| w == needle)
            .expect("needle digest present in legacy block_state");
        let mut out = haystack.to_vec();
        out[pos..pos + 32].copy_from_slice(replacement);
        out
    };
    let webauthn_bytes = *ProtocolFeature::WebauthnKey.default_digest().as_bytes();
    for (replacement_digest, expected_gate_opt) in [
        (unknown_digest, None),
        (mldsa_digest, Some(ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE)),
    ] {
        let patched = replace_bytes(&waxtest_raw, &webauthn_bytes, replacement_digest.as_bytes());
        let mut legacy_state = build_legacy_state_from_v8_bs(&waxtest_spec, &patched);
        let err = LegacyReplayState::from_chain_state(waxtest_spec.clone(), &mut legacy_state)
            .err()
            .expect("legacy reload must refuse unrecognized or gate-disabled digest");
        let msg = err.to_string();
        assert!(msg.contains("registry/spec mismatch"), "{msg}");
        assert!(msg.contains(&replacement_digest.to_string()), "{msg}");
        if let Some(gate) = expected_gate_opt {
            assert!(msg.contains(gate), "{msg}");
        }
    }
}

fn build_legacy_state_from_v8_bs(spec: &ChainSpec, raw_v8_bs: &[u8]) -> ChainState<MemBackend> {
    let mut r = FcReader::new(raw_v8_bs);
    assert!(r.read_bool().unwrap(), "expected legacy block_state tag");
    let height = u32::fc_decode(&mut r).unwrap();
    let _proposed = u32::fc_decode(&mut r).unwrap();
    let _lib = u32::fc_decode(&mut r).unwrap();
    let _active = ProducerAuthoritySchedule::fc_decode(&mut r).unwrap();
    let _blockroot = r.read_vec_bounded::<Checksum256>(33).unwrap();
    let _count = u64::fc_decode(&mut r).unwrap();
    for _ in 0..2 {
        let n_votes = r.read_varuint32().unwrap() as usize;
        for _ in 0..n_votes {
            let _ = Name::fc_decode(&mut r).unwrap();
            let _ = u32::fc_decode(&mut r).unwrap();
        }
    }
    let _authority = BlockSigningAuthority::fc_decode(&mut r).unwrap();
    let _confirms = r.read_bytes().unwrap();
    let id = Checksum256::fc_decode(&mut r).unwrap();
    let _signed = SignedBlockHeader::fc_decode(&mut r).unwrap();
    let _pending_height = u32::fc_decode(&mut r).unwrap();
    let _pending_hash = Checksum256::fc_decode(&mut r).unwrap();
    let _pending = ProducerAuthoritySchedule::fc_decode(&mut r).unwrap();
    let digests: Vec<Checksum256> = Option::<Vec<Checksum256>>::fc_decode(&mut r)
        .unwrap()
        .expect("activated_protocol_features present");

    let mut ordered = digests;
    ordered.sort_by_key(|d| {
        ProtocolFeature::from_default_digest(d).map_or(u32::MAX, ProtocolFeature::id)
    });

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state
        .put_block_state_raw_staged(raw_v8_bs.to_vec())
        .unwrap();
    state
        .put_global_property(&GlobalPropertyRow {
            chain_id: spec.network.chain_id.0,
            ..Default::default()
        })
        .unwrap();
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: ordered
                .into_iter()
                .map(|d| ActivatedProtocolFeature {
                    feature_digest: d.0,
                    activation_block_num: 1,
                })
                .collect(),
            preactivated_protocol_features: Vec::new(),
            whitelisted_intrinsics: Vec::new(),
            num_supported_key_types: 3,
        })
        .unwrap();
    state
        .put_block_summary(height as u16, &BlockSummaryRow { block_id: id.0 })
        .unwrap();
    state
        .put_slot(
            StorageSlot::SnapshotMeta,
            META_CHECKPOINT_KEY.to_vec(),
            FinalizedCheckpoint {
                block_num: height,
                block_id: id.0,
            }
            .encode()
            .to_vec(),
        )
        .unwrap();
    state.flush_uncommitted_to_finalized().unwrap();
    state
}

/// Loads every supported chain spec (`specs/*.toml`: `vaulta`, `telos`, `telos-testnet`,
/// `jungle4`, `alcor-testnet`, `wax`, `wax-testnet`, `pq-devnet`) with its live activated
/// protocol-feature digest set (plus `ALCOR_MLDSA_VERIFY` on `alcor-testnet` and `PQ_*` on
/// `pq-devnet`) and verifies `SavannaChainController::from_chain_state` opens cleanly with zero
/// unrecognized-digest or gate-mismatch errors.
#[test]
fn all_eight_chain_specs_open_cleanly_with_live_activated_digests() {
    let all_23: Vec<Checksum256> = ProtocolFeature::ALL
        .into_iter()
        .map(ProtocolFeature::default_digest)
        .collect();
    let wax_19: Vec<Checksum256> = ProtocolFeature::ALL
        .into_iter()
        .filter(|f| {
            !matches!(
                f,
                ProtocolFeature::BlsPrimitives
                    | ProtocolFeature::DisableDeferredTrxsStage1
                    | ProtocolFeature::DisableDeferredTrxsStage2
                    | ProtocolFeature::Savanna
            )
        })
        .map(ProtocolFeature::default_digest)
        .collect();
    assert_eq!(all_23.len(), 23);
    assert_eq!(wax_19.len(), 19);

    let mut alcor_24 = all_23.clone();
    alcor_24.push(alcor_mldsa_verify_feature_digest());

    let mut pq_25 = all_23.clone();
    pq_25.push(ProtocolFeature::PqSignatures.default_digest());
    pq_25.push(ProtocolFeature::PqSavannaFinality.default_digest());

    let cases: &[(&str, &[Checksum256])] = &[
        ("vaulta.toml", &all_23),
        ("telos.toml", &all_23),
        ("telos-testnet.toml", &all_23),
        ("jungle4.toml", &all_23),
        ("alcor-testnet.toml", &alcor_24),
        ("wax.toml", &wax_19),
        ("wax-testnet.toml", &wax_19),
        ("pq-devnet.toml", &pq_25),
    ];

    for &(spec_file, digests) in cases {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../specs")
            .join(spec_file);
        let spec =
            ChainSpec::from_toml_file(&path).unwrap_or_else(|e| panic!("load {spec_file}: {e}"));
        let state = build_state_for_spec(&spec, digests);
        let ctrl = SavannaChainController::from_chain_state(spec, state)
            .unwrap_or_else(|e| panic!("{spec_file} failed startup open: {e}"));
        assert_eq!(
            ctrl.rule_flags()
                .verify_matches_feature_set(ctrl.features()),
            Ok(()),
            "{spec_file}: RuleFlags parity failed"
        );
        for d in digests {
            assert!(
                ctrl.is_feature_digest_activated(d),
                "{spec_file}: expected digest {d} to be active"
            );
        }
    }

    // Also verify the real WAX Mainnet (v6) and WAX Testnet (v8) legacy block_state fixtures open
    // cleanly through `LegacyReplayState::from_chain_state` with zero unrecognized-digest errors.
    for (spec_file, fixture_rel, is_v6, expected_count) in [
        (
            "wax.toml",
            "tests/fixtures/wax_471480332_v6_block_state.fc",
            true,
            19usize,
        ),
        (
            "wax-testnet.toml",
            "tests/fixtures/waxtest_442192036_block_state.fc",
            false,
            19usize,
        ),
    ] {
        let spec = ChainSpec::from_toml_file(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../specs")
                .join(spec_file),
        )
        .unwrap_or_else(|e| panic!("load {spec_file}: {e}"));
        let raw = std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(fixture_rel))
            .unwrap_or_else(|e| panic!("read {fixture_rel}: {e}"));
        let norm = if is_v6 {
            [&[1u8][..], raw.as_slice(), &[0u8]].concat()
        } else {
            raw
        };
        let mut legacy_state = build_legacy_state_from_v8_bs(&spec, &norm);
        let replay = LegacyReplayState::from_chain_state(spec, &mut legacy_state)
            .unwrap_or_else(|e| panic!("{spec_file} legacy checkpoint open failed: {e}"));
        assert_eq!(replay.features().activated_count(), expected_count);
        assert_eq!(
            replay
                .rule_flags()
                .verify_matches_feature_set(replay.features()),
            Ok(())
        );
    }
}

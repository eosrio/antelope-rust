//! Step 3 PR 7a — Protocol-Feature Registry, Registered Activation Effects, Exact Activation
//! Boundaries, `spring_refactor_gate` Range Parity, and Competing-Fork Per-Block `RuleFlags`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE, Authority, ChainController,
    ChainError, ChainPermissionRow, CustomFeaturePolicy, EOSIO_ACCOUNT, ExecutionTier,
    FeatureActivationState, FeatureError, FeatureRegistryError, FeatureSet,
    MAX_PROFILE_PROTOCOL_FEATURES, MODERN_CRYPTO_V2_CUSTOM_FEATURE, PermissionLevelWeight,
    ProduceBlockRequest, ProtocolFeature, ProtocolFeatureRegistration, ProtocolFeatureRegistry,
    RuleFlags, SavannaChainController, SystemAccounts, add_pending_ram_usage,
    alcor_mldsa_verify_feature_digest, apply_protocol_feature_activations_checked,
    chain_newaccount_ram_delta, eos_percent, exec::LegacyBlockExecutor,
    legacy_dpos::LegacyReplayState, put_chain_permission, well_known_name as n,
};
use antelope_crypto::{
    LocalKeyStore, PrivateKey, bls_public_key_from_secret, bls_secret_key_from_seed,
    parse_ecdsa_public_key_str, sha256,
};
use antelope_finality::{FinalityCore, FinalizerAuthority, FinalizerPolicy};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FcDecode, FcEncode, FcReader, FcSha256Writer, FcWriter,
    FinalityExtension, FinalityLeafNode, HeaderExtension, KeyWeight, Name, PackedTransaction,
    PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule, ProposerPolicy, QcClaim,
    SavannaValidState, SignedBlock, SignedTransaction, Transaction, TransactionHeader, VarUint32,
};
use antelope_state::{
    ChainState, FinalizedCheckpointV2, MemBackend, ReversibleLimits, SnapshotInput,
    generated_trx_billable_size,
    types::{
        AccountMetadataRow, AccountRamCorrectionRow, AccountRow, ActivatedProtocolFeature,
        BlockSummaryRow, ChainConfig, CodeRow, DynamicGlobalPropertyRow, ElasticLimitParameters,
        GeneratedTransactionRow, GlobalPropertyRow, ProtocolStateRow, Ratio,
        ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
        UsageAccumulator, WasmConfig as StateWasmConfig,
    },
};
use antelope_wasm_frontend::{FEAT_GENESIS, WasmConfig, whitelisted_intrinsics_for_mask};

const BASE_GENESIS_SLOT: BlockSlot = BlockSlot(2_000_000);
const SPRING_EOSIO_ABI: &[u8] =
    include_bytes!("../../../node/antelope-node/src/genesis_data/spring_eosio_abi.bin");

fn produce_req(
    slot: BlockSlot,
    candidate_transactions: Vec<PackedTransaction>,
    additional_protocol_feature_activations: Vec<Checksum256>,
) -> ProduceBlockRequest {
    ProduceBlockRequest {
        slot,
        expected_producer: Some(EOSIO_ACCOUNT),
        qc: None,
        qc_proof: None,
        candidate_transactions,
        additional_protocol_feature_activations,
        max_block_cpu_budget_us: None,
        // The first produced block executes the freshly seeded eosio contract; use the chain's
        // own `max_transaction_cpu_usage` instead of the 30 ms speculative default (issue #164).
        max_transaction_time_us: Some(150_000),
        production_deadline: None,
    }
}

/// Privileged `eosio` contract calling `preactivate_feature` when action data is 32 bytes.
const PREACT_EOSIO_WAT: &str = r#"
(module
  (import "env" "read_action_data" (func $read (param i32 i32) (result i32)))
  (import "env" "preactivate_feature" (func $preact (param i32)))
  (memory 1)
  (func (export "apply") (param $recv i64) (param $code i64) (param $act i64)
    (local $len i32)
    (local.set $len (call $read (i32.const 64) (i32.const 64)))
    (if (i32.eq (local.get $len) (i32.const 32))
      (then (call $preact (i32.const 64))))))
"#;

fn test_key() -> PrivateKey {
    PrivateKey::from_k1_bytes([0x31u8; 32]).unwrap()
}

fn spring_test_spec() -> ChainSpec {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../specs/vaulta.toml");
    ChainSpec::from_toml_file(&path).expect("load spring spec")
}

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

fn synthetic_digest(tag: &[u8]) -> Checksum256 {
    let mut h = FcSha256Writer::new();
    h.write_raw(tag);
    h.finalize()
}

fn build_savanna_state_with_features(
    spec: &ChainSpec,
    initial_features: &[ProtocolFeature],
    initial_num_key_types: u32,
) -> ChainState<MemBackend> {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let key = test_key();
    let genesis_header = BlockHeader {
        previous: Checksum256::ZERO,
        timestamp: BASE_GENESIS_SLOT,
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
    let finalizers = FinalizerPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinalizerAuthority {
            description: "spring-test-fin-0".into(),
            public_key: bls_public_key_from_secret(&bls_secret_key_from_seed(&[0x55; 32]).unwrap())
                .unwrap(),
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
                        key: key.public_key(),
                        weight: 1,
                    }],
                }),
            }],
        },
    };
    let initial_digests: Vec<Checksum256> = initial_features
        .iter()
        .copied()
        .map(ProtocolFeature::default_digest)
        .collect();
    let mut wasm_mask = FEAT_GENESIS;
    for f in initial_features {
        wasm_mask |= f.wasm_mask_bit();
    }
    let mut whitelisted: Vec<String> = whitelisted_intrinsics_for_mask(wasm_mask)
        .into_iter()
        .map(str::to_owned)
        .collect();
    whitelisted.sort_unstable();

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
    Some(initial_digests.clone()).fc_encode(&mut w).unwrap();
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
            global_action_sequence: 0,
        })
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
            num_supported_key_types: initial_num_key_types,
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
        max_transaction_lifetime: 3_600,
        deferred_trx_expiration_window: 90,
        max_transaction_delay: 3_888_000,
        max_inline_action_size: 524_288,
        max_inline_action_depth: 6,
        max_authority_depth: 6,
        max_action_return_value_size: 256,
    };
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: Default::default(),
            configuration: cfg,
            chain_id: spec.network.chain_id.0,
            wasm_configuration: {
                let w = WasmConfig::SPRING_DEFAULT;
                StateWasmConfig {
                    max_mutable_global_bytes: w.max_mutable_global_bytes,
                    max_table_elements: w.max_table_elements,
                    max_section_elements: w.max_section_elements,
                    max_linear_memory_init: w.max_linear_memory_init,
                    max_func_local_bytes: w.max_func_local_bytes,
                    max_nested_structures: w.max_nested_structures,
                    max_symbol_bytes: w.max_symbol_bytes,
                    max_module_bytes: w.max_module_bytes,
                    max_code_bytes: w.max_code_bytes,
                    max_pages: w.max_pages,
                    max_call_depth: w.max_call_depth,
                }
            },
        })
        .unwrap();
    let contract_rate = Ratio {
        numerator: 99,
        denominator: 100,
    };
    let expand_rate = Ratio {
        numerator: 1_000,
        denominator: 999,
    };
    let rl_cfg = ResourceLimitsConfigRow {
        cpu_limit_parameters: ElasticLimitParameters {
            target: eos_percent(200_000, 1_000),
            max: 200_000,
            periods: 120,
            max_multiplier: 1_000,
            contract_rate,
            expand_rate,
        },
        net_limit_parameters: ElasticLimitParameters {
            target: eos_percent(1_048_576, 1_000),
            max: 1_048_576,
            periods: 120,
            max_multiplier: 1_000,
            contract_rate,
            expand_rate,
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

    let eosio_wasm = wat::parse_str(PREACT_EOSIO_WAT).expect("compile PREACT_EOSIO_WAT");
    let eosio_code_hash = sha256(&eosio_wasm);
    state
        .put_code(&CodeRow {
            code_hash: eosio_code_hash.0,
            vm_type: 0,
            vm_version: 0,
            code_ref_count: 1,
            first_block_used: 1,
            code: eosio_wasm,
        })
        .unwrap();

    let auth = Authority {
        threshold: 1,
        keys: vec![KeyWeight {
            key: key.public_key(),
            weight: 1,
        }],
        accounts: Vec::new(),
        waits: Vec::new(),
    };
    let updated_us = spec.timing.slot_to_timestamp_us(BASE_GENESIS_SLOT).unwrap();
    for (acct, privileged, code_hash) in [
        (EOSIO_ACCOUNT, true, eosio_code_hash.0),
        (n("alice"), false, [0u8; 32]),
        (n("bob"), false, [0u8; 32]),
    ] {
        state
            .put_account(&AccountRow {
                name: acct.as_u64(),
                creation_date: BASE_GENESIS_SLOT.as_u32(),
                abi: Vec::new(),
            })
            .unwrap();
        state
            .put_account_metadata(&AccountMetadataRow {
                name: acct.as_u64(),
                recv_sequence: 0,
                auth_sequence: 0,
                code_sequence: u64::from(code_hash != [0u8; 32]),
                abi_sequence: 0,
                code_hash,
                last_code_update: if code_hash != [0u8; 32] {
                    updated_us
                } else {
                    0
                },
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
            &mut state,
            &ChainPermissionRow {
                owner: acct.as_u64(),
                name: n("owner").as_u64(),
                parent: 0,
                last_updated: updated_us,
                last_used: updated_us,
                auth: auth.clone(),
            },
        )
        .unwrap();
        put_chain_permission(
            &mut state,
            &ChainPermissionRow {
                owner: acct.as_u64(),
                name: n("active").as_u64(),
                parent: n("owner").as_u64(),
                last_updated: updated_us,
                last_used: updated_us,
                auth: auth.clone(),
            },
        )
        .unwrap();
        state
            .put_resource_limits(&ResourceLimitsRow {
                owner: acct.as_u64(),
                net_weight: -1,
                cpu_weight: -1,
                ram_bytes: -1,
            })
            .unwrap();
        state
            .put_resource_usage(&ResourceUsageRow {
                owner: acct.as_u64(),
                ram_usage: 0,
                net_usage: UsageAccumulator::default(),
                cpu_usage: UsageAccumulator::default(),
            })
            .unwrap();
    }

    state.flush_uncommitted_to_finalized().unwrap();
    state.set_committed_lib_block_num(1);
    state
}

fn sign_tx(
    spec: &ChainSpec,
    ref_block_id: Checksum256,
    slot: BlockSlot,
    actions: Vec<Action>,
    delay_sec: u32,
) -> PackedTransaction {
    let key = test_key();
    let now_sec = (spec.timing.slot_to_timestamp_us(slot).unwrap() / 1_000_000) as u32;
    let mut header = TransactionHeader {
        expiration: now_sec + 600,
        ref_block_num: 0,
        ref_block_prefix: 0,
        max_net_usage_words: VarUint32(0),
        max_cpu_usage_ms: 0,
        delay_sec: VarUint32(delay_sec),
    };
    header.set_reference_block(&ref_block_id);
    let trx = Transaction {
        header,
        context_free_actions: Vec::new(),
        actions,
        transaction_extensions: Vec::new(),
    };
    let digest = trx.sig_digest(&spec.network.chain_id, &[]).unwrap();
    let sig = key.sign_digest(&digest).unwrap();
    PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: trx,
            signatures: vec![sig],
            context_free_data: Vec::new(),
        },
        CompressionType::None,
    )
    .unwrap()
}

fn preactivate_action(digest: Checksum256) -> Action {
    Action {
        account: EOSIO_ACCOUNT,
        name: n("preact"),
        authorization: vec![PermissionLevel {
            actor: EOSIO_ACCOUNT,
            permission: n("active"),
        }],
        data: digest.0.to_vec(),
    }
}

fn noop_action(actor: Name, tag: u8) -> Action {
    Action {
        account: EOSIO_ACCOUNT,
        name: n("noop"),
        authorization: vec![PermissionLevel {
            actor,
            permission: n("active"),
        }],
        data: vec![tag],
    }
}

#[test]
fn registry_is_digest_keyed_and_refuses_core_redefinition_and_duplicates() {
    let spring = ProtocolFeatureRegistry::spring_shared();
    assert_eq!(
        spring.len(),
        27,
        "core registry owns 23 Spring builtins + 4 core gated protocol features"
    );
    assert_eq!(spring.profile_feature_count(), 0);

    // Every Spring builtin digest and core gated digest is core-owned and CANNOT be registered or
    // redefined by a profile module.
    let mut core_digests: Vec<Checksum256> = ProtocolFeature::ALL
        .into_iter()
        .map(ProtocolFeature::default_digest)
        .collect();
    core_digests.push(ProtocolFeature::PqSignatures.default_digest());
    core_digests.push(ProtocolFeature::PqSavannaFinality.default_digest());
    core_digests.push(ProtocolFeature::ModernCryptoV2.default_digest());
    core_digests.push(alcor_mldsa_verify_feature_digest());
    assert_eq!(core_digests.len(), 27);

    for digest in &core_digests {
        assert!(spring.is_core_owned(digest));
        let mut builder = ProtocolFeatureRegistry::builder();
        let err = builder
            .register(ProtocolFeatureRegistration::new(*digest, "ROGUE_OVERRIDE"))
            .expect_err("registering core-owned digest must fail closed");
        assert!(
            matches!(err, FeatureRegistryError::CoreOwnedDigest { digest: d, .. } if d == *digest),
            "unexpected error for core digest {digest}: {err:?}"
        );
    }

    // Duplicate non-core digest must fail closed.
    let custom_a = synthetic_digest(b"PR7A_CUSTOM_DUP");
    let mut builder = ProtocolFeatureRegistry::builder();
    builder
        .register(ProtocolFeatureRegistration::new(custom_a, "CUSTOM_A"))
        .expect("first registration succeeds");
    assert_eq!(
        builder.register(ProtocolFeatureRegistration::new(custom_a, "CUSTOM_A_DUP")),
        Err(FeatureRegistryError::DuplicateDigest { digest: custom_a })
    );

    // Unknown dependency must fail closed at build time.
    let missing_dep = synthetic_digest(b"PR7A_MISSING_DEP");
    let orphan = synthetic_digest(b"PR7A_ORPHAN");
    let mut reg = ProtocolFeatureRegistration::new(orphan, "ORPHAN");
    reg.dependencies = vec![missing_dep];
    let mut builder = ProtocolFeatureRegistry::builder();
    builder.register(reg).unwrap();
    assert_eq!(
        builder.build().unwrap_err(),
        FeatureRegistryError::UnknownDependency {
            digest: orphan,
            dependency: missing_dep,
        }
    );

    // Dependency cycle (2-node) must fail closed at build time.
    let cyc_a = synthetic_digest(b"PR7A_CYC_A");
    let cyc_b = synthetic_digest(b"PR7A_CYC_B");
    let mut reg_a = ProtocolFeatureRegistration::new(cyc_a, "CYC_A");
    reg_a.dependencies = vec![cyc_b];
    let mut reg_b = ProtocolFeatureRegistration::new(cyc_b, "CYC_B");
    reg_b.dependencies = vec![cyc_a];
    let mut builder = ProtocolFeatureRegistry::builder();
    builder.register(reg_a).unwrap();
    builder.register(reg_b).unwrap();
    assert!(matches!(
        builder.build(),
        Err(FeatureRegistryError::DependencyCycle { .. })
    ));

    // Empty and control-char codenames must fail closed.
    let mut builder = ProtocolFeatureRegistry::builder();
    assert!(matches!(
        builder.register(ProtocolFeatureRegistration::new(
            synthetic_digest(b"PR7A_EMPTY"),
            "   "
        )),
        Err(FeatureRegistryError::InvalidCodename { .. })
    ));
    assert!(matches!(
        builder.register(ProtocolFeatureRegistration::new(
            synthetic_digest(b"PR7A_CTRL"),
            "BAD\nNAME"
        )),
        Err(FeatureRegistryError::InvalidCodename { .. })
    ));

    // Overflowing MAX_PROFILE_PROTOCOL_FEATURES must fail closed.
    let mut builder = ProtocolFeatureRegistry::builder();
    for idx in 0..MAX_PROFILE_PROTOCOL_FEATURES {
        let d = synthetic_digest(&format!("PR7A_LIMIT_{idx}").into_bytes());
        builder
            .register(ProtocolFeatureRegistration::new(d, format!("F_{idx}")))
            .expect("within limit");
    }
    let overflow = synthetic_digest(b"PR7A_OVERFLOW");
    assert_eq!(
        builder.register(ProtocolFeatureRegistration::new(overflow, "OVERFLOW")),
        Err(FeatureRegistryError::TooManyProfileFeatures {
            max: MAX_PROFILE_PROTOCOL_FEATURES
        })
    );

    // Dynamic `register_custom_feature_spec_with_preactivation` cannot shadow a core digest.
    let mut fs = FeatureSet::empty();
    let savanna_digest = ProtocolFeature::Savanna.default_digest();
    fs.register_custom_feature_spec_with_preactivation(savanna_digest, vec![], true, 0, false);
    assert!(
        fs.requires_preactivation(&savanna_digest),
        "core digest preactivation_required must remain immutable"
    );
    assert!(
        matches!(
            fs.validate_preactivate(&savanna_digest, 100, &[], &[]),
            Err(FeatureError::MissingDigestDependency { .. })
        ),
        "core digest dependencies must remain immutable"
    );
}

#[test]
fn unknown_and_unpreactivated_digests_rejected_identically() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: Vec::new(),
            preactivated_protocol_features: Vec::new(),
            whitelisted_intrinsics: Vec::new(),
            num_supported_key_types: 2,
        })
        .unwrap();

    let features = FeatureSet::empty();
    let unknown = synthetic_digest(b"PR7A_UNKNOWN_DIGEST");
    assert_eq!(
        features.validate_preactivate(&unknown, 100, &[], &[]),
        Err(FeatureError::Unrecognized(unknown))
    );
    assert_eq!(
        features.validate_header_activations(100, &BTreeSet::new(), &[unknown]),
        Err(FeatureError::Unrecognized(unknown))
    );
    let err = apply_protocol_feature_activations_checked(&mut state, &features, &[unknown], 2)
        .expect_err("unknown digest in block header must be rejected");
    assert!(
        err.to_string().contains("unrecognized"),
        "unexpected error: {err}"
    );

    // Core feature requiring preactivation rejected when absent from `preactivated_protocol_features`.
    let webauthn = ProtocolFeature::WebauthnKey.default_digest();
    let err = apply_protocol_feature_activations_checked(&mut state, &features, &[webauthn], 2)
        .expect_err("unpreactivated digest in block header must be rejected");
    assert!(
        err.to_string()
            .contains("without prior required preactivation"),
        "unexpected error: {err}"
    );

    // Core gated features without gate enabled in ChainSpec/custom_features are unrecognized.
    let mldsa = alcor_mldsa_verify_feature_digest();
    let v2 = ProtocolFeature::ModernCryptoV2.default_digest();
    assert_eq!(
        features.validate_preactivate(&mldsa, 100, &[], &[]),
        Err(FeatureError::Unrecognized(mldsa))
    );
    assert_eq!(
        features.validate_preactivate(&v2, 100, &[], &[]),
        Err(FeatureError::Unrecognized(v2))
    );

    // CustomFeaturePolicy::AllowOnly rejects unlisted spec custom features fail-closed.
    let mut spec = spring_test_spec();
    spec.extensions
        .custom_features
        .push("disallowed_ext".to_owned());
    let policy = CustomFeaturePolicy::allow_only([
        MODERN_CRYPTO_V2_CUSTOM_FEATURE,
        ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE,
    ]);
    let err = ProtocolFeatureRegistry::spring_shared()
        .with_spec_custom_features(&spec, &policy)
        .expect_err("unlisted custom feature must fail closed");
    assert!(matches!(
        err,
        FeatureRegistryError::DisallowedCustomFeature { ref feature, .. }
            if feature == "disallowed_ext"
    ));
}

#[test]
fn exact_activation_boundary_parity_for_spring_features_and_effects() {
    let spec = spring_test_spec();
    let mut initial_features: Vec<ProtocolFeature> = ProtocolFeature::ALL
        .into_iter()
        .filter(|f| {
            !matches!(
                f,
                ProtocolFeature::WebauthnKey
                    | ProtocolFeature::ReplaceDeferred
                    | ProtocolFeature::NoDuplicateDeferredId
                    | ProtocolFeature::DisableDeferredTrxsStage1
                    | ProtocolFeature::DisableDeferredTrxsStage2
                    | ProtocolFeature::Savanna
            )
        })
        .collect();
    // Ensure `PreactivateFeature` is active at genesis #1.
    assert!(initial_features.contains(&ProtocolFeature::PreactivateFeature));
    initial_features.sort_by_key(|f| f.id());

    let mut state = build_savanna_state_with_features(&spec, &initial_features, 2);

    // Seed legacy RAM correction on `alice` (refunded by `ReplaceDeferred` registered effect)
    // and a deferred transaction paid by `bob` (removed + refunded by `DisableDeferredTrxsStage2`).
    let alice = n("alice");
    let bob = n("bob");
    add_pending_ram_usage(&mut state, alice, 120, 1).unwrap();
    state
        .put_account_ram_correction(&AccountRamCorrectionRow {
            name: alice.as_u64(),
            ram_correction: 75,
        })
        .unwrap();
    let deferred = GeneratedTransactionRow {
        trx_id: [0x99; 32],
        sender: alice.as_u64(),
        sender_id: 42,
        payer: bob.as_u64(),
        published: 0,
        delay_until: i64::MAX,
        expiration: i64::MAX,
        packed_trx: vec![0x11; 20],
    };
    let deferred_refund = generated_trx_billable_size(deferred.packed_trx.len());
    add_pending_ram_usage(&mut state, bob, deferred_refund as i64 + 60, 1).unwrap();
    state.put_generated_transaction(&deferred).unwrap();

    state.flush_uncommitted_to_finalized().unwrap();
    let mut ctrl = SavannaChainController::from_chain_state(spec.clone(), state).unwrap();
    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(test_key());

    // Genesis #1: none of the 4 target features are active yet.
    let f1 = ctrl.rule_flags();
    assert_eq!(f1.verify_matches_feature_set(ctrl.features()), Ok(()));
    assert!(!f1.webauthn_key_enabled());
    assert!(!f1.replace_deferred_enabled());
    assert!(!f1.disable_deferred_trxs_stage1_enabled());
    assert!(!f1.disable_deferred_trxs_stage2_enabled());

    // Block #2 (N - 1): preactivate all 4 features AND include a delayed tx (`delay_sec = 5`).
    // Because features are only preactivated in block #2 (not yet header-activated), delayed tx
    // MUST still be accepted in block #2 and none of the 4 RuleFlags bits may be set yet!
    let slot2 = BlockSlot(BASE_GENESIS_SLOT.as_u32() + 1);
    let head1 = ctrl.head().block_id;
    let preact_tx = sign_tx(
        &spec,
        head1,
        slot2,
        vec![
            preactivate_action(ProtocolFeature::WebauthnKey.default_digest()),
            preactivate_action(ProtocolFeature::ReplaceDeferred.default_digest()),
            preactivate_action(ProtocolFeature::DisableDeferredTrxsStage1.default_digest()),
            preactivate_action(ProtocolFeature::DisableDeferredTrxsStage2.default_digest()),
        ],
        0,
    );
    let delayed_tx_b2 = sign_tx(&spec, head1, slot2, vec![noop_action(alice, 1)], 5);
    let prod2 = ctrl
        .produce_block(
            produce_req(slot2, vec![preact_tx, delayed_tx_b2], Vec::new()),
            &signer,
            None,
        )
        .expect("produce block #2");
    assert_eq!(
        prod2.included_trx_ids.len(),
        2,
        "delayed tx must still be accepted before DISABLE_DEFERRED_TRXS_STAGE_1 activates"
    );
    assert_eq!(
        prod2
            .detailed
            .rule_flags
            .verify_matches_feature_set(ctrl.features()),
        Ok(())
    );
    assert!(!prod2.detailed.rule_flags.webauthn_key_enabled());
    assert!(!prod2.detailed.rule_flags.replace_deferred_enabled());
    assert!(
        !prod2
            .detailed
            .rule_flags
            .disable_deferred_trxs_stage1_enabled()
    );
    assert!(
        !prod2
            .detailed
            .rule_flags
            .disable_deferred_trxs_stage2_enabled()
    );
    assert_eq!(
        ctrl.state()
            .get_protocol_state()
            .unwrap()
            .unwrap()
            .num_supported_key_types,
        2
    );
    assert!(
        ctrl.state()
            .get_account_ram_correction(alice.as_u64())
            .unwrap()
            .is_some()
    );
    assert!(
        ctrl.state()
            .get_generated_transaction(&deferred.trx_id)
            .unwrap()
            .is_some()
    );

    // Block #3 (N): activates all 4 preactivated features in header!
    // Delayed tx MUST be rejected in block #3 (exact boundary!) AND all registered activation
    // effects MUST take effect atomically in block #3!
    let slot3 = BlockSlot(BASE_GENESIS_SLOT.as_u32() + 2);
    let head2 = ctrl.head().block_id;
    let delayed_tx_b3 = sign_tx(&spec, head2, slot3, vec![noop_action(alice, 2)], 5);
    let prod3 = ctrl
        .produce_block(
            produce_req(slot3, vec![delayed_tx_b3], Vec::new()),
            &signer,
            None,
        )
        .expect("produce block #3");
    assert!(
        prod3.included_trx_ids.is_empty(),
        "delayed tx must be rejected immediately in activation block #3"
    );
    assert_eq!(prod3.rejected_transactions.len(), 1);
    assert_eq!(
        prod3
            .detailed
            .rule_flags
            .verify_matches_feature_set(ctrl.features()),
        Ok(())
    );
    assert!(prod3.detailed.rule_flags.webauthn_key_enabled());
    assert!(prod3.detailed.rule_flags.replace_deferred_enabled());
    assert!(
        prod3
            .detailed
            .rule_flags
            .disable_deferred_trxs_stage1_enabled()
    );
    assert!(
        prod3
            .detailed
            .rule_flags
            .disable_deferred_trxs_stage2_enabled()
    );

    // Registered activation effects verified byte-for-byte:
    assert_eq!(
        ctrl.state()
            .get_protocol_state()
            .unwrap()
            .unwrap()
            .num_supported_key_types,
        3
    );
    assert!(
        ctrl.state()
            .get_account_ram_correction(alice.as_u64())
            .unwrap()
            .is_none()
    );
    assert_eq!(
        ctrl.state()
            .get_resource_usage(alice.as_u64())
            .unwrap()
            .unwrap()
            .ram_usage,
        45
    );
    assert!(
        ctrl.state()
            .get_generated_transaction(&deferred.trx_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        ctrl.state()
            .get_resource_usage(bob.as_u64())
            .unwrap()
            .unwrap()
            .ram_usage,
        60
    );

    // Popping block #3 must unwind RuleFlags AND all registered activation effects atomically!
    let popped = ctrl.pop_head_block().unwrap();
    assert_eq!(popped.map(|(bn, _)| bn), Some(3));
    assert_eq!(
        ctrl.rule_flags()
            .verify_matches_feature_set(ctrl.features()),
        Ok(())
    );
    assert!(!ctrl.rule_flags().webauthn_key_enabled());
    assert!(!ctrl.rule_flags().replace_deferred_enabled());
    assert!(!ctrl.rule_flags().disable_deferred_trxs_stage1_enabled());
    assert!(!ctrl.rule_flags().disable_deferred_trxs_stage2_enabled());
    assert_eq!(
        ctrl.state()
            .get_protocol_state()
            .unwrap()
            .unwrap()
            .num_supported_key_types,
        2
    );
    assert!(
        ctrl.state()
            .get_account_ram_correction(alice.as_u64())
            .unwrap()
            .is_some()
    );
    assert!(
        ctrl.state()
            .get_generated_transaction(&deferred.trx_id)
            .unwrap()
            .is_some()
    );
}

#[test]
fn competing_forks_same_block_height_distinct_rule_flags_savanna_and_legacy() {
    fn activate_fork_a(ctx: &mut dyn FeatureActivationState) -> Result<(), ChainError> {
        ctx.add_whitelisted_intrinsic_preserving_defaults("fork_a_marker_intrinsic");
        Ok(())
    }
    fn activate_fork_b(ctx: &mut dyn FeatureActivationState) -> Result<(), ChainError> {
        ctx.add_whitelisted_intrinsic_preserving_defaults("fork_b_marker_intrinsic");
        Ok(())
    }

    let fork_a_digest = synthetic_digest(b"PR7A_COMPETING_FORK_A");
    let fork_b_digest = synthetic_digest(b"PR7A_COMPETING_FORK_B");

    let mut builder = ProtocolFeatureRegistry::builder();
    let mut reg_a = ProtocolFeatureRegistration::new(fork_a_digest, "FORK_A_BOOTSTRAP");
    reg_a.preactivation_required = false;
    reg_a.activation_effect = Some(activate_fork_a);
    let token_a = builder.register(reg_a).unwrap();

    let mut reg_b = ProtocolFeatureRegistration::new(fork_b_digest, "FORK_B_BOOTSTRAP");
    reg_b.preactivation_required = false;
    reg_b.activation_effect = Some(activate_fork_b);
    let token_b = builder.register(reg_b).unwrap();

    let registry = Arc::new(builder.build().unwrap());
    let spec = spring_test_spec();

    // Part A: Savanna competing forks at the EXACT same heights (#2 and #3).
    // Seed a single explicit initial feature (`OnlyLinkToExistingPermission`) so
    // `has_explicit_activations == true` and neither `PreactivateFeature`, `WebauthnKey`,
    // `DisableDeferredTrxsStage1`, `FORK_A_BOOTSTRAP`, nor `FORK_B_BOOTSTRAP` is active yet.
    let initial = &[ProtocolFeature::OnlyLinkToExistingPermission];
    let state_a = build_savanna_state_with_features(&spec, initial, 2);
    let state_b = build_savanna_state_with_features(&spec, initial, 2);
    let state_switch = build_savanna_state_with_features(&spec, initial, 2);

    let mut ctrl_a = SavannaChainController::from_chain_state_with_feature_registry(
        spec.clone(),
        state_a,
        ExecutionTier::Wasmi,
        None,
        Arc::clone(&registry),
    )
    .unwrap();
    let mut ctrl_b = SavannaChainController::from_chain_state_with_feature_registry(
        spec.clone(),
        state_b,
        ExecutionTier::Wasmi,
        None,
        Arc::clone(&registry),
    )
    .unwrap();
    let mut ctrl_switch = SavannaChainController::from_chain_state_with_feature_registry(
        spec.clone(),
        state_switch,
        ExecutionTier::Wasmi,
        None,
        Arc::clone(&registry),
    )
    .unwrap();

    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(test_key());

    // Fork A block #2 activates `PreactivateFeature` + `FORK_A_BOOTSTRAP`, then preactivates `WebauthnKey` in #3 -> activates in #4.
    let slot_a2 = BlockSlot(BASE_GENESIS_SLOT.as_u32() + 1);
    let prod_a2 = ctrl_a
        .produce_block(
            produce_req(
                slot_a2,
                Vec::new(),
                vec![
                    ProtocolFeature::PreactivateFeature.default_digest(),
                    fork_a_digest,
                ],
            ),
            &signer,
            None,
        )
        .expect("produce fork A #2");

    // Fork B block #2 (EXACT same block height #2, same parent #1, different slot) activates ONLY `FORK_B_BOOTSTRAP`.
    let slot_b2 = BlockSlot(BASE_GENESIS_SLOT.as_u32() + 2);
    let prod_b2 = ctrl_b
        .produce_block(
            produce_req(slot_b2, Vec::new(), vec![fork_b_digest]),
            &signer,
            None,
        )
        .expect("produce fork B #2");

    assert_eq!(prod_a2.detailed.outcome.block_num, 2);
    assert_eq!(prod_b2.detailed.outcome.block_num, 2);
    assert_ne!(
        prod_a2.detailed.outcome.block_id,
        prod_b2.detailed.outcome.block_id
    );
    assert_ne!(
        prod_a2.detailed.rule_flags, prod_b2.detailed.rule_flags,
        "competing forks at height #2 must have distinct RuleFlags"
    );

    // Apply Fork A #2, pop back to #1, apply Fork B #2, pop back to #1, re-apply Fork A #2 on a
    // single controller to prove zero height-cache poisoning and zero cross-fork bleed!
    let out_a2 = ctrl_switch
        .apply_block_detailed(&prod_a2.raw_signed_block)
        .expect("apply fork A #2");
    assert_eq!(out_a2.outcome.block_num, 2);
    assert!(out_a2.rule_flags.preactivate_feature_enabled());
    assert!(out_a2.rule_flags.is_token_active(token_a));
    assert!(!out_a2.rule_flags.is_token_active(token_b));
    assert!(
        out_a2
            .rule_flags
            .is_digest_active(&fork_a_digest, &registry)
    );
    assert!(
        !out_a2
            .rule_flags
            .is_digest_active(&fork_b_digest, &registry)
    );
    assert_eq!(
        out_a2
            .rule_flags
            .verify_matches_feature_set(ctrl_switch.features()),
        Ok(())
    );
    let wl_a2 = ctrl_switch
        .state()
        .get_protocol_state()
        .unwrap()
        .unwrap()
        .whitelisted_intrinsics;
    assert!(wl_a2.iter().any(|s| s == "fork_a_marker_intrinsic"));
    assert!(!wl_a2.iter().any(|s| s == "fork_b_marker_intrinsic"));

    // Unwind height #2 to common parent #1.
    assert_eq!(
        ctrl_switch.pop_head_block().unwrap().map(|(bn, _)| bn),
        Some(2)
    );
    assert!(!ctrl_switch.rule_flags().preactivate_feature_enabled());
    assert!(!ctrl_switch.rule_flags().is_token_active(token_a));
    assert!(!ctrl_switch.rule_flags().is_token_active(token_b));

    // Apply Fork B at the EXACT same block height #2.
    let out_b2 = ctrl_switch
        .apply_block_detailed(&prod_b2.raw_signed_block)
        .expect("apply fork B #2");
    assert_eq!(out_b2.outcome.block_num, 2);
    assert!(!out_b2.rule_flags.preactivate_feature_enabled());
    assert!(!out_b2.rule_flags.is_token_active(token_a));
    assert!(out_b2.rule_flags.is_token_active(token_b));
    assert!(
        !out_b2
            .rule_flags
            .is_digest_active(&fork_a_digest, &registry)
    );
    assert!(
        out_b2
            .rule_flags
            .is_digest_active(&fork_b_digest, &registry)
    );
    assert_eq!(
        out_b2
            .rule_flags
            .verify_matches_feature_set(ctrl_switch.features()),
        Ok(())
    );
    let wl_b2 = ctrl_switch
        .state()
        .get_protocol_state()
        .unwrap()
        .unwrap()
        .whitelisted_intrinsics;
    assert!(!wl_b2.iter().any(|s| s == "fork_a_marker_intrinsic"));
    assert!(wl_b2.iter().any(|s| s == "fork_b_marker_intrinsic"));

    // Switch back to Fork A #2 and verify exact RuleFlags recomputation with zero height-cache bleed.
    assert_eq!(
        ctrl_switch.pop_head_block().unwrap().map(|(bn, _)| bn),
        Some(2)
    );
    let out_a2_again = ctrl_switch
        .apply_block_detailed(&prod_a2.raw_signed_block)
        .expect("re-apply fork A #2");
    assert_eq!(out_a2_again.rule_flags, out_a2.rule_flags);

    // Part A2: Multi-block competing forks activating DIFFERENT core Spring features at the
    // EXACT same height #3 (`WebauthnKey` on Fork A vs `DisableDeferredTrxsStage1` on Fork B)
    // from an identical common parent at height #1.
    let preact_base = &[ProtocolFeature::PreactivateFeature];
    let mut spring_a = SavannaChainController::from_chain_state(
        spec.clone(),
        build_savanna_state_with_features(&spec, preact_base, 2),
    )
    .unwrap();
    let mut spring_b = SavannaChainController::from_chain_state(
        spec.clone(),
        build_savanna_state_with_features(&spec, preact_base, 2),
    )
    .unwrap();
    let mut spring_switch = SavannaChainController::from_chain_state(
        spec.clone(),
        build_savanna_state_with_features(&spec, preact_base, 2),
    )
    .unwrap();
    let common_head1 = spring_a.head().block_id;
    assert_eq!(common_head1, spring_b.head().block_id);
    assert_eq!(common_head1, spring_switch.head().block_id);

    // Fork A: #2 preactivates `WebauthnKey`, #3 activates `WebauthnKey`.
    let sa2 = BlockSlot(BASE_GENESIS_SLOT.as_u32() + 10);
    let sa3 = BlockSlot(BASE_GENESIS_SLOT.as_u32() + 11);
    let tx_pa = sign_tx(
        &spec,
        common_head1,
        sa2,
        vec![preactivate_action(
            ProtocolFeature::WebauthnKey.default_digest(),
        )],
        0,
    );
    let pa2 = spring_a
        .produce_block(produce_req(sa2, vec![tx_pa], Vec::new()), &signer, None)
        .unwrap();
    let pa3 = spring_a
        .produce_block(produce_req(sa3, Vec::new(), Vec::new()), &signer, None)
        .unwrap();

    // Fork B: #2 preactivates `DisableDeferredTrxsStage1`, #3 activates `DisableDeferredTrxsStage1`.
    let sb2 = BlockSlot(BASE_GENESIS_SLOT.as_u32() + 20);
    let sb3 = BlockSlot(BASE_GENESIS_SLOT.as_u32() + 21);
    let tx_pb = sign_tx(
        &spec,
        common_head1,
        sb2,
        vec![preactivate_action(
            ProtocolFeature::DisableDeferredTrxsStage1.default_digest(),
        )],
        0,
    );
    let pb2 = spring_b
        .produce_block(produce_req(sb2, vec![tx_pb], Vec::new()), &signer, None)
        .unwrap();
    let pb3 = spring_b
        .produce_block(produce_req(sb3, Vec::new(), Vec::new()), &signer, None)
        .unwrap();

    // Apply Fork A (#2 -> #3) on `spring_switch`.
    let sw_a2 = spring_switch
        .apply_block_detailed(&pa2.raw_signed_block)
        .unwrap();
    assert!(!sw_a2.rule_flags.webauthn_key_enabled());
    assert!(!sw_a2.rule_flags.disable_deferred_trxs_stage1_enabled());
    let sw_a3 = spring_switch
        .apply_block_detailed(&pa3.raw_signed_block)
        .unwrap();
    assert_eq!(sw_a3.outcome.block_num, 3);
    assert!(sw_a3.rule_flags.webauthn_key_enabled());
    assert!(!sw_a3.rule_flags.disable_deferred_trxs_stage1_enabled());
    assert_eq!(
        spring_switch
            .state()
            .get_protocol_state()
            .unwrap()
            .unwrap()
            .num_supported_key_types,
        3
    );

    // Pop #3 and #2 back to common parent #1, then apply Fork B (#2 -> #3) at EXACT same heights.
    assert_eq!(
        spring_switch.pop_head_block().unwrap().map(|(bn, _)| bn),
        Some(3)
    );
    assert_eq!(
        spring_switch.pop_head_block().unwrap().map(|(bn, _)| bn),
        Some(2)
    );
    assert!(!spring_switch.rule_flags().webauthn_key_enabled());
    assert!(
        !spring_switch
            .rule_flags()
            .disable_deferred_trxs_stage1_enabled()
    );

    let sw_b2 = spring_switch
        .apply_block_detailed(&pb2.raw_signed_block)
        .unwrap();
    assert!(!sw_b2.rule_flags.webauthn_key_enabled());
    assert!(!sw_b2.rule_flags.disable_deferred_trxs_stage1_enabled());
    let sw_b3 = spring_switch
        .apply_block_detailed(&pb3.raw_signed_block)
        .unwrap();
    assert_eq!(sw_b3.outcome.block_num, 3);
    assert!(!sw_b3.rule_flags.webauthn_key_enabled());
    assert!(sw_b3.rule_flags.disable_deferred_trxs_stage1_enabled());
    assert_ne!(sw_a3.rule_flags, sw_b3.rule_flags);
    assert_eq!(
        spring_switch
            .state()
            .get_protocol_state()
            .unwrap()
            .unwrap()
            .num_supported_key_types,
        2
    );

    // Pop Fork B and re-apply Fork A (#2 -> #3) to confirm zero height-cache poisoning at #3.
    assert_eq!(
        spring_switch.pop_head_block().unwrap().map(|(bn, _)| bn),
        Some(3)
    );
    assert_eq!(
        spring_switch.pop_head_block().unwrap().map(|(bn, _)| bn),
        Some(2)
    );
    spring_switch
        .apply_block_detailed(&pa2.raw_signed_block)
        .unwrap();
    let sw_a3_again = spring_switch
        .apply_block_detailed(&pa3.raw_signed_block)
        .unwrap();
    assert_eq!(sw_a3_again.rule_flags, sw_a3.rule_flags);

    // Part B: Immutable Legacy DPoS parent branching into competing forks at the same height #2.
    let key = test_key();
    let legacy_parent = LegacyReplayState::from_genesis_with_feature_registry(
        spec,
        BASE_GENESIS_SLOT,
        key.public_key(),
        Arc::clone(&registry),
    )
    .unwrap();
    let legacy_fork_a = RuleFlags::compute_from_digests(
        &registry,
        legacy_parent.features().activated_digest_set(),
        &[
            ProtocolFeature::PreactivateFeature.default_digest(),
            fork_a_digest,
        ],
    )
    .expect("compute legacy_fork_a rule flags");
    let legacy_fork_b = RuleFlags::compute_from_digests(
        &registry,
        legacy_parent.features().activated_digest_set(),
        &[fork_b_digest],
    )
    .expect("compute legacy_fork_b rule flags");
    assert!(legacy_fork_a.preactivate_feature_enabled());
    assert!(legacy_fork_a.is_token_active(token_a));
    assert!(!legacy_fork_a.is_token_active(token_b));
    assert!(!legacy_fork_b.preactivate_feature_enabled());
    assert!(!legacy_fork_b.is_token_active(token_a));
    assert!(legacy_fork_b.is_token_active(token_b));
    assert!(!legacy_parent.rule_flags().preactivate_feature_enabled());
    assert!(!legacy_parent.rule_flags().is_token_active(token_a));
    assert!(!legacy_parent.rule_flags().is_token_active(token_b));
}

#[test]
fn spring_refactor_gate_ranges_rule_flags_parity_across_every_block() {
    // 1. Savanna v8 real fixture range (`#458,494,128 -> #458,494,130`).
    let savanna_spec_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../specs/telos-testnet.toml");
    let savanna_spec = ChainSpec::from_toml_file(&savanna_spec_path).unwrap();
    let dir = fixture_dir();
    let snap_gz = dir.join("telos_testnet_458494128_minimal.bin.gz");
    let blocks_json = dir.join("telos_testnet_blocks_458494129_458494130.json");
    let blocks_v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&blocks_json).unwrap()).unwrap();
    let raw_129 = hex::decode(blocks_v["block_458494129_hex"].as_str().unwrap()).unwrap();
    let raw_130 = hex::decode(blocks_v["block_458494130_hex"].as_str().unwrap()).unwrap();

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state
        .load_from_v8_snapshot(SnapshotInput::Path(&snap_gz))
        .unwrap();
    let mut ctrl = SavannaChainController::from_chain_state(savanna_spec, state).unwrap();
    for raw in [&raw_129, &raw_130] {
        let out = ctrl.apply_block_detailed(raw).unwrap();
        assert_eq!(
            out.rule_flags.verify_matches_feature_set(ctrl.features()),
            Ok(())
        );
        for feature in ProtocolFeature::ALL {
            assert!(
                out.rule_flags.is_core_activated(feature),
                "post-Savanna block #{} must have {feature:?} active in RuleFlags",
                out.outcome.block_num
            );
        }
    }

    // 2. Legacy-to-Savanna protocol-feature activation range (`#1 -> #86`) crossing real
    //    `PREACTIVATE_FEATURE` -> all Spring builtins -> `SAVANNA` handoff -> proper Savanna QC!
    let handoff_spec_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../specs/alcor-testnet.toml");
    let handoff_spec = ChainSpec::from_toml_file(&handoff_spec_path).unwrap();
    let decode_concat = |bytes: &[u8]| -> Vec<SignedBlock> {
        let mut r = FcReader::new(bytes);
        let mut out = Vec::new();
        while r.remaining() != 0 {
            out.push(SignedBlock::fc_decode(&mut r).unwrap());
        }
        out
    };
    let legacy_blocks = decode_concat(include_bytes!("fixtures/alcor_legacy_blocks_1_to_33.fc"));
    let transition_blocks = decode_concat(include_bytes!(
        "fixtures/alcor_transition_blocks_34_to_86.fc"
    ));

    let initial_key =
        parse_ecdsa_public_key_str("EOS7o4Tp2bgYndjcqSU4TYjrv7AoCvMrJJ38QGPCrWiy6SDwaeH54")
            .unwrap();
    let slot = handoff_spec
        .timing
        .timestamp_ms_to_slot(1_795_472_631_000)
        .unwrap();
    let mut legacy =
        LegacyReplayState::from_genesis(handoff_spec.clone(), slot, initial_key.clone()).unwrap();
    let genesis_id = legacy.block_id();
    assert_eq!(legacy_blocks[0].block_id().unwrap(), genesis_id);

    let mut db = seed_legacy_genesis_db(&handoff_spec, &legacy, slot, initial_key);
    let mut executor =
        LegacyBlockExecutor::new(ExecutionTier::Wasmi, &WasmConfig::SPRING_DEFAULT, None).unwrap();

    let mut savanna_ctrl: Option<SavannaChainController<MemBackend>> = None;
    let mut handoff_height = None;
    let mut first_active_block: BTreeMap<ProtocolFeature, u32> = BTreeMap::new();
    let mut prev_flags = legacy.rule_flags();
    assert_eq!(
        prev_flags.verify_matches_feature_set(legacy.features()),
        Ok(())
    );

    for blk in legacy_blocks[1..].iter().chain(transition_blocks.iter()) {
        let bn = blk.block_num();
        let header_activations: Vec<Checksum256> = blk
            .signed_header
            .header
            .validate_and_extract_header_extensions()
            .unwrap()
            .into_iter()
            .flat_map(|ext| match ext {
                HeaderExtension::ProtocolFeatureActivation(pfa) => pfa.protocol_features,
                _ => Vec::new(),
            })
            .collect();

        if let Some(ctrl) = savanna_ctrl.as_mut() {
            let parent_digests = ctrl.features().activated_digest_set().clone();
            let raw = blk.to_fc_bytes().unwrap();
            let out = ctrl.apply_block_detailed(&raw).unwrap();
            assert_eq!(
                out.rule_flags.verify_matches_feature_set(ctrl.features()),
                Ok(()),
                "Savanna block #{bn} RuleFlags diverged from FeatureSet"
            );
            let expected_cold = RuleFlags::compute_from_digests(
                ctrl.feature_registry(),
                &parent_digests,
                &header_activations,
            )
            .expect("compute cold Savanna rule flags");
            assert_eq!(
                out.rule_flags, expected_cold,
                "Savanna block #{bn} RuleFlags must match cold digest recomputation"
            );
            prev_flags = out.rule_flags;
        } else {
            let parent_digests = legacy.features().activated_digest_set().clone();
            let parent_registry = Arc::clone(legacy.features().registry_arc());
            let (next, traces, _) = legacy
                .apply_block_with_history(&mut db, &mut executor, blk, false)
                .unwrap();
            db.commit_irreversible_with_sync(next.last_irreversible_block_num(), false)
                .unwrap();
            assert_eq!(
                traces
                    .rule_flags
                    .verify_matches_feature_set(next.features()),
                Ok(()),
                "Legacy block #{bn} RuleFlags diverged from FeatureSet"
            );
            let expected_cold = RuleFlags::compute_from_digests(
                &parent_registry,
                &parent_digests,
                &header_activations,
            )
            .expect("compute cold Legacy rule flags");
            assert_eq!(
                traces.rule_flags, expected_cold,
                "Legacy block #{bn} RuleFlags must match cold digest recomputation"
            );

            // Verify exact activation boundary: every feature in `header_activations` flipped from
            // `false` in `prev_flags` (block N - 1) to `true` in `traces.rule_flags` (block N)!
            for digest in &header_activations {
                assert!(
                    !prev_flags.is_digest_active(digest, &parent_registry),
                    "digest {digest} must NOT be active in RuleFlags at block #{} before activation block #{bn}",
                    bn - 1
                );
                assert!(
                    traces.rule_flags.is_digest_active(digest, &parent_registry),
                    "digest {digest} MUST be active in RuleFlags at exact activation block #{bn}"
                );
                if let Some(f) = ProtocolFeature::from_default_digest(digest) {
                    first_active_block.insert(f, bn);
                }
            }
            prev_flags = traces.rule_flags;
            legacy = next;

            if legacy.is_ready_for_savanna() {
                handoff_height = Some(bn);
                let ctrl = SavannaChainController::from_legacy_transition(
                    db,
                    legacy.into_savanna().unwrap(),
                    ExecutionTier::Wasmi,
                )
                .unwrap();
                assert_eq!(
                    ctrl.rule_flags()
                        .verify_matches_feature_set(ctrl.features()),
                    Ok(())
                );
                savanna_ctrl = Some(ctrl);
                break;
            }
        }
    }

    let handoff_bn = handoff_height.expect("must cross legacy -> Savanna handoff");
    let mut ctrl = savanna_ctrl.expect("Savanna controller after handoff");
    for blk in transition_blocks
        .iter()
        .filter(|b| b.block_num() > handoff_bn)
    {
        let bn = blk.block_num();
        let parent_digests = ctrl.features().activated_digest_set().clone();
        let header_activations: Vec<Checksum256> = blk
            .signed_header
            .header
            .validate_and_extract_header_extensions()
            .unwrap()
            .into_iter()
            .flat_map(|ext| match ext {
                HeaderExtension::ProtocolFeatureActivation(pfa) => pfa.protocol_features,
                _ => Vec::new(),
            })
            .collect();
        let raw = blk.to_fc_bytes().unwrap();
        let out = ctrl.apply_block_detailed(&raw).unwrap();
        assert_eq!(
            out.rule_flags.verify_matches_feature_set(ctrl.features()),
            Ok(()),
            "post-handoff Savanna block #{bn} RuleFlags diverged"
        );
        let expected_cold = RuleFlags::compute_from_digests(
            ctrl.feature_registry(),
            &parent_digests,
            &header_activations,
        )
        .expect("compute cold post-handoff rule flags");
        assert_eq!(out.rule_flags, expected_cold);
        prev_flags = out.rule_flags;
    }

    assert_eq!(ctrl.head().block_num, 86);
    assert!(
        first_active_block.contains_key(&ProtocolFeature::PreactivateFeature),
        "must observe exact PREACTIVATE_FEATURE activation boundary"
    );
    assert!(
        first_active_block.contains_key(&ProtocolFeature::Savanna),
        "must observe exact SAVANNA activation boundary"
    );
    assert!(prev_flags.savanna_enabled());
}

fn seed_legacy_genesis_db(
    spec: &ChainSpec,
    replay: &LegacyReplayState,
    slot: BlockSlot,
    initial_key: antelope_primitives::WirePublicKey,
) -> ChainState<MemBackend> {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let genesis_id = replay.block_id();
    let updated_us = spec.timing.slot_to_timestamp_us(slot).unwrap();
    let mut whitelisted_intrinsics: Vec<String> = whitelisted_intrinsics_for_mask(FEAT_GENESIS)
        .into_iter()
        .map(str::to_owned)
        .collect();
    for intrinsic in &spec.extensions.custom_intrinsics {
        if !whitelisted_intrinsics.contains(intrinsic) {
            whitelisted_intrinsics.push(intrinsic.clone());
        }
    }
    whitelisted_intrinsics.sort_unstable();

    let cfg = ChainConfig {
        max_block_net_usage: 1_048_576,
        target_block_net_usage_pct: 1_000,
        max_transaction_net_usage: 524_288,
        base_per_transaction_net_usage: 12,
        net_usage_leeway: 500,
        context_free_discount_net_usage_num: 20,
        context_free_discount_net_usage_den: 100,
        max_block_cpu_usage: 140_000,
        target_block_cpu_usage_pct: 1_000,
        max_transaction_cpu_usage: 105_000,
        min_transaction_cpu_usage: 100,
        max_transaction_lifetime: 3_600,
        deferred_trx_expiration_window: 600,
        max_transaction_delay: 3_888_000,
        max_inline_action_size: 524_288,
        max_inline_action_depth: 4,
        max_authority_depth: 6,
        max_action_return_value_size: 256,
    };
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: Default::default(),
            configuration: cfg,
            chain_id: spec.network.chain_id.0,
            wasm_configuration: {
                let w = WasmConfig::SPRING_DEFAULT;
                StateWasmConfig {
                    max_mutable_global_bytes: w.max_mutable_global_bytes,
                    max_table_elements: w.max_table_elements,
                    max_section_elements: w.max_section_elements,
                    max_linear_memory_init: w.max_linear_memory_init,
                    max_func_local_bytes: w.max_func_local_bytes,
                    max_nested_structures: w.max_nested_structures,
                    max_symbol_bytes: w.max_symbol_bytes,
                    max_module_bytes: w.max_module_bytes,
                    max_code_bytes: w.max_code_bytes,
                    max_pages: w.max_pages,
                    max_call_depth: w.max_call_depth,
                }
            },
        })
        .unwrap();
    state
        .put_dynamic_global_property(&DynamicGlobalPropertyRow {
            global_action_sequence: 0,
        })
        .unwrap();
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: Vec::new(),
            preactivated_protocol_features: Vec::new(),
            whitelisted_intrinsics,
            num_supported_key_types: 2,
        })
        .unwrap();
    state
        .put_block_summary(
            1,
            &BlockSummaryRow {
                block_id: genesis_id.0,
            },
        )
        .unwrap();

    let interval_ms = spec.timing.block_interval_ms.max(1);
    let periods = u32::try_from(60_000u64 / interval_ms).unwrap_or(120).max(1);
    let account_window = u32::try_from((24 * 3_600 * 1_000u64) / interval_ms)
        .unwrap_or(172_800)
        .max(1);
    let contract_rate = Ratio {
        numerator: 99,
        denominator: 100,
    };
    let expand_rate = Ratio {
        numerator: 1_000,
        denominator: 999,
    };
    let rl_cfg = ResourceLimitsConfigRow {
        cpu_limit_parameters: ElasticLimitParameters {
            target: eos_percent(200_000, 1_000),
            max: 200_000,
            periods,
            max_multiplier: 1_000,
            contract_rate,
            expand_rate,
        },
        net_limit_parameters: ElasticLimitParameters {
            target: eos_percent(1_048_576, 1_000),
            max: 1_048_576,
            periods,
            max_multiplier: 1_000,
            contract_rate,
            expand_rate,
        },
        account_cpu_usage_average_window: account_window,
        account_net_usage_average_window: account_window,
    };
    state.put_resource_limits_config(&rl_cfg).unwrap();
    state
        .put_resource_limits_state(&ResourceLimitsStateRow {
            average_block_net_usage: UsageAccumulator::default(),
            average_block_cpu_usage: UsageAccumulator::default(),
            pending_net_usage: 0,
            pending_cpu_usage: 0,
            total_net_weight: 0,
            total_cpu_weight: 0,
            total_ram_bytes: 0,
            virtual_net_limit: rl_cfg.net_limit_parameters.max,
            virtual_cpu_limit: rl_cfg.cpu_limit_parameters.max,
        })
        .unwrap();

    let sys = SystemAccounts::from_identity(&spec.identity).unwrap();
    state
        .set_snapshot_first_permission(sys.system_account.as_u64(), n("owner").as_u64())
        .unwrap();
    put_chain_permission(
        &mut state,
        &ChainPermissionRow {
            parent: 0,
            owner: 0,
            name: 0,
            last_updated: 0,
            last_used: updated_us,
            auth: Authority::default(),
        },
    )
    .unwrap();

    let sys_auth = Authority {
        threshold: 1,
        keys: vec![KeyWeight {
            key: initial_key,
            weight: 1,
        }],
        accounts: Vec::new(),
        waits: Vec::new(),
    };
    let unsatisfiable = Authority {
        threshold: 1,
        keys: Vec::new(),
        accounts: Vec::new(),
        waits: Vec::new(),
    };
    let prods_auth = Authority {
        threshold: 1,
        keys: Vec::new(),
        accounts: vec![PermissionLevelWeight {
            permission: PermissionLevel {
                actor: sys.system_account,
                permission: n("active"),
            },
            weight: 1,
        }],
        waits: Vec::new(),
    };

    for (acct, privileged, owner_auth, active_auth, extras, abi) in [
        (
            sys.system_account,
            true,
            sys_auth.clone(),
            sys_auth,
            vec![],
            SPRING_EOSIO_ABI,
        ),
        (
            sys.null_account,
            false,
            unsatisfiable.clone(),
            unsatisfiable.clone(),
            vec![],
            &[][..],
        ),
        (
            sys.prods_account,
            false,
            unsatisfiable,
            prods_auth.clone(),
            vec![
                (n("prod.major"), n("active"), prods_auth.clone()),
                (n("prod.minor"), n("prod.major"), prods_auth),
            ],
            &[][..],
        ),
    ] {
        state
            .put_account(&AccountRow {
                name: acct.as_u64(),
                creation_date: slot.as_u32(),
                abi: abi.to_vec(),
            })
            .unwrap();
        state
            .put_account_metadata(&AccountMetadataRow {
                name: acct.as_u64(),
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
            &mut state,
            &ChainPermissionRow {
                owner: acct.as_u64(),
                name: n("owner").as_u64(),
                parent: 0,
                last_updated: updated_us,
                last_used: updated_us,
                auth: owner_auth.clone(),
            },
        )
        .unwrap();
        put_chain_permission(
            &mut state,
            &ChainPermissionRow {
                owner: acct.as_u64(),
                name: n("active").as_u64(),
                parent: n("owner").as_u64(),
                last_updated: updated_us,
                last_used: updated_us,
                auth: active_auth.clone(),
            },
        )
        .unwrap();
        for (perm, parent, auth) in extras {
            put_chain_permission(
                &mut state,
                &ChainPermissionRow {
                    owner: acct.as_u64(),
                    name: perm.as_u64(),
                    parent: parent.as_u64(),
                    last_updated: updated_us,
                    last_used: updated_us,
                    auth,
                },
            )
            .unwrap();
        }
        state
            .put_resource_limits(&ResourceLimitsRow {
                owner: acct.as_u64(),
                net_weight: -1,
                cpu_weight: -1,
                ram_bytes: -1,
            })
            .unwrap();
        state
            .put_resource_usage(&ResourceUsageRow {
                owner: acct.as_u64(),
                net_usage: UsageAccumulator::default(),
                cpu_usage: UsageAccumulator::default(),
                ram_usage: 0,
            })
            .unwrap();
        add_pending_ram_usage(
            &mut state,
            acct,
            chain_newaccount_ram_delta(&owner_auth, &active_auth),
            1,
        )
        .unwrap();
    }

    let bs = replay.encode_genesis_checkpoint().unwrap();
    state.put_block_state_raw_staged(bs).unwrap();
    state
        .put_checkpoint_v2_staged(FinalizedCheckpointV2 {
            block_num: 1,
            block_id: genesis_id.0,
            block_time_us: updated_us,
        })
        .unwrap();
    state.flush_uncommitted_to_finalized().unwrap();
    state.set_committed_lib_block_num(1);
    state
}

#[test]
fn codename_uniqueness_and_non_spring_standalone_refusal() {
    // 1. Codename uniqueness: module cannot reuse ANY core codename or another module's codename
    // under a different digest.
    let d1 = synthetic_digest(b"PR7A_CODENAME_DUP_CORE_1");
    let mut b_core = ProtocolFeatureRegistry::builder();
    let err_core = b_core
        .register(ProtocolFeatureRegistration::new(d1, "PREACTIVATE_FEATURE"))
        .expect_err("core codename collision must fail closed");
    assert!(
        matches!(
            err_core,
            FeatureRegistryError::DuplicateCodename {
                ref codename,
                existing_digest,
                new_digest,
            } if codename == "PREACTIVATE_FEATURE"
                && existing_digest == ProtocolFeature::PreactivateFeature.default_digest()
                && new_digest == d1
        ),
        "unexpected error for core codename collision: {err_core:?}"
    );

    let d_mldsa_dup = synthetic_digest(b"PR7A_CODENAME_DUP_CORE_MLDSA");
    let err_mldsa = b_core
        .register(ProtocolFeatureRegistration::new(
            d_mldsa_dup,
            "ALCOR_MLDSA_VERIFY",
        ))
        .expect_err("core gated codename collision must fail closed");
    assert!(matches!(
        err_mldsa,
        FeatureRegistryError::DuplicateCodename { .. }
    ));

    let d_mod_a = synthetic_digest(b"PR7A_CODENAME_MOD_A");
    let d_mod_b = synthetic_digest(b"PR7A_CODENAME_MOD_B");
    let mut b_mod = ProtocolFeatureRegistry::builder();
    b_mod
        .register(ProtocolFeatureRegistration::new(
            d_mod_a,
            "TEST_V0_UNIQUE_CODENAME",
        ))
        .expect("first module codename registration succeeds");
    let err_mod = b_mod
        .register(ProtocolFeatureRegistration::new(
            d_mod_b,
            "TEST_V0_UNIQUE_CODENAME",
        ))
        .expect_err("duplicate module codename must fail closed");
    assert!(
        matches!(
            err_mod,
            FeatureRegistryError::DuplicateCodename {
                ref codename,
                existing_digest,
                new_digest,
            } if codename == "TEST_V0_UNIQUE_CODENAME"
                && existing_digest == d_mod_a
                && new_digest == d_mod_b
        ),
        "unexpected error for duplicate module codename: {err_mod:?}"
    );

    // 2. Standalone Spring-only entry points refuse non-Spring profiles fail-closed (zero silent
    // fallback to Spring).
    let mut non_spring_spec = spring_test_spec();
    non_spring_spec.extensions.profile = "test_v0".parse().expect("valid test_v0 profile id");

    let err_for_spec = ProtocolFeatureRegistry::for_spec(&non_spring_spec)
        .expect_err("for_spec must refuse non-Spring profile");
    assert!(
        matches!(
            err_for_spec,
            FeatureRegistryError::NonSpringStandaloneProfile { ref profile_id }
                if profile_id == "test_v0"
        ),
        "unexpected error from for_spec: {err_for_spec:?}"
    );

    let err_fs = FeatureSet::try_from_spec(&non_spring_spec)
        .expect_err("FeatureSet::try_from_spec must refuse non-Spring profile");
    assert!(matches!(
        err_fs,
        FeatureRegistryError::NonSpringStandaloneProfile { .. }
    ));

    let state = ChainState::new_in_memory(ReversibleLimits::default());
    let err_savanna = match SavannaChainController::from_chain_state(non_spring_spec.clone(), state)
    {
        Ok(_) => panic!("SavannaChainController::from_chain_state must refuse non-Spring profile"),
        Err(err) => err,
    };
    assert!(
        err_savanna.to_string().contains("test_v0"),
        "expected profile id in Savanna refusal: {err_savanna}"
    );

    let key = test_key().public_key();
    let err_leg_gen =
        match LegacyReplayState::from_genesis(non_spring_spec.clone(), BlockSlot::new(10), key) {
            Ok(_) => panic!("LegacyReplayState::from_genesis must refuse non-Spring profile"),
            Err(err) => err,
        };
    assert!(
        err_leg_gen.to_string().contains("test_v0"),
        "expected profile id in LegacyReplayState::from_genesis refusal: {err_leg_gen}"
    );

    let mut empty_state = ChainState::new_in_memory(ReversibleLimits::default());
    let err_leg_cs = match LegacyReplayState::from_chain_state(non_spring_spec, &mut empty_state) {
        Ok(_) => panic!("LegacyReplayState::from_chain_state must refuse non-Spring profile"),
        Err(err) => err,
    };
    assert!(
        err_leg_cs.to_string().contains("test_v0"),
        "expected profile id in LegacyReplayState::from_chain_state refusal: {err_leg_cs}"
    );
}

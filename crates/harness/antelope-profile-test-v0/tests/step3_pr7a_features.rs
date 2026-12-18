//! Step 3 PR 7a — `test_v0` Protocol-Feature Registration, Duplicate Core-Digest Startup Refusal,
//! Explicit `custom_features` Ownership, Activation Effects, and Competing-Fork `RuleFlags`.

use std::path::{Path, PathBuf};

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainPermissionRow, CustomFeaturePolicy, EOSIO_ACCOUNT,
    ExecutionTier, FeatureError, FeatureOwner, FeatureRegistryError, ProduceBlockRequest,
    ProtocolFeature, ProtocolFeatureRegistration, ProtocolFeatureRegistryBuilder,
    SavannaChainController, alcor_mldsa_verify_feature_digest, eos_percent, put_chain_permission,
    well_known_name as n,
};
use antelope_crypto::{
    LocalKeyStore, PrivateKey, bls_public_key_from_secret, bls_secret_key_from_seed,
};
use antelope_finality::{FinalityCore, FinalizerAuthority, FinalizerPolicy};
use antelope_node::{
    ProfileModule, ProfileModuleDescriptor, ProfileRegistry, ProfileRegistryError,
    ProfileValidationError, reject_unclaimed_extension_keys,
};
use antelope_primitives::{
    BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec, Checksum256,
    FcEncode, FcWriter, FinalityExtension, FinalityLeafNode, HeaderExtension, KeyWeight,
    PROFILE_INTERFACE_VERSION, ProducerAuthority, ProducerAuthoritySchedule, ProposerPolicy,
    QcClaim, SavannaValidState,
};
use antelope_profile_test_v0::features::{
    TEST_V0_CUSTOM_FEATURE, TEST_V0_GATED_CUSTOM_FEATURE, TEST_V0_SAMPLE_INTRINSIC,
    test_v0_bootstrap_feature_digest, test_v0_gated_feature_digest, test_v0_sample_feature_digest,
};
use antelope_profile_test_v0::{TEST_V0_MODULE, TEST_V0_PROFILE_ID};
use antelope_state::{
    ChainState, MemBackend, ReversibleLimits,
    types::{
        AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
        DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow, ProtocolStateRow,
        Ratio, ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow,
        ResourceUsageRow, UsageAccumulator, WasmConfig as StateWasmConfig,
    },
};
use antelope_wasm_frontend::{FEAT_ALL, whitelisted_intrinsics_for_mask};

const TEST_V0_GENESIS_SLOT: BlockSlot = BlockSlot(3_000_000);

fn produce_req(
    slot: BlockSlot,
    additional_protocol_feature_activations: Vec<Checksum256>,
) -> ProduceBlockRequest {
    ProduceBlockRequest {
        slot,
        expected_producer: Some(EOSIO_ACCOUNT),
        qc: None,
        qc_proof: None,
        candidate_transactions: Vec::new(),
        additional_protocol_feature_activations,
        max_block_cpu_budget_us: None,
        max_transaction_time_us: None,
        production_deadline: None,
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .to_path_buf()
}

fn test_v0_spec(custom_features: &[&str]) -> ChainSpec {
    let base_toml = std::fs::read_to_string(workspace_root().join("specs/vaulta.toml"))
        .expect("read base spring spec");
    let custom_list = custom_features
        .iter()
        .map(|s| format!("\"{s}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let patched = base_toml
        .replacen("[extensions]", "[extensions]\nprofile = \"test_v0\"", 1)
        .replacen(
            "custom_features = []",
            &format!("custom_features = [{custom_list}]"),
            1,
        );
    ChainSpec::from_toml_str(&patched).expect("parse test_v0 spec")
}

fn producer_key() -> PrivateKey {
    PrivateKey::from_k1_bytes([0x47u8; 32]).unwrap()
}

fn build_test_v0_savanna_state(
    spec: &ChainSpec,
    initial_preactivated: &[Checksum256],
) -> ChainState<MemBackend> {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let key = producer_key();
    let genesis_header = BlockHeader {
        previous: Checksum256::ZERO,
        timestamp: TEST_V0_GENESIS_SLOT,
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
            description: "test-v0-fin-0".into(),
            public_key: bls_public_key_from_secret(&bls_secret_key_from_seed(&[0x66; 32]).unwrap())
                .unwrap(),
            weight: 1,
        }],
    };
    let proposers = ProposerPolicy {
        proposal_time: TEST_V0_GENESIS_SLOT,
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
    let initial_digests: Vec<Checksum256> = ProtocolFeature::ALL
        .into_iter()
        .map(ProtocolFeature::default_digest)
        .collect();
    let mut whitelisted: Vec<String> = whitelisted_intrinsics_for_mask(FEAT_ALL)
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
                TEST_V0_GENESIS_SLOT,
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
    FinalityCore::create_for_genesis_block(genesis_id, TEST_V0_GENESIS_SLOT)
        .fc_encode(&mut w)
        .unwrap();
    let policy_digest = finalizers.digest().unwrap();
    Some(finalizers).fc_encode(&mut w).unwrap();
    Some(proposers).fc_encode(&mut w).unwrap();
    w.write_raw(&[0; 5]);
    1u32.fc_encode(&mut w).unwrap();
    policy_digest.fc_encode(&mut w).unwrap();
    TEST_V0_GENESIS_SLOT.fc_encode(&mut w).unwrap();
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
            preactivated_protocol_features: initial_preactivated.iter().map(|d| d.0).collect(),
            whitelisted_intrinsics: whitelisted,
            num_supported_key_types: 3,
        })
        .unwrap();
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: Default::default(),
            configuration: ChainConfig {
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
            },
            chain_id: spec.network.chain_id.0,
            wasm_configuration: StateWasmConfig::default(),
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

    let updated_us = spec
        .timing
        .slot_to_timestamp_us(TEST_V0_GENESIS_SLOT)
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
    state
        .put_account(&AccountRow {
            name: EOSIO_ACCOUNT.as_u64(),
            creation_date: TEST_V0_GENESIS_SLOT.as_u32(),
            abi: Vec::new(),
        })
        .unwrap();
    state
        .put_account_metadata(&AccountMetadataRow {
            name: EOSIO_ACCOUNT.as_u64(),
            recv_sequence: 0,
            auth_sequence: 0,
            code_sequence: 0,
            abi_sequence: 0,
            code_hash: [0u8; 32],
            last_code_update: 0,
            flags: ACCOUNT_FLAG_PRIVILEGED,
            vm_type: 0,
            vm_version: 0,
        })
        .unwrap();
    put_chain_permission(
        &mut state,
        &ChainPermissionRow {
            owner: EOSIO_ACCOUNT.as_u64(),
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
            owner: EOSIO_ACCOUNT.as_u64(),
            name: n("active").as_u64(),
            parent: n("owner").as_u64(),
            last_updated: updated_us,
            last_used: updated_us,
            auth,
        },
    )
    .unwrap();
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
            ram_usage: 0,
            net_usage: UsageAccumulator::default(),
            cpu_usage: UsageAccumulator::default(),
        })
        .unwrap();
    state.flush_uncommitted_to_finalized().unwrap();
    state.set_committed_lib_block_num(1);
    state
}

struct CoreHijackModule {
    profile_id: &'static str,
    target_digest: Checksum256,
}

impl ProfileModule for CoreHijackModule {
    fn descriptor(&self) -> ProfileModuleDescriptor {
        ProfileModuleDescriptor {
            profile_id: self.profile_id,
            module_name: "rogue-core-hijack",
            module_version: "0.1.0",
            interface_version: PROFILE_INTERFACE_VERSION,
            storage_schema_version: 1,
        }
    }

    fn storage_schema(&self) -> antelope_node::ProfileStorageSchema {
        antelope_node::ProfileStorageSchema::SPRING
    }

    fn snapshot_schema(&self) -> antelope_node::ProfileSnapshotSchema {
        antelope_node::ProfileSnapshotSchema::SPRING
    }

    fn validate_spec(&self, spec: &ChainSpec) -> Result<(), ProfileValidationError> {
        reject_unclaimed_extension_keys(self.profile_id, spec, &[])
    }

    fn register_protocol_features(
        &self,
        registry: &mut ProtocolFeatureRegistryBuilder,
    ) -> Result<(), FeatureRegistryError> {
        let mut reg = ProtocolFeatureRegistration::new(self.target_digest, "HIJACKED_CORE_FEATURE");
        reg.preactivation_required = false;
        registry.register(reg).map(|_| ())
    }

    fn custom_feature_policy(&self) -> CustomFeaturePolicy {
        CustomFeaturePolicy::AllowOnly(Default::default())
    }

    fn ship_tables(&self) -> antelope_node::ProfileShipTables {
        antelope_node::ProfileShipTables::NONE
    }

    fn native_action_overrides(&self) -> antelope_node::ProfileNativeActionOverrides {
        antelope_node::ProfileNativeActionOverrides::NONE
    }

    fn action_hooks(&self) -> antelope_node::ProfileActionHooks {
        antelope_node::ProfileActionHooks::NONE
    }
}

#[test]
fn duplicate_core_digest_registration_fails_closed_at_profile_registry_startup() {
    let core_targets = [
        ProtocolFeature::PreactivateFeature.default_digest(),
        ProtocolFeature::ReplaceDeferred.default_digest(),
        ProtocolFeature::WebauthnKey.default_digest(),
        ProtocolFeature::DisableDeferredTrxsStage2.default_digest(),
        ProtocolFeature::Savanna.default_digest(),
        ProtocolFeature::PqSignatures.default_digest(),
        ProtocolFeature::PqSavannaFinality.default_digest(),
        ProtocolFeature::ModernCryptoV2.default_digest(),
        alcor_mldsa_verify_feature_digest(),
    ];
    for digest in core_targets {
        let rogue = CoreHijackModule {
            profile_id: "rogue_v0",
            target_digest: digest,
        };
        let err = ProfileRegistry::new(&[&rogue])
            .expect_err("ProfileRegistry::new must fail closed when a module claims a core digest");
        assert!(
            matches!(
                err,
                ProfileRegistryError::FeatureRegistry {
                    profile_id: "rogue_v0",
                    ref source,
                    ..
                } if matches!(
                    source.as_ref(),
                    FeatureRegistryError::CoreOwnedDigest { digest: d, .. } if *d == digest
                )
            ),
            "unexpected error for core digest {digest}: {err}"
        );
    }
}

#[test]
fn test_v0_explicit_custom_features_ownership_and_spring_isolation() {
    let registry = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("register test_v0");

    // 1. Declared `test_v0` custom feature succeeds and is bound into the startup feature registry.
    let ok_spec = test_v0_spec(&[TEST_V0_CUSTOM_FEATURE]);
    let resolved = registry
        .resolve_spec(&ok_spec)
        .expect("declared test_v0 custom feature accepted");
    assert_eq!(resolved.profile_id(), TEST_V0_PROFILE_ID);
    let feature_reg = registry
        .build_feature_registry(resolved, &ok_spec)
        .expect("build test_v0 feature registry");
    assert_eq!(feature_reg.profile_feature_count(), 3);
    assert!(
        feature_reg
            .enabled_custom_features()
            .contains(TEST_V0_CUSTOM_FEATURE)
    );
    assert_eq!(
        feature_reg
            .get_by_digest(&test_v0_sample_feature_digest())
            .expect("sample feature registered")
            .owner(),
        FeatureOwner::Profile
    );

    // 2. Undeclared custom feature fails closed under `test_v0`'s explicit AllowOnly policy.
    let bad_spec = test_v0_spec(&["unowned_custom_feature"]);
    let err = registry
        .resolve_spec(&bad_spec)
        .expect_err("unowned custom feature must fail closed for test_v0");
    assert!(
        matches!(
            err,
            ProfileRegistryError::FeatureRegistry {
                profile_id: TEST_V0_PROFILE_ID,
                ref source,
                ..
            } if matches!(
                source.as_ref(),
                FeatureRegistryError::DisallowedCustomFeature { feature, .. }
                    if feature == "unowned_custom_feature"
            )
        ),
        "unexpected error: {err}"
    );

    // 3. Built-in `"spring"` profile MUST NOT recognize `test_v0` protocol feature digests.
    let spring_spec =
        ChainSpec::from_toml_file(workspace_root().join("specs/vaulta.toml")).unwrap();
    let spring_resolved = registry.resolve_spec(&spring_spec).unwrap();
    assert!(spring_resolved.is_spring());
    let spring_feature_reg = registry
        .build_feature_registry(spring_resolved, &spring_spec)
        .unwrap();
    assert_eq!(spring_feature_reg.profile_feature_count(), 0);
    assert!(
        spring_feature_reg
            .get_by_digest(&test_v0_sample_feature_digest())
            .is_none()
    );
    assert!(
        spring_feature_reg
            .get_by_digest(&test_v0_bootstrap_feature_digest())
            .is_none()
    );
}

#[test]
fn test_v0_non_spring_feature_activation_effect_and_competing_forks_rule_flags() {
    let registry = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("register test_v0");
    let spec = test_v0_spec(&[TEST_V0_CUSTOM_FEATURE, TEST_V0_GATED_CUSTOM_FEATURE]);
    let resolved = registry.resolve_spec(&spec).expect("resolve test_v0 spec");
    let feature_reg = registry
        .build_feature_registry(resolved, &spec)
        .expect("build test_v0 feature registry");

    let sample_digest = test_v0_sample_feature_digest();
    let bootstrap_digest = test_v0_bootstrap_feature_digest();
    let gated_digest = test_v0_gated_feature_digest();
    let sample_token = feature_reg
        .rule_flag_token(&sample_digest)
        .expect("sample token");
    let bootstrap_token = feature_reg
        .rule_flag_token(&bootstrap_digest)
        .expect("bootstrap token");

    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(producer_key());

    // 1. Verify dependency & preactivation enforcement for `test_v0` non-Spring features:
    //    `gated_digest` depends on `sample_digest`; activating `gated_digest` before `sample_digest`
    //    must fail closed identically to Spring features.
    let tv0_admission = std::sync::Arc::new(
        antelope_chain::ActionAdmissionRegistry::from_profile_hooks(
            TEST_V0_PROFILE_ID,
            antelope_profile_test_v0::TEST_V0_MODULE_VERSION,
            antelope_state::SlotMap::spring(),
            antelope_chain::ProfileActionHooks::NONE,
        )
        .unwrap(),
    );
    let state_preact = build_test_v0_savanna_state(&spec, &[sample_digest]);
    let mut ctrl = SavannaChainController::from_chain_state_with_feature_registry(
        spec.clone(),
        state_preact,
        ExecutionTier::Wasmi,
        None,
        feature_reg.clone(),
    )
    .unwrap()
    .with_action_admission_registry(std::sync::Arc::clone(&tv0_admission))
    .unwrap();
    ctrl.set_emit_ship_deltas(false);
    assert_eq!(
        ctrl.features()
            .validate_preactivate(&gated_digest, 100, &[], &[]),
        Err(FeatureError::MissingDigestDependency {
            digest: gated_digest,
            dependency: sample_digest,
        })
    );
    assert!(ctrl.features().requires_preactivation(&sample_digest));
    assert!(!ctrl.features().requires_preactivation(&bootstrap_digest));
    assert!(!ctrl.rule_flags().is_token_active(sample_token));
    assert!(!ctrl.rule_flags().is_token_active(bootstrap_token));

    // Produce block #2 on Fork A: activates preactivated `sample_digest` (runs registered effect
    // adding `TEST_V0_SAMPLE_INTRINSIC` to `whitelisted_intrinsics`).
    let slot_a2 = BlockSlot(TEST_V0_GENESIS_SLOT.as_u32() + 1);
    let prod_a2 = ctrl
        .produce_block(produce_req(slot_a2, Vec::new()), &signer, None)
        .expect("produce test_v0 Fork A block #2 activating sample feature");
    assert!(prod_a2.detailed.rule_flags.is_token_active(sample_token));
    assert!(!prod_a2.detailed.rule_flags.is_token_active(bootstrap_token));
    assert_eq!(
        prod_a2
            .detailed
            .rule_flags
            .verify_matches_feature_set(ctrl.features()),
        Ok(())
    );
    let ps_a2 = ctrl.state().get_protocol_state().unwrap().unwrap();
    assert!(
        ps_a2
            .whitelisted_intrinsics
            .iter()
            .any(|s| s == TEST_V0_SAMPLE_INTRINSIC),
        "test_v0 sample feature activation effect must add intrinsic inside BlockSession"
    );
    assert_eq!(ps_a2.num_supported_key_types, 3);

    // 2. Competing fork at the EXACT same block height #2 from an identical common parent
    //    (without `sample_digest` preactivated): Fork B activates `bootstrap_digest` (bumping
    //    `num_supported_key_types` to 4), while Fork C activates neither.
    let state_common = build_test_v0_savanna_state(&spec, &[]);
    let mut ctrl_b = SavannaChainController::from_chain_state_with_feature_registry(
        spec.clone(),
        state_common,
        ExecutionTier::Wasmi,
        None,
        feature_reg.clone(),
    )
    .unwrap()
    .with_action_admission_registry(std::sync::Arc::clone(&tv0_admission))
    .unwrap();
    ctrl_b.set_emit_ship_deltas(false);
    let slot_b2 = BlockSlot(TEST_V0_GENESIS_SLOT.as_u32() + 2);
    let prod_b2 = ctrl_b
        .produce_block(produce_req(slot_b2, vec![bootstrap_digest]), &signer, None)
        .expect("produce test_v0 Fork B block #2 activating bootstrap feature");

    let state_c = build_test_v0_savanna_state(&spec, &[]);
    let mut ctrl_c = SavannaChainController::from_chain_state_with_feature_registry(
        spec.clone(),
        state_c,
        ExecutionTier::Wasmi,
        None,
        feature_reg.clone(),
    )
    .unwrap()
    .with_action_admission_registry(std::sync::Arc::clone(&tv0_admission))
    .unwrap();
    ctrl_c.set_emit_ship_deltas(false);
    let slot_c2 = BlockSlot(TEST_V0_GENESIS_SLOT.as_u32() + 3);
    let prod_c2 = ctrl_c
        .produce_block(produce_req(slot_c2, Vec::new()), &signer, None)
        .expect("produce test_v0 Fork C block #2 with no activations");

    // Apply Fork B #2, pop back to #1, apply Fork C #2 on one controller to verify zero bleed.
    let state_switch = build_test_v0_savanna_state(&spec, &[]);
    let mut ctrl_switch = SavannaChainController::from_chain_state_with_feature_registry(
        spec,
        state_switch,
        ExecutionTier::Wasmi,
        None,
        feature_reg,
    )
    .unwrap()
    .with_action_admission_registry(tv0_admission)
    .unwrap();
    ctrl_switch.set_emit_ship_deltas(false);

    let out_b2 = ctrl_switch
        .apply_block_detailed(&prod_b2.raw_signed_block)
        .expect("apply Fork B #2");
    assert_eq!(out_b2.outcome.block_num, 2);
    assert!(out_b2.rule_flags.is_token_active(bootstrap_token));
    assert!(!out_b2.rule_flags.is_token_active(sample_token));
    assert_eq!(
        out_b2
            .rule_flags
            .verify_matches_feature_set(ctrl_switch.features()),
        Ok(())
    );
    assert_eq!(
        ctrl_switch
            .state()
            .get_protocol_state()
            .unwrap()
            .unwrap()
            .num_supported_key_types,
        4
    );

    // Pop height #2 and apply Fork C at the EXACT same height #2.
    assert_eq!(
        ctrl_switch.pop_head_block().unwrap().map(|(bn, _)| bn),
        Some(2)
    );
    assert!(!ctrl_switch.rule_flags().is_token_active(bootstrap_token));
    assert_eq!(
        ctrl_switch
            .state()
            .get_protocol_state()
            .unwrap()
            .unwrap()
            .num_supported_key_types,
        3
    );

    let out_c2 = ctrl_switch
        .apply_block_detailed(&prod_c2.raw_signed_block)
        .expect("apply Fork C #2 at same height #2");
    assert_eq!(out_c2.outcome.block_num, 2);
    assert!(!out_c2.rule_flags.is_token_active(bootstrap_token));
    assert!(!out_c2.rule_flags.is_token_active(sample_token));
    assert_ne!(out_b2.rule_flags, out_c2.rule_flags);
    assert_eq!(
        out_c2
            .rule_flags
            .verify_matches_feature_set(ctrl_switch.features()),
        Ok(())
    );
    assert_eq!(
        ctrl_switch
            .state()
            .get_protocol_state()
            .unwrap()
            .unwrap()
            .num_supported_key_types,
        3
    );
}

#[test]
fn non_spring_test_v0_spec_refused_by_standalone_and_profile_fallback_wrappers() {
    let profile_registry =
        ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("build test_v0 profile registry");
    let spec = test_v0_spec(&[TEST_V0_CUSTOM_FEATURE]);
    let resolved = profile_registry
        .resolve_spec(&spec)
        .expect("resolve test_v0 spec");

    // 1. ProtocolFeatureRegistry::for_spec refuses test_v0 fail-closed.
    let err = antelope_chain::ProtocolFeatureRegistry::for_spec(&spec)
        .expect_err("for_spec must refuse non-Spring test_v0 spec");
    assert!(
        matches!(
            err,
            FeatureRegistryError::NonSpringStandaloneProfile { ref profile_id }
                if profile_id == "test_v0"
        ),
        "unexpected for_spec error: {err:?}"
    );

    // 2. SavannaChainController::from_chain_state refuses test_v0 fail-closed.
    let empty_state = ChainState::new_in_memory(ReversibleLimits::default());
    let err_savanna = match SavannaChainController::from_chain_state(spec.clone(), empty_state) {
        Ok(_) => panic!("SavannaChainController::from_chain_state must refuse test_v0"),
        Err(err) => err,
    };
    assert!(
        err_savanna.to_string().contains("test_v0"),
        "expected test_v0 refusal from SavannaChainController::from_chain_state: {err_savanna}"
    );

    // 3. LegacyReplayState::from_genesis refuses test_v0 fail-closed.
    let err_legacy = match antelope_chain::legacy_dpos::LegacyReplayState::from_genesis(
        spec.clone(),
        BlockSlot::new(10),
        PrivateKey::from_k1_bytes([0x31u8; 32])
            .unwrap()
            .public_key(),
    ) {
        Ok(_) => panic!("LegacyReplayState::from_genesis must refuse test_v0"),
        Err(err) => err,
    };
    assert!(
        err_legacy.to_string().contains("test_v0"),
        "expected test_v0 refusal from LegacyReplayState::from_genesis: {err_legacy}"
    );

    // 4. Node-level profile-taking wrappers without an explicit feature registry refuse test_v0
    // fail-closed instead of silently falling back to Spring.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(async {
        let node_cfg = antelope_node::node_runtime::NodeRuntimeConfig {
            chain_id: spec.network.chain_id,
            spec: spec.clone(),
            allow_chain_id_override: false,
            snapshot: Some("nonexistent.bin".to_owned()),
            genesis_json: None,
            genesis_finalizer_keys: Vec::new(),
            reset_from_snapshot: false,
            snapshot_sha256: None,
            allow_insecure_http: false,
            backend: antelope_node::replay::ReplayBackendKind::Mem,
            data_dir: std::path::PathBuf::from("nonexistent-data-dir"),
            redb_path: None,
            mdbx_path: None,
            engine: ExecutionTier::Wasmi,
            p2p_listen: None,
            p2p_peers: Vec::new(),
            p2p_suppress_tx_gossip: false,
            p2p_tx_isolated_peers: Vec::new(),
            http_listen: None,
            ship_listen: None,
            ship_dir: None,
            monitor_listen: None,
            deep_api: None,
            wormdb: None,
            state_commitment_hook: false,
            finality_data_history: true,
            ship_retain_blocks: 0,
            snapshot_dir: None,
            snapshot_interval_blocks: None,
            enable_admin_snapshot_api: false,
            io_timeout: std::time::Duration::from_secs(5),
            max_frame_bytes: antelope_node::p2p::DEFAULT_MAX_FRAME_BYTES,
            sync_batch_size: 16,
            contracts_console: false,
            p2p_keepalive_interval: std::time::Duration::from_secs(30),
            p2p_max_messages_per_sec_per_peer:
                antelope_node::p2p_server::DEFAULT_MAX_MESSAGES_PER_SEC_PER_PEER,
            p2p_inbound_admission: Default::default(),
            vote_threads: 0,
        };
        let err_node =
            match antelope_node::node_runtime::NodeRuntime::start_with_profile_and_storage(
                node_cfg,
                antelope_node::producer::ProducerNodeConfig::default(),
                antelope_node::node_runtime::NodeStorageConfig::default(),
                resolved,
            )
            .await
            {
                Ok(_) => panic!("NodeRuntime::start_with_profile_and_storage must refuse test_v0"),
                Err(err) => err,
            };
        assert!(
            err_node.to_string().contains("test_v0"),
            "expected test_v0 refusal from NodeRuntime::start_with_profile_and_storage: {err_node}"
        );

        let replay_cfg = antelope_node::replay::ReplayConfig {
            spec: spec.clone(),
            chain_id: spec.network.chain_id,
            allow_chain_id_override: false,
            snapshot: "nonexistent.bin".to_owned(),
            snapshot_sha256: None,
            allow_insecure_http: false,
            backend: antelope_node::replay::ReplayBackendKind::Mem,
            redb_path: None,
            mdbx_path: None,
            temp_dir: None,
            snapshot_sort_memory_mb: None,
            engine: ExecutionTier::Wasmi,
            source: None,
            max_blocks: Some(0),
            end_block: None,
            export_snapshot: None,
            compare_snapshot: None,
            strict_code_meta: false,
            deltas_out: None,
            tx_access_log: None,
            verify_ship_deltas: None,
            json_report: None,
            timeout: std::time::Duration::from_secs(5),
            max_frame_bytes: 16 * 1024 * 1024,
            sync_batch_size: 100,
            max_rpc_response_bytes: None,
            contracts_console: false,
            disk_guard: antelope_node::disk_guard::DiskGuardConfig::default(),
        };
        let err_replay = antelope_node::replay::run_replay_with_profile(replay_cfg, resolved)
            .await
            .expect_err("replay::run_replay_with_profile must refuse test_v0");
        assert!(
            err_replay.to_string().contains("test_v0"),
            "expected test_v0 refusal from replay::run_replay_with_profile: {err_replay}"
        );

        let shadow_cfg = antelope_node::shadow::ShadowConfig {
            spec: spec.clone(),
            chain_id: spec.network.chain_id,
            allow_chain_id_override: false,
            snapshot: "nonexistent.bin".to_owned(),
            snapshot_sha256: None,
            allow_insecure_http: false,
            backend: antelope_node::replay::ReplayBackendKind::Mem,
            redb_path: None,
            mdbx_path: None,
            temp_dir: None,
            engine: ExecutionTier::Wasmi,
            p2p_peer: "127.0.0.1:9876".to_owned(),
            reference_rpc: "http://127.0.0.1:8888".to_owned(),
            max_blocks: Some(0),
            end_block: None,
            check_every_n_blocks: 10,
            check_accounts: Vec::new(),
            check_currency_code: "eosio.token".to_owned(),
            check_currency_symbol: None,
            check_tables: Vec::new(),
            require_tip_state_match: true,
            export_snapshot: None,
            json_report: None,
            timeout: std::time::Duration::from_secs(5),
            max_frame_bytes: 16 * 1024 * 1024,
            sync_batch_size: 100,
            max_rpc_response_bytes: None,
            contracts_console: false,
        };
        let err_shadow = antelope_node::shadow::run_shadow_with_profile(shadow_cfg, resolved)
            .await
            .expect_err("shadow::run_shadow_with_profile must refuse test_v0");
        assert!(
            err_shadow.to_string().contains("test_v0"),
            "expected test_v0 refusal from shadow::run_shadow_with_profile: {err_shadow}"
        );
    });
}

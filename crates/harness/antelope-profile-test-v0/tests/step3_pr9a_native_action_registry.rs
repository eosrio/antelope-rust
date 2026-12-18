//! Step 3 PR 9a — `test_v0` Declared Native Action Override Integration Tests.
//!
//! Verifies end-to-end across `ProfileRegistry`, `SavannaChainController`, and `NodeRuntime`:
//! 1. Startup refusal on undeclared handler, non-core declaration, duplicate declaration/handler,
//!    and missing handler via `ProfileRegistry::new`.
//! 2. Once-per-startup log listing active overrides with profile, action name, and module version
//!    (and zero override lines under Spring even with `test_v0` compiled in).
//! 3. Profile isolation: with `test_v0` compiled in and Spring active, core `setabi` runs; under
//!    `test_v0`, the declared `setabi` override runs across speculative, dry-run, produce, and
//!    replay/apply paths, respects core read-only disallow, and reads protocol rules from `RuleFlags`.
//! 4. Live `NodeRuntime` stops the node as a local fault (populating `critical_failure()`, waking
//!    `wait_for_drain_exit()` with `Err`, and surfacing the fault from `wait_stopped()`) when a
//!    profile native action override panics during `apply_raw_block` or `push_transaction`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainError, ChainPermissionRow, CustomFeaturePolicy,
    EOSIO_ACCOUNT, ExecutionTier, FeatureRegistryError, NATIVE_ACTION_SETABI, NativeActionContext,
    NativeActionOutput, NativeActionOverride, NativeActionRegistry, NativeActionRegistryError,
    ProduceBlockRequest, ProfileNativeActionOverrides, ProfileShipTables, ProtocolFeature,
    ProtocolFeatureRegistryBuilder, SavannaChainController, SpeculativeTrxOptions, eos_percent,
    put_chain_permission, well_known_name as n,
};
use antelope_crypto::{
    LocalKeyStore, PrivateKey, bls_public_key_from_secret, bls_secret_key_from_seed,
};
use antelope_finality::{FinalityCore, FinalizerAuthority, FinalizerPolicy};
use antelope_node::config::NodeStorageConfig;
use antelope_node::node_runtime::{NodeRuntime, NodeRuntimeConfig};
use antelope_node::p2p::DEFAULT_MAX_FRAME_BYTES;
use antelope_node::replay::ReplayBackendKind;
use antelope_node::{
    ProfileModule, ProfileModuleDescriptor, ProfileRegistry, ProfileRegistryError,
    ProfileSnapshotSchema, ProfileStorageSchema, ProfileValidationError,
    reject_unclaimed_extension_keys,
};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FcEncode, FcWriter, FinalityExtension, FinalityLeafNode,
    HeaderExtension, KeyWeight, Name, PROFILE_INTERFACE_VERSION, PackedTransaction,
    PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule, ProposerPolicy, QcClaim,
    SavannaValidState, SignedTransaction, Transaction, TransactionHeader, VarUint32,
};
use antelope_profile_test_v0::features::test_v0_sample_feature_digest;
use antelope_profile_test_v0::native_actions::{
    TEST_V0_FEATURE_FORBIDDEN_ABI_PREFIX, TEST_V0_FORBIDDEN_ABI_PREFIX,
    TEST_V0_OVERRIDDEN_NATIVE_ACTION,
};
use antelope_profile_test_v0::{TEST_V0_MODULE, TEST_V0_MODULE_VERSION, TEST_V0_PROFILE_ID};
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

const GENESIS_SLOT: BlockSlot = BlockSlot(4_100_000);

const SPRING_TEST_SPEC_TOML: &str = r#"[network]
name = "spring-test"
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

fn spring_spec() -> ChainSpec {
    ChainSpec::from_toml_str(SPRING_TEST_SPEC_TOML).expect("parse spring test spec")
}

fn test_v0_spec() -> ChainSpec {
    let patched =
        SPRING_TEST_SPEC_TOML.replacen("[extensions]", "[extensions]\nprofile = \"test_v0\"", 1);
    ChainSpec::from_toml_str(&patched).expect("parse test_v0 spec")
}

fn custom_profile_spec(profile_id: &str) -> ChainSpec {
    let patched = SPRING_TEST_SPEC_TOML.replacen(
        "[extensions]",
        &format!("[extensions]\nprofile = \"{profile_id}\""),
        1,
    );
    ChainSpec::from_toml_str(&patched).expect("parse custom profile spec")
}

fn producer_key() -> PrivateKey {
    PrivateKey::from_k1_bytes([0x61u8; 32]).unwrap()
}

fn alice_key() -> PrivateKey {
    PrivateKey::from_k1_bytes([0x62u8; 32]).unwrap()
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
            ram_usage: 0,
        })
        .unwrap();
}

fn build_savanna_state(
    spec: &ChainSpec,
    initial_preactivated: &[Checksum256],
) -> (ChainState<MemBackend>, Checksum256) {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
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
    let finalizers = FinalizerPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinalizerAuthority {
            description: "fin-0".into(),
            public_key: bls_public_key_from_secret(&bls_secret_key_from_seed(&[0x67; 32]).unwrap())
                .unwrap(),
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
                GENESIS_SLOT,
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
    FinalityCore::create_for_genesis_block(genesis_id, GENESIS_SLOT)
        .fc_encode(&mut w)
        .unwrap();
    let policy_digest = finalizers.digest().unwrap();
    Some(finalizers).fc_encode(&mut w).unwrap();
    Some(proposers).fc_encode(&mut w).unwrap();
    w.write_raw(&[0; 5]);
    1u32.fc_encode(&mut w).unwrap();
    policy_digest.fc_encode(&mut w).unwrap();
    GENESIS_SLOT.fc_encode(&mut w).unwrap();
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
        account_cpu_usage_average_window: 86_400,
        account_net_usage_average_window: 86_400,
    };
    state.put_resource_limits_config(&rl_cfg).unwrap();
    state
        .put_resource_limits_state(&ResourceLimitsStateRow {
            average_block_net_usage: UsageAccumulator::default(),
            average_block_cpu_usage: UsageAccumulator::default(),
            pending_net_usage: 0,
            pending_cpu_usage: 0,
            total_net_weight: 200_000,
            total_cpu_weight: 200_000,
            total_ram_bytes: 64 * 1024 * 1024,
            virtual_net_limit: 1_048_576,
            virtual_cpu_limit: 200_000,
        })
        .unwrap();

    seed_account(&mut state, EOSIO_ACCOUNT, &single_key_auth(&prod_key), true);
    seed_account(
        &mut state,
        n("alice"),
        &single_key_auth(&alice_key()),
        false,
    );
    seed_account(
        &mut state,
        n("eosio.prods"),
        &single_key_auth(&prod_key),
        false,
    );
    (state, genesis_id)
}

fn make_setabi_tx(
    spec: &ChainSpec,
    ref_block_num: u16,
    ref_block_id: Checksum256,
    slot: BlockSlot,
    account: Name,
    abi: &[u8],
    key: &PrivateKey,
) -> PackedTransaction {
    let mut w = FcWriter::new();
    account.fc_encode(&mut w).unwrap();
    abi.to_vec().fc_encode(&mut w).unwrap();
    let act = Action {
        account: EOSIO_ACCOUNT,
        name: NATIVE_ACTION_SETABI,
        authorization: vec![PermissionLevel {
            actor: account,
            permission: n("active"),
        }],
        data: w.into_bytes(),
    };
    let time_us = spec.timing.slot_to_timestamp_us(slot).unwrap();
    let expiration = u32::try_from((time_us / 1_000_000) + 600).unwrap();
    let ref_block_prefix = u32::from_le_bytes(ref_block_id.0[8..12].try_into().unwrap());
    let trx = Transaction {
        header: TransactionHeader {
            expiration,
            ref_block_num,
            ref_block_prefix,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        },
        context_free_actions: Vec::new(),
        actions: vec![act],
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

fn producer_signer() -> LocalKeyStore {
    let mut store = LocalKeyStore::new();
    store.insert_block_key(producer_key());
    store
}

struct OverrideProbeModule {
    desc: ProfileModuleDescriptor,
    overrides: ProfileNativeActionOverrides,
}

impl ProfileModule for OverrideProbeModule {
    fn descriptor(&self) -> ProfileModuleDescriptor {
        self.desc
    }

    fn storage_schema(&self) -> ProfileStorageSchema {
        ProfileStorageSchema::SPRING
    }

    fn snapshot_schema(&self) -> ProfileSnapshotSchema {
        ProfileSnapshotSchema::SPRING
    }

    fn validate_spec(&self, spec: &ChainSpec) -> Result<(), ProfileValidationError> {
        reject_unclaimed_extension_keys(self.desc.profile_id, spec, &[])
    }

    fn register_protocol_features(
        &self,
        _registry: &mut ProtocolFeatureRegistryBuilder,
    ) -> Result<(), FeatureRegistryError> {
        Ok(())
    }

    fn custom_feature_policy(&self) -> CustomFeaturePolicy {
        CustomFeaturePolicy::InheritDeclared
    }

    fn ship_tables(&self) -> ProfileShipTables {
        ProfileShipTables::NONE
    }

    fn native_action_overrides(&self) -> ProfileNativeActionOverrides {
        self.overrides
    }

    fn action_hooks(&self) -> antelope_node::ProfileActionHooks {
        antelope_node::ProfileActionHooks::NONE
    }
}

fn delegate_handler(
    ctx: &mut NativeActionContext<'_>,
    act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    ctx.invoke_core_handler(act)
}

fn panicking_setabi(
    _ctx: &mut NativeActionContext<'_>,
    _act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    panic!("node_runtime local fault panic in native override");
}

#[test]
fn profile_registry_startup_fails_closed_on_invalid_native_action_overrides() {
    let base_desc = ProfileModuleDescriptor {
        profile_id: "probe_v0",
        module_name: "probe-module",
        module_version: "0.2.0",
        interface_version: PROFILE_INTERFACE_VERSION,
        storage_schema_version: 1,
    };

    const ONE_DELEGATE: &[NativeActionOverride] =
        &[NativeActionOverride::new("setabi", delegate_handler)];
    const TWO_DELEGATES: &[NativeActionOverride] = &[
        NativeActionOverride::new("setabi", delegate_handler),
        NativeActionOverride::new("setabi", delegate_handler),
    ];

    // 1. Handler without a declaration.
    let undeclared = OverrideProbeModule {
        desc: base_desc,
        overrides: ProfileNativeActionOverrides {
            declared_overrides: &[],
            overrides: ONE_DELEGATE,
        },
    };
    assert!(matches!(
        ProfileRegistry::new(&[&undeclared]),
        Err(ProfileRegistryError::InvalidNativeActionOverrides { ref source, .. })
            if matches!(**source, NativeActionRegistryError::UndeclaredOverride { action_name: "setabi", .. })
    ));

    // 2. Declaration for a non-core name.
    let non_core = OverrideProbeModule {
        desc: base_desc,
        overrides: ProfileNativeActionOverrides {
            declared_overrides: &["transfer"],
            overrides: &[],
        },
    };
    assert!(matches!(
        ProfileRegistry::new(&[&non_core]),
        Err(ProfileRegistryError::InvalidNativeActionOverrides { ref source, .. })
            if matches!(**source, NativeActionRegistryError::NotCoreNativeAction { action_name: "transfer", .. })
    ));

    // 3. Duplicate declaration.
    let dup_decl = OverrideProbeModule {
        desc: base_desc,
        overrides: ProfileNativeActionOverrides {
            declared_overrides: &["setabi", "setabi"],
            overrides: ONE_DELEGATE,
        },
    };
    assert!(matches!(
        ProfileRegistry::new(&[&dup_decl]),
        Err(ProfileRegistryError::InvalidNativeActionOverrides { ref source, .. })
            if matches!(**source, NativeActionRegistryError::DuplicateOverrideDeclaration { action_name: "setabi", .. })
    ));

    // 4. Duplicate handler.
    let dup_handler = OverrideProbeModule {
        desc: base_desc,
        overrides: ProfileNativeActionOverrides {
            declared_overrides: &["setabi"],
            overrides: TWO_DELEGATES,
        },
    };
    assert!(matches!(
        ProfileRegistry::new(&[&dup_handler]),
        Err(ProfileRegistryError::InvalidNativeActionOverrides { ref source, .. })
            if matches!(**source, NativeActionRegistryError::DuplicateOverrideHandler { action_name: "setabi", .. })
    ));

    // 5. Declared override missing its handler.
    let missing = OverrideProbeModule {
        desc: base_desc,
        overrides: ProfileNativeActionOverrides {
            declared_overrides: &["setabi"],
            overrides: &[],
        },
    };
    assert!(matches!(
        ProfileRegistry::new(&[&missing]),
        Err(ProfileRegistryError::InvalidNativeActionOverrides { ref source, .. })
            if matches!(**source, NativeActionRegistryError::MissingOverrideHandler { action_name: "setabi", .. })
    ));
}

#[derive(Clone, Default)]
struct CaptureSink(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for CaptureSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn capture_profile_banner(
    registry: &ProfileRegistry<'_>,
    resolved: antelope_node::ResolvedProfile,
) -> String {
    let sink = CaptureSink::default();
    let writer = sink.clone();
    let subscriber = antelope_node::logging::build_single_writer_subscriber(
        antelope_node::logging::LogFormat::Compact,
        tracing_subscriber::EnvFilter::new("info"),
        move || writer.clone(),
        false,
    );
    tracing::subscriber::with_default(subscriber, || registry.log_startup_banner(resolved));
    String::from_utf8(sink.0.lock().unwrap().clone()).expect("utf8 log")
}

#[test]
fn startup_banner_logs_active_overrides_once_with_profile_action_and_version() {
    let registry = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("register test_v0");

    // 1. Under built-in Spring (even with `test_v0` compiled in): ZERO override lines.
    let spring_resolved = registry
        .resolve_spec(&spring_spec())
        .expect("resolve spring");
    let spring_log = capture_profile_banner(&registry, spring_resolved);
    assert!(
        !spring_log.contains("NATIVE ACTION OVERRIDE"),
        "Spring banner must emit zero native action override lines: {spring_log}"
    );

    // 2. Under `test_v0`: EXACTLY ONE override line naming profile, action, and module version.
    let tv0_resolved = registry
        .resolve_spec(&test_v0_spec())
        .expect("resolve test_v0");
    let tv0_log = capture_profile_banner(&registry, tv0_resolved);
    let override_lines: Vec<&str> = tv0_log
        .lines()
        .filter(|line| line.contains("NATIVE ACTION OVERRIDE"))
        .collect();
    assert_eq!(override_lines.len(), 1, "{tv0_log}");
    let line = override_lines[0];
    assert!(
        line.contains(&format!("profile={TEST_V0_PROFILE_ID}")),
        "missing profile in log: {line}"
    );
    assert!(
        line.contains(&format!("action={TEST_V0_OVERRIDDEN_NATIVE_ACTION}")),
        "missing action in log: {line}"
    );
    assert!(
        line.contains(&format!("module_version={TEST_V0_MODULE_VERSION}")),
        "missing module_version in log: {line}"
    );
}

#[test]
fn test_v0_override_runs_across_all_paths_and_spring_runs_core_with_test_v0_compiled_in() {
    let profile_registry = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("register test_v0");

    // 1. With `test_v0` compiled in and Spring active, core `setabi` runs and accepts the
    //    `TEST_V0_FORBIDDEN_ABI_PREFIX` payload across speculative, dry-run, produce, and replay.
    let s_spec = spring_spec();
    let s_resolved = profile_registry.resolve_spec(&s_spec).unwrap();
    assert!(s_resolved.is_spring());
    let s_features = profile_registry
        .build_feature_registry(s_resolved, &s_spec)
        .unwrap();
    let s_native = profile_registry.native_action_registry(s_resolved).unwrap();
    assert!(!s_native.has_overrides());

    let (s_state, s_genesis_id) = build_savanna_state(&s_spec, &[]);
    let mut s_ctrl = SavannaChainController::from_chain_state_with_feature_registry(
        s_spec.clone(),
        s_state,
        ExecutionTier::Wasmi,
        None,
        Arc::clone(&s_features),
    )
    .unwrap()
    .with_native_action_registry(Arc::clone(&s_native))
    .unwrap();

    let forbidden_on_tv0 = [TEST_V0_FORBIDDEN_ABI_PREFIX, b":payload"].concat();
    let s_tx = make_setabi_tx(
        &s_spec,
        1,
        s_genesis_id,
        BlockSlot(GENESIS_SLOT.0 + 1),
        n("alice"),
        &forbidden_on_tv0,
        &alice_key(),
    );
    s_ctrl
        .push_transaction_speculative_with_options(&s_tx, None, &SpeculativeTrxOptions::default())
        .expect("Spring speculative accepts test_v0 sentinel ABI");
    s_ctrl
        .push_transaction_speculative_with_options(
            &s_tx,
            None,
            &SpeculativeTrxOptions {
                dry_run: true,
                ..SpeculativeTrxOptions::default()
            },
        )
        .expect("Spring dry-run accepts test_v0 sentinel ABI");
    let s_prod = s_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot(GENESIS_SLOT.0 + 1),
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![s_tx],
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .expect("Spring produce accepts test_v0 sentinel ABI");
    assert_eq!(s_prod.detailed.outcome.transactions_applied, 1);

    let (s_follower_state, _) = build_savanna_state(&s_spec, &[]);
    let mut s_follower = SavannaChainController::from_chain_state_with_feature_registry(
        s_spec,
        s_follower_state,
        ExecutionTier::Wasmi,
        None,
        s_features,
    )
    .unwrap()
    .with_native_action_registry(s_native)
    .unwrap();
    let s_applied = s_follower
        .apply_block_detailed(&s_prod.raw_signed_block)
        .expect("Spring replay applies sentinel ABI block");
    assert_eq!(s_applied.outcome.block_id, s_prod.detailed.outcome.block_id);

    // 2. With `test_v0` active, the declared `setabi` override enforces its rule across
    //    speculative, dry-run, produce, and replay, and respects core read-only disallow +
    //    `RuleFlags`-based feature gating.
    let tv0_spec = test_v0_spec();
    let tv0_resolved = profile_registry.resolve_spec(&tv0_spec).unwrap();
    let tv0_features = profile_registry
        .build_feature_registry(tv0_resolved, &tv0_spec)
        .unwrap();
    let tv0_native = profile_registry
        .native_action_registry(tv0_resolved)
        .unwrap();
    let tv0_admission = Arc::new(
        antelope_chain::ActionAdmissionRegistry::from_profile_hooks(
            "test_v0",
            "0.1.0",
            antelope_state::SlotMap::spring(),
            antelope_chain::ProfileActionHooks::NONE,
        )
        .unwrap(),
    );
    assert!(tv0_native.has_overrides());

    let sample_digest = test_v0_sample_feature_digest();
    let (tv0_state, tv0_genesis_id) = build_savanna_state(&tv0_spec, &[]);
    let mut tv0_ctrl = SavannaChainController::from_chain_state_with_feature_registry(
        tv0_spec.clone(),
        tv0_state,
        ExecutionTier::Wasmi,
        None,
        Arc::clone(&tv0_features),
    )
    .unwrap()
    .with_native_action_registry(Arc::clone(&tv0_native))
    .unwrap()
    .with_action_admission_registry(Arc::clone(&tv0_admission))
    .unwrap();
    tv0_ctrl.set_emit_ship_deltas(false);

    let forbidden_tx = make_setabi_tx(
        &tv0_spec,
        1,
        tv0_genesis_id,
        BlockSlot(GENESIS_SLOT.0 + 1),
        n("alice"),
        &forbidden_on_tv0,
        &alice_key(),
    );

    // Speculative rejects via override.
    let err_spec = tv0_ctrl
        .push_transaction_speculative_with_options(
            &forbidden_tx,
            None,
            &SpeculativeTrxOptions::default(),
        )
        .expect_err("test_v0 speculative must reject forbidden ABI");
    assert!(
        err_spec
            .to_string()
            .contains("test_v0 setabi override rejected forbidden ABI prefix"),
        "{err_spec}"
    );

    // Dry-run rejects via override.
    let err_dry = tv0_ctrl
        .push_transaction_speculative_with_options(
            &forbidden_tx,
            None,
            &SpeculativeTrxOptions {
                dry_run: true,
                ..SpeculativeTrxOptions::default()
            },
        )
        .expect_err("test_v0 dry-run must reject forbidden ABI");
    assert!(
        err_dry
            .to_string()
            .contains("test_v0 setabi override rejected forbidden ABI prefix"),
        "{err_dry}"
    );

    // Read-only rejects via core read-only native guard BEFORE the override runs.
    let mut ro_w = FcWriter::new();
    n("alice").fc_encode(&mut ro_w).unwrap();
    forbidden_on_tv0.clone().fc_encode(&mut ro_w).unwrap();
    let ro_time_us = tv0_spec
        .timing
        .slot_to_timestamp_us(BlockSlot(GENESIS_SLOT.0 + 1))
        .unwrap();
    let ro_trx = Transaction {
        header: TransactionHeader {
            expiration: u32::try_from((ro_time_us / 1_000_000) + 600).unwrap(),
            ref_block_num: 1,
            ref_block_prefix: u32::from_le_bytes(tv0_genesis_id.0[8..12].try_into().unwrap()),
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        },
        context_free_actions: Vec::new(),
        actions: vec![Action {
            account: EOSIO_ACCOUNT,
            name: NATIVE_ACTION_SETABI,
            authorization: Vec::new(),
            data: ro_w.into_bytes(),
        }],
        transaction_extensions: Vec::new(),
    };
    let ro_tx = PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: ro_trx,
            signatures: Vec::new(),
            context_free_data: Vec::new(),
        },
        CompressionType::None,
    )
    .unwrap();
    let err_ro = tv0_ctrl
        .push_transaction_speculative_with_options(
            &ro_tx,
            None,
            &SpeculativeTrxOptions {
                read_only: true,
                ..SpeculativeTrxOptions::default()
            },
        )
        .expect_err("read-only must still disallow setabi");
    assert!(
        err_ro
            .to_string()
            .contains("setabi not allowed in read-only transaction"),
        "{err_ro}"
    );

    // Before activating `test_v0_sample_feature_digest`, the feature-gated prefix is ACCEPTED
    // (proving the override reads `RuleFlags` accurately!).
    let feature_gated_abi = [TEST_V0_FEATURE_FORBIDDEN_ABI_PREFIX, b":pre"].concat();
    let pre_feature_tx = make_setabi_tx(
        &tv0_spec,
        1,
        tv0_genesis_id,
        BlockSlot(GENESIS_SLOT.0 + 1),
        n("alice"),
        &feature_gated_abi,
        &alice_key(),
    );
    let blk2 = tv0_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot(GENESIS_SLOT.0 + 1),
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![forbidden_tx, pre_feature_tx],
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .expect("produce block #2 under test_v0");
    assert_eq!(blk2.rejected_transactions.len(), 1);
    assert!(
        blk2.rejected_transactions[0]
            .reason
            .contains("test_v0 setabi override rejected forbidden ABI prefix"),
        "{:?}",
        blk2.rejected_transactions
    );
    assert_eq!(blk2.detailed.outcome.transactions_applied, 1);

    // Replay block #2 (pre-feature) on an independent `test_v0` follower controller: exact parity!
    let (tv0_follower_state, _) = build_savanna_state(&tv0_spec, &[]);
    let mut tv0_follower = SavannaChainController::from_chain_state_with_feature_registry(
        tv0_spec.clone(),
        tv0_follower_state,
        ExecutionTier::Wasmi,
        None,
        Arc::clone(&tv0_features),
    )
    .unwrap()
    .with_native_action_registry(Arc::clone(&tv0_native))
    .unwrap()
    .with_action_admission_registry(Arc::clone(&tv0_admission))
    .unwrap();
    tv0_follower.set_emit_ship_deltas(false);
    let f2 = tv0_follower
        .apply_block_detailed(&blk2.raw_signed_block)
        .expect("replay block #2");
    assert_eq!(f2.outcome.block_id, blk2.detailed.outcome.block_id);
    assert_eq!(f2.outcome.action_mroot, blk2.detailed.outcome.action_mroot);
    assert_eq!(
        tv0_follower
            .state()
            .get_account(n("alice").as_u64())
            .unwrap()
            .unwrap()
            .abi,
        feature_gated_abi
    );

    // Now start from a state with `test_v0_sample_feature_digest` preactivated so block #2
    // activates it in its header: the block's `RuleFlags` now causes `test_v0`'s override to
    // reject `TEST_V0_FEATURE_FORBIDDEN_ABI_PREFIX`, while accepting a normal ABI and billing
    // exact core RAM delta.
    let (act_state, act_genesis_id) = build_savanna_state(&tv0_spec, &[sample_digest]);
    let mut act_ctrl = SavannaChainController::from_chain_state_with_feature_registry(
        tv0_spec.clone(),
        act_state,
        ExecutionTier::Wasmi,
        None,
        Arc::clone(&tv0_features),
    )
    .unwrap()
    .with_native_action_registry(Arc::clone(&tv0_native))
    .unwrap()
    .with_action_admission_registry(Arc::clone(&tv0_admission))
    .unwrap();
    act_ctrl.set_emit_ship_deltas(false);

    let post_feature_forbidden_tx = make_setabi_tx(
        &tv0_spec,
        1,
        act_genesis_id,
        BlockSlot(GENESIS_SLOT.0 + 1),
        n("alice"),
        &[TEST_V0_FEATURE_FORBIDDEN_ABI_PREFIX, b":post"].concat(),
        &alice_key(),
    );
    let normal_abi = b"normal_tv0_abi";
    let normal_tx = make_setabi_tx(
        &tv0_spec,
        1,
        act_genesis_id,
        BlockSlot(GENESIS_SLOT.0 + 1),
        n("alice"),
        normal_abi,
        &alice_key(),
    );
    let blk_act = act_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot(GENESIS_SLOT.0 + 1),
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![post_feature_forbidden_tx, normal_tx],
                additional_protocol_feature_activations: vec![sample_digest],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .expect("produce activation block under test_v0");
    assert_eq!(blk_act.rejected_transactions.len(), 1);
    assert!(
        blk_act.rejected_transactions[0]
            .reason
            .contains("test_v0 setabi override rejected feature-gated forbidden ABI prefix"),
        "{:?}",
        blk_act.rejected_transactions
    );
    assert_eq!(blk_act.detailed.outcome.transactions_applied, 1);

    let (act_follower_state, _) = build_savanna_state(&tv0_spec, &[sample_digest]);
    let mut act_follower = SavannaChainController::from_chain_state_with_feature_registry(
        tv0_spec,
        act_follower_state,
        ExecutionTier::Wasmi,
        None,
        tv0_features,
    )
    .unwrap()
    .with_native_action_registry(tv0_native)
    .unwrap()
    .with_action_admission_registry(tv0_admission)
    .unwrap();
    act_follower.set_emit_ship_deltas(false);
    let f_act = act_follower
        .apply_block_detailed(&blk_act.raw_signed_block)
        .expect("replay activation block");
    assert_eq!(f_act.outcome.block_id, blk_act.detailed.outcome.block_id);
    assert_eq!(
        f_act.outcome.action_mroot,
        blk_act.detailed.outcome.action_mroot
    );
    assert_eq!(
        act_follower
            .state()
            .get_account(n("alice").as_u64())
            .unwrap()
            .unwrap()
            .abi,
        normal_abi
    );
}

#[tokio::test]
async fn node_runtime_stops_node_as_local_fault_when_native_override_panics() {
    const PANIC_OVERRIDES: &[NativeActionOverride] =
        &[NativeActionOverride::new("setabi", panicking_setabi)];
    let panic_module = OverrideProbeModule {
        desc: ProfileModuleDescriptor {
            profile_id: "panic_v0",
            module_name: "panic-probe",
            module_version: "0.1.0",
            interface_version: PROFILE_INTERFACE_VERSION,
            storage_schema_version: 1,
        },
        overrides: ProfileNativeActionOverrides {
            declared_overrides: &["setabi"],
            overrides: PANIC_OVERRIDES,
        },
    };
    let registry = ProfileRegistry::new(&[&panic_module]).expect("register panic_v0");
    let spec = custom_profile_spec("panic_v0");
    let resolved = registry.resolve_spec(&spec).expect("resolve panic_v0");
    let feature_registry = registry
        .build_feature_registry(resolved, &spec)
        .expect("feature registry");

    // Export a fresh Savanna v8 snapshot to boot `NodeRuntime` cleanly.
    let tmp = tempfile::tempdir().expect("tempdir");
    let snapshot_path = tmp.path().join("panic_v0_genesis.bin");
    let (seed_state, genesis_id) = build_savanna_state(&spec, &[]);
    seed_state
        .export_to_v8_snapshot_file(&snapshot_path)
        .expect("export v8 snapshot");

    // Produce a valid signed block containing `eosio::setabi` using a clean controller.
    let (clean_state, _) = build_savanna_state(&spec, &[]);
    let clean_registry = Arc::new(
        NativeActionRegistry::from_profile_overrides(
            "panic_v0",
            "0.1.0",
            ProfileNativeActionOverrides::NONE,
        )
        .expect("override-free panic_v0 registry"),
    );
    let mut clean_ctrl = SavannaChainController::from_chain_state_with_feature_registry(
        spec.clone(),
        clean_state,
        ExecutionTier::Wasmi,
        None,
        Arc::clone(&feature_registry),
    )
    .unwrap()
    .with_native_action_registry(clean_registry)
    .unwrap()
    .with_action_admission_registry(Arc::new(
        antelope_chain::ActionAdmissionRegistry::from_profile_hooks(
            "panic_v0",
            "0.1.0",
            antelope_state::SlotMap::spring(),
            antelope_chain::ProfileActionHooks::NONE,
        )
        .unwrap(),
    ))
    .unwrap();
    clean_ctrl.set_emit_ship_deltas(false);
    let setabi_tx = make_setabi_tx(
        &spec,
        1,
        genesis_id,
        BlockSlot(GENESIS_SLOT.0 + 1),
        n("alice"),
        b"trigger_panic",
        &alice_key(),
    );
    let produced = clean_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot(GENESIS_SLOT.0 + 1),
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![setabi_tx],
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .expect("produce clean block #2");
    assert_eq!(produced.detailed.outcome.transactions_applied, 1);

    let data_dir = tmp.path().join("node-data");
    let cfg = NodeRuntimeConfig {
        chain_id: spec.network.chain_id,
        spec,
        allow_chain_id_override: false,
        snapshot: Some(snapshot_path.display().to_string()),
        genesis_json: None,
        genesis_finalizer_keys: Vec::new(),
        reset_from_snapshot: false,
        snapshot_sha256: None,
        allow_insecure_http: false,
        backend: ReplayBackendKind::Mem,
        data_dir: data_dir.clone(),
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
        finality_data_history: false,
        ship_retain_blocks: 0,
        snapshot_dir: None,
        snapshot_interval_blocks: None,
        enable_admin_snapshot_api: false,
        io_timeout: Duration::from_secs(5),
        max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        sync_batch_size: 16,
        contracts_console: false,
        p2p_keepalive_interval: Duration::from_secs(30),
        p2p_max_messages_per_sec_per_peer:
            antelope_node::p2p_server::DEFAULT_MAX_MESSAGES_PER_SEC_PER_PEER,
        p2p_inbound_admission: Default::default(),
        vote_threads: 0,
    };

    let snapshot_registry = registry
        .snapshot_registry(resolved)
        .expect("snapshot registry");
    let producer_cfg = antelope_node::producer::ProducerNodeConfig {
        snapshot_registry: Some(snapshot_registry),
        ..Default::default()
    };
    let handle = NodeRuntime::start_with_profile_features_and_storage(
        cfg,
        producer_cfg,
        NodeStorageConfig::default(),
        resolved,
        feature_registry,
    )
    .await
    .expect("start NodeRuntime with panic_v0");

    let apply_err = handle
        .apply_raw_block(produced.raw_signed_block)
        .await
        .expect_err("panicking override during apply_raw_block must fail as local fault");
    let apply_msg = format!("{apply_err:#}");
    assert!(
        apply_msg.contains("local fault") && apply_msg.contains("panic_v0::setabi"),
        "expected local fault diagnostic, got: {apply_msg}"
    );

    // Critical failure must be recorded and `wait_for_drain_exit` MUST wake with Err (stopping
    // the node cleanly as a local fault, NEVER treating it as a graceful drain or consensus block
    // rejection).
    let crit = handle
        .critical_failure()
        .expect("critical_failure must be latched on LocalFault");
    assert!(
        crit.message.contains("local fault") && crit.message.contains("panic_v0::setabi"),
        "unexpected critical failure: {crit:?}"
    );

    let drain_err = tokio::time::timeout(Duration::from_secs(10), handle.wait_for_drain_exit())
        .await
        .expect("wait_for_drain_exit must wake promptly")
        .expect_err("local fault must wake wait_for_drain_exit with Err");
    assert!(
        format!("{drain_err:#}").contains("local fault"),
        "{drain_err:#}"
    );

    let stop_err = tokio::time::timeout(Duration::from_secs(10), handle.wait_stopped())
        .await
        .expect("wait_stopped must finish promptly")
        .expect_err("wait_stopped must surface the local fault");
    assert!(
        format!("{stop_err:#}").contains("local fault"),
        "{stop_err:#}"
    );
}

//! End-to-end integration tests for Track P1 Wave 2 Chain Protocol Features, Hybrid & Pure-PQ
//! Authorities, PQ WTMsig Block Production, Chain-Spec Isolation, and WASM PQ Host Intrinsics:
//! - `ProtocolFeature::PqSignatures` & `ProtocolFeature::PqSavannaFinality` spec gating while
//!   keeping `FeatureSet::all_savanna_active()` locked to the exact 23 Spring features.
//! - Hybrid `K1 + ML-DSA-87` (`threshold = 2`), Pure-PQ `2-of-3` (`PUB_MLDSA_`), stateful
//!   `PUB_LMS_`, parent-permission PQ resolution, and bounded PQ verification DoS cap (`32`).
//! - Pure-PQ `2-of-3` and Hybrid `K1 + ML-DSA-87` WTMsig block production & peer consensus
//!   replay through `SavannaChainController` on `specs/pq-devnet.toml`.
//! - Strict fail-closed rejection on `specs/vaulta.toml` (and `telos.toml` / `alcor-testnet.toml`).
//! - End-to-end WASM contract execution of `env.mldsa_verify` & `env.lms_verify` under Modern
//!   Profile `(0, 1)` on `specs/pq-devnet.toml` and strict rejection under Legacy `(0, 0)`.

use std::collections::BTreeSet;
use std::str::FromStr;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainPermissionRow, EOSIO_ACCOUNT, FeatureError,
    FeatureRecognitionStatus, FeatureSet, MAX_PQ_SIG_VERIFICATIONS_PER_TX, ProduceBlockRequest,
    ProtocolFeature, SavannaChainController, put_chain_permission, well_known_name,
};
use antelope_crypto::{
    CanonicalCheckMode, LmsParamSet, LmsSecretState, LocalKeyStore, MlDsaSecretKey, PrivateKey,
    bls_public_key_from_secret, bls_secret_key_from_seed, recover_k1, sha256, sign_k1_compact,
};
use antelope_finality::{FinalityCore, FinalizerAuthority, FinalizerPolicy, SavannaBootstrapState};
use antelope_primitives::codec::{FcEncode, FcWriter};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FinalityExtension, FinalityLeafNode, HeaderExtension,
    IncrementalMerkleTree, KeyWeight, Name, PackedTransaction, PermissionLevel, ProducerAuthority,
    ProducerAuthoritySchedule, ProposerPolicy, QcClaim, SignedTransaction, Transaction,
    TransactionHeader, VarUint32, WireBlsPublicKey, WirePublicKey, WireSignature,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
    DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow, ProtocolStateRow, Ratio,
    ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{ChainState, MemBackend, ReversibleLimits, SINGLETON_KEY, StorageSlot};
use antelope_wasm_frontend::profile::ProfileId;
use antelope_wasm_frontend::{
    FEAT_ALL, ValidationMode, WasmConfig, WasmFrontend, whitelisted_intrinsics_for_mask,
};

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;

const PQ_DEVNET_TOML: &str = include_str!("../../../../specs/pq-devnet.toml");
const VAULTA_TOML: &str = include_str!("../../../../specs/vaulta.toml");
const TELOS_TOML: &str = include_str!("../../../../specs/telos.toml");
const ALCOR_TOML: &str = include_str!("../../../../specs/alcor-testnet.toml");

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid antelope name")
}

fn deterministic_k1(tag: u8) -> ([u8; 32], WirePublicKey) {
    let mut sk = sha256(&[b"PQC_CHAIN_K1".as_slice(), &[tag]].concat()).0;
    sk[0] &= 0x3F;
    sk[31] |= 1;
    let probe = Checksum256([0x33u8; 32]);
    let sig = sign_k1_compact(&sk, &probe).expect("sign probe");
    let pk = recover_k1(&probe, &sig, CanonicalCheckMode::EnforceCanonical).expect("recover");
    (sk, WirePublicKey::K1(pk))
}

fn deterministic_mldsa(tag: u8) -> (MlDsaSecretKey, WirePublicKey) {
    let seed = sha256(&[b"PQC_CHAIN_MLDSA".as_slice(), &[tag]].concat()).0;
    let sk = MlDsaSecretKey::generate_from_seed(&seed);
    let pk = WirePublicKey::MlDsa(Box::new(*sk.public_key().as_bytes()));
    (sk, pk)
}

fn deterministic_lms(tag: u8) -> (LmsSecretState, WirePublicKey) {
    let seed = sha256(&[b"PQC_CHAIN_LMS".as_slice(), &[tag]].concat()).0;
    let mut id = [0u8; 16];
    id.copy_from_slice(&sha256(&[b"PQC_CHAIN_LMS_ID".as_slice(), &[tag]].concat()).0[..16]);
    let st = LmsSecretState::from_seed(&seed, id, LmsParamSet::H5_W4).expect("lms H5_W4");
    let pk = WirePublicKey::Lms(Box::new(st.public_key().to_bytes()));
    (st, pk)
}

fn sorted_authority(threshold: u32, mut keys: Vec<KeyWeight>) -> Authority {
    keys.sort_by(|a, b| a.key.cmp(&b.key));
    Authority {
        threshold,
        keys,
        accounts: Vec::new(),
        waits: Vec::new(),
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
        max_block_cpu_usage: 5_000_000,
        target_block_cpu_usage_pct: 1000,
        max_transaction_cpu_usage: 2_000_000,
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

fn seed_account_with_authorities(
    state: &mut ChainState<MemBackend>,
    name: Name,
    owner_auth: Authority,
    active_auth: Authority,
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
            auth: owner_auth,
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
            auth: active_auth,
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

fn build_controller(
    spec: ChainSpec,
    producers: Vec<ProducerAuthority>,
    accounts: Vec<(Name, Authority, Authority, bool)>,
) -> (SavannaChainController<MemBackend>, Checksum256, BlockSlot) {
    let genesis_block_num = 100u32;
    let genesis_slot = BlockSlot::new(10_000);
    let chain_id = spec.network.chain_id;

    let bls_sk = bls_secret_key_from_seed(&sha256(b"PQC_CTRL_GENESIS_BLS").0).unwrap();
    let bls_pk = bls_public_key_from_secret(&bls_sk).unwrap();
    let active_finalizer_policy = FinalizerPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinalizerAuthority {
            description: "fin0".into(),
            weight: 1,
            public_key: bls_pk,
        }],
    };
    let fin_policy_digest = active_finalizer_policy.digest().unwrap();
    let active_proposer_policy = ProposerPolicy {
        proposal_time: genesis_slot,
        proposer_schedule: ProducerAuthoritySchedule {
            version: 1,
            producers: producers.clone(),
        },
    };
    let mut prev_99 = [0u8; 32];
    prev_99[0..4].copy_from_slice(&99u32.to_be_bytes());
    let genesis_header = BlockHeader {
        timestamp: genesis_slot,
        producer: producers[0].producer_name,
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
    let core = FinalityCore::create_for_genesis_block(genesis_id, genesis_slot);
    let mut activated_features: Vec<ProtocolFeature> = ProtocolFeature::ALL.to_vec();
    if spec
        .extensions
        .custom_features
        .iter()
        .any(|f| f == "pq_signatures")
    {
        activated_features.push(ProtocolFeature::PqSignatures);
    }
    if spec
        .extensions
        .custom_features
        .iter()
        .any(|f| f == "pq_savanna_finality")
    {
        activated_features.push(ProtocolFeature::PqSavannaFinality);
    }
    let activated_set: BTreeSet<Checksum256> = activated_features
        .iter()
        .map(|f| f.default_digest())
        .collect();

    let bootstrap = SavannaBootstrapState {
        block_id: genesis_id,
        header: genesis_header,
        activated_protocol_features: activated_set,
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
            activated_protocol_features: activated_features
                .iter()
                .map(|f| ActivatedProtocolFeature {
                    feature_digest: *f.default_digest().as_bytes(),
                    activation_block_num: genesis_block_num,
                })
                .collect(),
            preactivated_protocol_features: vec![],
            whitelisted_intrinsics: vec![],
            num_supported_key_types: spec.extensions.key_types.len() as u32,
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

    for (acct, owner_auth, active_auth, priv_flag) in accounts {
        seed_account_with_authorities(&mut state, acct, owner_auth, active_auth, priv_flag);
    }

    let ctrl = SavannaChainController::from_chain_state(spec, state).expect("bootstrap controller");
    (ctrl, genesis_id, genesis_slot)
}

fn make_tx(
    spec: &ChainSpec,
    slot: BlockSlot,
    ref_block_num: u16,
    ref_block_id: Checksum256,
    actions: Vec<Action>,
) -> Transaction {
    let ref_block_prefix = u32::from_le_bytes(ref_block_id.as_bytes()[8..12].try_into().unwrap());
    let slot_sec = (spec.timing.slot_to_timestamp_us(slot).unwrap() / 1_000_000) as u32;
    Transaction {
        header: TransactionHeader {
            expiration: slot_sec + 600,
            ref_block_num,
            ref_block_prefix,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        },
        context_free_actions: vec![],
        actions,
        transaction_extensions: vec![],
    }
}

fn pack_signed(trx: Transaction, signatures: Vec<WireSignature>) -> PackedTransaction {
    PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: trx,
            signatures,
            context_free_data: vec![],
        },
        CompressionType::None,
    )
    .expect("pack signed tx")
}

fn encode_setabi_action(account: Name, abi: &[u8]) -> Action {
    let mut w = FcWriter::new();
    account.fc_encode(&mut w).unwrap();
    abi.to_vec().fc_encode(&mut w).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: n("setabi"),
        authorization: vec![PermissionLevel {
            actor: account,
            permission: n("active"),
        }],
        data: w.into_bytes(),
    }
}

fn encode_setcode_action(account: Name, vm_type: u8, vm_version: u8, code: &[u8]) -> Action {
    let mut w = FcWriter::new();
    account.fc_encode(&mut w).unwrap();
    vm_type.fc_encode(&mut w).unwrap();
    vm_version.fc_encode(&mut w).unwrap();
    code.to_vec().fc_encode(&mut w).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: n("setcode"),
        authorization: vec![PermissionLevel {
            actor: account,
            permission: n("active"),
        }],
        data: w.into_bytes(),
    }
}

fn encode_newaccount_action(
    creator: Name,
    new_name: Name,
    owner: &Authority,
    active: &Authority,
) -> Action {
    let mut w = FcWriter::new();
    creator.fc_encode(&mut w).unwrap();
    new_name.fc_encode(&mut w).unwrap();
    owner.fc_encode(&mut w).unwrap();
    active.fc_encode(&mut w).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: n("newaccount"),
        authorization: vec![PermissionLevel {
            actor: creator,
            permission: n("active"),
        }],
        data: w.into_bytes(),
    }
}

#[test]
fn protocol_features_pq_gating_preserves_exact_23_spring_features() {
    // Non-Goal #2: ProtocolFeature::ALL and FeatureSet::all_savanna_active stay bit-identically 23!
    assert_eq!(ProtocolFeature::ALL.len(), 23);
    assert_eq!(ProtocolFeature::PQ_FEATURES.len(), 2);
    assert!(ProtocolFeature::PqSignatures.is_pq_extension());
    assert!(ProtocolFeature::PqSavannaFinality.is_pq_extension());

    let mut non_pq = FeatureSet::all_savanna_active(1);
    assert_eq!(non_pq.activated_count(), 23);
    assert!(!non_pq.is_activated(ProtocolFeature::PqSignatures));
    assert!(!non_pq.is_activated(ProtocolFeature::PqSavannaFinality));
    assert!(!non_pq.is_pq_signatures_enabled());
    assert!(!non_pq.is_pq_savanna_finality_enabled());

    // Non-PQ mainnets (Vaulta, Telos, Alcor) MUST treat PQ feature digests as Unrecognized!
    assert_eq!(
        non_pq.is_recognized(&ProtocolFeature::PqSignatures.default_digest(), 0),
        FeatureRecognitionStatus::Unrecognized
    );
    assert_eq!(
        non_pq.is_recognized(&ProtocolFeature::PqSavannaFinality.default_digest(), 0),
        FeatureRecognitionStatus::Unrecognized
    );
    assert_eq!(
        non_pq.activate(ProtocolFeature::PqSignatures, 2),
        Err(FeatureError::Unrecognized(
            ProtocolFeature::PqSignatures.default_digest()
        ))
    );

    // PQ-devnet enables both via ChainSpec::extensions.custom_features and enforces dep order!
    let pq_spec = ChainSpec::from_toml_str(PQ_DEVNET_TOML).expect("pq-devnet spec");
    let mut pq_fs = FeatureSet::all_savanna_active(1);
    for custom in &pq_spec.extensions.custom_features {
        pq_fs.enable_custom_feature(custom.clone());
    }
    assert_eq!(
        pq_fs.is_recognized(&ProtocolFeature::PqSignatures.default_digest(), 0),
        FeatureRecognitionStatus::Ready
    );
    assert_eq!(
        pq_fs.is_recognized(&ProtocolFeature::PqSavannaFinality.default_digest(), 0),
        FeatureRecognitionStatus::Ready
    );
    // Cannot activate PQ_SAVANNA_FINALITY before PQ_SIGNATURES!
    assert_eq!(
        pq_fs.activate(ProtocolFeature::PqSavannaFinality, 2),
        Err(FeatureError::MissingDependency {
            feature: ProtocolFeature::PqSavannaFinality,
            dependency: ProtocolFeature::PqSignatures,
        })
    );
    pq_fs.activate(ProtocolFeature::PqSignatures, 2).unwrap();
    pq_fs
        .activate(ProtocolFeature::PqSavannaFinality, 3)
        .unwrap();
    assert!(pq_fs.is_activated(ProtocolFeature::PqSignatures));
    assert!(pq_fs.is_activated(ProtocolFeature::PqSavannaFinality));
}

#[test]
fn pq_devnet_hybrid_k1_plus_mldsa_pure_pq_2of3_lms_and_dos_cap_end_to_end() {
    let spec = ChainSpec::from_toml_str(PQ_DEVNET_TOML).expect("pq-devnet spec");
    let chain_id = spec.network.chain_id;

    let (prod_k1_sk, prod_k1_pk) = deterministic_k1(1);
    let (hyb_k1_sk, hyb_k1_pk) = deterministic_k1(2);
    let (hyb_pq_sk, hyb_pq_pk) = deterministic_mldsa(3);
    let (pq0_sk, pq0_pk) = deterministic_mldsa(4);
    let (_pq1_sk, pq1_pk) = deterministic_mldsa(5);
    let (pq2_sk, pq2_pk) = deterministic_mldsa(6);
    let (mut lms_sk, lms_pk) = deterministic_lms(7);
    let (_child_k1_sk, child_k1_pk) = deterministic_k1(8);
    let (owner_pq_sk, owner_pq_pk) = deterministic_mldsa(9);

    let prod_auth = ProducerAuthority {
        producer_name: EOSIO_ACCOUNT,
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: prod_k1_pk.clone(),
                weight: 1,
            }],
        }),
    };
    let eosio_auth = sorted_authority(
        1,
        vec![KeyWeight {
            key: prod_k1_pk,
            weight: 1,
        }],
    );
    let hybrid_auth = sorted_authority(
        2,
        vec![
            KeyWeight {
                key: hyb_k1_pk,
                weight: 1,
            },
            KeyWeight {
                key: hyb_pq_pk,
                weight: 1,
            },
        ],
    );
    let pure_pq_2of3_auth = sorted_authority(
        2,
        vec![
            KeyWeight {
                key: pq0_pk,
                weight: 1,
            },
            KeyWeight {
                key: pq1_pk,
                weight: 1,
            },
            KeyWeight {
                key: pq2_pk,
                weight: 1,
            },
        ],
    );
    let lms_auth = sorted_authority(
        1,
        vec![KeyWeight {
            key: lms_pk,
            weight: 1,
        }],
    );
    let parent_owner_auth = sorted_authority(
        1,
        vec![KeyWeight {
            key: owner_pq_pk,
            weight: 1,
        }],
    );
    let parent_active_auth = sorted_authority(
        1,
        vec![KeyWeight {
            key: child_k1_pk,
            weight: 1,
        }],
    );

    let accounts = vec![
        (EOSIO_ACCOUNT, eosio_auth.clone(), eosio_auth, true),
        (n("hybridacct"), hybrid_auth.clone(), hybrid_auth, false),
        (
            n("pqmultisig"),
            pure_pq_2of3_auth.clone(),
            pure_pq_2of3_auth,
            false,
        ),
        (n("lmsacct"), lms_auth.clone(), lms_auth, false),
        (
            n("parentacct"),
            parent_owner_auth,
            parent_active_auth,
            false,
        ),
    ];

    let (mut producer_ctrl, genesis_id, genesis_slot) =
        build_controller(spec.clone(), vec![prod_auth.clone()], accounts.clone());
    let (mut peer_ctrl, _, _) = build_controller(spec.clone(), vec![prod_auth], accounts);

    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(PrivateKey::K1(prod_k1_sk));

    let next_slot = BlockSlot::new(genesis_slot.as_u32() + 1);

    // 1. Hybrid K1 + ML-DSA-87 (threshold = 2):
    let hyb_trx = make_tx(
        &spec,
        next_slot,
        100,
        genesis_id,
        vec![encode_setabi_action(n("hybridacct"), b"hybrid-ok")],
    );
    let hyb_digest = hyb_trx.sig_digest(&chain_id, &[]).unwrap();
    let k1_sig = WireSignature::K1(sign_k1_compact(&hyb_k1_sk, &hyb_digest).unwrap());
    let mldsa_sig = hyb_pq_sk
        .sign(hyb_digest.as_bytes())
        .unwrap()
        .to_wire(hyb_pq_sk.key_hint());

    // K1-only fails threshold 2; ML-DSA-only fails threshold 2; 1-bit tampered ML-DSA fails crypto!
    assert!(
        producer_ctrl
            .push_transaction_speculative(
                &pack_signed(hyb_trx.clone(), vec![k1_sig.clone()]),
                false
            )
            .is_err()
    );
    assert!(
        producer_ctrl
            .push_transaction_speculative(
                &pack_signed(hyb_trx.clone(), vec![mldsa_sig.clone()]),
                false
            )
            .is_err()
    );
    let mut bad_mldsa = mldsa_sig.clone();
    if let WireSignature::MlDsa { ref mut sig, .. } = bad_mldsa {
        sig[17] ^= 0x01;
    }
    assert!(
        producer_ctrl
            .push_transaction_speculative(
                &pack_signed(hyb_trx.clone(), vec![k1_sig.clone(), bad_mldsa]),
                false
            )
            .is_err()
    );

    let hyb_packed = pack_signed(hyb_trx, vec![k1_sig, mldsa_sig]);

    // 2. Pure-PQ 2-of-3 (PUB_MLDSA_):
    let pq_trx = make_tx(
        &spec,
        next_slot,
        100,
        genesis_id,
        vec![encode_setabi_action(n("pqmultisig"), b"pq-2of3-ok")],
    );
    let pq_digest = pq_trx.sig_digest(&chain_id, &[]).unwrap();
    let pq_sig0 = pq0_sk
        .sign(pq_digest.as_bytes())
        .unwrap()
        .to_wire(pq0_sk.key_hint());
    let pq_sig2 = pq2_sk
        .sign(pq_digest.as_bytes())
        .unwrap()
        .to_wire(pq2_sk.key_hint());

    // 1-of-3 fails; duplicate key_hint fails!
    assert!(
        producer_ctrl
            .push_transaction_speculative(
                &pack_signed(pq_trx.clone(), vec![pq_sig0.clone()]),
                false
            )
            .is_err()
    );
    assert!(
        producer_ctrl
            .push_transaction_speculative(
                &pack_signed(pq_trx.clone(), vec![pq_sig0.clone(), pq_sig0.clone()]),
                false
            )
            .is_err()
    );
    let pq_packed = pack_signed(pq_trx, vec![pq_sig0, pq_sig2]);

    // 3. Stateful PUB_LMS_ transaction auth:
    let lms_trx = make_tx(
        &spec,
        next_slot,
        100,
        genesis_id,
        vec![encode_setabi_action(n("lmsacct"), b"lms-ok")],
    );
    let lms_digest = lms_trx.sig_digest(&chain_id, &[]).unwrap();
    let lms_sig = lms_sk.sign_next_wire(lms_digest.as_bytes()).unwrap();
    let mut bad_lms = lms_sig.clone();
    if let WireSignature::Lms { ref mut sig, .. } = bad_lms {
        sig[10] ^= 0x40;
    }
    assert!(
        producer_ctrl
            .push_transaction_speculative(&pack_signed(lms_trx.clone(), vec![bad_lms]), false)
            .is_err()
    );
    let lms_packed = pack_signed(lms_trx, vec![lms_sig]);

    // 4. Parent-hierarchy PQ signing (`parentacct@owner` PUB_MLDSA_ declared to satisfy minimum `active`):
    let mut parent_setabi = encode_setabi_action(n("parentacct"), b"parent-pq-ok");
    parent_setabi.authorization = vec![PermissionLevel {
        actor: n("parentacct"),
        permission: n("owner"),
    }];
    let parent_trx = make_tx(&spec, next_slot, 100, genesis_id, vec![parent_setabi]);
    let parent_digest = parent_trx.sig_digest(&chain_id, &[]).unwrap();
    let parent_sig = owner_pq_sk
        .sign(parent_digest.as_bytes())
        .unwrap()
        .to_wire(owner_pq_sk.key_hint());
    let parent_packed = pack_signed(parent_trx, vec![parent_sig]);

    // 5. Bounded PQ verification DoS cap (`MAX_PQ_SIG_VERIFICATIONS_PER_TX + 1 = 33` rejected!):
    let dos_trx = make_tx(
        &spec,
        next_slot,
        100,
        genesis_id,
        vec![encode_setabi_action(n("pqmultisig"), b"dos")],
    );
    let mut too_many_sigs = Vec::with_capacity(MAX_PQ_SIG_VERIFICATIONS_PER_TX + 1);
    for i in 0..=MAX_PQ_SIG_VERIFICATIONS_PER_TX {
        let mut hint = [0u8; 32];
        hint[0] = i as u8;
        too_many_sigs.push(WireSignature::MlDsa {
            key_hint: hint,
            sig: Box::new([0u8; 4627]),
        });
    }
    let dos_err = producer_ctrl
        .push_transaction_speculative(&pack_signed(dos_trx, too_many_sigs), false)
        .expect_err("33 PQ signatures MUST exceed DoS cap");
    assert!(
        dos_err
            .to_string()
            .contains("maximum PQ signature verification cap"),
        "unexpected error: {dos_err}"
    );

    // Produce ONE block carrying all 4 valid PQ transactions and replay on peer controller!
    let produced = producer_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: next_slot,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![hyb_packed, pq_packed, lms_packed, parent_packed],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                // Debug-mode ML-DSA-87 + LMS multi-sig verification can take ~35-50 ms unoptimized
                // (sub-millisecond in release), so give the debug test full chain objective CPU cap.
                max_transaction_time_us: Some(150_000),
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("produce block with hybrid + pure-PQ + LMS + parent-PQ transactions");
    assert!(
        produced.rejected_transactions.is_empty(),
        "unexpected rejected transactions: {:?}",
        produced.rejected_transactions
    );
    assert_eq!(produced.included_trx_ids.len(), 4);

    // Peer verifies and replays identically!
    let peer_res = peer_ctrl
        .apply_block_detailed(&produced.raw_signed_block)
        .expect("peer applies PQ transaction block");
    assert_eq!(
        peer_res.outcome.block_id,
        produced.detailed.outcome.block_id
    );
    assert_eq!(
        peer_ctrl
            .state()
            .get_account(n("hybridacct").as_u64())
            .unwrap()
            .unwrap()
            .abi,
        b"hybrid-ok"
    );
    assert_eq!(
        peer_ctrl
            .state()
            .get_account(n("pqmultisig").as_u64())
            .unwrap()
            .unwrap()
            .abi,
        b"pq-2of3-ok"
    );
    assert_eq!(
        peer_ctrl
            .state()
            .get_account(n("lmsacct").as_u64())
            .unwrap()
            .unwrap()
            .abi,
        b"lms-ok"
    );
    assert_eq!(
        peer_ctrl
            .state()
            .get_account(n("parentacct").as_u64())
            .unwrap()
            .unwrap()
            .abi,
        b"parent-pq-ok"
    );
}

#[test]
fn pq_devnet_pure_pq_2of3_and_hybrid_wtmsig_block_production_and_peer_apply() {
    let spec = ChainSpec::from_toml_str(PQ_DEVNET_TOML).expect("pq-devnet spec");

    // 1. Pure-PQ 2-of-3 WTMsig block producer (`PUB_MLDSA_`).
    let (sk0, pk0) = deterministic_mldsa(40);
    let (_sk1, pk1) = deterministic_mldsa(41);
    let (sk2, pk2) = deterministic_mldsa(42);

    let mut prod_keys = vec![
        KeyWeight {
            key: pk0,
            weight: 1,
        },
        KeyWeight {
            key: pk1,
            weight: 1,
        },
        KeyWeight {
            key: pk2,
            weight: 1,
        },
    ];
    prod_keys.sort_by(|a, b| a.key.cmp(&b.key));
    let prod_auth = ProducerAuthority {
        producer_name: EOSIO_ACCOUNT,
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 2,
            keys: prod_keys.clone(),
        }),
    };
    let eosio_auth = sorted_authority(2, prod_keys);

    let (mut prod_ctrl, _, genesis_slot) = build_controller(
        spec.clone(),
        vec![prod_auth.clone()],
        vec![(EOSIO_ACCOUNT, eosio_auth.clone(), eosio_auth.clone(), true)],
    );
    let (mut peer_ctrl, _, _) = build_controller(
        spec.clone(),
        vec![prod_auth],
        vec![(EOSIO_ACCOUNT, eosio_auth.clone(), eosio_auth, true)],
    );

    let mut keystore = LocalKeyStore::new();
    keystore.insert_block_key(PrivateKey::MlDsa(Box::new(sk0)));
    keystore.insert_block_key(PrivateKey::MlDsa(Box::new(sk2)));

    let slot1 = BlockSlot::new(genesis_slot.as_u32() + 1);
    let produced = prod_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: slot1,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                // Debug-mode ML-DSA-87 + LMS multi-sig verification can take ~35-50 ms unoptimized
                // (sub-millisecond in release), so give the debug test full chain objective CPU cap.
                max_transaction_time_us: Some(150_000),
                production_deadline: None,
            },
            &keystore,
            None,
        )
        .expect("produce pure-PQ 2-of-3 WTMsig block");

    assert_eq!(
        produced
            .signed_block
            .signed_header
            .producer_signature
            .key_type_name(),
        "MLDSA"
    );
    assert_eq!(
        produced.signed_block.block_extensions.len(),
        1,
        "2-of-3 PQ WTMsig MUST attach AdditionalBlockSignatures (ID 2)"
    );

    // Peer applies cleanly!
    let applied = peer_ctrl
        .apply_block_detailed(&produced.raw_signed_block)
        .expect("peer verifies pure-PQ 2-of-3 WTMsig block");
    assert_eq!(applied.outcome.block_num, 101);

    // Tamper 1 bit of the ML-DSA-87 producer signature -> peer MUST reject!
    let mut tampered_block = produced.signed_block.clone();
    if let WireSignature::MlDsa { ref mut sig, .. } =
        tampered_block.signed_header.producer_signature
    {
        sig[50] ^= 0x01;
    }
    let tampered_raw = tampered_block.to_fc_bytes().unwrap();
    let (mut fresh_peer, _, _) = build_controller(
        spec.clone(),
        vec![ProducerAuthority {
            producer_name: EOSIO_ACCOUNT,
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 2,
                keys: prod_ctrl
                    .header_state()
                    .active_proposer_policy()
                    .proposer_schedule
                    .producers[0]
                    .authority
                    .clone()
                    .into_v0_keys(),
            }),
        }],
        vec![(
            EOSIO_ACCOUNT,
            sorted_authority(
                1,
                vec![KeyWeight {
                    key: deterministic_k1(90).1,
                    weight: 1,
                }],
            ),
            sorted_authority(
                1,
                vec![KeyWeight {
                    key: deterministic_k1(90).1,
                    weight: 1,
                }],
            ),
            true,
        )],
    );
    assert!(fresh_peer.apply_block_detailed(&tampered_raw).is_err());

    // 2. Hybrid K1 + ML-DSA-87 (`threshold = 2`) WTMsig block producer round-trip!
    let (hk1_sk, hk1_pk) = deterministic_k1(50);
    let (hpq_sk, hpq_pk) = deterministic_mldsa(51);
    let mut hyb_keys = vec![
        KeyWeight {
            key: hk1_pk,
            weight: 1,
        },
        KeyWeight {
            key: hpq_pk,
            weight: 1,
        },
    ];
    hyb_keys.sort_by(|a, b| a.key.cmp(&b.key));
    let hyb_prod = ProducerAuthority {
        producer_name: EOSIO_ACCOUNT,
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 2,
            keys: hyb_keys.clone(),
        }),
    };
    let hyb_acct = sorted_authority(2, hyb_keys);
    let (mut h_prod, _, h_slot) = build_controller(
        spec.clone(),
        vec![hyb_prod.clone()],
        vec![(EOSIO_ACCOUNT, hyb_acct.clone(), hyb_acct.clone(), true)],
    );
    let (mut h_peer, _, _) = build_controller(
        spec,
        vec![hyb_prod],
        vec![(EOSIO_ACCOUNT, hyb_acct.clone(), hyb_acct, true)],
    );
    let mut h_ks = LocalKeyStore::new();
    h_ks.insert_block_key(PrivateKey::K1(hk1_sk));
    h_ks.insert_block_key(PrivateKey::MlDsa(Box::new(hpq_sk)));
    let h_block = h_prod
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(h_slot.as_u32() + 1),
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                // Debug-mode ML-DSA-87 + LMS multi-sig verification can take ~35-50 ms unoptimized
                // (sub-millisecond in release), so give the debug test full chain objective CPU cap.
                max_transaction_time_us: Some(150_000),
                production_deadline: None,
            },
            &h_ks,
            None,
        )
        .expect("produce hybrid K1+ML-DSA-87 WTMsig block");
    h_peer
        .apply_block_detailed(&h_block.raw_signed_block)
        .expect("peer applies hybrid K1+ML-DSA-87 WTMsig block");
}

trait AuthorityExtractExt {
    fn into_v0_keys(self) -> Vec<KeyWeight>;
}
impl AuthorityExtractExt for BlockSigningAuthority {
    fn into_v0_keys(self) -> Vec<KeyWeight> {
        match self {
            BlockSigningAuthority::V0(v0) => v0.keys,
        }
    }
}

#[test]
fn non_pq_specs_strictly_reject_pq_keys_signatures_blocks_and_modern_setcode() {
    let vaulta = ChainSpec::from_toml_str(VAULTA_TOML).expect("vaulta spec");
    let telos = ChainSpec::from_toml_str(TELOS_TOML).expect("telos spec");
    let alcor = ChainSpec::from_toml_str(ALCOR_TOML).expect("alcor spec");

    for spec in [&vaulta, &telos, &alcor] {
        assert!(!spec.supports_key_type("MLDSA"));
        assert!(!spec.supports_key_type("LMS"));
        for pq_intrinsic in ["mldsa_verify", "lms_verify", "fndsa_verify"] {
            assert!(
                !spec
                    .extensions
                    .custom_intrinsics
                    .iter()
                    .any(|s| s == pq_intrinsic),
                "non-PQ spec {} must not enable {pq_intrinsic} at genesis",
                spec.network.name
            );
        }
    }
    for spec in [&vaulta, &telos] {
        assert!(spec.extensions.custom_intrinsics.is_empty());
    }
    assert_eq!(
        alcor.extensions.custom_intrinsics,
        vec!["ed25519_verify".to_string()]
    );

    let (k1_sk, k1_pk) = deterministic_k1(60);
    let (pq_sk, pq_pk) = deterministic_mldsa(61);
    let (mut lms_sk, lms_pk) = deterministic_lms(62);

    let prod = ProducerAuthority {
        producer_name: EOSIO_ACCOUNT,
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: k1_pk.clone(),
                weight: 1,
            }],
        }),
    };
    let eosio_auth = sorted_authority(
        1,
        vec![KeyWeight {
            key: k1_pk,
            weight: 1,
        }],
    );

    let (mut ctrl, genesis_id, genesis_slot) = build_controller(
        vaulta.clone(),
        vec![prod],
        vec![(EOSIO_ACCOUNT, eosio_auth.clone(), eosio_auth, true)],
    );
    let next_slot = BlockSlot::new(genesis_slot.as_u32() + 1);

    // 1. newaccount with PUB_MLDSA_ or PUB_LMS_ MUST be rejected on Vaulta!
    for (acct_name, bad_key) in [("badmldsa", pq_pk), ("badlmsacct", lms_pk)] {
        let bad_auth = sorted_authority(
            1,
            vec![KeyWeight {
                key: bad_key,
                weight: 1,
            }],
        );
        let trx = make_tx(
            &vaulta,
            next_slot,
            100,
            genesis_id,
            vec![encode_newaccount_action(
                EOSIO_ACCOUNT,
                n(acct_name),
                &bad_auth,
                &bad_auth,
            )],
        );
        let digest = trx.sig_digest(&vaulta.network.chain_id, &[]).unwrap();
        let sig = WireSignature::K1(sign_k1_compact(&k1_sk, &digest).unwrap());
        let err = ctrl
            .push_transaction_speculative(&pack_signed(trx, vec![sig]), false)
            .expect_err("Vaulta MUST reject PQ keys in newaccount");
        assert!(
            err.to_string()
                .contains("not enabled in chain spec 'vaulta'")
        );
    }

    // 2. Transaction bearing SIG_MLDSA_ or SIG_LMS_ MUST be rejected on Vaulta!
    let base_trx = make_tx(
        &vaulta,
        next_slot,
        100,
        genesis_id,
        vec![encode_setabi_action(EOSIO_ACCOUNT, b"nope")],
    );
    let digest = base_trx.sig_digest(&vaulta.network.chain_id, &[]).unwrap();
    let pq_sig = pq_sk
        .sign(digest.as_bytes())
        .unwrap()
        .to_wire(pq_sk.key_hint());
    let lms_sig = lms_sk.sign_next_wire(digest.as_bytes()).unwrap();
    assert!(
        ctrl.push_transaction_speculative(&pack_signed(base_trx.clone(), vec![pq_sig]), false)
            .is_err()
    );
    assert!(
        ctrl.push_transaction_speculative(&pack_signed(base_trx, vec![lms_sig]), false)
            .is_err()
    );

    // 3. setcode with Modern Profile (0, 1) MUST be rejected on Vaulta!
    let minimal_wasm = build_pq_verifier_wasm(false);
    let modern_setcode_trx = make_tx(
        &vaulta,
        next_slot,
        100,
        genesis_id,
        vec![encode_setcode_action(EOSIO_ACCOUNT, 0, 1, &minimal_wasm)],
    );
    let sc_digest = modern_setcode_trx
        .sig_digest(&vaulta.network.chain_id, &[])
        .unwrap();
    let sc_sig = WireSignature::K1(sign_k1_compact(&k1_sk, &sc_digest).unwrap());
    assert!(
        ctrl.push_transaction_speculative(&pack_signed(modern_setcode_trx, vec![sc_sig]), false)
            .is_err(),
        "Vaulta MUST reject Modern Profile (0, 1) setcode!"
    );

    // 4. setcode with Legacy Profile (0, 0) importing env.mldsa_verify MUST be rejected on Vaulta!
    let legacy_pq_wasm = build_pq_verifier_wasm(true);
    let legacy_setcode_trx = make_tx(
        &vaulta,
        next_slot,
        100,
        genesis_id,
        vec![encode_setcode_action(EOSIO_ACCOUNT, 0, 0, &legacy_pq_wasm)],
    );
    let lsc_digest = legacy_setcode_trx
        .sig_digest(&vaulta.network.chain_id, &[])
        .unwrap();
    let lsc_sig = WireSignature::K1(sign_k1_compact(&k1_sk, &lsc_digest).unwrap());
    assert!(
        ctrl.push_transaction_speculative(&pack_signed(legacy_setcode_trx, vec![lsc_sig]), false)
            .is_err(),
        "Vaulta Legacy Profile (0, 0) MUST reject env.mldsa_verify!"
    );
}

// =============================================================================
// Minimal Hand-Encoded MVP WASM Contract Calling env.mldsa_verify & env.lms_verify
// =============================================================================

const WASM_HEADER: [u8; 8] = [0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
const TY_I32: u8 = 0x7F;
const TY_I64: u8 = 0x7E;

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
    push_leb_u32(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

fn push_section(wasm: &mut Vec<u8>, id: u8, body: &[u8]) {
    wasm.push(id);
    push_leb_u32(wasm, body.len() as u32);
    wasm.extend_from_slice(body);
}

fn push_func_type(sec: &mut Vec<u8>, params: &[u8], results: &[u8]) {
    sec.push(0x60);
    push_leb_u32(sec, params.len() as u32);
    sec.extend_from_slice(params);
    push_leb_u32(sec, results.len() as u32);
    sec.extend_from_slice(results);
}

fn push_import_func(sec: &mut Vec<u8>, module: &str, field: &str, type_idx: u32) {
    push_str(sec, module);
    push_str(sec, field);
    sec.push(0x00);
    push_leb_u32(sec, type_idx);
}

/// Builds a pure-MVP WASM contract.
///
/// When `import_pq == true`, imports `env.mldsa_verify` (8-arg FIPS 204 `0/-1`), `env.lms_verify`
/// (6-arg `1/0`), `env.read_action_data`, and `env.eosio_assert`. Action data layout at offset `1024`:
/// `[msg_len: u32 LE][sig_len: u32 LE][pk_len: u32 LE][msg][sig][pk]`.
/// - On action `verifymldsa`: calls `env.mldsa_verify(msg, msg_len, 0, 0, sig, sig_len, pk, pk_len)`
///   and asserts result == 0!
/// - On action `verifylms`: calls `env.lms_verify(msg, msg_len, sig, sig_len, pk, pk_len)`
///   and asserts result == 1!
fn build_pq_verifier_wasm(import_pq: bool) -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();

    if !import_pq {
        // Minimal empty apply(i64, i64, i64) -> () module for profile gating test.
        let mut type_sec = Vec::new();
        push_leb_u32(&mut type_sec, 1);
        push_func_type(&mut type_sec, &[TY_I64, TY_I64, TY_I64], &[]);
        push_section(&mut wasm, 1, &type_sec);

        let mut func_sec = Vec::new();
        push_leb_u32(&mut func_sec, 1);
        push_leb_u32(&mut func_sec, 0);
        push_section(&mut wasm, 3, &func_sec);

        let mut mem_sec = Vec::new();
        push_leb_u32(&mut mem_sec, 1);
        mem_sec.push(0x01);
        push_leb_u32(&mut mem_sec, 1);
        push_leb_u32(&mut mem_sec, 1);
        push_section(&mut wasm, 5, &mem_sec);

        let mut export_sec = Vec::new();
        push_leb_u32(&mut export_sec, 2);
        push_str(&mut export_sec, "memory");
        export_sec.push(0x02);
        push_leb_u32(&mut export_sec, 0);
        push_str(&mut export_sec, "apply");
        export_sec.push(0x00);
        push_leb_u32(&mut export_sec, 0);
        push_section(&mut wasm, 7, &export_sec);

        let mut code_sec = Vec::new();
        push_leb_u32(&mut code_sec, 1);
        let body = [0x00u8, 0x0B];
        push_leb_u32(&mut code_sec, body.len() as u32);
        code_sec.extend_from_slice(&body);
        push_section(&mut wasm, 10, &code_sec);
        return wasm;
    }

    // Type section:
    //   0: (i32 * 8) -> (i32)                        [mldsa_verify]
    //   1: (i32 * 6) -> (i32)                        [lms_verify]
    //   2: (i32, i32) -> (i32)                       [read_action_data]
    //   3: (i32, i32) -> ()                          [eosio_assert]
    //   4: (i64, i64, i64) -> ()                     [apply]
    let mut type_sec = Vec::new();
    push_leb_u32(&mut type_sec, 5);
    push_func_type(
        &mut type_sec,
        &[
            TY_I32, TY_I32, TY_I32, TY_I32, TY_I32, TY_I32, TY_I32, TY_I32,
        ],
        &[TY_I32],
    );
    push_func_type(
        &mut type_sec,
        &[TY_I32, TY_I32, TY_I32, TY_I32, TY_I32, TY_I32],
        &[TY_I32],
    );
    push_func_type(&mut type_sec, &[TY_I32, TY_I32], &[TY_I32]);
    push_func_type(&mut type_sec, &[TY_I32, TY_I32], &[]);
    push_func_type(&mut type_sec, &[TY_I64, TY_I64, TY_I64], &[]);
    push_section(&mut wasm, 1, &type_sec);

    // Import section:
    //   func 0: env.mldsa_verify (type 0)
    //   func 1: env.lms_verify (type 1)
    //   func 2: env.read_action_data (type 2)
    //   func 3: env.eosio_assert (type 3)
    let mut import_sec = Vec::new();
    push_leb_u32(&mut import_sec, 4);
    push_import_func(&mut import_sec, "env", "mldsa_verify", 0);
    push_import_func(&mut import_sec, "env", "lms_verify", 1);
    push_import_func(&mut import_sec, "env", "read_action_data", 2);
    push_import_func(&mut import_sec, "env", "eosio_assert", 3);
    push_section(&mut wasm, 2, &import_sec);

    // Function section: func 4 = apply (type 4)
    let mut func_sec = Vec::new();
    push_leb_u32(&mut func_sec, 1);
    push_leb_u32(&mut func_sec, 4);
    push_section(&mut wasm, 3, &func_sec);

    // Memory section: 1 page (64 KiB — plenty for 4,627 B sig + 2,592 B pk + msg!)
    let mut mem_sec = Vec::new();
    push_leb_u32(&mut mem_sec, 1);
    mem_sec.push(0x01);
    push_leb_u32(&mut mem_sec, 1);
    push_leb_u32(&mut mem_sec, 1);
    push_section(&mut wasm, 5, &mem_sec);

    // Export section: memory, apply (func 4)
    let mut export_sec = Vec::new();
    push_leb_u32(&mut export_sec, 2);
    push_str(&mut export_sec, "memory");
    export_sec.push(0x02);
    push_leb_u32(&mut export_sec, 0);
    push_str(&mut export_sec, "apply");
    export_sec.push(0x00);
    push_leb_u32(&mut export_sec, 4);
    push_section(&mut wasm, 7, &export_sec);

    // Locals:
    //   local 3: msg_len (i32)
    //   local 4: sig_len (i32)
    //   local 5: pk_len  (i32)
    //   local 6: msg_ptr (i32)
    //   local 7: sig_ptr (i32)
    //   local 8: pk_ptr  (i32)
    //   local 9: ok      (i32)
    // Memory layout:
    //   0..16: "pq verify fail\0"
    //   1024..: action data buffer (max 16384 bytes)
    let mut ops = Vec::new();
    let i32_const = |ops: &mut Vec<u8>, v: i32| {
        ops.push(0x41);
        push_leb_i32(ops, v);
    };
    let i64_const = |ops: &mut Vec<u8>, v: i64| {
        ops.push(0x42);
        push_leb_i64(ops, v);
    };
    let local_get = |ops: &mut Vec<u8>, idx: u32| {
        ops.push(0x20);
        push_leb_u32(ops, idx);
    };
    let local_set = |ops: &mut Vec<u8>, idx: u32| {
        ops.push(0x21);
        push_leb_u32(ops, idx);
    };
    let call = |ops: &mut Vec<u8>, fn_idx: u32| {
        ops.push(0x10);
        push_leb_u32(ops, fn_idx);
    };
    let load_i32 = |ops: &mut Vec<u8>, offset: u32| {
        ops.push(0x28);
        push_leb_u32(ops, 2); // align=4
        push_leb_u32(ops, offset);
    };

    // Helper: emit check block for a given action name and verify func index (0 or 1).
    let emit_action_check = |ops: &mut Vec<u8>, action: Name, verify_fn: u32| {
        local_get(ops, 2);
        i64_const(ops, action.as_u64() as i64);
        ops.push(0x51); // i64.eq
        ops.push(0x04); // if
        ops.push(0x40); // void

        // read_action_data(1024, 16384); drop
        i32_const(ops, 1024);
        i32_const(ops, 16384);
        call(ops, 2);
        ops.push(0x1A); // drop

        // msg_len = mem[1024], sig_len = mem[1028], pk_len = mem[1032]
        i32_const(ops, 1024);
        load_i32(ops, 0);
        local_set(ops, 3);
        i32_const(ops, 1024);
        load_i32(ops, 4);
        local_set(ops, 4);
        i32_const(ops, 1024);
        load_i32(ops, 8);
        local_set(ops, 5);

        // msg_ptr = 1036
        i32_const(ops, 1036);
        local_set(ops, 6);
        // sig_ptr = msg_ptr + msg_len
        local_get(ops, 6);
        local_get(ops, 3);
        ops.push(0x6A); // i32.add
        local_set(ops, 7);
        // pk_ptr = sig_ptr + sig_len
        local_get(ops, 7);
        local_get(ops, 4);
        ops.push(0x6A); // i32.add
        local_set(ops, 8);

        // Call verify_fn:
        //   - mldsa_verify (fn 0): 8 args with empty context (0, 0), returns 0 on valid
        //   - lms_verify   (fn 1): 6 args, returns 1 on valid
        local_get(ops, 6);
        local_get(ops, 3);
        if verify_fn == 0 {
            i32_const(ops, 0);
            i32_const(ops, 0);
        }
        local_get(ops, 7);
        local_get(ops, 4);
        local_get(ops, 8);
        local_get(ops, 5);
        call(ops, verify_fn);
        local_set(ops, 9);

        // eosio_assert(ok == expected_ok, 0)
        local_get(ops, 9);
        i32_const(ops, if verify_fn == 0 { 0 } else { 1 });
        ops.push(0x46); // i32.eq
        i32_const(ops, 0);
        call(ops, 3);

        ops.push(0x0B); // end if
    };

    emit_action_check(&mut ops, n("verifymldsa"), 0);
    emit_action_check(&mut ops, n("verifylms"), 1);

    let mut body = Vec::new();
    push_leb_u32(&mut body, 1); // 1 local decl group: 7 x i32
    push_leb_u32(&mut body, 7);
    body.push(TY_I32);
    body.extend_from_slice(&ops);
    body.push(0x0B); // end func

    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 1);
    push_leb_u32(&mut code_sec, body.len() as u32);
    code_sec.extend_from_slice(&body);
    push_section(&mut wasm, 10, &code_sec);

    // Data section: "pq verify fail\0" at address 0.
    let mut data_sec = Vec::new();
    push_leb_u32(&mut data_sec, 1);
    data_sec.push(0x00); // active mem 0
    data_sec.push(0x41);
    push_leb_i32(&mut data_sec, 0);
    data_sec.push(0x0B);
    let err_msg = b"pq verify fail\0";
    push_leb_u32(&mut data_sec, err_msg.len() as u32);
    data_sec.extend_from_slice(err_msg);
    push_section(&mut wasm, 11, &data_sec);

    wasm
}

fn pack_pq_verify_payload(msg: &[u8], sig: &[u8], pk: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + msg.len() + sig.len() + pk.len());
    out.extend_from_slice(&(msg.len() as u32).to_le_bytes());
    out.extend_from_slice(&(sig.len() as u32).to_le_bytes());
    out.extend_from_slice(&(pk.len() as u32).to_le_bytes());
    out.extend_from_slice(msg);
    out.extend_from_slice(sig);
    out.extend_from_slice(pk);
    out
}

#[test]
fn pq_devnet_wasm_contract_executes_mldsa_verify_and_lms_verify_end_to_end() {
    let pq_wasm = build_pq_verifier_wasm(true);
    let wl = whitelisted_intrinsics_for_mask(FEAT_ALL);

    let mut wl_with_pq = wl.clone();
    wl_with_pq.push("mldsa_verify");
    wl_with_pq.push("lms_verify");

    // Non-Goal #2 direct check: Legacy Profile (0, 0) without custom_intrinsics strictly rejects
    // even when mldsa_verify/lms_verify are present in the whitelist!
    assert!(
        WasmFrontend::for_wasmi()
            .validate_for_profile(
                ProfileId::LEGACY,
                sha256(&pq_wasm),
                &pq_wasm,
                ValidationMode::Setcode,
                &WasmConfig::SPRING_DEFAULT,
                &wl_with_pq,
                &[],
            )
            .is_err(),
        "Legacy Profile (0, 0) MUST reject env.mldsa_verify / env.lms_verify!"
    );

    // Modern Profile (0, 1) rejects when missing from whitelist, and accepts when whitelisted!
    assert!(
        WasmFrontend::for_wasmi()
            .validate_for_profile(
                ProfileId::MODERN,
                sha256(&pq_wasm),
                &pq_wasm,
                ValidationMode::Setcode,
                &WasmConfig::SPRING_DEFAULT,
                &wl,
                &[],
            )
            .is_err(),
        "Modern Profile (0, 1) MUST require whitelisted intrinsics during Setcode!"
    );
    WasmFrontend::for_wasmi()
        .validate_for_profile(
            ProfileId::MODERN,
            sha256(&pq_wasm),
            &pq_wasm,
            ValidationMode::Setcode,
            &WasmConfig::SPRING_DEFAULT,
            &wl_with_pq,
            &[],
        )
        .expect("Modern Profile (0, 1) accepts whitelisted env.mldsa_verify & env.lms_verify");

    // End-to-end execution through SavannaChainController on specs/pq-devnet.toml!
    let spec = ChainSpec::from_toml_str(PQ_DEVNET_TOML).expect("pq-devnet spec");
    let chain_id = spec.network.chain_id;

    let (k1_sk, k1_pk) = deterministic_k1(70);
    let prod = ProducerAuthority {
        producer_name: EOSIO_ACCOUNT,
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: k1_pk.clone(),
                weight: 1,
            }],
        }),
    };
    let auth = sorted_authority(
        1,
        vec![KeyWeight {
            key: k1_pk,
            weight: 1,
        }],
    );

    let accounts = vec![
        (EOSIO_ACCOUNT, auth.clone(), auth.clone(), true),
        (n("pqverifier"), auth.clone(), auth, false),
    ];
    let (mut ctrl, genesis_id, genesis_slot) =
        build_controller(spec.clone(), vec![prod.clone()], accounts.clone());
    let (mut peer, _, _) = build_controller(spec.clone(), vec![prod], accounts);

    let mut ks = LocalKeyStore::new();
    ks.insert_block_key(PrivateKey::K1(k1_sk));

    // Block 101: Deploy PQ verifier contract under Modern Profile (0, 1).
    let slot1 = BlockSlot::new(genesis_slot.as_u32() + 1);
    let setcode_trx = make_tx(
        &spec,
        slot1,
        100,
        genesis_id,
        vec![encode_setcode_action(n("pqverifier"), 0, 1, &pq_wasm)],
    );
    let sc_digest = setcode_trx.sig_digest(&chain_id, &[]).unwrap();
    let sc_sig = WireSignature::K1(sign_k1_compact(&k1_sk, &sc_digest).unwrap());
    let b1 = ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: slot1,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![pack_signed(setcode_trx, vec![sc_sig])],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                // Debug-mode ML-DSA-87 + LMS multi-sig verification can take ~35-50 ms unoptimized
                // (sub-millisecond in release), so give the debug test full chain objective CPU cap.
                max_transaction_time_us: Some(150_000),
                production_deadline: None,
            },
            &ks,
            None,
        )
        .expect("deploy Modern Profile (0, 1) PQ verifier contract");
    assert!(b1.rejected_transactions.is_empty());
    peer.apply_block_detailed(&b1.raw_signed_block)
        .expect("peer applies Modern Profile setcode");

    // Prepare real ML-DSA-87 and RFC 8554 LMS signatures over a test message!
    let msg = b"antelope-cnsa2-wasm-host-verify-payload";
    let (mldsa_sk, _) = deterministic_mldsa(71);
    let mldsa_sig = mldsa_sk.sign(msg).unwrap();
    let mldsa_pk = mldsa_sk.public_key();
    let valid_mldsa_data = pack_pq_verify_payload(msg, mldsa_sig.as_bytes(), mldsa_pk.as_bytes());
    let mut bad_mldsa_sig = *mldsa_sig.as_bytes();
    bad_mldsa_sig[123] ^= 0x01;
    let tampered_mldsa_data = pack_pq_verify_payload(msg, &bad_mldsa_sig, mldsa_pk.as_bytes());

    let (mut lms_sk, _) = deterministic_lms(72);
    let lms_sig = lms_sk.sign_next(msg).unwrap();
    let lms_sig_bytes = lms_sig.to_bytes();
    let lms_pk_bytes = lms_sk.public_key().to_bytes();
    let valid_lms_data = pack_pq_verify_payload(msg, &lms_sig_bytes, &lms_pk_bytes);
    let mut bad_lms_sig = lms_sig_bytes;
    bad_lms_sig[42] ^= 0x80;
    let tampered_lms_data = pack_pq_verify_payload(msg, &bad_lms_sig, &lms_pk_bytes);

    let slot2 = BlockSlot::new(slot1.as_u32() + 1);
    let ref_id = b1.detailed.outcome.block_id;
    let make_verify_tx = |act_name: &str, data: Vec<u8>| {
        let trx = make_tx(
            &spec,
            slot2,
            101,
            ref_id,
            vec![Action {
                account: n("pqverifier"),
                name: n(act_name),
                authorization: vec![PermissionLevel {
                    actor: n("pqverifier"),
                    permission: n("active"),
                }],
                data,
            }],
        );
        let d = trx.sig_digest(&chain_id, &[]).unwrap();
        let s = WireSignature::K1(sign_k1_compact(&k1_sk, &d).unwrap());
        pack_signed(trx, vec![s])
    };

    // Tampered ML-DSA-87 & tampered LMS MUST return 0 -> eosio_assert rejects tx!
    assert!(
        ctrl.push_transaction_speculative(
            &make_verify_tx("verifymldsa", tampered_mldsa_data),
            false
        )
        .is_err(),
        "tampered ML-DSA-87 signature MUST return 0 and fail eosio_assert!"
    );
    assert!(
        ctrl.push_transaction_speculative(&make_verify_tx("verifylms", tampered_lms_data), false)
            .is_err(),
        "tampered LMS signature MUST return 0 and fail eosio_assert!"
    );

    // Valid ML-DSA-87 & valid LMS MUST return 1 and commit cleanly on both producer & peer!
    let b2 = ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: slot2,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![
                    make_verify_tx("verifymldsa", valid_mldsa_data),
                    make_verify_tx("verifylms", valid_lms_data),
                ],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                // Debug-mode ML-DSA-87 + LMS multi-sig verification can take ~35-50 ms unoptimized
                // (sub-millisecond in release), so give the debug test full chain objective CPU cap.
                max_transaction_time_us: Some(150_000),
                production_deadline: None,
            },
            &ks,
            None,
        )
        .expect("execute valid env.mldsa_verify & env.lms_verify in WASM");
    assert!(b2.rejected_transactions.is_empty());
    assert_eq!(b2.included_trx_ids.len(), 2);
    peer.apply_block_detailed(&b2.raw_signed_block)
        .expect("peer replays WASM PQ verification block deterministically");
}

#[test]
fn pq_devnet_off_thread_pq_pre_verification_and_mid_block_updateauth_invalidation() {
    use std::collections::BTreeMap;

    use antelope_chain::{
        PermissionLookup, PermissionRecord, PreRecoveredBlock, PreRecoveredTx, PreRecoveryPool,
    };
    use antelope_crypto::{FnDsa512SecretKey, MlDsa65SecretKey};
    use antelope_primitives::{FcEncode, FcWriter};

    struct MapLookup {
        perms: BTreeMap<PermissionLevel, PermissionRecord>,
    }
    impl PermissionLookup for MapLookup {
        fn find_permission(&self, level: PermissionLevel) -> Option<PermissionRecord> {
            self.perms.get(&level).cloned()
        }
        fn find_linked_permission(
            &self,
            _account: Name,
            _code: Name,
            _action: Name,
        ) -> Option<Name> {
            None
        }
    }

    let spec = ChainSpec::from_toml_str(PQ_DEVNET_TOML).expect("pq-devnet spec");
    let chain_id = spec.network.chain_id;

    let (k1_sk, k1_pk) = deterministic_k1(80);
    let alice_f512_a = FnDsa512SecretKey::generate_from_seed(&sha256(b"ALICE_F512_A").0);
    let alice_f512_b = FnDsa512SecretKey::generate_from_seed(&sha256(b"ALICE_F512_B").0);
    let bob_m65 = MlDsa65SecretKey::generate_from_seed(&sha256(b"BOB_M65").0);

    let prod = ProducerAuthority {
        producer_name: EOSIO_ACCOUNT,
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: k1_pk.clone(),
                weight: 1,
            }],
        }),
    };
    let eosio_auth = sorted_authority(
        1,
        vec![KeyWeight {
            key: k1_pk,
            weight: 1,
        }],
    );
    let alice_auth_a = sorted_authority(
        1,
        vec![KeyWeight {
            key: alice_f512_a.public_key().to_wire(),
            weight: 1,
        }],
    );
    let alice_auth_b = sorted_authority(
        1,
        vec![KeyWeight {
            key: alice_f512_b.public_key().to_wire(),
            weight: 1,
        }],
    );
    let bob_auth = sorted_authority(
        1,
        vec![KeyWeight {
            key: bob_m65.public_key().to_wire(),
            weight: 1,
        }],
    );

    let accounts = vec![
        (EOSIO_ACCOUNT, eosio_auth.clone(), eosio_auth, true),
        (
            n("alice"),
            alice_auth_a.clone(),
            alice_auth_a.clone(),
            false,
        ),
        (n("bob"), bob_auth.clone(), bob_auth.clone(), false),
    ];
    let (mut ctrl, genesis_id, genesis_slot) =
        build_controller(spec.clone(), vec![prod.clone()], accounts.clone());
    let (mut peer, _, _) = build_controller(spec.clone(), vec![prod], accounts);

    let mut ks = LocalKeyStore::new();
    ks.insert_block_key(PrivateKey::K1(k1_sk));

    let mut snapshot = MapLookup {
        perms: BTreeMap::new(),
    };
    snapshot.perms.insert(
        PermissionLevel {
            actor: n("alice"),
            permission: n("active"),
        },
        PermissionRecord {
            owner: n("alice"),
            name: n("active"),
            parent: Some(n("owner")),
            auth: alice_auth_a.clone(),
        },
    );
    snapshot.perms.insert(
        PermissionLevel {
            actor: n("alice"),
            permission: n("owner"),
        },
        PermissionRecord {
            owner: n("alice"),
            name: n("owner"),
            parent: None,
            auth: alice_auth_a.clone(),
        },
    );
    snapshot.perms.insert(
        PermissionLevel {
            actor: n("bob"),
            permission: n("active"),
        },
        PermissionRecord {
            owner: n("bob"),
            name: n("active"),
            parent: Some(n("owner")),
            auth: bob_auth.clone(),
        },
    );

    let slot1 = BlockSlot::new(genesis_slot.as_u32() + 1);
    let make_noop = |actor: Name, nonce: u8| {
        make_tx(
            &spec,
            slot1,
            100,
            genesis_id,
            vec![Action {
                account: n("bob"),
                name: n("ping"),
                authorization: vec![PermissionLevel {
                    actor,
                    permission: n("active"),
                }],
                data: vec![nonce],
            }],
        )
    };

    // 1. Pre-verify FN-DSA-512 & ML-DSA-65 transactions off-thread in parallel via PreRecoveryPool!
    let tx_alice = {
        let trx = make_noop(n("alice"), 1);
        let d = trx.sig_digest(&chain_id, &[]).unwrap();
        let sig = alice_f512_a.sign_wire(d.as_bytes()).unwrap();
        pack_signed(trx, vec![sig])
    };
    let tx_bob = {
        let trx = make_noop(n("bob"), 2);
        let d = trx.sig_digest(&chain_id, &[]).unwrap();
        let sig = bob_m65.sign_wire(d.as_bytes()).unwrap();
        pack_signed(trx, vec![sig])
    };

    let pool = PreRecoveryPool::new(4);
    let pre_txs: Vec<PreRecoveredTx> = pool
        .pre_verify_transactions_with_pq(
            chain_id,
            &spec,
            &[tx_alice.clone(), tx_bob.clone()],
            &snapshot,
            6,
        )
        .into_iter()
        .map(|r| r.expect("off-thread PQ pre-verification succeeds"))
        .collect();
    assert_eq!(pre_txs.len(), 2);
    assert!(pre_txs[0].has_pq_bindings());
    assert!(pre_txs[1].has_pq_bindings());

    let b1 = ctrl
        .produce_block_with_pre_recovered(
            ProduceBlockRequest {
                slot: slot1,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![tx_alice, tx_bob],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: Some(150_000),
                production_deadline: None,
            },
            &pre_txs,
            &ks,
            None,
        )
        .expect("produce block with off-thread PQ pre-verified txs");
    assert!(b1.rejected_transactions.is_empty());
    assert_eq!(b1.included_trx_ids.len(), 2);

    // Peer pre-verifies entire SignedBlock off-thread & applies cleanly!
    let pre_block = pool.pre_verify_signed_block_with_pq(
        chain_id,
        &spec,
        &b1.signed_block,
        &snapshot,
        6,
        peer.pq_finality_state(),
    );
    assert_eq!(pre_block.recovered_count(), 2);
    peer.apply_block_detailed_with_pq_qc(&b1.raw_signed_block, None, Some(&pre_block))
        .expect("peer applies off-thread PQ pre-verified block");

    // 2. Adversarial mid-block `updateauth` soundness test!
    //    Tx 0 rotates BOTH alice@active AND alice@owner from FN-DSA-512 key A -> key B.
    //    Tx 1 is signed by OLD key A, pre-verified off-thread against the pre-block snapshot
    //    (where key A WAS valid!). At apply time, `pq_bindings_still_valid` MUST detect the
    //    authority mutation and reject Tx 1 fail-closed!
    let slot2 = BlockSlot::new(slot1.as_u32() + 1);
    let ref_id = b1.detailed.outcome.block_id;
    let encode_updateauth = |account: Name, perm: Name, parent: Name, auth: &Authority| -> Action {
        let mut w = FcWriter::new();
        account.fc_encode(&mut w).unwrap();
        perm.fc_encode(&mut w).unwrap();
        parent.fc_encode(&mut w).unwrap();
        auth.fc_encode(&mut w).unwrap();
        Action {
            account: EOSIO_ACCOUNT,
            name: n("updateauth"),
            authorization: vec![PermissionLevel {
                actor: account,
                permission: n("owner"),
            }],
            data: w.into_bytes(),
        }
    };
    let rotate_tx = {
        let trx = make_tx(
            &spec,
            slot2,
            101,
            ref_id,
            vec![
                encode_updateauth(n("alice"), n("active"), n("owner"), &alice_auth_b),
                encode_updateauth(n("alice"), n("owner"), Name::default(), &alice_auth_b),
            ],
        );
        let d = trx.sig_digest(&chain_id, &[]).unwrap();
        let sig = alice_f512_a.sign_wire(d.as_bytes()).unwrap();
        pack_signed(trx, vec![sig])
    };
    let stale_tx = {
        let trx = make_tx(
            &spec,
            slot2,
            101,
            ref_id,
            vec![Action {
                account: n("bob"),
                name: n("ping"),
                authorization: vec![PermissionLevel {
                    actor: n("alice"),
                    permission: n("active"),
                }],
                data: vec![99],
            }],
        );
        let d = trx.sig_digest(&chain_id, &[]).unwrap();
        let sig = alice_f512_a.sign_wire(d.as_bytes()).unwrap();
        pack_signed(trx, vec![sig])
    };

    // Both txs pre-verify as VALID against the pre-block snapshot!
    let stale_pre_txs: Vec<PreRecoveredTx> = pool
        .pre_verify_transactions_with_pq(
            chain_id,
            &spec,
            &[rotate_tx.clone(), stale_tx.clone()],
            &snapshot,
            6,
        )
        .into_iter()
        .map(|r| r.expect("pre-block snapshot sees key A as valid"))
        .collect();
    assert_eq!(stale_pre_txs.len(), 2);

    // During block production, Tx 0 commits key rotation; Tx 1 MUST BE REJECTED despite its
    // pre-verified hint because `pq_bindings_still_valid` checks live authority state!
    let b2 = ctrl
        .produce_block_with_pre_recovered(
            ProduceBlockRequest {
                slot: slot2,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![rotate_tx, stale_tx],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: Some(150_000),
                production_deadline: None,
            },
            &stale_pre_txs,
            &ks,
            None,
        )
        .expect("produce block with rotation");
    assert_eq!(
        b2.included_trx_ids.len(),
        1,
        "only rotation tx may succeed; stale PQ tx after updateauth MUST be rejected!"
    );
    assert_eq!(b2.rejected_transactions.len(), 1);
    assert!(b2.rejected_transactions[0].permanent);
    let _ = PreRecoveredBlock::from_entries(chain_id, &spec, vec![Some(stale_pre_txs[0].clone())]);
}

#[test]
fn pq_devnet_live_pq_qc_extension_id4_two_chain_lib_and_vaulta_rejection() {
    use std::sync::Arc;

    use antelope_crypto::FnDsa512SecretKey;
    use antelope_finality::{
        AggregatingPqQc, PqFinalizerAuthority, PqFinalizerPolicy, PqVoteMessage,
        pq_sign_vote_fndsa512,
    };
    use antelope_primitives::{BlockExtension, WireFinalizerPublicKey};

    let spec = ChainSpec::from_toml_str(PQ_DEVNET_TOML).expect("pq-devnet spec");
    let (k1_sk, k1_pk) = deterministic_k1(90);
    let prod = ProducerAuthority {
        producer_name: EOSIO_ACCOUNT,
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: k1_pk.clone(),
                weight: 1,
            }],
        }),
    };
    let eosio_auth = sorted_authority(
        1,
        vec![KeyWeight {
            key: k1_pk,
            weight: 1,
        }],
    );
    let accounts = vec![(EOSIO_ACCOUNT, eosio_auth.clone(), eosio_auth, true)];

    let (mut producer, _, genesis_slot) =
        build_controller(spec.clone(), vec![prod.clone()], accounts.clone());
    let (mut peer, _, _) = build_controller(spec.clone(), vec![prod.clone()], accounts.clone());

    // Build 5-finalizer FN-DSA-512 policy (W=5, T=4).
    let mut f512_sks = Vec::new();
    let mut f512_fins = Vec::new();
    for i in 0..5u8 {
        let sk = FnDsa512SecretKey::generate_from_seed(
            &sha256(&[b"LIVE_F512".as_slice(), &[i]].concat()).0,
        );
        f512_fins.push(PqFinalizerAuthority {
            description: format!("fndsa512-fin-{i}"),
            weight: 1,
            public_key: WireFinalizerPublicKey::FnDsa512(sk.public_key().into_boxed()),
        });
        f512_sks.push(sk);
    }
    let pq_policy = PqFinalizerPolicy {
        generation: 1,
        threshold: 4,
        finalizers: f512_fins,
    };
    producer
        .install_pq_finality_policy(pq_policy.clone())
        .expect("install FN-DSA-512 policy on pq-devnet");
    peer.install_pq_finality_policy(pq_policy.clone())
        .expect("install FN-DSA-512 policy on pq-devnet peer");

    // Non-Goal #2: Vaulta controller MUST reject installing a PQ finality policy!
    let vaulta_spec = ChainSpec::from_toml_str(VAULTA_TOML).expect("vaulta spec");
    let (mut vaulta_ctrl, _, _) = build_controller(vaulta_spec, vec![prod], accounts);
    assert!(
        vaulta_ctrl
            .install_pq_finality_policy(pq_policy.clone())
            .is_err(),
        "Vaulta MUST strictly reject PQ_SAVANNA_FINALITY policy installation!"
    );

    let mut ks = LocalKeyStore::new();
    ks.insert_block_key(PrivateKey::K1(k1_sk));

    // Produce 4 blocks with real FN-DSA-512 PqQCs (Extension ID 4) advancing 2-chain Savanna LIB!
    let mut prev_qc: Option<(
        antelope_primitives::PqQc,
        antelope_finality::VerifiedPqQcProof,
    )> = None;
    let mut last_lib = producer.header_state().last_final_block_num();
    let mut raw_block_with_pq_qc = Vec::new();

    for step in 1u32..=4 {
        let slot = BlockSlot::new(genesis_slot.as_u32() + step);
        let (qc_opt, proof_opt) = match prev_qc.take() {
            Some((q, p)) => (Some(q), Some(p)),
            None => (None, None),
        };
        let produced = producer
            .produce_block_with_pq_qc(
                ProduceBlockRequest {
                    slot,
                    expected_producer: Some(EOSIO_ACCOUNT),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![],
                    additional_protocol_feature_activations: vec![],
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                qc_opt.clone(),
                proof_opt.as_ref(),
                &[],
                &ks,
                None,
            )
            .expect("produce PQ-QC Savanna block");

        if qc_opt.is_some() {
            // Confirm Extension ID 4 (`BlockExtension::PqQuorumCertificate`) is on the wire!
            let has_id4 = produced.signed_block.block_extensions.iter().any(|ext| {
                matches!(
                    BlockExtension::from_extension(ext),
                    Ok(BlockExtension::PqQuorumCertificate(_))
                )
            });
            assert!(has_id4, "block {step} must carry Extension ID 4 PqQc");
            if raw_block_with_pq_qc.is_empty() {
                raw_block_with_pq_qc = produced.raw_signed_block.clone();
            }
        }

        // Peer applies block (using VerifiedPqQcProof on step 3 and cold verification on step 2/4).
        let peer_out = peer
            .apply_block_detailed_with_pq_qc(
                &produced.raw_signed_block,
                if step == 3 { proof_opt.as_ref() } else { None },
                None,
            )
            .expect("peer applies PQ-QC block");
        assert_eq!(
            peer_out.outcome.block_id,
            produced.detailed.outcome.block_id
        );
        assert_eq!(
            peer_out.outcome.last_irreversible_block_num,
            produced.detailed.outcome.last_irreversible_block_num
        );
        last_lib = peer_out.outcome.last_irreversible_block_num;

        // Collect 4-of-5 FN-DSA-512 strong votes over this newly produced block!
        let mut agg = AggregatingPqQc::new(
            produced.detailed.strong_digest,
            Arc::new(pq_policy.clone()),
            None,
        )
        .unwrap();
        for (i, sk) in f512_sks.iter().enumerate().take(4) {
            let sig = pq_sign_vote_fndsa512(sk, &produced.detailed.strong_digest, true).unwrap();
            agg.ingest_vote(&PqVoteMessage {
                block_id: produced.detailed.outcome.block_id,
                strong: true,
                key_hint: pq_policy.finalizers[i].key_hint(),
                signature: sig,
            })
            .unwrap();
        }
        prev_qc = agg
            .extract_best_pq_qc_with_proof(produced.detailed.outcome.block_num)
            .unwrap();
    }

    assert!(
        last_lib >= 102,
        "2-chain FN-DSA-512 PqQc finality must advance LIB to >= 102, got {last_lib}"
    );
    assert_eq!(
        peer.pq_finality_state().unwrap().last_final_block_num(),
        last_lib
    );

    // Popping a reversible head block above LIB restores pq_finality_state atomically!
    let head_before_pop = peer.header_state().block_num();
    let popped = peer.pop_head_block().expect("pop reversible head");
    assert!(popped.is_some());
    assert_eq!(peer.header_state().block_num(), head_before_pop - 1);
    assert_eq!(
        peer.pq_finality_state().unwrap().head_block_num(),
        head_before_pop - 1
    );

    // Non-Goal #2: Vaulta MUST reject any block carrying Extension ID 4!
    assert!(
        vaulta_ctrl
            .apply_block_detailed(&raw_block_with_pq_qc)
            .is_err(),
        "Vaulta MUST reject BlockExtension::PqQuorumCertificate (ID 4)!"
    );
}

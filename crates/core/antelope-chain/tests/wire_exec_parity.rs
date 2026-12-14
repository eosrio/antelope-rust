//! Comprehensive multi-tier execution parity tests for Wire S4C + S4D
//! (`specs/wire-sysio-parity.md` lines 95-104):
//! - All 13 audited Spring-feature gates at Wire genesis (0 activated features)
//! - Wire vs Spring `setcode` import allowlist, signature checking, and dynamic
//!   `max_section_elements` enforcement (`H2`)
//! - Real WASM contract execution across `Wasmi`, `Winch`, and `Cranelift` (on 32 MiB OS threads)
//!   exercising all 22 `kv_*` intrinsics, `table_id` 65535 vs 65536, active KV limits
//!   (256 B keys / 256 KiB values / 1,024 iterators), RAM usage before/after writes & rollback,
//!   `blake2b_256` (31/32/33), `sysio_assert*`, `sysio_exit`, `get_ram_usage`,
//!   `get_permission_lower_bound`, read-only/context-free restrictions, payer authorization,
//!   code isolation, transaction rollback, and reversible block fork undo
//! - `StorageSlot::WireKv` & `StorageSlot::WireKvIndex` state commitment & SHiP delta hooks
//!   with zero impact on Spring chains.

use std::collections::BTreeSet;
use std::str::FromStr;

use antelope_chain::authority::Authority;
use antelope_chain::state_adapter::wire_pubkey_to_state;
use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, ChainController, ExecutionTier, FeatureSet, ProduceBlockRequest,
    ProtocolFeature, SavannaChainController, build_ship_block_deltas_ordered, well_known_name,
    write_ship_full_state_deltas,
};
use antelope_crypto::{
    LocalKeyStore, PrivateKey, bls_public_key_from_secret, bls_secret_key_from_seed, sha256,
    sign_k1_compact,
};
use antelope_finality::{
    FinalityCore, FinalizerAuthority as FinAuthority, FinalizerPolicy as FinPolicy,
    SavannaBlockHeaderState, SavannaBootstrapState,
};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FcDecode, FcEncode, FcReader, FcWriter, FinalityExtension,
    FinalityLeafNode, HeaderExtension, IncrementalMerkleTree, KeyWeight, Name, PackedTransaction,
    PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule, ProtocolProfile, QcClaim,
    SavannaValidState, SignedTransaction, Transaction, TransactionHeader, VarUint32, WirePublicKey,
    WireSignature,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ActivatedProtocolFeature, Authority as StateAuth,
    BlockSummaryRow, ChainConfig, DynamicGlobalPropertyRow, ElasticLimitParameters,
    GlobalPropertyRow, KeyWeight as StateKeyWeight, PermissionRow, ProtocolStateRow, Ratio,
    ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{
    ChainState, ChainbaseTable, MemBackend, ReversibleLimits, RollingSha256CommitmentHook,
    SINGLETON_KEY, StateCommitmentHook, StorageSlot, TableMutation, wire_kv_index_object_ram,
    wire_kv_object_ram,
};

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid antelope name")
}

fn wire_test_spec(chain_id: Checksum256) -> ChainSpec {
    ChainSpec::from_toml_str(&format!(
        r#"
[network]
name = "wire-exec-test"
chain_id = "{chain_id}"

[timing]
block_interval_ms = 500
epoch_ms = 1735689600000
blocks_per_round = 12

[identity]
system_account = "sysio"
system_account_prefix = "sysio."
default_key_prefix = "SYS"

[extensions]
profile = "wire_sysio_v1"
key_types = ["K1", "R1", "WA", "EM", "ED", "BLS"]
"#
    ))
    .expect("valid wire test spec")
}

fn spring_test_spec(chain_id: Checksum256) -> ChainSpec {
    ChainSpec::from_toml_str(&format!(
        r#"
[network]
name = "spring-exec-test"
chain_id = "{chain_id}"

[timing]
block_interval_ms = 500
epoch_ms = 946684800000
blocks_per_round = 12

[identity]
system_account = "eosio"
system_account_prefix = "eosio."
default_key_prefix = "EOS"
"#
    ))
    .expect("valid spring test spec")
}

fn default_chain_config() -> ChainConfig {
    ChainConfig {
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
        deferred_trx_expiration_window: 600,
        max_transaction_delay: 0,
        max_inline_action_size: 524_288,
        max_inline_action_depth: 6,
        max_authority_depth: 6,
        max_action_return_value_size: 4_096,
    }
}

fn default_state_wasm_config() -> StateWasmConfig {
    StateWasmConfig {
        max_mutable_global_bytes: 1_024,
        max_table_elements: 1_024,
        max_section_elements: 8_192,
        max_linear_memory_init: 65_536,
        max_func_local_bytes: 8_192,
        max_nested_structures: 1_024,
        max_symbol_bytes: 8_192,
        max_module_bytes: 20 * 1024 * 1024,
        max_code_bytes: 20 * 1024 * 1024,
        max_pages: 528,
        max_call_depth: 251,
    }
}

fn make_k1(seed: u8) -> ([u8; 32], WirePublicKey) {
    let sk = [seed; 32];
    let pk = PrivateKey::from_k1_bytes(sk)
        .expect("valid k1 sk")
        .public_key();
    (sk, pk)
}

fn seed_account(
    state: &mut ChainState<MemBackend>,
    name: Name,
    pk: &WirePublicKey,
    privileged: bool,
    last_updated: i64,
) {
    state
        .put_account(&AccountRow {
            name: name.as_u64(),
            creation_date: 0,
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
    let state_pk = wire_pubkey_to_state(pk);
    let auth = StateAuth {
        threshold: 1,
        keys: vec![StateKeyWeight {
            key: state_pk,
            weight: 1,
        }],
        accounts: Vec::new(),
        waits: Vec::new(),
    };
    let owner = well_known_name("owner");
    let active = well_known_name("active");
    state
        .put_permission(&PermissionRow {
            parent: 0,
            owner: name.as_u64(),
            name: owner.as_u64(),
            last_updated,
            last_used: 0,
            auth: auth.clone(),
        })
        .unwrap();
    state
        .put_permission(&PermissionRow {
            parent: owner.as_u64(),
            owner: name.as_u64(),
            name: active.as_u64(),
            last_updated,
            last_used: 0,
            auth,
        })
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
            net_usage: UsageAccumulator::default(),
            cpu_usage: UsageAccumulator::default(),
            ram_usage: 0,
        })
        .unwrap();
}

struct ExecHarness {
    spec: ChainSpec,
    chain_id: Checksum256,
    system_account: Name,
    producer_name: Name,
    producer_sk: [u8; 32],
    alice_sk: [u8; 32],
    bob_sk: [u8; 32],
    controller: SavannaChainController<MemBackend>,
    next_slot: u32,
}

impl ExecHarness {
    fn new(profile: ProtocolProfile, tier: ExecutionTier, wasm_cfg: StateWasmConfig) -> Self {
        Self::new_with_features(profile, tier, wasm_cfg, &[])
    }

    fn new_with_features(
        profile: ProtocolProfile,
        tier: ExecutionTier,
        wasm_cfg: StateWasmConfig,
        spring_features: &[ProtocolFeature],
    ) -> Self {
        let chain_id = Checksum256([0x66; 32]);
        let spec = match profile {
            ProtocolProfile::WireSysioV1 => wire_test_spec(chain_id),
            ProtocolProfile::Spring | ProtocolProfile::UltraV1 => spring_test_spec(chain_id),
        };
        let system_account = match profile {
            ProtocolProfile::WireSysioV1 => n("sysio"),
            ProtocolProfile::Spring | ProtocolProfile::UltraV1 => n("eosio"),
        };
        let producer_name = n("proda");
        let (producer_sk, producer_pk) = make_k1(0x11);
        let (alice_sk, alice_pk) = make_k1(0x22);
        let (bob_sk, bob_pk) = make_k1(0x33);

        let fin_sk = bls_secret_key_from_seed(&[0x55; 32]).unwrap();
        let fin_pk = bls_public_key_from_secret(&fin_sk).unwrap();
        let fin_pol = FinPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![FinAuthority {
                description: "fin-0".to_owned(),
                weight: 1,
                public_key: fin_pk,
            }],
        };
        let schedule = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![ProducerAuthority {
                producer_name,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: producer_pk.clone(),
                        weight: 1,
                    }],
                }),
            }],
        };

        let mut prev_id = [0u8; 32];
        prev_id[0..4].copy_from_slice(&99u32.to_be_bytes());
        let gen_fin_ext = FinalityExtension {
            qc_claim: QcClaim {
                block_num: 100,
                is_strong_qc: false,
            },
            new_finalizer_policy_diff: Some(FinPolicy::default().create_diff(&fin_pol).unwrap()),
            new_proposer_policy_diff: None,
        };
        let gen_header = BlockHeader {
            timestamp: BlockSlot(100),
            producer: producer_name,
            confirmed: 0,
            previous: Checksum256(prev_id),
            transaction_mroot: Checksum256::ZERO,
            action_mroot: Checksum256::ZERO,
            schedule_version: 1,
            new_producers: None,
            header_extensions: vec![
                HeaderExtension::Finality(gen_fin_ext)
                    .to_extension()
                    .unwrap(),
            ],
        };
        let gen_hs =
            SavannaBlockHeaderState::from_savanna_genesis(gen_header, BTreeSet::new(), schedule)
                .unwrap();
        let gen_leaf = FinalityLeafNode {
            major_version: antelope_finality::LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
            minor_version: antelope_finality::LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
            block_num: 100,
            timestamp: BlockSlot(100),
            parent_timestamp: BlockSlot(0),
            finality_digest: gen_hs.strong_digest(),
            action_mroot: Checksum256::ZERO,
        };
        let mut val_tree = IncrementalMerkleTree::default();
        val_tree.append(gen_leaf.digest().unwrap());
        let gen_valid = SavannaValidState {
            validation_mroots: vec![val_tree.root()],
            validation_tree: val_tree,
        };
        let bs: SavannaBootstrapState = gen_hs.to_bootstrap();
        let mut bs_w = FcWriter::new();
        false.fc_encode(&mut bs_w).unwrap();
        true.fc_encode(&mut bs_w).unwrap();
        bs.block_id.fc_encode(&mut bs_w).unwrap();
        bs.header.fc_encode(&mut bs_w).unwrap();
        let feats: Vec<Checksum256> = bs.activated_protocol_features.into_iter().collect();
        Some(feats).fc_encode(&mut bs_w).unwrap();
        let core: FinalityCore = bs.core;
        core.fc_encode(&mut bs_w).unwrap();
        Some(bs.active_finalizer_policy)
            .fc_encode(&mut bs_w)
            .unwrap();
        Some(bs.active_proposer_policy)
            .fc_encode(&mut bs_w)
            .unwrap();
        bs.latest_proposed_proposer_policy
            .fc_encode(&mut bs_w)
            .unwrap();
        bs.latest_pending_proposer_policy
            .fc_encode(&mut bs_w)
            .unwrap();
        Vec::<(u32, Option<FinPolicy>)>::new()
            .fc_encode(&mut bs_w)
            .unwrap();
        Option::<(u32, Option<FinPolicy>)>::None
            .fc_encode(&mut bs_w)
            .unwrap();
        Option::<FinPolicy>::None.fc_encode(&mut bs_w).unwrap();
        bs.finalizer_policy_generation.fc_encode(&mut bs_w).unwrap();
        bs.last_pending_finalizer_policy_digest
            .fc_encode(&mut bs_w)
            .unwrap();
        bs.last_pending_finalizer_policy_start_timestamp
            .fc_encode(&mut bs_w)
            .unwrap();
        true.fc_encode(&mut bs_w).unwrap();
        gen_valid.validation_tree.mask.fc_encode(&mut bs_w).unwrap();
        gen_valid
            .validation_tree
            .trees
            .fc_encode(&mut bs_w)
            .unwrap();
        gen_valid.validation_mroots.fc_encode(&mut bs_w).unwrap();

        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let mut blk = state.open_block_session().unwrap();
        blk.put_slot(
            StorageSlot::BlockState,
            SINGLETON_KEY.to_vec(),
            bs_w.into_bytes(),
        )
        .unwrap();
        blk.put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: Default::default(),
            configuration: default_chain_config(),
            chain_id: chain_id.0,
            wasm_configuration: wasm_cfg,
        })
        .unwrap();
        blk.put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: spring_features
                .iter()
                .map(|f| ActivatedProtocolFeature {
                    feature_digest: f.default_digest().0,
                    activation_block_num: 100,
                })
                .collect(),
            preactivated_protocol_features: Vec::new(),
            whitelisted_intrinsics: Vec::new(),
            num_supported_key_types: if profile == ProtocolProfile::WireSysioV1 {
                6
            } else {
                2
            },
        })
        .unwrap();
        blk.put_dynamic_global_property(&DynamicGlobalPropertyRow {
            global_action_sequence: 0,
        })
        .unwrap();
        blk.put_block_summary(
            (100u32 & 0xFFFF) as u16,
            &BlockSummaryRow {
                block_id: gen_hs.block_id().0,
            },
        )
        .unwrap();
        blk.put_resource_limits_config(&ResourceLimitsConfigRow {
            cpu_limit_parameters: ElasticLimitParameters {
                target: 20_000,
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
                target: 100_000,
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
        })
        .unwrap();
        blk.put_resource_limits_state(&ResourceLimitsStateRow {
            average_block_net_usage: UsageAccumulator::default(),
            average_block_cpu_usage: UsageAccumulator::default(),
            pending_net_usage: 0,
            pending_cpu_usage: 0,
            total_net_weight: 0,
            total_cpu_weight: 0,
            total_ram_bytes: 0,
            virtual_net_limit: 1_048_576,
            virtual_cpu_limit: 200_000,
        })
        .unwrap();

        let prods_account = match profile {
            ProtocolProfile::WireSysioV1 => n("sysio.prods"),
            ProtocolProfile::Spring | ProtocolProfile::UltraV1 => n("eosio.prods"),
        };
        seed_account(&mut blk, system_account, &producer_pk, true, 100);
        seed_account(&mut blk, prods_account, &producer_pk, false, 100);
        seed_account(&mut blk, producer_name, &producer_pk, false, 100);
        seed_account(&mut blk, n("alice"), &alice_pk, false, 123_456);
        seed_account(&mut blk, n("bob"), &bob_pk, false, 789_012);
        blk.commit_block(100, gen_hs.block_id()).unwrap();
        state.commit_irreversible_with_sync(100, false).unwrap();

        let controller =
            SavannaChainController::from_chain_state_with_tier(spec.clone(), state, tier)
                .expect("bootstrap controller");
        Self {
            spec,
            chain_id,
            system_account,
            producer_name,
            producer_sk,
            alice_sk,
            bob_sk,
            controller,
            next_slot: 101,
        }
    }

    fn sign_trx(
        &self,
        actions: Vec<Action>,
        cfa: Vec<Action>,
        signers: &[[u8; 32]],
    ) -> PackedTransaction {
        let head_id = self.controller.head().block_id;
        let ref_block_num = (self.controller.head().block_num & 0xFFFF) as u16;
        let ref_block_prefix =
            u32::from_le_bytes(head_id.as_bytes()[8..12].try_into().expect("4 bytes"));
        let head_ts_sec = (self
            .spec
            .timing
            .slot_to_timestamp_us(BlockSlot(self.next_slot))
            .unwrap()
            / 1_000_000) as u32;
        let trx = Transaction {
            header: TransactionHeader {
                expiration: head_ts_sec + 600,
                ref_block_num,
                ref_block_prefix,
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: cfa,
            actions,
            transaction_extensions: Vec::new(),
        };
        let packed_trx = trx.to_fc_bytes().unwrap();
        let mut sig_input = Vec::with_capacity(32 + packed_trx.len() + 32);
        sig_input.extend_from_slice(self.chain_id.as_bytes());
        sig_input.extend_from_slice(&packed_trx);
        sig_input.extend_from_slice(&[0u8; 32]); // context_free_data digest
        let digest = sha256(&sig_input);
        let signatures = signers
            .iter()
            .map(|sk| WireSignature::K1(sign_k1_compact(sk, &digest).unwrap()))
            .collect();
        let stx = SignedTransaction {
            transaction: trx,
            signatures,
            context_free_data: Vec::new(),
        };
        PackedTransaction::from_signed_transaction(&stx, CompressionType::None).unwrap()
    }

    fn setcode_action(&self, account: Name, wasm: &[u8]) -> Action {
        let mut w = FcWriter::new();
        account.fc_encode(&mut w).unwrap();
        0u8.fc_encode(&mut w).unwrap(); // vmtype
        0u8.fc_encode(&mut w).unwrap(); // vmversion
        w.write_bytes(wasm).unwrap();
        Action {
            account: self.system_account,
            name: n("setcode"),
            authorization: vec![PermissionLevel {
                actor: account,
                permission: n("active"),
            }],
            data: w.into_bytes(),
        }
    }

    fn produce_with_trxs(
        &mut self,
        trxs: Vec<PackedTransaction>,
    ) -> antelope_chain::ProducedBlockOutcome {
        let slot = BlockSlot(self.next_slot);
        self.next_slot += 1;
        let mut ks = LocalKeyStore::new();
        ks.insert_block_key(PrivateKey::from_k1_bytes(self.producer_sk).unwrap());
        self.controller
            .produce_block(
                ProduceBlockRequest {
                    slot,
                    expected_producer: Some(self.producer_name),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: trxs,
                    additional_protocol_feature_activations: Vec::new(),
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &ks,
                None,
            )
            .expect("produce_block")
    }
}

// =============================================================================
// 1. 13 Spring-Feature Gates Audit at Wire Genesis
// =============================================================================

#[test]
fn wire_13_spring_feature_gates_match_upstream_genesis_semantics() {
    let wire = FeatureSet::wire_empty();
    let spring = FeatureSet::empty();

    // All 12 Spring behavioral gates are active at Wire genesis (0 activated features),
    // while Spring keeps them off until explicitly activated.
    assert!(wire.disable_deferred_trxs_stage1_enabled());
    assert!(!spring.disable_deferred_trxs_stage1_enabled());

    assert!(wire.no_duplicate_deferred_id_enabled());
    assert!(!spring.no_duplicate_deferred_id_enabled());

    assert!(wire.only_bill_first_authorizer_enabled());
    assert!(!spring.only_bill_first_authorizer_enabled());

    assert!(wire.action_return_value_enabled());
    assert!(!spring.action_return_value_enabled());

    assert!(wire.ram_restrictions_enabled());
    assert!(!spring.ram_restrictions_enabled());

    assert!(wire.savanna_enabled());
    assert!(!spring.savanna_enabled());

    assert!(wire.restrict_action_to_self_enabled());
    assert!(!spring.restrict_action_to_self_enabled());

    assert!(wire.replace_deferred_enabled());
    assert!(!spring.replace_deferred_enabled());

    assert!(wire.forward_setcode_enabled());
    assert!(!spring.forward_setcode_enabled());

    assert!(wire.disallow_empty_producer_schedule_enabled());
    assert!(!spring.disallow_empty_producer_schedule_enabled());

    assert!(wire.configurable_wasm_limits_enabled());
    assert!(!spring.configurable_wasm_limits_enabled());

    assert!(wire.fix_linkauth_restriction_enabled());
    assert!(!spring.fix_linkauth_restriction_enabled());

    // EM & ED keys are native at Wire genesis, whereas PQ / ModernCryptoV2 / AlcorMldsaVerify
    // remain strictly disabled on Wire.
    assert!(wire.em_ed_keys_enabled());
    assert!(!spring.em_ed_keys_enabled());
    assert!(!wire.is_pq_signatures_enabled());
    assert!(!wire.is_pq_savanna_finality_enabled());
    assert!(!wire.is_modern_crypto_v2_activated());
    assert!(!wire.is_alcor_mldsa_verify_activated());
}

// =============================================================================
// 2. Profile Setcode Allowlist, Signatures, & Dynamic max_section_elements (H2)
// =============================================================================

#[test]
fn wire_setcode_rejects_spring_only_imports_wrong_signatures_and_dynamic_max_section_elements_h2() {
    let mut wire = ExecHarness::new(
        ProtocolProfile::WireSysioV1,
        ExecutionTier::Wasmi,
        default_state_wasm_config(),
    );

    // Wire MUST reject Spring-only imports (`eosio_assert`, `db_store_i64`, `send_deferred`)
    // and wrong signatures for Wire intrinsics.
    let wire_rejected_wats = [
        (
            "eosio_assert",
            r#"(module (import "env" "eosio_assert" (func (param i32 i32))) (memory (export "memory") 1) (func (export "apply") (param i64 i64 i64)))"#,
        ),
        (
            "db_store_i64",
            r#"(module (import "env" "db_store_i64" (func (param i64 i64 i64 i64 i32 i32) (result i32))) (memory (export "memory") 1) (func (export "apply") (param i64 i64 i64)))"#,
        ),
        (
            "send_deferred",
            r#"(module (import "env" "send_deferred" (func (param i32 i64 i32 i32 i32))) (memory (export "memory") 1) (func (export "apply") (param i64 i64 i64)))"#,
        ),
        (
            "blake2b_256 wrong signature",
            r#"(module (import "env" "blake2b_256" (func (param i32 i32) (result i32))) (memory (export "memory") 1) (func (export "apply") (param i64 i64 i64)))"#,
        ),
        (
            "kv_set wrong signature",
            r#"(module (import "env" "kv_set" (func (param i32 i32))) (memory (export "memory") 1) (func (export "apply") (param i64 i64 i64)))"#,
        ),
    ];

    for (label, wat_src) in wire_rejected_wats {
        let wasm = wat::parse_str(wat_src).expect(label);
        let trx = wire.sign_trx(
            vec![wire.setcode_action(n("alice"), &wasm)],
            vec![],
            &[wire.alice_sk],
        );
        let err = wire.controller.push_transaction_speculative(&trx, false);
        assert!(
            err.is_err(),
            "Wire setcode MUST reject {label}, got {err:?}"
        );
    }

    // Spring MUST reject Wire-only imports (`sysio_assert`, `blake2b_256`, `kv_set`,
    // `get_ram_usage`, `get_permission_lower_bound`, `sysio_exit`).
    let mut spring = ExecHarness::new(
        ProtocolProfile::Spring,
        ExecutionTier::Wasmi,
        default_state_wasm_config(),
    );
    let spring_rejected_wats = [
        (
            "sysio_assert",
            r#"(module (import "env" "sysio_assert" (func (param i32 i32))) (memory (export "memory") 1) (func (export "apply") (param i64 i64 i64)))"#,
        ),
        (
            "sysio_exit",
            r#"(module (import "env" "sysio_exit" (func (param i32))) (memory (export "memory") 1) (func (export "apply") (param i64 i64 i64)))"#,
        ),
        (
            "blake2b_256",
            r#"(module (import "env" "blake2b_256" (func (param i32 i32 i32 i32) (result i32))) (memory (export "memory") 1) (func (export "apply") (param i64 i64 i64)))"#,
        ),
        (
            "get_ram_usage",
            r#"(module (import "env" "get_ram_usage" (func (param i64) (result i64))) (memory (export "memory") 1) (func (export "apply") (param i64 i64 i64)))"#,
        ),
        (
            "get_permission_lower_bound",
            r#"(module (import "env" "get_permission_lower_bound" (func (param i64 i64 i32 i32) (result i32))) (memory (export "memory") 1) (func (export "apply") (param i64 i64 i64)))"#,
        ),
        (
            "kv_set",
            r#"(module (import "env" "kv_set" (func (param i32 i64 i32 i32 i32 i32) (result i64))) (memory (export "memory") 1) (func (export "apply") (param i64 i64 i64)))"#,
        ),
    ];
    for (label, wat_src) in spring_rejected_wats {
        let wasm = wat::parse_str(wat_src).expect(label);
        let trx = spring.sign_trx(
            vec![spring.setcode_action(n("alice"), &wasm)],
            vec![],
            &[spring.alice_sk],
        );
        let err = spring.controller.push_transaction_speculative(&trx, false);
        assert!(
            err.is_err(),
            "Spring setcode MUST reject Wire-only {label}, got {err:?}"
        );
    }

    // Dynamic `max_section_elements` enforcement (H2):
    // Configure Wire with `max_section_elements = 6`. A valid Wire contract with 7 imports
    // MUST be rejected at `setcode`, whereas a contract with 6 imports (and <= 6 types) MUST succeed!
    let mut small_cfg = default_state_wasm_config();
    small_cfg.max_section_elements = 6;
    let mut wire_small = ExecHarness::new(
        ProtocolProfile::WireSysioV1,
        ExecutionTier::Wasmi,
        small_cfg,
    );
    let seven_imports_wasm = wat::parse_str(
        r#"(module
            (import "env" "sysio_assert" (func (param i32 i32)))
            (import "env" "sysio_assert_message" (func (param i32 i32 i32)))
            (import "env" "sysio_assert_code" (func (param i32 i64)))
            (import "env" "sysio_exit" (func (param i32)))
            (import "env" "kv_it_destroy" (func (param i32)))
            (import "env" "kv_idx_destroy" (func (param i32)))
            (import "env" "action_data_size" (func (result i32)))
            (memory (export "memory") 1)
            (func (export "apply") (param i64 i64 i64))
        )"#,
    )
    .unwrap();
    let six_imports_wasm = wat::parse_str(
        r#"(module
            (import "env" "sysio_assert" (func (param i32 i32)))
            (import "env" "sysio_assert_message" (func (param i32 i32 i32)))
            (import "env" "sysio_assert_code" (func (param i32 i64)))
            (import "env" "sysio_exit" (func (param i32)))
            (import "env" "kv_it_destroy" (func (param i32)))
            (import "env" "kv_idx_destroy" (func (param i32)))
            (memory (export "memory") 1)
            (func (export "apply") (param i64 i64 i64))
        )"#,
    )
    .unwrap();

    let trx7 = wire_small.sign_trx(
        vec![wire_small.setcode_action(n("alice"), &seven_imports_wasm)],
        vec![],
        &[wire_small.alice_sk],
    );
    assert!(
        wire_small
            .controller
            .push_transaction_speculative(&trx7, false)
            .is_err(),
        "Wire setcode MUST enforce active max_section_elements=6 and reject 7 imports (H2)"
    );

    let trx6 = wire_small.sign_trx(
        vec![wire_small.setcode_action(n("alice"), &six_imports_wasm)],
        vec![],
        &[wire_small.alice_sk],
    );
    assert!(
        wire_small
            .controller
            .push_transaction_speculative(&trx6, false)
            .is_ok(),
        "Wire setcode MUST accept 6 imports when max_section_elements=6"
    );
}

// =============================================================================
// 3. Comprehensive Wire WASM Contract Covering All 29 Wire-Only Intrinsics
// =============================================================================

fn build_wire_parity_contract_wasm() -> Vec<u8> {
    let wat_src = format!(
        r#"(module
            ;; Action & return value helpers
            (import "env" "read_action_data" (func $read_action_data (param i32 i32) (result i32)))
            (import "env" "set_action_return_value" (func $set_return (param i32 i32)))
            (import "env" "require_recipient" (func $require_recipient (param i64)))

            ;; Wire-only system / assert / crypto / state readers
            (import "env" "sysio_assert" (func $sysio_assert (param i32 i32)))
            (import "env" "sysio_assert_message" (func $sysio_assert_message (param i32 i32 i32)))
            (import "env" "sysio_assert_code" (func $sysio_assert_code (param i32 i64)))
            (import "env" "sysio_exit" (func $sysio_exit (param i32)))
            (import "env" "blake2b_256" (func $blake2b_256 (param i32 i32 i32 i32) (result i32)))
            (import "env" "get_ram_usage" (func $get_ram_usage (param i64) (result i64)))
            (import "env" "get_permission_lower_bound" (func $get_perm_lb (param i64 i64 i32 i32) (result i32)))

            ;; All 22 Wire KV intrinsics (exact Wire `kv_database.cpp` signatures)
            (import "env" "kv_set" (func $kv_set (param i32 i64 i32 i32 i32 i32) (result i64)))
            (import "env" "kv_get" (func $kv_get (param i32 i64 i32 i32 i32 i32) (result i32)))
            (import "env" "kv_erase" (func $kv_erase (param i32 i32 i32) (result i64)))
            (import "env" "kv_contains" (func $kv_contains (param i32 i64 i32 i32) (result i32)))
            (import "env" "kv_it_create" (func $kv_it_create (param i32 i64 i32 i32) (result i32)))
            (import "env" "kv_it_destroy" (func $kv_it_destroy (param i32)))
            (import "env" "kv_it_status" (func $kv_it_status (param i32) (result i32)))
            (import "env" "kv_it_next" (func $kv_it_next (param i32) (result i32)))
            (import "env" "kv_it_prev" (func $kv_it_prev (param i32) (result i32)))
            (import "env" "kv_it_lower_bound" (func $kv_it_lower_bound (param i32 i32 i32) (result i32)))
            (import "env" "kv_it_key" (func $kv_it_key (param i32 i32 i32 i32 i32) (result i32)))
            (import "env" "kv_it_value" (func $kv_it_value (param i32 i32 i32 i32 i32) (result i32)))
            (import "env" "kv_idx_store" (func $kv_idx_store (param i64 i32 i32 i32 i32 i32)))
            (import "env" "kv_idx_remove" (func $kv_idx_remove (param i32 i32 i32 i32 i32)))
            (import "env" "kv_idx_update" (func $kv_idx_update (param i64 i32 i32 i32 i32 i32 i32 i32)))
            (import "env" "kv_idx_find_secondary" (func $kv_idx_find (param i64 i32 i32 i32) (result i32)))
            (import "env" "kv_idx_lower_bound" (func $kv_idx_lb (param i64 i32 i32 i32) (result i32)))
            (import "env" "kv_idx_next" (func $kv_idx_next (param i32) (result i32)))
            (import "env" "kv_idx_prev" (func $kv_idx_prev (param i32) (result i32)))
            (import "env" "kv_idx_key" (func $kv_idx_key (param i32 i32 i32 i32 i32) (result i32)))
            (import "env" "kv_idx_primary_key" (func $kv_idx_pk (param i32 i32 i32 i32 i32) (result i32)))
            (import "env" "kv_idx_destroy" (func $kv_idx_destroy (param i32)))

            (memory (export "memory") 6)

            ;; Static strings in memory
            (data (i32.const 16) "abc")
            (data (i32.const 32) "wire-boom\00")
            (data (i32.const 64) "wire-msg-fail")
            (data (i32.const 96) "k1")
            (data (i32.const 104) "v1")
            (data (i32.const 112) "k2")
            (data (i32.const 120) "v2-longer")
            (data (i32.const 144) "secA")
            (data (i32.const 152) "secB")

            (func (export "apply") (param $recv i64) (param $code i64) (param $act i64)
                (local $r1 i32)
                (local $r2 i32)
                (local $r3 i32)
                (local $it i32)
                (local $i i32)
                (local $ram0 i64)
                (local $ram1 i64)
                (local $ram2 i64)
                (local $payer i64)
                (local $tbl i32)
                (local $klen i32)
                (local $vlen i32)

                ;; Action: "blake2b" -> tests out_len=31 (-1), out_len=32 (0 + digest), out_len=33 (-1)
                (if (i64.eq (local.get $act) (i64.const {act_blake2b}))
                    (then
                        (local.set $r1 (call $blake2b_256 (i32.const 16) (i32.const 3) (i32.const 256) (i32.const 31)))
                        (local.set $r2 (call $blake2b_256 (i32.const 16) (i32.const 3) (i32.const 256) (i32.const 32)))
                        (local.set $r3 (call $blake2b_256 (i32.const 16) (i32.const 3) (i32.const 300) (i32.const 33)))
                        (i32.store (i32.const 200) (local.get $r1))
                        (i32.store (i32.const 204) (local.get $r2))
                        (i32.store (i32.const 208) (local.get $r3))
                        ;; Copy 32-byte digest at 256..288 right after the 3 i32 return codes (212..244)
                        (i64.store (i32.const 212) (i64.load (i32.const 256)))
                        (i64.store (i32.const 220) (i64.load (i32.const 264)))
                        (i64.store (i32.const 228) (i64.load (i32.const 272)))
                        (i64.store (i32.const 236) (i64.load (i32.const 280)))
                        (call $set_return (i32.const 200) (i32.const 44))
                        (return)
                    )
                )

                ;; Action: "exitok" -> writes KV ("k1"->"v1"), calls sysio_exit(0), followed by unreachable
                (if (i64.eq (local.get $act) (i64.const {act_exitok}))
                    (then
                        (call $sysio_assert (i32.const 1) (i32.const 32))
                        (drop (call $kv_set (i32.const 7) (local.get $recv) (i32.const 96) (i32.const 2) (i32.const 104) (i32.const 2)))
                        (call $sysio_exit (i32.const 0))
                        (unreachable)
                    )
                )

                ;; Action: "assertfail" -> writes KV ("k2"->"v2-longer"), then fails sysio_assert(0, "wire-boom")
                (if (i64.eq (local.get $act) (i64.const {act_assertfail}))
                    (then
                        (drop (call $kv_set (i32.const 7) (local.get $recv) (i32.const 112) (i32.const 2) (i32.const 120) (i32.const 9)))
                        (call $sysio_assert (i32.const 0) (i32.const 32))
                        (return)
                    )
                )

                ;; Action: "assertmsg" -> fails sysio_assert_message(0, "wire-msg-fail", 13)
                (if (i64.eq (local.get $act) (i64.const {act_assertmsg}))
                    (then
                        (call $sysio_assert_message (i32.const 0) (i32.const 64) (i32.const 13))
                        (return)
                    )
                )

                ;; Action: "assertcode" -> fails sysio_assert_code(0, 777)
                (if (i64.eq (local.get $act) (i64.const {act_assertcode}))
                    (then
                        (call $sysio_assert_code (i32.const 0) (i64.const 777))
                        (return)
                    )
                )

                ;; Action: "kvram" -> measures get_ram_usage before kv_set, after kv_set, after kv_erase
                (if (i64.eq (local.get $act) (i64.const {act_kvram}))
                    (then
                        (local.set $ram0 (call $get_ram_usage (local.get $recv)))
                        (drop (call $kv_set (i32.const 65535) (local.get $recv) (i32.const 96) (i32.const 2) (i32.const 120) (i32.const 9)))
                        (local.set $ram1 (call $get_ram_usage (local.get $recv)))
                        ;; Verify kv_contains == 1 and kv_get reads "v2-longer" (len 9)
                        (call $sysio_assert
                            (i32.eq (call $kv_contains (i32.const 65535) (local.get $recv) (i32.const 96) (i32.const 2)) (i32.const 1))
                            (i32.const 32))
                        (call $sysio_assert
                            (i32.eq (call $kv_get (i32.const 65535) (local.get $recv) (i32.const 96) (i32.const 2) (i32.const 512) (i32.const 32)) (i32.const 9))
                            (i32.const 32))
                        (drop (call $kv_erase (i32.const 65535) (i32.const 96) (i32.const 2)))
                        (call $sysio_assert
                            (i32.eq (call $kv_contains (i32.const 65535) (local.get $recv) (i32.const 96) (i32.const 2)) (i32.const 0))
                            (i32.const 32))
                        (local.set $ram2 (call $get_ram_usage (local.get $recv)))
                        (i64.store (i32.const 400) (local.get $ram0))
                        (i64.store (i32.const 408) (local.get $ram1))
                        (i64.store (i32.const 416) (local.get $ram2))
                        (call $set_return (i32.const 400) (i32.const 24))
                        (return)
                    )
                )

                ;; Action: "kvbadtbl" -> table_id = 65536 MUST fail
                (if (i64.eq (local.get $act) (i64.const {act_kvbadtbl}))
                    (then
                        (drop (call $kv_set (i32.const 65536) (local.get $recv) (i32.const 96) (i32.const 2) (i32.const 104) (i32.const 2)))
                        (return)
                    )
                )

                ;; Action: "kvlimits" -> reads (klen: i32, vlen: i32) from action data and calls kv_set
                (if (i64.eq (local.get $act) (i64.const {act_kvlimits}))
                    (then
                        (drop (call $read_action_data (i32.const 400) (i32.const 8)))
                        (local.set $klen (i32.load (i32.const 400)))
                        (local.set $vlen (i32.load (i32.const 404)))
                        ;; Data buffer starts at 1024; 6 pages = 393216 bytes > 262145 + 1024.
                        (drop (call $kv_set (i32.const 1) (local.get $recv) (i32.const 1024) (local.get $klen) (i32.const 2048) (local.get $vlen)))
                        (return)
                    )
                )

                ;; Action: "kvpayer" -> reads payer: u64 from action data and calls kv_set(10, payer, "k1", "v1")
                (if (i64.eq (local.get $act) (i64.const {act_kvpayer}))
                    (then
                        (drop (call $read_action_data (i32.const 400) (i32.const 8)))
                        (local.set $payer (i64.load (i32.const 400)))
                        (drop (call $kv_set (i32.const 10) (local.get $payer) (i32.const 96) (i32.const 2) (i32.const 104) (i32.const 2)))
                        (return)
                    )
                )

                ;; Action: "kvget" -> reads (code: u64, table_id: i32) from action data, returns kv_get result
                (if (i64.eq (local.get $act) (i64.const {act_kvget}))
                    (then
                        (drop (call $read_action_data (i32.const 400) (i32.const 12)))
                        (local.set $payer (i64.load (i32.const 400)))
                        (local.set $tbl (i32.load (i32.const 408)))
                        (local.set $r1 (call $kv_get (local.get $tbl) (local.get $payer) (i32.const 96) (i32.const 2) (i32.const 512) (i32.const 32)))
                        (i32.store (i32.const 420) (local.get $r1))
                        (call $set_return (i32.const 420) (i32.const 4))
                        (return)
                    )
                )

                ;; Action: "kviter" -> exercises primary & secondary iterators + erase invalidation
                (if (i64.eq (local.get $act) (i64.const {act_kviter}))
                    (then
                        ;; Seed k1->v1 and k2->v2-longer in table 5
                        (drop (call $kv_set (i32.const 5) (local.get $recv) (i32.const 96) (i32.const 2) (i32.const 104) (i32.const 2)))
                        (drop (call $kv_set (i32.const 5) (local.get $recv) (i32.const 112) (i32.const 2) (i32.const 120) (i32.const 9)))
                        ;; Primary iterator: create, lower_bound("k1"), read key/val, next -> k2, prev -> k1
                        (local.set $it (call $kv_it_create (i32.const 5) (local.get $recv) (i32.const 0) (i32.const 0)))
                        (call $sysio_assert_code
                            (i32.eq (call $kv_it_lower_bound (local.get $it) (i32.const 96) (i32.const 2)) (i32.const 0))
                            (i64.const 101))
                        ;; Status == 0 (IteratorOk)
                        (call $sysio_assert_code (i32.eq (call $kv_it_status (local.get $it)) (i32.const 0)) (i64.const 102))
                        ;; kv_it_key & kv_it_value (offset 0, truncated 1B read returns full actual size)
                        (call $sysio_assert_code (i32.eq (call $kv_it_key (local.get $it) (i32.const 0) (i32.const 620) (i32.const 1) (i32.const 608)) (i32.const 0)) (i64.const 103))
                        (call $sysio_assert_code (i32.eq (i32.load (i32.const 608)) (i32.const 2)) (i64.const 104))
                        (call $sysio_assert_code (i32.eq (call $kv_it_value (local.get $it) (i32.const 0) (i32.const 624) (i32.const 2) (i32.const 612)) (i32.const 0)) (i64.const 105))
                        (call $sysio_assert_code (i32.eq (i32.load (i32.const 612)) (i32.const 2)) (i64.const 106))
                        ;; kv_it_next -> k2 (val len 9)
                        (call $sysio_assert_code (i32.eq (call $kv_it_next (local.get $it)) (i32.const 0)) (i64.const 107))
                        (call $sysio_assert_code (i32.eq (call $kv_it_value (local.get $it) (i32.const 0) (i32.const 624) (i32.const 16) (i32.const 612)) (i32.const 0)) (i64.const 108))
                        (call $sysio_assert_code (i32.eq (i32.load (i32.const 612)) (i32.const 9)) (i64.const 109))
                        ;; kv_it_prev -> back to k1 (val len 2)
                        (call $sysio_assert_code (i32.eq (call $kv_it_prev (local.get $it)) (i32.const 0)) (i64.const 110))
                        (call $sysio_assert_code (i32.eq (call $kv_it_value (local.get $it) (i32.const 0) (i32.const 624) (i32.const 16) (i32.const 612)) (i32.const 0)) (i64.const 111))
                        (call $sysio_assert_code (i32.eq (i32.load (i32.const 612)) (i32.const 2)) (i64.const 112))
                        ;; Erase k1 while iterator points to k1 -> reading via kv_it_value returns 2
                        ;; (IteratorErased) with actual_size=0, and updates kv_it_status to 2!
                        (drop (call $kv_erase (i32.const 5) (i32.const 96) (i32.const 2)))
                        (call $sysio_assert_code (i32.eq (call $kv_it_value (local.get $it) (i32.const 0) (i32.const 624) (i32.const 16) (i32.const 612)) (i32.const 2)) (i64.const 113))
                        (call $sysio_assert_code (i32.eq (i32.load (i32.const 612)) (i32.const 0)) (i64.const 122))
                        (call $sysio_assert_code (i32.eq (call $kv_it_status (local.get $it)) (i32.const 2)) (i64.const 123))
                        (call $kv_it_destroy (local.get $it))

                        ;; Secondary index lifecycle (arg order: pri_key first, sec_key second!):
                        ;; store (k2, secB), (k1, secA); update (k1, secA -> secA);
                        ;; find_secondary, lower_bound, next, prev, key, primary_key, remove, destroy.
                        (call $kv_idx_store (local.get $recv) (i32.const 5) (i32.const 112) (i32.const 2) (i32.const 152) (i32.const 4))
                        (call $kv_idx_store (local.get $recv) (i32.const 5) (i32.const 96) (i32.const 2) (i32.const 144) (i32.const 4))
                        (call $kv_idx_update (local.get $recv) (i32.const 5) (i32.const 96) (i32.const 2) (i32.const 144) (i32.const 4) (i32.const 144) (i32.const 4))
                        (local.set $it (call $kv_idx_find (local.get $recv) (i32.const 5) (i32.const 144) (i32.const 4)))
                        (call $sysio_assert_code (i32.ne (local.get $it) (i32.const -1)) (i64.const 114))
                        (call $sysio_assert_code (i32.eq (call $kv_idx_key (local.get $it) (i32.const 0) (i32.const 640) (i32.const 8) (i32.const 608)) (i32.const 0)) (i64.const 115))
                        (call $sysio_assert_code (i32.eq (i32.load (i32.const 608)) (i32.const 4)) (i64.const 116))
                        (call $sysio_assert_code (i32.eq (call $kv_idx_pk (local.get $it) (i32.const 0) (i32.const 656) (i32.const 8) (i32.const 612)) (i32.const 0)) (i64.const 117))
                        (call $sysio_assert_code (i32.eq (i32.load (i32.const 612)) (i32.const 2)) (i64.const 118))
                        ;; next moves from secA to secB; prev moves back to secA
                        (call $sysio_assert_code (i32.eq (call $kv_idx_next (local.get $it)) (i32.const 0)) (i64.const 119))
                        (call $sysio_assert_code (i32.eq (call $kv_idx_prev (local.get $it)) (i32.const 0)) (i64.const 120))
                        (call $kv_idx_destroy (local.get $it))
                        ;; lower_bound at secB succeeds
                        (local.set $it (call $kv_idx_lb (local.get $recv) (i32.const 5) (i32.const 152) (i32.const 4)))
                        (call $sysio_assert_code (i32.ne (local.get $it) (i32.const -1)) (i64.const 121))
                        (call $kv_idx_destroy (local.get $it))
                        ;; remove (k1, secA) cleanly
                        (call $kv_idx_remove (i32.const 5) (i32.const 96) (i32.const 2) (i32.const 144) (i32.const 4))
                        (return)
                    )
                )

                ;; Action: "kvitcap" -> reads count: i32 (1024 succeeds, 1025 fails); tests destroy+recreate
                (if (i64.eq (local.get $act) (i64.const {act_kvitcap}))
                    (then
                        (drop (call $read_action_data (i32.const 400) (i32.const 4)))
                        (local.set $r1 (i32.load (i32.const 400)))
                        (local.set $i (i32.const 0))
                        (block $brk
                            (loop $lp
                                (br_if $brk (i32.ge_u (local.get $i) (local.get $r1)))
                                (local.set $it (call $kv_it_create (i32.const 5) (local.get $recv) (i32.const 0) (i32.const 0)))
                                (local.set $i (i32.add (local.get $i) (i32.const 1)))
                                (br $lp)
                            )
                        )
                        ;; Destroy the last created handle and create one more -> MUST succeed at 1024!
                        (call $kv_it_destroy (local.get $it))
                        (local.set $it (call $kv_it_create (i32.const 5) (local.get $recv) (i32.const 0) (i32.const 0)))
                        (call $kv_it_destroy (local.get $it))
                        (return)
                    )
                )

                ;; Action: "kvitdead" -> destroys an iterator then probes its status (MUST fail!)
                (if (i64.eq (local.get $act) (i64.const {act_kvitdead}))
                    (then
                        (local.set $it (call $kv_it_create (i32.const 5) (local.get $recv) (i32.const 0) (i32.const 0)))
                        (call $kv_it_destroy (local.get $it))
                        (drop (call $kv_it_status (local.get $it)))
                        (return)
                    )
                )

                ;; Action: "kvitopen" -> creates handle 0 and intentionally leaves it open for same-tx action 2
                (if (i64.eq (local.get $act) (i64.const {act_kvitopen}))
                    (then
                        (local.set $it (call $kv_it_create (i32.const 5) (local.get $recv) (i32.const 0) (i32.const 0)))
                        (call $sysio_assert_code (i32.eq (local.get $it) (i32.const 0)) (i64.const 201))
                        (call $sysio_assert_code (i32.eq (call $kv_it_status (local.get $it)) (i32.const 1)) (i64.const 202))
                        (return)
                    )
                )

                ;; Action: "kvitxact" -> probes handle 0 created in a prior action of the SAME tx (MUST fail!)
                (if (i64.eq (local.get $act) (i64.const {act_kvitxact}))
                    (then
                        (drop (call $kv_it_status (i32.const 0)))
                        (return)
                    )
                )

                ;; Action: "kvgetcfa" -> calls ONLY kv_get (no set_action_return_value) for strict CFA test
                (if (i64.eq (local.get $act) (i64.const {act_kvgetcfa}))
                    (then
                        (drop (call $kv_get (i32.const 7) (local.get $recv) (i32.const 96) (i32.const 2) (i32.const 512) (i32.const 32)))
                        (return)
                    )
                )

                ;; Action: "notifykv" -> sender notifies bob; bob's notify handler writes KV
                ;; mode 0 => payer = recv (bob, allowed); mode 1 => payer = code (alice, rejected under RamRestrictions)
                (if (i64.eq (local.get $act) (i64.const {act_notifykv}))
                    (then
                        (if (i64.eq (local.get $recv) (local.get $code))
                            (then
                                (call $require_recipient (i64.const {bob_raw}))
                            )
                            (else
                                (drop (call $read_action_data (i32.const 400) (i32.const 4)))
                                (if (i32.eq (i32.load (i32.const 400)) (i32.const 0))
                                    (then
                                        (drop (call $kv_set (i32.const 33) (local.get $recv) (i32.const 96) (i32.const 2) (i32.const 104) (i32.const 2)))
                                    )
                                    (else
                                        (drop (call $kv_set (i32.const 33) (local.get $code) (i32.const 96) (i32.const 2) (i32.const 104) (i32.const 2)))
                                    )
                                )
                            )
                        )
                        (return)
                    )
                )

                ;; Action: "permlb" -> reads (owner: u64, perm: u64, buflen: i32), returns (rc: i32 || buf[..copied])
                (if (i64.eq (local.get $act) (i64.const {act_permlb}))
                    (then
                        (drop (call $read_action_data (i32.const 400) (i32.const 20)))
                        (local.set $ram0 (i64.load (i32.const 400)))
                        (local.set $ram1 (i64.load (i32.const 408)))
                        (local.set $r1 (i32.load (i32.const 416)))
                        (local.set $r2 (call $get_perm_lb (local.get $ram0) (local.get $ram1) (i32.const 704) (local.get $r1)))
                        (i32.store (i32.const 700) (local.get $r2))
                        ;; Return 4 + min(max(r2, 0), r1) bytes
                        (if (i32.gt_s (local.get $r2) (i32.const 0))
                            (then
                                (local.set $r3 (select (local.get $r1) (local.get $r2) (i32.lt_s (local.get $r1) (local.get $r2))))
                                (call $set_return (i32.const 700) (i32.add (i32.const 4) (local.get $r3)))
                            )
                            (else
                                (call $set_return (i32.const 700) (i32.const 4))
                            )
                        )
                        (return)
                    )
                )
            )
        )"#,
        act_blake2b = n("blake2b").as_u64() as i64,
        act_exitok = n("exitok").as_u64() as i64,
        act_assertfail = n("assertfail").as_u64() as i64,
        act_assertmsg = n("assertmsg").as_u64() as i64,
        act_assertcode = n("assertcode").as_u64() as i64,
        act_kvram = n("kvram").as_u64() as i64,
        act_kvbadtbl = n("kvbadtbl").as_u64() as i64,
        act_kvlimits = n("kvlimits").as_u64() as i64,
        act_kvpayer = n("kvpayer").as_u64() as i64,
        act_kvget = n("kvget").as_u64() as i64,
        act_kviter = n("kviter").as_u64() as i64,
        act_kvitcap = n("kvitcap").as_u64() as i64,
        act_kvitdead = n("kvitdead").as_u64() as i64,
        act_kvitopen = n("kvitopen").as_u64() as i64,
        act_kvitxact = n("kvitxact").as_u64() as i64,
        act_kvgetcfa = n("kvgetcfa").as_u64() as i64,
        act_notifykv = n("notifykv").as_u64() as i64,
        bob_raw = n("bob").as_u64() as i64,
        act_permlb = n("permlb").as_u64() as i64,
    );
    wat::parse_str(&wat_src).expect("valid wire parity WAT")
}

fn run_wire_multi_tier_suite(tier: ExecutionTier) {
    let mut h = ExecHarness::new(
        ProtocolProfile::WireSysioV1,
        tier,
        default_state_wasm_config(),
    );
    let wasm = build_wire_parity_contract_wasm();

    // Deploy contract to alice & bob in block 101.
    let deploy_alice = h.sign_trx(
        vec![h.setcode_action(n("alice"), &wasm)],
        vec![],
        &[h.alice_sk],
    );
    let deploy_bob = h.sign_trx(vec![h.setcode_action(n("bob"), &wasm)], vec![], &[h.bob_sk]);
    let b101 = h.produce_with_trxs(vec![deploy_alice, deploy_bob]);
    assert!(
        b101.rejected_transactions.is_empty(),
        "{tier:?}: deploy rejected: {:?}",
        b101.rejected_transactions
    );

    let act = |account: Name, name: &str, data: Vec<u8>, auths: Vec<Name>| Action {
        account,
        name: n(name),
        authorization: auths
            .into_iter()
            .map(|actor| PermissionLevel {
                actor,
                permission: n("active"),
            })
            .collect(),
        data,
    };

    // 1. blake2b_256(31 -> -1, 32 -> 0 + RFC 7693 digest of "abc", 33 -> -1) + ActionReturnValue at genesis.
    {
        let trx = h.sign_trx(
            vec![act(n("alice"), "blake2b", vec![], vec![n("alice")])],
            vec![],
            &[h.alice_sk],
        );
        let trace = h
            .controller
            .push_transaction_speculative(&trx, false)
            .expect("blake2b succeeds");
        let rv = &trace.action_traces[0].return_value;
        assert_eq!(rv.len(), 44, "{tier:?}: expected 12+32 bytes");
        assert_eq!(i32::from_le_bytes(rv[0..4].try_into().unwrap()), -1);
        assert_eq!(i32::from_le_bytes(rv[4..8].try_into().unwrap()), 0);
        assert_eq!(i32::from_le_bytes(rv[8..12].try_into().unwrap()), -1);
        assert_eq!(
            hex::encode(&rv[12..44]),
            "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319",
            "{tier:?}: RFC 7693 blake2b-256('abc') mismatch"
        );
    }

    // 2. sysio_exit(0) commits preceding KV write and skips trailing unreachable!
    {
        let trx = h.sign_trx(
            vec![act(n("alice"), "exitok", vec![], vec![n("alice")])],
            vec![],
            &[h.alice_sk],
        );
        let blk = h.produce_with_trxs(vec![trx]);
        assert!(
            blk.rejected_transactions.is_empty(),
            "{tier:?}: exitok rejected"
        );
        let row = h
            .controller
            .state()
            .get_wire_kv_row(n("alice").as_u64(), 7, b"k1")
            .unwrap()
            .expect("k1 persisted before sysio_exit(0)");
        assert_eq!(row.value, b"v1");
    }

    // 3. sysio_assert / sysio_assert_message / sysio_assert_code abort & rollback KV + RAM.
    {
        let ram_before = h
            .controller
            .state()
            .get_resource_usage(n("alice").as_u64())
            .unwrap()
            .unwrap()
            .ram_usage;

        let t_assert = h.sign_trx(
            vec![act(n("alice"), "assertfail", vec![], vec![n("alice")])],
            vec![],
            &[h.alice_sk],
        );
        let err = h
            .controller
            .push_transaction_speculative(&t_assert, false)
            .unwrap_err();
        assert!(err.to_string().contains("wire-boom"), "{tier:?}: {err}");
        assert!(
            h.controller
                .state()
                .get_wire_kv_row(n("alice").as_u64(), 7, b"k2")
                .unwrap()
                .is_none(),
            "{tier:?}: k2 must be rolled back on sysio_assert failure"
        );
        let ram_after = h
            .controller
            .state()
            .get_resource_usage(n("alice").as_u64())
            .unwrap()
            .unwrap()
            .ram_usage;
        assert_eq!(ram_before, ram_after, "{tier:?}: RAM must roll back");

        let t_msg = h.sign_trx(
            vec![act(n("alice"), "assertmsg", vec![], vec![n("alice")])],
            vec![],
            &[h.alice_sk],
        );
        let err = h
            .controller
            .push_transaction_speculative(&t_msg, false)
            .unwrap_err();
        assert!(err.to_string().contains("wire-msg-fail"), "{tier:?}: {err}");

        let t_code = h.sign_trx(
            vec![act(n("alice"), "assertcode", vec![], vec![n("alice")])],
            vec![],
            &[h.alice_sk],
        );
        let err = h
            .controller
            .push_transaction_speculative(&t_code, false)
            .unwrap_err();
        assert!(err.to_string().contains("777"), "{tier:?}: {err}");
    }

    // 4. get_ram_usage before/after kv_set(table_id=65535) and kv_erase + table_id=65536 rejection.
    {
        let trx = h.sign_trx(
            vec![act(n("alice"), "kvram", vec![], vec![n("alice")])],
            vec![],
            &[h.alice_sk],
        );
        let trace = h
            .controller
            .push_transaction_speculative(&trx, false)
            .expect("kvram succeeds");
        let rv = &trace.action_traces[0].return_value;
        let ram0 = i64::from_le_bytes(rv[0..8].try_into().unwrap());
        let ram1 = i64::from_le_bytes(rv[8..16].try_into().unwrap());
        let ram2 = i64::from_le_bytes(rv[16..24].try_into().unwrap());
        assert_eq!(
            ram1 - ram0,
            wire_kv_object_ram(2, 9) as i64,
            "{tier:?}: exact kv_object RAM delta"
        );
        assert_eq!(ram2, ram0, "{tier:?}: kv_erase must refund exact RAM");

        let bad_tbl = h.sign_trx(
            vec![act(n("alice"), "kvbadtbl", vec![], vec![n("alice")])],
            vec![],
            &[h.alice_sk],
        );
        assert!(
            h.controller
                .push_transaction_speculative(&bad_tbl, false)
                .is_err(),
            "{tier:?}: table_id=65536 MUST fail"
        );
    }

    // 5. Active KV limits: 256B key ok, 257B key fails; 256 KiB value ok, 256 KiB + 1 fails.
    for (klen, vlen, expect_ok) in [
        (256i32, 16i32, true),
        (257, 16, false),
        (16, 256 * 1024, true),
        (16, 256 * 1024 + 1, false),
    ] {
        let mut data = Vec::with_capacity(8);
        data.extend_from_slice(&klen.to_le_bytes());
        data.extend_from_slice(&vlen.to_le_bytes());
        let trx = h.sign_trx(
            vec![act(n("alice"), "kvlimits", data, vec![n("alice")])],
            vec![],
            &[h.alice_sk],
        );
        let res = h.controller.push_transaction_speculative(&trx, false);
        assert_eq!(
            res.is_ok(),
            expect_ok,
            "{tier:?}: kvlimits klen={klen} vlen={vlen} got {res:?}"
        );
    }

    // 6. Payer authorization (RamRestrictions) + RAM transfer from alice to bob.
    {
        let bob_data = n("bob").as_u64().to_le_bytes().to_vec();
        // Unauthorized bob payer MUST fail!
        let unauth = h.sign_trx(
            vec![act(
                n("alice"),
                "kvpayer",
                bob_data.clone(),
                vec![n("alice")],
            )],
            vec![],
            &[h.alice_sk],
        );
        assert!(
            h.controller
                .push_transaction_speculative(&unauth, false)
                .is_err(),
            "{tier:?}: unauthorized payer bob MUST fail"
        );

        // Authorized alice writes first, then authorized bob updates -> RAM refunds alice & charges bob!
        let alice_ram_0 = h
            .controller
            .state()
            .get_resource_usage(n("alice").as_u64())
            .unwrap()
            .unwrap()
            .ram_usage;
        let bob_ram_0 = h
            .controller
            .state()
            .get_resource_usage(n("bob").as_u64())
            .unwrap()
            .unwrap()
            .ram_usage;
        let t_alice = h.sign_trx(
            vec![act(
                n("alice"),
                "kvpayer",
                n("alice").as_u64().to_le_bytes().to_vec(),
                vec![n("alice")],
            )],
            vec![],
            &[h.alice_sk],
        );
        let t_bob = h.sign_trx(
            vec![act(
                n("alice"),
                "kvpayer",
                bob_data,
                vec![n("alice"), n("bob")],
            )],
            vec![],
            &[h.alice_sk, h.bob_sk],
        );
        let blk = h.produce_with_trxs(vec![t_alice, t_bob]);
        assert!(blk.rejected_transactions.is_empty());
        let alice_ram_1 = h
            .controller
            .state()
            .get_resource_usage(n("alice").as_u64())
            .unwrap()
            .unwrap()
            .ram_usage;
        let bob_ram_1 = h
            .controller
            .state()
            .get_resource_usage(n("bob").as_u64())
            .unwrap()
            .unwrap()
            .ram_usage;
        assert_eq!(
            alice_ram_1, alice_ram_0,
            "{tier:?}: alice RAM refunded on payer transfer"
        );
        assert_eq!(
            bob_ram_1 - bob_ram_0,
            wire_kv_object_ram(2, 2) as u64,
            "{tier:?}: bob charged exact KV RAM"
        );
    }

    // 7. Read-only & context-free restrictions + receiver/code read isolation.
    {
        // Read-only kv_get of alice's table 7 from bob's contract succeeds!
        let mut get_data = Vec::with_capacity(12);
        get_data.extend_from_slice(&n("alice").as_u64().to_le_bytes());
        get_data.extend_from_slice(&7i32.to_le_bytes());
        let ro_read = h.sign_trx(
            vec![act(n("bob"), "kvget", get_data.clone(), vec![])],
            vec![],
            &[],
        );
        let trace = h
            .controller
            .push_transaction_speculative(&ro_read, true)
            .expect("read-only cross-contract kv_get succeeds");
        assert_eq!(
            i32::from_le_bytes(
                trace.action_traces[0].return_value[0..4]
                    .try_into()
                    .unwrap()
            ),
            2
        );

        // Read-only kv_set MUST fail!
        let ro_write = h.sign_trx(vec![act(n("alice"), "exitok", vec![], vec![])], vec![], &[]);
        let ro_err = h
            .controller
            .push_transaction_speculative(&ro_write, true)
            .unwrap_err();
        let ro_msg = ro_err.to_string();
        assert!(
            ro_msg.contains("read-only") && ro_msg.contains("kv_set"),
            "{tier:?}: expected read-only kv_set rejection, got: {ro_msg}"
        );

        // Context-free action calling ONLY kv_get (no set_action_return_value!) MUST fail
        // specifically on kv_get's context-free guard (paired with a valid signed normal action
        // so transaction authorization passes and the CFA actually executes).
        let cfa_read = h.sign_trx(
            vec![act(n("alice"), "blake2b", vec![], vec![n("alice")])],
            vec![act(n("bob"), "kvgetcfa", vec![], vec![])],
            &[h.alice_sk],
        );
        let cfa_err = h
            .controller
            .push_transaction_speculative(&cfa_read, false)
            .unwrap_err();
        let cfa_msg = cfa_err.to_string();
        assert!(
            cfa_msg.contains("kv_get") && cfa_msg.contains("context-free"),
            "{tier:?}: expected kv_get context-free rejection, got: {cfa_msg}"
        );

        // Notify handler (`require_recipient(bob)`) writing KV:
        // - mode 0: bob bills itself (recv) inside notify handler -> SUCCEEDS & persists in bob's table 33!
        // - mode 1: bob tries to bill alice (code) inside notify handler -> REJECTED under RamRestrictions!
        let notify_ok = h.sign_trx(
            vec![act(
                n("alice"),
                "notifykv",
                0i32.to_le_bytes().to_vec(),
                vec![n("alice")],
            )],
            vec![],
            &[h.alice_sk],
        );
        let blk_notify = h.produce_with_trxs(vec![notify_ok]);
        assert!(
            blk_notify.rejected_transactions.is_empty(),
            "{tier:?}: notifykv(bob pays) rejected: {:?}",
            blk_notify.rejected_transactions
        );
        assert_eq!(
            h.controller
                .state()
                .get_wire_kv_row(n("bob").as_u64(), 33, b"k1")
                .unwrap()
                .expect("bob notify handler KV write persisted")
                .value,
            b"v1"
        );
        let notify_bad_payer = h.sign_trx(
            vec![act(
                n("alice"),
                "notifykv",
                1i32.to_le_bytes().to_vec(),
                vec![n("alice")],
            )],
            vec![],
            &[h.alice_sk],
        );
        assert!(
            h.controller
                .push_transaction_speculative(&notify_bad_payer, false)
                .is_err(),
            "{tier:?}: notify handler billing non-receiver MUST fail under RamRestrictions"
        );
    }

    // 8. Primary & secondary iterators, 1024 boundary, destroyed & cross-action handles.
    {
        let trx_iter = h.sign_trx(
            vec![act(n("alice"), "kviter", vec![], vec![n("alice")])],
            vec![],
            &[h.alice_sk],
        );
        let blk = h.produce_with_trxs(vec![trx_iter]);
        assert!(
            blk.rejected_transactions.is_empty(),
            "{tier:?}: kviter rejected: {:?}",
            blk.rejected_transactions
        );

        // 1024 iterators ok; 1025 fails.
        let t_1024 = h.sign_trx(
            vec![act(
                n("alice"),
                "kvitcap",
                1024i32.to_le_bytes().to_vec(),
                vec![n("alice")],
            )],
            vec![],
            &[h.alice_sk],
        );
        assert!(
            h.controller
                .push_transaction_speculative(&t_1024, false)
                .is_ok(),
            "{tier:?}: 1024 open iterators MUST succeed"
        );
        let t_1025 = h.sign_trx(
            vec![act(
                n("alice"),
                "kvitcap",
                1025i32.to_le_bytes().to_vec(),
                vec![n("alice")],
            )],
            vec![],
            &[h.alice_sk],
        );
        assert!(
            h.controller
                .push_transaction_speculative(&t_1025, false)
                .is_err(),
            "{tier:?}: 1025th open iterator MUST fail"
        );

        // Destroyed handle & cross-action handle MUST fail.
        let t_dead = h.sign_trx(
            vec![act(n("alice"), "kvitdead", vec![], vec![n("alice")])],
            vec![],
            &[h.alice_sk],
        );
        assert!(
            h.controller
                .push_transaction_speculative(&t_dead, false)
                .is_err(),
            "{tier:?}: destroyed handle MUST fail"
        );
        // Cross-action handle within the SAME transaction: action 1 (`kvitopen`) opens handle 0
        // and leaves it open; action 2 (`kvitxact`) in the same tx MUST fail when probing handle 0!
        let t_xact = h.sign_trx(
            vec![
                act(n("alice"), "kvitopen", vec![], vec![n("alice")]),
                act(n("alice"), "kvitxact", vec![], vec![n("alice")]),
            ],
            vec![],
            &[h.alice_sk],
        );
        assert!(
            h.controller
                .push_transaction_speculative(&t_xact, false)
                .is_err(),
            "{tier:?}: same-transaction cross-action handle MUST fail"
        );
    }

    // 9. get_permission_lower_bound: strict owner isolation (-1 on miss), prefix copy + full size.
    {
        let call_permlb =
            |h: &mut ExecHarness, owner: Name, perm: Name, buflen: i32| -> (i32, Vec<u8>) {
                let mut data = Vec::with_capacity(20);
                data.extend_from_slice(&owner.as_u64().to_le_bytes());
                data.extend_from_slice(&perm.as_u64().to_le_bytes());
                data.extend_from_slice(&buflen.to_le_bytes());
                let trx = h.sign_trx(
                    vec![act(n("alice"), "permlb", data, vec![n("alice")])],
                    vec![],
                    &[h.alice_sk],
                );
                let trace = h
                    .controller
                    .push_transaction_speculative(&trx, false)
                    .expect("permlb succeeds");
                let rv = &trace.action_traces[0].return_value;
                let rc = i32::from_le_bytes(rv[0..4].try_into().unwrap());
                (rc, rv[4..].to_vec())
            };

        // Strict owner isolation: seeking alice past "owner" (e.g. "zzzzzzzzzzzz") returns -1,
        // NEVER crossing into bob@active!
        let (rc_miss, bytes_miss) = call_permlb(&mut h, n("alice"), n("zzzzzzzzzzzz"), 256);
        assert_eq!(rc_miss, -1, "{tier:?}: must not cross owners");
        assert!(bytes_miss.is_empty());

        // Unknown owner returns -1.
        let (rc_unk, _) = call_permlb(&mut h, n("nobody"), n("active"), 256);
        assert_eq!(rc_unk, -1);

        // Truncated 8-byte buffer returns full length > 8 and copies exact 8-byte name prefix.
        let (full_len, prefix8) = call_permlb(&mut h, n("alice"), n("active"), 8);
        assert!(
            full_len > 8,
            "{tier:?}: expected full_len > 8, got {full_len}"
        );
        assert_eq!(prefix8.len(), 8);
        assert_eq!(
            u64::from_le_bytes(prefix8.try_into().unwrap()),
            n("active").as_u64()
        );

        // Full buffer decodes exact FC-packed `(name, parent, last_updated, auth)`.
        let (full_len2, full_bytes) = call_permlb(&mut h, n("alice"), n("active"), full_len);
        assert_eq!(full_len2, full_len);
        let mut r = FcReader::new(&full_bytes);
        assert_eq!(Name::fc_decode(&mut r).unwrap(), n("active"));
        assert_eq!(Name::fc_decode(&mut r).unwrap(), n("owner"));
        assert_eq!(i64::fc_decode(&mut r).unwrap(), 123_456);
        let auth = Authority::fc_decode(&mut r).unwrap();
        assert_eq!(auth.threshold, 1);
        assert_eq!(auth.keys.len(), 1);
        assert_eq!(r.remaining(), 0);
    }

    // 10. Reversible block fork undo reverts KV, KV index, and RAM usage cleanly.
    {
        let pre_head = h.controller.head().block_num;
        let pre_ram = h
            .controller
            .state()
            .get_resource_usage(n("alice").as_u64())
            .unwrap()
            .unwrap()
            .ram_usage;
        // Write a brand new key in a reversible block (k1 on table 9 via kvlimits 8B key / 16B val).
        let mut data = Vec::with_capacity(8);
        data.extend_from_slice(&8i32.to_le_bytes());
        data.extend_from_slice(&16i32.to_le_bytes());
        let trx = h.sign_trx(
            vec![act(n("alice"), "kvlimits", data, vec![n("alice")])],
            vec![],
            &[h.alice_sk],
        );
        let blk = h.produce_with_trxs(vec![trx]);
        assert!(blk.rejected_transactions.is_empty());
        assert_eq!(h.controller.head().block_num, pre_head + 1);
        let post_ram = h
            .controller
            .state()
            .get_resource_usage(n("alice").as_u64())
            .unwrap()
            .unwrap()
            .ram_usage;
        assert_eq!(post_ram - pre_ram, wire_kv_object_ram(8, 16) as u64);
        assert!(
            h.controller
                .state()
                .get_wire_kv_row(n("alice").as_u64(), 1, &[0u8; 8])
                .unwrap()
                .is_some()
        );

        // Pop head block -> KV row and RAM delta MUST revert cleanly!
        h.controller.pop_head_block().expect("pop head block");
        assert_eq!(h.controller.head().block_num, pre_head);
        assert_eq!(
            h.controller
                .state()
                .get_resource_usage(n("alice").as_u64())
                .unwrap()
                .unwrap()
                .ram_usage,
            pre_ram
        );
        assert!(
            h.controller
                .state()
                .get_wire_kv_row(n("alice").as_u64(), 1, &[0u8; 8])
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn wire_wasm_multi_tier_kv_blake2b_assert_exit_ram_permission_and_rollback() {
    std::thread::Builder::new()
        .name("wire-multi-tier-parity".into())
        .stack_size(32 * 1024 * 1024)
        .spawn(|| {
            for tier in [
                ExecutionTier::Wasmi,
                ExecutionTier::Winch,
                ExecutionTier::Cranelift,
            ] {
                run_wire_multi_tier_suite(tier);
            }
        })
        .expect("spawn 32 MiB parity thread")
        .join()
        .expect("wire multi-tier parity thread panicked");
}

// =============================================================================
// 4. Wire KV & KV Index State Commitment & SHiP Delta Hooks (Zero Spring Impact)
// =============================================================================

#[test]
fn wire_kv_and_kv_index_mutations_drive_state_commitment_and_ship_deltas_with_zero_spring_impact() {
    let mut wire_state = ChainState::new_in_memory(ReversibleLimits::default());
    let mut spring_state = ChainState::new_in_memory(ReversibleLimits::default());
    let mut wire_hook = RollingSha256CommitmentHook::new();
    let mut spring_hook = RollingSha256CommitmentHook::new();

    // Block 1: identical Spring-only account mutation on both chains -> IDENTICAL commitment!
    let acct = AccountRow {
        name: n("alice").as_u64(),
        creation_date: 1,
        abi: Vec::new(),
    };
    let bid1 = Checksum256([0x01; 32]);
    {
        let mut blk = wire_state.open_block_session().unwrap();
        blk.put_account(&acct).unwrap();
        let ws = blk.commit_block(1, bid1).unwrap();
        assert!(!ws.mutations.iter().any(|m| matches!(
            m,
            TableMutation::Upsert {
                table: ChainbaseTable::WireKv | ChainbaseTable::WireKvIndex,
                ..
            } | TableMutation::Delete {
                table: ChainbaseTable::WireKv | ChainbaseTable::WireKvIndex,
                ..
            }
        )));
        let c1 = wire_hook.on_irreversible_write_set(&ws).unwrap().unwrap();

        let mut sblk = spring_state.open_block_session().unwrap();
        sblk.put_account(&acct).unwrap();
        let sws = sblk.commit_block(1, bid1).unwrap();
        let sc1 = spring_hook
            .on_irreversible_write_set(&sws)
            .unwrap()
            .unwrap();
        assert_eq!(
            c1, sc1,
            "Spring blocks must have zero state commitment change"
        );
    }

    // Block 2: Wire writes WireKv + WireKvIndex -> covered by TableMutation, RollingSha256CommitmentHook,
    // and SHiP `contract_row_kv` + `contract_index_kv` deltas!
    let bid2 = Checksum256([0x02; 32]);
    let mut blk = wire_state.open_block_session().unwrap();
    let kv_row = antelope_state::WireKvRow {
        code: n("alice").as_u64(),
        table_id: 42,
        payer: n("alice").as_u64(),
        key: b"pk1".to_vec(),
        value: b"val1".to_vec(),
    };
    let kv_idx = antelope_state::WireKvIndexRow {
        code: n("alice").as_u64(),
        table_id: 42,
        payer: n("alice").as_u64(),
        sec_key: b"sk1".to_vec(),
        pri_key: b"pk1".to_vec(),
    };
    blk.put_wire_kv_row(&kv_row).unwrap();
    blk.put_wire_kv_index_row(&kv_idx).unwrap();
    let ordered_diffs = blk
        .uncommitted_table_diffs_ordered()
        .expect("ordered diffs");
    let ws2 = blk.commit_block(2, bid2).unwrap();

    assert!(ws2.mutations.iter().any(|m| matches!(
        m,
        TableMutation::Upsert {
            table: ChainbaseTable::WireKv,
            ..
        }
    )));
    assert!(ws2.mutations.iter().any(|m| matches!(
        m,
        TableMutation::Upsert {
            table: ChainbaseTable::WireKvIndex,
            ..
        }
    )));

    let c2_with_kv = wire_hook.on_irreversible_write_set(&ws2).unwrap().unwrap();
    // Compare against an empty block 2 on the same base commitment to prove KV altered commitment.
    let sblk2 = spring_state.open_block_session().unwrap();
    let sws2 = sblk2.commit_block(2, bid2).unwrap();
    let c2_empty = spring_hook
        .on_irreversible_write_set(&sws2)
        .unwrap()
        .unwrap();
    assert_ne!(
        c2_with_kv, c2_empty,
        "WireKv & WireKvIndex mutations MUST change rolling state commitment"
    );

    // Verify SHiP encoding emits `contract_row_kv` and `contract_index_kv` cleanly.
    let ship_deltas =
        build_ship_block_deltas_ordered(2, bid2, &ordered_diffs).expect("ship deltas");
    let table_names: Vec<&str> = ship_deltas.tables.iter().map(|t| t.name.as_str()).collect();
    assert!(
        table_names.contains(&"contract_row_kv"),
        "missing contract_row_kv in {table_names:?}"
    );
    assert!(
        table_names.contains(&"contract_index_kv"),
        "missing contract_index_kv in {table_names:?}"
    );

    // Confirm wire_kv_index_object_ram helper sanity & pop_reversible_block restores KV cleanly.
    assert!(wire_kv_index_object_ram(3, 3) > 0);
    wire_state.pop_reversible_block().unwrap();
    assert!(
        wire_state
            .get_wire_kv_row(n("alice").as_u64(), 42, b"pk1")
            .unwrap()
            .is_none()
    );
    assert!(
        wire_state
            .get_wire_kv_index_payer(n("alice").as_u64(), 42, b"sk1", b"pk1")
            .unwrap()
            .is_none()
    );

    // Full-state SHiP dump (`write_ship_full_state_deltas`):
    // - Wire finalized state with KV + KV index emits `contract_row_kv` & `contract_index_kv`.
    // - Spring finalized state omits both Wire KV tables (byte-identical 19-table Spring dump).
    {
        let mut blk2 = wire_state.open_block_session().unwrap();
        blk2.put_wire_kv_row(&kv_row).unwrap();
        blk2.put_wire_kv_index_row(&kv_idx).unwrap();
        blk2.commit_block(2, bid2).unwrap();
        wire_state.commit_irreversible_with_sync(2, false).unwrap();

        let mut wire_full_bytes = Vec::new();
        let wire_summary =
            write_ship_full_state_deltas(&wire_state, 2, &mut wire_full_bytes, &mut |_, _| {})
                .expect("wire full-state ship dump");
        let wire_full_tables: Vec<&str> = wire_summary.tables.iter().map(|(t, _)| *t).collect();
        assert!(
            wire_full_tables.contains(&"contract_row_kv"),
            "Wire full-state SHiP dump missing contract_row_kv: {wire_full_tables:?}"
        );
        assert!(
            wire_full_tables.contains(&"contract_index_kv"),
            "Wire full-state SHiP dump missing contract_index_kv: {wire_full_tables:?}"
        );

        spring_state
            .commit_irreversible_with_sync(2, false)
            .unwrap();
        let mut spring_full_bytes = Vec::new();
        let spring_summary =
            write_ship_full_state_deltas(&spring_state, 2, &mut spring_full_bytes, &mut |_, _| {})
                .expect("spring full-state ship dump");
        let spring_full_tables: Vec<&str> = spring_summary.tables.iter().map(|(t, _)| *t).collect();
        assert!(
            !spring_full_tables.contains(&"contract_row_kv")
                && !spring_full_tables.contains(&"contract_index_kv"),
            "Spring full-state SHiP dump must omit Wire KV tables: {spring_full_tables:?}"
        );
    }
}

// =============================================================================
// 5. Wire Config Params 16..=18 (KV Limits), Profile Bounds, & Live Iterator Preservation
// =============================================================================

#[test]
fn wire_config_params_preserve_open_iterators_and_enforce_profile_bounds() {
    // Privileged Wire contract: opens a primary KV iterator BEFORE calling set_parameters_packed
    // with Wire KV config params 16..=18 (512 B keys, 512 KiB values, 512 B sec keys), verifies
    // the open iterator handle survives intact, verifies a 300-byte key now succeeds, and
    // returns get_parameters_packed for ids 16..=18. Also tests out-of-range id 19 rejection.
    let wire_params_wat = format!(
        r#"(module
            (import "env" "read_action_data" (func $read_action_data (param i32 i32) (result i32)))
            (import "env" "set_action_return_value" (func $set_return (param i32 i32)))
            (import "env" "set_parameters_packed" (func $set_params (param i32 i32)))
            (import "env" "get_parameters_packed" (func $get_params (param i32 i32 i32 i32) (result i32)))
            (import "env" "sysio_assert_code" (func $sysio_assert_code (param i32 i64)))
            (import "env" "kv_set" (func $kv_set (param i32 i64 i32 i32 i32 i32) (result i64)))
            (import "env" "kv_it_create" (func $kv_it_create (param i32 i64 i32 i32) (result i32)))
            (import "env" "kv_it_status" (func $kv_it_status (param i32) (result i32)))
            (import "env" "kv_it_destroy" (func $kv_it_destroy (param i32)))
            (memory (export "memory") 2)
            (func (export "apply") (param $recv i64) (param $code i64) (param $act i64)
                (local $it i32)
                (local $len i32)
                (if (i64.eq (local.get $act) (i64.const {act_setkvcfg}))
                    (then
                        ;; Open primary KV iterator BEFORE raising KV limits!
                        (local.set $it (call $kv_it_create (i32.const 1) (local.get $recv) (i32.const 0) (i32.const 0)))
                        (call $sysio_assert_code (i32.eq (call $kv_it_status (local.get $it)) (i32.const 1)) (i64.const 301))
                        ;; Apply packed params from action data (ids 16, 17, 18)
                        (local.set $len (call $read_action_data (i32.const 64) (i32.const 256)))
                        (call $set_params (i32.const 64) (local.get $len))
                        ;; Open iterator handle MUST remain alive (NOT dropped by limit update)!
                        (call $sysio_assert_code (i32.eq (call $kv_it_status (local.get $it)) (i32.const 1)) (i64.const 302))
                        (call $kv_it_destroy (local.get $it))
                        ;; Now a 300-byte key (> 256 B default, <= 512 B updated) MUST succeed!
                        (drop (call $kv_set (i32.const 1) (local.get $recv) (i32.const 1024) (i32.const 300) (i32.const 2048) (i32.const 4)))
                        ;; Query back KV ids 16, 17, 18 via get_parameters_packed:
                        (i32.store8 (i32.const 512) (i32.const 3))
                        (i32.store8 (i32.const 513) (i32.const 16))
                        (i32.store8 (i32.const 514) (i32.const 17))
                        (i32.store8 (i32.const 515) (i32.const 18))
                        (local.set $len (call $get_params (i32.const 512) (i32.const 4) (i32.const 600) (i32.const 128)))
                        (call $set_return (i32.const 600) (local.get $len))
                        (return)
                    )
                )
                (if (i64.eq (local.get $act) (i64.const {act_rawparams}))
                    (then
                        (local.set $len (call $read_action_data (i32.const 64) (i32.const 256)))
                        (call $set_params (i32.const 64) (local.get $len))
                        (return)
                    )
                )
            )
        )"#,
        act_setkvcfg = n("setkvcfg").as_u64() as i64,
        act_rawparams = n("rawparams").as_u64() as i64,
    );
    let wire_wasm = wat::parse_str(&wire_params_wat).expect("valid wire params WAT");

    let mut wire = ExecHarness::new(
        ProtocolProfile::WireSysioV1,
        ExecutionTier::Wasmi,
        default_state_wasm_config(),
    );
    let deploy_wire = wire.sign_trx(
        vec![wire.setcode_action(n("sysio"), &wire_wasm)],
        vec![],
        &[wire.producer_sk],
    );
    let b = wire.produce_with_trxs(vec![deploy_wire]);
    assert!(
        b.rejected_transactions.is_empty(),
        "wire sysio deploy rejected: {:?}",
        b.rejected_transactions
    );

    // Three Wire KV limits, packed as (varuint32 id, u32 value).
    let packed_kv = [3, 16, 0, 2, 0, 0, 17, 0, 0, 8, 0, 18, 0, 2, 0, 0];

    let trx_ok = wire.sign_trx(
        vec![Action {
            account: n("sysio"),
            name: n("setkvcfg"),
            authorization: vec![PermissionLevel {
                actor: n("sysio"),
                permission: n("active"),
            }],
            data: packed_kv.to_vec(),
        }],
        vec![],
        &[wire.producer_sk],
    );
    let trace = wire
        .controller
        .push_transaction_speculative(&trx_ok, false)
        .expect("Wire KV limits must update without invalidating open iterators");
    assert_eq!(
        trace.action_traces[0].return_value, packed_kv,
        "get_parameters_packed must round-trip Wire params 16..=18"
    );

    let trx_19 = wire.sign_trx(
        vec![Action {
            account: n("sysio"),
            name: n("rawparams"),
            authorization: vec![PermissionLevel {
                actor: n("sysio"),
                permission: n("active"),
            }],
            data: vec![1, 19, 0, 2, 0, 0],
        }],
        vec![],
        &[wire.producer_sk],
    );
    assert!(
        wire.controller
            .push_transaction_speculative(&trx_19, false)
            .is_err(),
        "Wire MUST reject parameter id 19"
    );

    // Parameter id 18 MUST be rejected on Spring even when `BlockchainParameters` is activated!
    let spring_params_wat = format!(
        r#"(module
            (import "env" "read_action_data" (func $read_action_data (param i32 i32) (result i32)))
            (import "env" "set_parameters_packed" (func $set_params (param i32 i32)))
            (memory (export "memory") 1)
            (func (export "apply") (param $recv i64) (param $code i64) (param $act i64)
                (local $len i32)
                (if (i64.eq (local.get $act) (i64.const {act_rawparams}))
                    (then
                        (local.set $len (call $read_action_data (i32.const 64) (i32.const 256)))
                        (call $set_params (i32.const 64) (local.get $len))
                        (return)
                    )
                )
            )
        )"#,
        act_rawparams = n("rawparams").as_u64() as i64,
    );
    let spring_wasm = wat::parse_str(&spring_params_wat).expect("valid spring params WAT");
    let mut spring = ExecHarness::new_with_features(
        ProtocolProfile::Spring,
        ExecutionTier::Wasmi,
        default_state_wasm_config(),
        &[ProtocolFeature::BlockchainParameters],
    );
    let deploy_spring = spring.sign_trx(
        vec![spring.setcode_action(n("eosio"), &spring_wasm)],
        vec![],
        &[spring.producer_sk],
    );
    let sb = spring.produce_with_trxs(vec![deploy_spring]);
    assert!(
        sb.rejected_transactions.is_empty(),
        "spring eosio deploy rejected: {:?}",
        sb.rejected_transactions
    );

    // Confirm parameter id 0 succeeds on Spring (`BlockchainParameters` active), while id 18 fails!
    let mut packed_0 = FcWriter::new();
    packed_0.write_varuint32(1);
    packed_0.write_varuint32(0);
    1_048_576u64.fc_encode(&mut packed_0).unwrap();
    let trx_0 = spring.sign_trx(
        vec![Action {
            account: n("eosio"),
            name: n("rawparams"),
            authorization: vec![PermissionLevel {
                actor: n("eosio"),
                permission: n("active"),
            }],
            data: packed_0.into_bytes(),
        }],
        vec![],
        &[spring.producer_sk],
    );
    spring
        .controller
        .push_transaction_speculative(&trx_0, false)
        .expect("Spring parameter id 0 must succeed with BlockchainParameters active");

    let mut packed_18 = FcWriter::new();
    packed_18.write_varuint32(1);
    packed_18.write_varuint32(18);
    512u32.fc_encode(&mut packed_18).unwrap();
    let trx_18 = spring.sign_trx(
        vec![Action {
            account: n("eosio"),
            name: n("rawparams"),
            authorization: vec![PermissionLevel {
                actor: n("eosio"),
                permission: n("active"),
            }],
            data: packed_18.into_bytes(),
        }],
        vec![],
        &[spring.producer_sk],
    );
    let err_18 = spring
        .controller
        .push_transaction_speculative(&trx_18, false)
        .unwrap_err();
    assert!(
        err_18.to_string().contains("18"),
        "Spring MUST reject Wire KV parameter id 18 specifically, got: {err_18}"
    );
}

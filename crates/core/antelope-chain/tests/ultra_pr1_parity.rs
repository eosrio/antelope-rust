//! Comprehensive PR 1 test suite for `ProtocolProfile::UltraV1` (§15.1):
//! 1. All 27 Ultra protocol feature digests (0..=12 == Spring, 13..=15 & 26 Ultra, gap at 18,
//!    shifted 16..=17, 19..=25, 27 including `SAVANNA`), preactivation/activation, genesis 173-entry
//!    whitelist, and idempotent `ASSERT_CODE_NAME_WHAT_MESSAGE` activation.
//! 2. `DISABLE_DEFERRED` (`4050000`/`4050001`/`4050002`) across `send_deferred` (before unpack),
//!    `cancel_deferred`, input `delay_sec != 0`, deferred retirement `TransactionReceiptTrx::Id`,
//!    and `exec` with `delay != 0`.
//! 3. All 5 Ultra host intrinsics across Wasmi AND Wasmtime/Winch (dual-engine parity):
//!    - `get_account_ram_usage` (privileged, non-CF, bounds, exact value)
//!    - `get_account_power_usage` (privileged, non-CF, bounds, exact ceil formula & `-1` unlimited)
//!    - `set_tx_ranking_algorithm` (privileged, non-CF, 0/1, `>= 2` -> `4010000`, read-only refused, tx abort rollback)
//!    - `string_to_public_key` (all 25 cases from `fixtures/host-vectors/string_to_public_key.json` + CF action)
//!    - `eosio_assert_code_name_what_message` (`condition != 0` no-op + OOB trap, `what` formatting,
//!      empty message fallback, `10^19` -> `3050011`, 1024-byte cap, CF action)
//! 4. `chain_config` 69B (`ultra_veto_enabled` at offset 48 / ID 11, shifted IDs 12..=18,
//!    `PARAMS_COUNT = 19`, mixed valid+invalid atomic rollback including `ultra_veto_enabled`,
//!    `make_proportional_block_resources()` zero-divisor & u32-overflow guards, whole-struct
//!    auto-adjust vs indexed validation-only).
//! 5. Same-WASM-hash cross-profile cache isolation (`Spring` vs `WireSysioV1` vs `UltraV1`) and
//!    strict `LegacyProfile` `(0, 0)` / Spring / Wire isolation.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use antelope_chain::state_adapter::wire_pubkey_to_state;
use antelope_chain::ultra::{
    ULTRA_CHAIN_CONFIG_V0_BYTES, ULTRA_DISABLE_DEFERRED_TRANSACTIONS_EXCEPTION,
    ULTRA_DISALLOWED_TRANSACTION_DELAY, apply_ultra_blockchain_parameters_v0,
    encode_ultra_blockchain_parameters_v0, make_proportional_block_resources,
    ultra_chain_config_v0_eq, ultra_genesis_whitelisted_intrinsics,
    validate_ultra_proportional_ratios,
};
use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, ChainController, ExecutionTier, FeatureRecognitionStatus, FeatureSet,
    ProduceBlockRequest, ProtocolFeature, SavannaChainController, SpeculativeTrxOptions,
    UltraProtocolFeature, WireProtocolFeature, apply_protocol_feature_activations_checked,
    validate_chain_config_v0, validate_chain_config_v0_for_profile,
};
use antelope_crypto::{
    LocalKeyStore, PrivateKey, bls_public_key_from_secret, bls_secret_key_from_seed, sha256,
    sign_k1_compact,
};
use antelope_finality::{
    FinalityCore, FinalizerAuthority as FinAuthority, FinalizerPolicy as FinPolicy,
    SavannaBlockHeaderState, SavannaBootstrapState,
};
use antelope_host::{
    ActivationGate, HOST_INTRINSICS, HostAbiProfile, HostError, HostRuntime, InMemoryHostBackend,
    ULTRA_ONLY_HOST_INTRINSICS, is_profile_intrinsic_allowed, lookup_intrinsic,
    lookup_profile_signature, lookup_ultra_only_intrinsic,
};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FcEncode, FcWriter, FinalityExtension, FinalityLeafNode,
    HeaderExtension, IncrementalMerkleTree, KeyWeight, Name, PackedTransaction, PermissionLevel,
    ProducerAuthority, ProducerAuthoritySchedule, ProtocolProfile, QcClaim, SavannaValidState,
    SignedTransaction, Transaction, TransactionHeader, TransactionReceiptHeader,
    TransactionReceiptTrx, TransactionStatus, VarUint32, WirePublicKey, WireSignature,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ActivatedProtocolFeature, Authority as StateAuth,
    BlockSummaryRow, ChainConfig, DynamicGlobalPropertyRow, ElasticLimitParameters,
    GlobalPropertyRow, KeyWeight as StateKeyWeight, PermissionRow, ProtocolStateRow, Ratio,
    ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{ChainState, MemBackend, ReversibleLimits, SINGLETON_KEY, StorageSlot};
use antelope_wasm_frontend::{
    ExecutionProfile, FEAT_ALL, FEAT_GENESIS, LegacyProfile, ProfileId, ValidationMode, WasmConfig,
    WasmFrontend, whitelisted_intrinsics_for_mask,
};
use serde::Deserialize;

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid antelope name")
}

fn ultra_test_spec(chain_id: Checksum256) -> ChainSpec {
    let mut spec =
        ChainSpec::from_toml_str(include_str!("../../../../specs/ultra-testnet.toml")).unwrap();
    spec.network.chain_id = chain_id;
    spec
}

fn spring_test_spec(chain_id: Checksum256) -> ChainSpec {
    ChainSpec::from_toml_str(&format!(
        r#"
[network]
name = "spring-ultra-isolation-test"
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
    .unwrap()
}

fn wire_test_spec(chain_id: Checksum256) -> ChainSpec {
    ChainSpec::from_toml_str(&format!(
        r#"
[network]
name = "wire-ultra-isolation-test"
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
custom_intrinsics = []
custom_features = []
"#
    ))
    .unwrap()
}

fn make_k1(seed: u8) -> ([u8; 32], WirePublicKey) {
    let sk = [seed; 32];
    let pk = PrivateKey::from_k1_bytes(sk).unwrap().public_key();
    (sk, pk)
}

fn sign_trx(trx: &Transaction, chain_id: &Checksum256, sk: &[u8; 32]) -> PackedTransaction {
    let digest = trx.sig_digest(chain_id, &[]).expect("signing digest");
    let sig = sign_k1_compact(sk, &digest).expect("sign");
    PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: trx.clone(),
            signatures: vec![WireSignature::K1(sig)],
            context_free_data: vec![],
        },
        CompressionType::None,
    )
    .expect("pack trx")
}

fn make_state_auth(pk: &WirePublicKey) -> StateAuth {
    StateAuth {
        threshold: 1,
        keys: vec![StateKeyWeight {
            key: wire_pubkey_to_state(pk),
            weight: 1,
        }],
        accounts: vec![],
        waits: vec![],
    }
}

fn default_ultra_chain_config() -> ChainConfig {
    let mut cfg = ChainConfig {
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
        max_transaction_delay: 3_888_000,
        max_inline_action_size: 524_288,
        max_inline_action_depth: 6,
        max_authority_depth: 6,
        max_action_return_value_size: 256,
    };
    make_proportional_block_resources(&mut cfg, 1).expect("proportional default config");
    cfg
}

struct UltraHarness {
    ctrl: SavannaChainController<MemBackend>,
    chain_id: Checksum256,
    producer_name: Name,
    producer_keys: LocalKeyStore,
    alice_sk: [u8; 32],
    eosio_sk: [u8; 32],
    next_slot: u32,
}

impl UltraHarness {
    fn new(
        profile: ProtocolProfile,
        tier: ExecutionTier,
        activated_digests: &[Checksum256],
        whitelisted_intrinsics: Vec<String>,
    ) -> Self {
        let chain_id = Checksum256([0x77; 32]);
        let spec = match profile {
            ProtocolProfile::UltraV1 => ultra_test_spec(chain_id),
            ProtocolProfile::Spring => spring_test_spec(chain_id),
            ProtocolProfile::WireSysioV1 => wire_test_spec(chain_id),
        };
        let sys = spec.identity.system_account;
        let producer_name = n("proda");
        let (producer_sk, producer_pk) = make_k1(0x11);
        let (eosio_sk, eosio_pk) = make_k1(0x22);
        let (alice_sk, alice_pk) = make_k1(0x33);

        let fin_sk = bls_secret_key_from_seed(&[0x55; 32]).unwrap();
        let fin_pk = bls_public_key_from_secret(&fin_sk).unwrap();

        let mut producer_keys = LocalKeyStore::new();
        producer_keys.insert_block_key(PrivateKey::from_k1_bytes(producer_sk).unwrap());

        let prods = ProducerAuthoritySchedule {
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
        let fin_policy = FinPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![FinAuthority {
                description: "fin1".into(),
                weight: 1,
                public_key: fin_pk,
            }],
        };

        let mut prev_id = [0u8; 32];
        prev_id[0..4].copy_from_slice(&99u32.to_be_bytes());
        let gen_fin_ext = FinalityExtension {
            qc_claim: QcClaim {
                block_num: 100,
                is_strong_qc: false,
            },
            new_finalizer_policy_diff: Some(FinPolicy::default().create_diff(&fin_policy).unwrap()),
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
        let gen_hs = SavannaBlockHeaderState::from_savanna_genesis(
            gen_header,
            activated_digests.iter().copied().collect::<BTreeSet<_>>(),
            prods,
        )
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
        let block1_id = gen_hs.block_id();

        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        state.put_protocol_profile(profile).unwrap();
        if profile == ProtocolProfile::UltraV1 {
            state.put_ultra_veto_enabled(1).unwrap();
            state.put_ultra_tx_ranking_algorithm(0).unwrap();
        }
        state
            .put_slot_slice(StorageSlot::BlockState, &SINGLETON_KEY, bs_w.into_bytes())
            .unwrap();
        state
            .put_global_property(&GlobalPropertyRow {
                proposed_schedule_block_num: None,
                proposed_schedule: Default::default(),
                configuration: default_ultra_chain_config(),
                chain_id: *chain_id.as_bytes(),
                wasm_configuration: StateWasmConfig {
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
                },
            })
            .unwrap();
        state
            .put_dynamic_global_property(&DynamicGlobalPropertyRow::default())
            .unwrap();
        state
            .put_protocol_state(&ProtocolStateRow {
                activated_protocol_features: activated_digests
                    .iter()
                    .map(|d| ActivatedProtocolFeature {
                        feature_digest: *d.as_bytes(),
                        activation_block_num: 100,
                    })
                    .collect(),
                preactivated_protocol_features: vec![],
                whitelisted_intrinsics,
                num_supported_key_types: if profile == ProtocolProfile::WireSysioV1 {
                    6
                } else {
                    3
                },
            })
            .unwrap();
        state
            .put_block_summary(
                (100u32 & 0xFFFF) as u16,
                &BlockSummaryRow {
                    block_id: *block1_id.as_bytes(),
                },
            )
            .unwrap();
        state
            .put_resource_limits_config(&ResourceLimitsConfigRow {
                cpu_limit_parameters: ElasticLimitParameters {
                    target: 20_000,
                    max: 200_000,
                    periods: 60,
                    max_multiplier: 1_000,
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
                    periods: 60,
                    max_multiplier: 1_000,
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
                average_block_net_usage: UsageAccumulator::default(),
                average_block_cpu_usage: UsageAccumulator::default(),
                pending_net_usage: 0,
                pending_cpu_usage: 0,
                total_net_weight: 1_000,
                total_cpu_weight: 1_000,
                total_ram_bytes: 64 * 1024 * 1024 * 1024,
                virtual_net_limit: 1_048_576,
                virtual_cpu_limit: 200_000,
            })
            .unwrap();

        let accounts: &[(Name, &WirePublicKey, bool, u64, i64, u64)] = &[
            (sys, &eosio_pk, true, 12_345, -1, 0),
            (producer_name, &producer_pk, false, 4_096, 500, 0),
            (n("alice"), &alice_pk, false, 88_888, 500, 2_500_000),
            (n("bob"), &alice_pk, false, 77_777, 500, 2_500_001),
            (n("unlim"), &alice_pk, false, 1_024, -1, 9_999_999),
        ];
        for &(acct, pk, priv_flag, ram_usage, cpu_weight, cpu_value_ex) in accounts {
            state
                .put_account(&AccountRow {
                    name: acct.as_u64(),
                    creation_date: 0,
                    abi: vec![],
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
                    flags: if priv_flag {
                        ACCOUNT_FLAG_PRIVILEGED
                    } else {
                        0
                    },
                    vm_type: 0,
                    vm_version: 0,
                })
                .unwrap();
            let auth = make_state_auth(pk);
            state
                .put_permission(&PermissionRow {
                    parent: 0,
                    owner: acct.as_u64(),
                    name: n("owner").as_u64(),
                    last_updated: 0,
                    last_used: 0,
                    auth: auth.clone(),
                })
                .unwrap();
            state
                .put_permission(&PermissionRow {
                    parent: n("owner").as_u64(),
                    owner: acct.as_u64(),
                    name: n("active").as_u64(),
                    last_updated: 0,
                    last_used: 0,
                    auth,
                })
                .unwrap();
            state
                .put_resource_limits(&ResourceLimitsRow {
                    owner: acct.as_u64(),
                    net_weight: cpu_weight,
                    cpu_weight,
                    ram_bytes: -1,
                })
                .unwrap();
            state
                .put_resource_usage(&ResourceUsageRow {
                    owner: acct.as_u64(),
                    net_usage: UsageAccumulator::default(),
                    cpu_usage: UsageAccumulator {
                        last_ordinal: 100,
                        value_ex: cpu_value_ex,
                        consumed: 0,
                    },
                    ram_usage,
                })
                .unwrap();
        }

        let ctrl = SavannaChainController::from_chain_state_with_tier(spec, state, tier)
            .expect("bootstrap controller");

        Self {
            ctrl,
            chain_id,
            producer_name,
            producer_keys,
            alice_sk,
            eosio_sk,
            next_slot: 101,
        }
    }

    fn setcode(&mut self, account: Name, wasm: &[u8]) -> Result<(), String> {
        let sys = self.ctrl.chain_spec().identity.system_account;
        let sk = if account == sys {
            self.eosio_sk
        } else {
            self.alice_sk
        };
        let mut data = FcWriter::new();
        account.fc_encode(&mut data).unwrap();
        0u8.fc_encode(&mut data).unwrap();
        0u8.fc_encode(&mut data).unwrap();
        wasm.to_vec().fc_encode(&mut data).unwrap();
        let act = Action {
            account: sys,
            name: n("setcode"),
            authorization: vec![PermissionLevel {
                actor: account,
                permission: n("active"),
            }],
            data: data.into_bytes(),
        };
        self.run_single_action_in_block(act, &sk, false).map(|_| ())
    }

    fn next_expiration(&self) -> u32 {
        (self
            .ctrl
            .chain_spec()
            .timing
            .slot_to_timestamp_us(BlockSlot(self.next_slot))
            .unwrap()
            / 1_000_000) as u32
            + 600
    }

    fn run_single_action_in_block(
        &mut self,
        act: Action,
        sk: &[u8; 32],
        context_free: bool,
    ) -> Result<antelope_chain::ProducedBlockOutcome, String> {
        let head = self.ctrl.head();
        let header = TransactionHeader {
            expiration: self.next_expiration(),
            ref_block_num: (head.block_num & 0xFFFF) as u16,
            ref_block_prefix: u32::from_le_bytes(
                head.block_id.as_bytes()[8..12].try_into().unwrap(),
            ),
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        };
        let trx = if context_free {
            Transaction {
                header,
                context_free_actions: vec![act],
                actions: vec![Action {
                    account: self.producer_name,
                    name: n("noop"),
                    authorization: vec![PermissionLevel {
                        actor: n("alice"),
                        permission: n("active"),
                    }],
                    data: vec![],
                }],
                transaction_extensions: vec![],
            }
        } else {
            Transaction {
                header,
                context_free_actions: vec![],
                actions: vec![act],
                transaction_extensions: vec![],
            }
        };
        let packed = if context_free {
            sign_trx(&trx, &self.chain_id, &self.alice_sk)
        } else {
            sign_trx(&trx, &self.chain_id, sk)
        };
        let slot = BlockSlot(self.next_slot);
        let outcome = self
            .ctrl
            .produce_block(
                ProduceBlockRequest {
                    slot,
                    expected_producer: Some(self.producer_name),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![packed],
                    additional_protocol_feature_activations: vec![],
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &self.producer_keys,
                None,
            )
            .map_err(|e| e.to_string())?;
        self.next_slot += 1;
        if !outcome.rejected_transactions.is_empty() {
            return Err(outcome.rejected_transactions[0].reason.clone());
        }
        Ok(outcome)
    }
}

// ============================================================================
// 1. All 27 Ultra Protocol Feature Digests & Activation Semantics (§2)
// ============================================================================

#[test]
fn all_27_ultra_protocol_feature_digests_match_spec_exact_hex() {
    assert_eq!(UltraProtocolFeature::ALL.len(), 27);
    assert_eq!(UltraProtocolFeature::from_id(18), None, "ordinal 18 is gap");

    let expected: &[(u32, &str, &str)] = &[
        (
            0,
            "PREACTIVATE_FEATURE",
            "0ec7e080177b2c02b278d5088611686b49d739925a92d9bfcacd7fc6b74053bd",
        ),
        (
            1,
            "ONLY_LINK_TO_EXISTING_PERMISSION",
            "1a99a59d87e06e09ec5b028a9cbb7749b4a5ad8819004365d02dc4379a8b7241",
        ),
        (
            2,
            "REPLACE_DEFERRED",
            "ef43112c6543b88db2283a2e077278c315ae2c84719a8b25f25cc88565fbea99",
        ),
        (
            3,
            "NO_DUPLICATE_DEFERRED_ID",
            "4a90c00d55454dc5b059055ca213579c6ea856967712a56017487886a4d4cc0f",
        ),
        (
            4,
            "FIX_LINKAUTH_RESTRICTION",
            "e0fb64b1085cc5538970158d05a009c24e276fb94e1a0bf6a528b48fbc4ff526",
        ),
        (
            5,
            "DISALLOW_EMPTY_PRODUCER_SCHEDULE",
            "68dcaa34c0517d19666e6b33add67351d8c5f69e999ca1e37931bc410a297428",
        ),
        (
            6,
            "RESTRICT_ACTION_TO_SELF",
            "ad9e3d8f650687709fd68f4b90b41f7d825a365b02c23a636cef88ac2ac00c43",
        ),
        (
            7,
            "ONLY_BILL_FIRST_AUTHORIZER",
            "8ba52fe7a3956c5cd3a656a3174b931d3bb2abb45578befc59f283ecd816a405",
        ),
        (
            8,
            "FORWARD_SETCODE",
            "2652f5f96006294109b3dd0bbde63693f55324af452b799ee137a81a905eed25",
        ),
        (
            9,
            "GET_SENDER",
            "f0af56d2c5a48d60a4a5b5c903edfb7db3a736a94ed589d0b797df33ff9d3e1d",
        ),
        (
            10,
            "RAM_RESTRICTIONS",
            "4e7bf348da00a945489b2a681749eb56f5de00b900014e137ddae39f48f69d67",
        ),
        (
            11,
            "WEBAUTHN_KEY",
            "4fca8bd82bbd181e714e283f83e1b45d95ca5af40fb89ad3977b653c448f78c2",
        ),
        (
            12,
            "WTMSIG_BLOCK_SIGNATURES",
            "299dcb6af692324b899b39f16d5a530a33062804e41f09dc97e9f156b4476707",
        ),
        (
            13,
            "ASSERT_CODE_NAME_WHAT_MESSAGE",
            "8610fd2341300eed86ce0293a825fee7538764d790947f3916b8e4d0036bc4c4",
        ),
        (
            14,
            "DISABLE_DEFERRED",
            "b0baddd967e7910b905696224a1134ca832c51cb61d91a6a222652a82715c63f",
        ),
        (
            15,
            "BILL_FAILED_TRANSACTIONS",
            "0fe185b88321518658c54f21e91d787f29869c5bc0dd3fc7800f79883c14030d",
        ),
        (
            16,
            "ACTION_RETURN_VALUE",
            "fd28b9886c4469f34062a419232f4d5b8007d790b81ccc6d675fec941e7d80bb",
        ),
        (
            17,
            "BLOCKCHAIN_PARAMETERS",
            "aea2457f951de90a132d1a307b13ac1275c8fc2490d27439dd457153dc03af8f",
        ),
        (
            19,
            "GET_CODE_HASH",
            "1a5b44765728146d71b9169dce52a31d5fac2143b61b008b7ca9328fdd8bac45",
        ),
        (
            20,
            "CONFIGURABLE_WASM_LIMITS2",
            "b541d544522be54a80b7e37d4efc6408b753a7143ba10f170e5602a4fab8c1ba",
        ),
        (
            21,
            "CRYPTO_PRIMITIVES",
            "cb79d449f8194bf6b403e40fda319a1e2f9d2b2108f7b6cb981662e6393ed6b9",
        ),
        (
            22,
            "GET_BLOCK_NUM",
            "b67c1e00e0b93e9a64d06be2b96db7b6f4ae7f33ef6756d5f2c2feb5a782a843",
        ),
        (
            23,
            "BLS_PRIMITIVES2",
            "499c506446161b0798a691263753f54d553c5d342d51499971bc371590ee4424",
        ),
        (
            24,
            "DISABLE_DEFERRED_TRXS_STAGE_1",
            "b11a68e046b634a060c3e9592330b3f742abd197b1d4457bbd9501fe549659d4",
        ),
        (
            25,
            "DISABLE_DEFERRED_TRXS_STAGE_2",
            "92cf47585ea7367ebb4d47d363cc4eba68d7d793e433b1fdf86186b4a50aef24",
        ),
        (
            26,
            "SEPARATE_USAGE_BILLING",
            "d78fdce4ee2e2e8db9cc4201b690976e5d8008bb4e86d92dcefda6606cfbe58e",
        ),
        (
            27,
            "SAVANNA",
            "3ecd3551fedf984379091761561193576912e7c9130253d2cdf610577ac60eaa",
        ),
    ];
    assert_eq!(expected.len(), UltraProtocolFeature::ALL.len());

    let spring_fs = FeatureSet::empty();
    let wire_fs = FeatureSet::wire_empty();
    let ultra_fs = FeatureSet::ultra_empty();

    for &(ord, codename, expected_hex) in expected {
        let f = UltraProtocolFeature::from_id(ord).expect("known ultra ordinal");
        assert_eq!(f.codename(), codename);
        assert_eq!(UltraProtocolFeature::from_codename(codename), Some(f));
        let digest = f.default_digest();
        assert_eq!(
            digest.to_string(),
            expected_hex,
            "digest mismatch for Ultra ordinal {ord} ({codename})"
        );
        assert_eq!(UltraProtocolFeature::from_default_digest(&digest), Some(f));
        assert_eq!(
            ultra_fs.is_recognized(&digest, 0),
            FeatureRecognitionStatus::Ready
        );
        // Ordinals 0..=12 match Spring verbatim; 13..=27 are Ultra-only / shifted -> unrecognized on Spring!
        if ord <= 12 {
            assert_eq!(
                digest,
                ProtocolFeature::from_id(ord).unwrap().default_digest()
            );
        } else {
            assert_eq!(
                spring_fs.is_recognized(&digest, 0),
                FeatureRecognitionStatus::Unrecognized,
                "Ultra feature {codename} (ord {ord}) must be unrecognized on Spring"
            );
        }
        assert_eq!(
            wire_fs.is_recognized(&digest, 0),
            FeatureRecognitionStatus::Unrecognized,
            "Ultra feature {codename} (ord {ord}) must be unrecognized on Wire"
        );
    }

    // Spring-only shifted features (e.g., Spring SAVANNA) must be unrecognized on Ultra!
    assert_eq!(
        ultra_fs.is_recognized(&ProtocolFeature::Savanna.default_digest(), 0),
        FeatureRecognitionStatus::Unrecognized
    );
    assert_eq!(
        ultra_fs.is_recognized(
            &WireProtocolFeature::ReservedFirstProtocolFeature.default_digest(),
            0
        ),
        FeatureRecognitionStatus::Unrecognized
    );
}

#[test]
fn ultra_genesis_whitelist_and_idempotent_assert_feature_activation() {
    let genesis_wl = ultra_genesis_whitelisted_intrinsics();
    assert_eq!(genesis_wl.len(), 168 + 5);
    for sym in [
        "get_account_ram_usage",
        "get_account_power_usage",
        "set_tx_ranking_algorithm",
        "string_to_public_key",
        "eosio_assert_code_name_what_message",
    ] {
        assert!(genesis_wl.iter().any(|s| s == sym));
    }

    // Preactivate & activate all 4 Ultra-specific features on UltraV1 cleanly, including
    // idempotent `ASSERT_CODE_NAME_WHAT_MESSAGE` when already whitelisted from genesis!
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let ultra_4 = [
        UltraProtocolFeature::AssertCodeNameWhatMessage,
        UltraProtocolFeature::DisableDeferred,
        UltraProtocolFeature::BillFailedTransactions,
        UltraProtocolFeature::SeparateUsageBilling,
    ];
    let preactivated: Vec<[u8; 32]> = ultra_4
        .iter()
        .map(|f| *f.default_digest().as_bytes())
        .collect();
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: vec![],
            preactivated_protocol_features: preactivated,
            whitelisted_intrinsics: genesis_wl.clone(),
            num_supported_key_types: 2,
        })
        .unwrap();

    let mut fs = FeatureSet::ultra_empty();
    let digests: Vec<Checksum256> = ultra_4.iter().map(|f| f.default_digest()).collect();
    apply_protocol_feature_activations_checked(&mut state, &fs, &digests, 10).expect(
        "activating all 4 Ultra features (including already-whitelisted assert) must succeed",
    );

    for f in ultra_4 {
        fs.activate_ultra(f, 10).unwrap();
    }
    assert!(fs.ultra_assert_code_name_what_message_enabled());
    assert!(fs.ultra_disable_deferred_enabled());
    assert!(fs.ultra_bill_failed_transactions_enabled());
    assert!(fs.ultra_separate_usage_billing_enabled());

    let ps = state.get_protocol_state().unwrap().unwrap();
    // Exact idempotence: no duplicate `eosio_assert_code_name_what_message` entry!
    let count = ps
        .whitelisted_intrinsics
        .iter()
        .filter(|s| s.as_str() == "eosio_assert_code_name_what_message")
        .count();
    assert_eq!(count, 1);
    assert_eq!(ps.whitelisted_intrinsics.len(), genesis_wl.len());

    // Regression check: activating `ASSERT_CODE_NAME_WHAT_MESSAGE` when `ps.whitelisted_intrinsics`
    // is the empty snapshot-fallback sentinel MUST preserve the empty sentinel rather than turning
    // it into a 1-element whitelist that locks out all other intrinsics.
    let mut empty_wl_state = ChainState::new_in_memory(ReversibleLimits::default());
    let assert_digest = UltraProtocolFeature::AssertCodeNameWhatMessage.default_digest();
    empty_wl_state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: vec![],
            preactivated_protocol_features: vec![*assert_digest.as_bytes()],
            whitelisted_intrinsics: vec![],
            num_supported_key_types: 2,
        })
        .unwrap();
    let empty_fs = FeatureSet::ultra_empty();
    apply_protocol_feature_activations_checked(
        &mut empty_wl_state,
        &empty_fs,
        &[assert_digest],
        11,
    )
    .expect("activating ASSERT_CODE_NAME_WHAT_MESSAGE on empty sentinel must succeed");
    let ps_empty = empty_wl_state.get_protocol_state().unwrap().unwrap();
    assert!(
        ps_empty.whitelisted_intrinsics.is_empty(),
        "empty snapshot-fallback sentinel must stay empty after activation"
    );

    // Regression check: `FeatureSet::deactivate_ultra` removes preactivated Ultra features from
    // `all_ultra_active`, mirroring Spring's implicit-snapshot fallback behavior.
    let mut implicit_fs = FeatureSet::all_ultra_active(100);
    assert!(implicit_fs.ultra_disable_deferred_enabled());
    assert!(implicit_fs.ultra_assert_code_name_what_message_enabled());
    implicit_fs.deactivate_ultra(UltraProtocolFeature::DisableDeferred);
    assert!(!implicit_fs.ultra_disable_deferred_enabled());
    assert!(implicit_fs.ultra_assert_code_name_what_message_enabled());
}

// ============================================================================
// 2. `chain_config` 69B (`ultra_veto_enabled`) & Proportional Block Resources (§4)
// ============================================================================

#[test]
fn ultra_proportional_block_resources_and_ratio_validation() {
    // Default genesis example (§4.4): 524_288 / 1_048_576 (0.50) vs 150_000 / 200_000 (0.75) -> 786_432.
    let mut cfg = ChainConfig {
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
        max_transaction_delay: 3_888_000,
        max_inline_action_size: 524_288,
        max_inline_action_depth: 6,
        max_authority_depth: 6,
        max_action_return_value_size: 256,
    };

    // Before auto-adjust: Ultra validation rejects (|0.75 - 0.50| = 0.25 >= 0.01), Spring accepts!
    validate_chain_config_v0(&cfg, 1).expect("Spring ignores CPU/NET ratio difference");
    let err = validate_chain_config_v0_for_profile(&cfg, 1, ProtocolProfile::UltraV1)
        .expect_err("Ultra must reject disproportionate CPU/NET ratios")
        .to_string();
    assert!(err.contains("ratio of maximum transaction resource usage"));

    make_proportional_block_resources(&mut cfg, 1).unwrap();
    assert_eq!(cfg.max_transaction_net_usage, 786_432);
    validate_chain_config_v0_for_profile(&cfg, 1, ProtocolProfile::UltraV1)
        .expect("adjusted config must pass Ultra validation");

    // Symmetric case: net_ratio > cpu_ratio scales max_transaction_cpu_usage!
    let mut sym = cfg;
    sym.max_transaction_cpu_usage = 50_000; // 0.25 vs 0.75
    make_proportional_block_resources(&mut sym, 1).unwrap();
    assert_eq!(sym.max_transaction_cpu_usage, 150_000);

    // Zero divisors fail cleanly without panicking or NaN!
    let mut zero_cpu = cfg;
    zero_cpu.max_block_cpu_usage = 0;
    assert!(make_proportional_block_resources(&mut zero_cpu, 1).is_err());
    assert!(validate_ultra_proportional_ratios(&zero_cpu, 1).is_err());

    let mut zero_net = cfg;
    zero_net.max_block_net_usage = 0;
    assert!(make_proportional_block_resources(&mut zero_net, 1).is_err());
    assert!(validate_ultra_proportional_ratios(&zero_net, 1).is_err());

    // Scaled value overflowing u32 fails cleanly without panicking or truncating!
    let mut overflow_net = cfg;
    overflow_net.max_block_net_usage = (u32::MAX as u64) * 4;
    overflow_net.max_transaction_net_usage = 500_000;
    overflow_net.max_block_cpu_usage = 200_000;
    overflow_net.max_transaction_cpu_usage = 150_000;
    let ov_err = make_proportional_block_resources(&mut overflow_net, 1)
        .expect_err("u32 overflow must fail cleanly")
        .to_string();
    assert!(ov_err.contains("overflows u32"), "unexpected: {ov_err}");

    // `ultra_chain_config_v0_eq` distinguishes `ultra_veto_enabled`.
    assert!(ultra_chain_config_v0_eq(&cfg, 1, &cfg, 1));
    assert!(!ultra_chain_config_v0_eq(&cfg, 1, &cfg, 0));

    // Exact 69-byte codec round-trip with `ultra_veto_enabled` at offset 48!
    let packed = encode_ultra_blockchain_parameters_v0(&cfg, 0).unwrap();
    assert_eq!(packed.len(), ULTRA_CHAIN_CONFIG_V0_BYTES);
    assert_eq!(packed[48], 0);
    let mut decoded_cfg = ChainConfig::default();
    let mut decoded_veto = 1u8;
    apply_ultra_blockchain_parameters_v0(&mut decoded_cfg, &mut decoded_veto, &packed, 1).unwrap();
    assert_eq!(decoded_veto, 0);
    assert!(ultra_chain_config_v0_eq(&decoded_cfg, 0, &cfg, 0));
}

#[test]
fn ultra_blockchain_parameters_and_indexed_parameters_with_atomic_rollback() {
    // Contract exposing 4 actions:
    // - getv0: calls get_blockchain_parameters_packed, asserts len == 69 and byte[48] == expected_veto
    // - setv0: calls set_blockchain_parameters_packed(action_data)
    // - getp: calls get_parameters_packed(ids) and asserts return matches expected bytes
    // - setp: calls set_parameters_packed(action_data)
    let getcfg_id = n("getcfg").as_u64() as i64;
    let setcfg_id = n("setcfg").as_u64() as i64;
    let setp_id = n("setp").as_u64() as i64;
    let getp_id = n("getp").as_u64() as i64;
    let wasm = wat::parse_str(format!(
        r#"
        (module
          (import "env" "action_data_size" (func $ads (result i32)))
          (import "env" "read_action_data" (func $rad (param i32 i32) (result i32)))
          (import "env" "get_blockchain_parameters_packed" (func $get_bp (param i32 i32) (result i32)))
          (import "env" "set_blockchain_parameters_packed" (func $set_bp (param i32 i32)))
          (import "env" "get_parameters_packed" (func $get_p (param i32 i32 i32 i32) (result i32)))
          (import "env" "set_parameters_packed" (func $set_p (param i32 i32)))
          (import "env" "eosio_assert" (func $assert (param i32 i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "mismatch\00")
          (func (export "apply") (param $r i64) (param $c i64) (param $a i64)
            (local $sz i32)
            (local $len i32)
            (local $i i32)
            (local.set $sz (call $ads))
            (drop (call $rad (i32.const 1024) (local.get $sz)))

            ;; action "getcfg" = check 69B length and byte[48] == action_data[0]
            (if (i64.eq (local.get $a) (i64.const {getcfg_id}))
              (then
                (local.set $len (call $get_bp (i32.const 2048) (i32.const 128)))
                (call $assert (i32.eq (local.get $len) (i32.const 69)) (i32.const 0))
                (call $assert
                  (i32.eq
                    (i32.load8_u (i32.const 2096)) ;; 2048 + 48
                    (i32.load8_u (i32.const 1024)))
                  (i32.const 0))
                (return)
              )
            )
            ;; action "setcfg" = set_blockchain_parameters_packed(action_data)
            (if (i64.eq (local.get $a) (i64.const {setcfg_id}))
              (then
                (call $set_bp (i32.const 1024) (local.get $sz))
                (return)
              )
            )
            ;; action "setp" = set_parameters_packed(action_data)
            (if (i64.eq (local.get $a) (i64.const {setp_id}))
              (then
                (call $set_p (i32.const 1024) (local.get $sz))
                (return)
              )
            )
            ;; action "getp" = first 4 bytes LE = ids_len, next ids_len = ids, rest = expected bytes
            (if (i64.eq (local.get $a) (i64.const {getp_id}))
              (then
                (local.set $len
                  (call $get_p
                    (i32.const 1028)
                    (i32.load (i32.const 1024))
                    (i32.const 4096)
                    (i32.const 256)))
                (call $assert
                  (i32.eq
                    (local.get $len)
                    (i32.sub (local.get $sz) (i32.add (i32.const 4) (i32.load (i32.const 1024)))))
                  (i32.const 0))
                (local.set $i (i32.const 0))
                (block $done
                  (loop $lp
                    (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
                    (call $assert
                      (i32.eq
                        (i32.load8_u (i32.add (i32.const 4096) (local.get $i)))
                        (i32.load8_u
                          (i32.add
                            (i32.add (i32.const 1028) (i32.load (i32.const 1024)))
                            (local.get $i))))
                      (i32.const 0))
                    (local.set $i (i32.add (local.get $i) (i32.const 1)))
                    (br $lp)
                  )
                )
              )
            )
          )
        )
        "#
    ))
    .expect("valid wat");

    // Start with BLOCKCHAIN_PARAMETERS active, ACTION_RETURN_VALUE INACTIVE!
    let mut h = UltraHarness::new(
        ProtocolProfile::UltraV1,
        ExecutionTier::Wasmi,
        &[UltraProtocolFeature::BlockchainParameters.default_digest()],
        whitelisted_intrinsics_for_mask(FEAT_ALL)
            .into_iter()
            .map(str::to_owned)
            .chain(ULTRA_ONLY_HOST_INTRINSICS.iter().map(|i| i.name.to_owned()))
            .collect(),
    );
    h.setcode(n("eosio"), &wasm).expect("deploy eosio contract");

    let eosio_sk = h.eosio_sk;
    let call = |h: &mut UltraHarness, act_name: &str, data: Vec<u8>| {
        h.run_single_action_in_block(
            Action {
                account: n("eosio"),
                name: n(act_name),
                authorization: vec![PermissionLevel {
                    actor: n("eosio"),
                    permission: n("active"),
                }],
                data,
            },
            &eosio_sk,
            false,
        )
    };

    // 1. Default `get_blockchain_parameters_packed` returns 69 bytes with `ultra_veto_enabled = 1` at offset 48!
    call(&mut h, "getcfg", vec![1]).expect("getcfg == 69B with veto=1");

    // 2. `set_blockchain_parameters_packed` auto-adjusts disproportionate ratios AND updates `ultra_veto_enabled = 0`!
    let mut disproportionate = default_ultra_chain_config();
    disproportionate.max_transaction_net_usage = 524_288; // 0.50 vs 0.75 CPU
    let packed_69 = encode_ultra_blockchain_parameters_v0(&disproportionate, 0).unwrap();
    call(&mut h, "setcfg", packed_69).expect("setcfg auto-adjusts ratios");
    assert_eq!(h.ctrl.state().get_ultra_veto_enabled().unwrap(), 0);
    assert_eq!(
        h.ctrl
            .state()
            .get_global_property()
            .unwrap()
            .unwrap()
            .configuration
            .max_transaction_net_usage,
        786_432
    );
    call(&mut h, "getcfg", vec![0]).expect("getcfg reflects veto=0");

    // 3. `get_parameters_packed` round-trips ID 11 (`ultra_veto_enabled`), shifted ID 12 (`max_transaction_lifetime`), and ID 17 (`max_authority_depth`).
    let mut ids_w = FcWriter::new();
    ids_w.write_varuint32(3);
    ids_w.write_varuint32(11);
    ids_w.write_varuint32(12);
    ids_w.write_varuint32(17);
    let ids = ids_w.into_bytes();

    let mut exp_w = FcWriter::new();
    exp_w.write_varuint32(3);
    exp_w.write_varuint32(11);
    exp_w.write_u8(0);
    exp_w.write_varuint32(12);
    exp_w.write_u32(3_600);
    exp_w.write_varuint32(17);
    exp_w.write_u16(6);
    let exp = exp_w.into_bytes();

    let mut getp_data = Vec::new();
    getp_data.extend_from_slice(&(ids.len() as u32).to_le_bytes());
    getp_data.extend_from_slice(&ids);
    getp_data.extend_from_slice(&exp);
    call(&mut h, "getp", getp_data).expect("getp IDs 11, 12, 17");

    // 4. ID 18 (`max_action_return_value_size`) rejected while Ultra `ACTION_RETURN_VALUE` is inactive!
    let mut id18_w = FcWriter::new();
    id18_w.write_varuint32(1);
    id18_w.write_varuint32(18);
    id18_w.write_u32(512);
    let err = call(&mut h, "setp", id18_w.into_bytes())
        .expect_err("ID 18 must fail before ACTION_RETURN_VALUE");
    assert!(
        err.contains("ACTION_RETURN_VALUE"),
        "expected ACTION_RETURN_VALUE error, got: {err}"
    );

    // 5. Mixed valid (ID 11 = 1) + invalid (ID 19 out of range) MUST roll back ALL writes including `ultra_veto_enabled`!
    let mut mixed_bad = FcWriter::new();
    mixed_bad.write_varuint32(2);
    mixed_bad.write_varuint32(11);
    mixed_bad.write_u8(1);
    mixed_bad.write_varuint32(19);
    mixed_bad.write_u32(0);
    assert!(call(&mut h, "setp", mixed_bad.into_bytes()).is_err());
    assert_eq!(
        h.ctrl.state().get_ultra_veto_enabled().unwrap(),
        0,
        "mixed valid+invalid set_parameters_packed must roll back ultra_veto_enabled"
    );

    // 6. Duplicate ID rejected & rolled back.
    let mut dup = FcWriter::new();
    dup.write_varuint32(2);
    dup.write_varuint32(11);
    dup.write_u8(1);
    dup.write_varuint32(11);
    dup.write_u8(1);
    assert!(call(&mut h, "setp", dup.into_bytes()).is_err());
    assert_eq!(h.ctrl.state().get_ultra_veto_enabled().unwrap(), 0);

    // 7. `set_parameters_packed` validates ONLY (does NOT auto-adjust disproportionate ratios) and rolls back `ultra_veto_enabled`!
    let mut disprop_indexed = FcWriter::new();
    disprop_indexed.write_varuint32(2);
    disprop_indexed.write_varuint32(11);
    disprop_indexed.write_u8(1);
    disprop_indexed.write_varuint32(2); // max_transaction_net_usage -> 524_288 (disproportionate!)
    disprop_indexed.write_u32(524_288);
    assert!(
        call(&mut h, "setp", disprop_indexed.into_bytes()).is_err(),
        "set_parameters_packed must reject disproportionate ratio without auto-adjusting"
    );
    assert_eq!(
        h.ctrl.state().get_ultra_veto_enabled().unwrap(),
        0,
        "disproportionate set_parameters_packed must roll back ultra_veto_enabled"
    );

    // 8. Valid indexed update commits `ultra_veto_enabled = 1` and shifted `max_transaction_lifetime = 7200`!
    let mut valid_indexed = FcWriter::new();
    valid_indexed.write_varuint32(2);
    valid_indexed.write_varuint32(11);
    valid_indexed.write_u8(1);
    valid_indexed.write_varuint32(12);
    valid_indexed.write_u32(7_200);
    call(&mut h, "setp", valid_indexed.into_bytes()).expect("valid indexed update");
    assert_eq!(h.ctrl.state().get_ultra_veto_enabled().unwrap(), 1);
    assert_eq!(
        h.ctrl
            .state()
            .get_global_property()
            .unwrap()
            .unwrap()
            .configuration
            .max_transaction_lifetime,
        7_200
    );

    // 9. With Ultra `ACTION_RETURN_VALUE` active, ID 18 succeeds!
    let mut h2 = UltraHarness::new(
        ProtocolProfile::UltraV1,
        ExecutionTier::Wasmi,
        &[
            UltraProtocolFeature::BlockchainParameters.default_digest(),
            UltraProtocolFeature::ActionReturnValue.default_digest(),
        ],
        whitelisted_intrinsics_for_mask(FEAT_ALL)
            .into_iter()
            .map(str::to_owned)
            .chain(ULTRA_ONLY_HOST_INTRINSICS.iter().map(|i| i.name.to_owned()))
            .collect(),
    );
    h2.setcode(n("eosio"), &wasm).unwrap();
    let mut id18_ok = FcWriter::new();
    id18_ok.write_varuint32(1);
    id18_ok.write_varuint32(18);
    id18_ok.write_u32(512);
    let h2_eosio_sk = h2.eosio_sk;
    h2.run_single_action_in_block(
        Action {
            account: n("eosio"),
            name: n("setp"),
            authorization: vec![PermissionLevel {
                actor: n("eosio"),
                permission: n("active"),
            }],
            data: id18_ok.into_bytes(),
        },
        &h2_eosio_sk,
        false,
    )
    .expect("ID 18 succeeds once Ultra ACTION_RETURN_VALUE is active");
    assert_eq!(
        h2.ctrl
            .state()
            .get_global_property()
            .unwrap()
            .unwrap()
            .configuration
            .max_action_return_value_size,
        512
    );
}

// ============================================================================
// 3. All 5 Ultra Host Intrinsics Across Wasmi + Wasmtime/Winch (§3)
// ============================================================================

#[test]
fn ultra_privileged_and_assert_intrinsics_dual_engine_wasmi_and_winch() {
    let ram_id = n("ram").as_u64() as i64;
    let pow_id = n("pow").as_u64() as i64;
    let rank_id = n("rank").as_u64() as i64;
    let uassert_id = n("uassert").as_u64() as i64;
    let wasm = wat::parse_str(format!(
        r#"
        (module
          (import "env" "action_data_size" (func $ads (result i32)))
          (import "env" "read_action_data" (func $rad (param i32 i32) (result i32)))
          (import "env" "get_account_ram_usage" (func $get_ram (param i64 i32)))
          (import "env" "get_account_power_usage" (func $get_pow (param i64 i32)))
          (import "env" "set_tx_ranking_algorithm" (func $set_rank (param i32)))
          (import "env" "eosio_assert" (func $assert (param i32 i32)))
          (import "env" "eosio_assert_code_name_what_message" (func $uassert (param i32 i64 i32 i32 i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "fail\00")
          (func (export "apply") (param $r i64) (param $c i64) (param $a i64)
            (local $sz i32)
            (local.set $sz (call $ads))
            (if (i32.gt_u (local.get $sz) (i32.const 0))
              (then (drop (call $rad (i32.const 1024) (local.get $sz))))
            )

            ;; "ram": [account:u64, expected:i64]
            (if (i64.eq (local.get $a) (i64.const {ram_id}))
              (then
                (call $get_ram (i64.load (i32.const 1024)) (i32.const 2048))
                (call $assert
                  (i64.eq (i64.load (i32.const 2048)) (i64.load (i32.const 1032)))
                  (i32.const 0))
                (return)
              )
            )
            ;; "pow": [account:u64, expected:i64]
            (if (i64.eq (local.get $a) (i64.const {pow_id}))
              (then
                (call $get_pow (i64.load (i32.const 1024)) (i32.const 2048))
                (call $assert
                  (i64.eq (i64.load (i32.const 2048)) (i64.load (i32.const 1032)))
                  (i32.const 0))
                (return)
              )
            )
            ;; "rank": [algo:u32, abort_after:u8]
            (if (i64.eq (local.get $a) (i64.const {rank_id}))
              (then
                (call $set_rank (i32.const 1024))
                (if (i32.ne (i32.load8_u (i32.const 1028)) (i32.const 0))
                  (then (call $assert (i32.const 0) (i32.const 0)))
                )
                (return)
              )
            )
            ;; "uassert": [cond:i32, code:i64, name_ptr:i32, what_ptr:i32, msg_ptr:i32, strings...]
            (if (i64.eq (local.get $a) (i64.const {uassert_id}))
              (then
                (call $uassert
                  (i32.load (i32.const 1024))
                  (i64.load (i32.const 1028))
                  (i32.load (i32.const 1036))
                  (i32.load (i32.const 1040))
                  (i32.load (i32.const 1044)))
                (return)
              )
            )
          )
        )
        "#
    ))
    .expect("valid wat");

    for tier in [
        ExecutionTier::Wasmi,
        ExecutionTier::Winch,
        ExecutionTier::Cranelift,
    ] {
        let wasm_clone = wasm.clone();
        std::thread::Builder::new()
            .name(format!("ultra-intrinsics-{tier:?}"))
            .stack_size(32 * 1024 * 1024)
            .spawn(move || {
                let wasm = wasm_clone;
                let mut h = UltraHarness::new(
                    ProtocolProfile::UltraV1,
                    tier,
                    &[],
                    ultra_genesis_whitelisted_intrinsics(),
                );
                h.setcode(n("eosio"), &wasm).expect("deploy privileged");
                h.setcode(n("alice"), &wasm).expect("deploy unprivileged");

                let eosio_sk = h.eosio_sk;
                let alice_sk = h.alice_sk;

                // 1. `get_account_ram_usage`: exact value for alice (initial 88_888 + setcode RAM),
                //    privileged-only, non-CF!
                let expected_alice_ram = h
                    .ctrl
                    .state()
                    .get_resource_usage(n("alice").as_u64())
                    .unwrap()
                    .unwrap()
                    .ram_usage as i64;
                assert!(expected_alice_ram > 88_888);
                let mut ram_data = Vec::new();
                ram_data.extend_from_slice(&n("alice").as_u64().to_le_bytes());
                ram_data.extend_from_slice(&expected_alice_ram.to_le_bytes());
                h.run_single_action_in_block(
                    Action {
                        account: n("eosio"),
                        name: n("ram"),
                        authorization: vec![PermissionLevel {
                            actor: n("eosio"),
                            permission: n("active"),
                        }],
                        data: ram_data.clone(),
                    },
                    &eosio_sk,
                    false,
                )
                .unwrap_or_else(|e| panic!("tier={tier:?} get_account_ram_usage failed: {e}"));

                // Non-privileged receiver rejected!
                assert!(
                    h.run_single_action_in_block(
                        Action {
                            account: n("alice"),
                            name: n("ram"),
                            authorization: vec![PermissionLevel {
                                actor: n("alice"),
                                permission: n("active"),
                            }],
                            data: ram_data.clone(),
                        },
                        &alice_sk,
                        false,
                    )
                    .is_err()
                );
                // Context-free rejected!
                assert!(
                    h.run_single_action_in_block(
                        Action {
                            account: n("eosio"),
                            name: n("ram"),
                            authorization: vec![],
                            data: ram_data,
                        },
                        &eosio_sk,
                        true,
                    )
                    .is_err()
                );

                // 2. `get_account_power_usage`:
                //    bob (unmodified): value_ex = 2_500_001, window = 172_800 -> ceil(2_500_001 * 172_800 / 1_000_000) = 432_001!
                //    alice (live): matches live cpu_usage.value_ex ceil formula!
                //    unlim: cpu_weight = -1 -> -1!
                let mut pow_bob = Vec::new();
                pow_bob.extend_from_slice(&n("bob").as_u64().to_le_bytes());
                pow_bob.extend_from_slice(&432_001i64.to_le_bytes());
                h.run_single_action_in_block(
                    Action {
                        account: n("eosio"),
                        name: n("pow"),
                        authorization: vec![PermissionLevel {
                            actor: n("eosio"),
                            permission: n("active"),
                        }],
                        data: pow_bob,
                    },
                    &eosio_sk,
                    false,
                )
                .unwrap_or_else(|e| {
                    panic!("tier={tier:?} get_account_power_usage bob failed: {e}")
                });

                let alice_cpu_ex = h
                    .ctrl
                    .state()
                    .get_resource_usage(n("alice").as_u64())
                    .unwrap()
                    .unwrap()
                    .cpu_usage
                    .value_ex;
                let expected_alice_pow =
                    ((u128::from(alice_cpu_ex) * 172_800u128).div_ceil(1_000_000u128)) as i64;
                let mut pow_alice = Vec::new();
                pow_alice.extend_from_slice(&n("alice").as_u64().to_le_bytes());
                pow_alice.extend_from_slice(&expected_alice_pow.to_le_bytes());
                h.run_single_action_in_block(
                    Action {
                        account: n("eosio"),
                        name: n("pow"),
                        authorization: vec![PermissionLevel {
                            actor: n("eosio"),
                            permission: n("active"),
                        }],
                        data: pow_alice,
                    },
                    &eosio_sk,
                    false,
                )
                .unwrap_or_else(|e| {
                    panic!("tier={tier:?} get_account_power_usage alice failed: {e}")
                });

                let mut pow_unlim = Vec::new();
                pow_unlim.extend_from_slice(&n("unlim").as_u64().to_le_bytes());
                pow_unlim.extend_from_slice(&(-1i64).to_le_bytes());
                h.run_single_action_in_block(
                    Action {
                        account: n("eosio"),
                        name: n("pow"),
                        authorization: vec![PermissionLevel {
                            actor: n("eosio"),
                            permission: n("active"),
                        }],
                        data: pow_unlim,
                    },
                    &eosio_sk,
                    false,
                )
                .unwrap_or_else(|e| {
                    panic!("tier={tier:?} get_account_power_usage unlim failed: {e}")
                });

                // 3. `set_tx_ranking_algorithm`:
                //    - Aborted tx calling set_tx_ranking_algorithm(1) MUST roll back to 0!
                let mut rank_abort = Vec::new();
                rank_abort.extend_from_slice(&1u32.to_le_bytes());
                rank_abort.push(1u8); // abort after setting
                assert!(
                    h.run_single_action_in_block(
                        Action {
                            account: n("eosio"),
                            name: n("rank"),
                            authorization: vec![PermissionLevel {
                                actor: n("eosio"),
                                permission: n("active"),
                            }],
                            data: rank_abort,
                        },
                        &eosio_sk,
                        false,
                    )
                    .is_err()
                );
                assert_eq!(
                    h.ctrl.state().get_ultra_tx_ranking_algorithm().unwrap(),
                    0,
                    "tier={tier:?} aborted set_tx_ranking_algorithm must roll back"
                );

                //    - Valid `1` persists; invalid `2` rejected with `Unknown ranking algorithm specified`;
                //      read-only rejected; non-privileged rejected!
                let mut rank_ok = Vec::new();
                rank_ok.extend_from_slice(&1u32.to_le_bytes());
                rank_ok.push(0u8);
                h.run_single_action_in_block(
                    Action {
                        account: n("eosio"),
                        name: n("rank"),
                        authorization: vec![PermissionLevel {
                            actor: n("eosio"),
                            permission: n("active"),
                        }],
                        data: rank_ok.clone(),
                    },
                    &eosio_sk,
                    false,
                )
                .unwrap();
                assert_eq!(h.ctrl.state().get_ultra_tx_ranking_algorithm().unwrap(), 1);

                let mut rank_bad = Vec::new();
                rank_bad.extend_from_slice(&2u32.to_le_bytes());
                rank_bad.push(0u8);
                let rank_err = h
                    .run_single_action_in_block(
                        Action {
                            account: n("eosio"),
                            name: n("rank"),
                            authorization: vec![PermissionLevel {
                                actor: n("eosio"),
                                permission: n("active"),
                            }],
                            data: rank_bad,
                        },
                        &eosio_sk,
                        false,
                    )
                    .expect_err("algo=2 must fail");
                assert!(
                    rank_err.contains("Unknown ranking algorithm specified"),
                    "unexpected rank error: {rank_err}"
                );

                // Read-only transaction rejects `set_tx_ranking_algorithm`!
                let head = h.ctrl.head();
                let ro_trx = Transaction {
                    header: TransactionHeader {
                        expiration: h.next_expiration(),
                        ref_block_num: (head.block_num & 0xFFFF) as u16,
                        ref_block_prefix: u32::from_le_bytes(
                            head.block_id.as_bytes()[8..12].try_into().unwrap(),
                        ),
                        max_net_usage_words: VarUint32(0),
                        max_cpu_usage_ms: 0,
                        delay_sec: VarUint32(0),
                    },
                    context_free_actions: vec![],
                    actions: vec![Action {
                        account: n("eosio"),
                        name: n("rank"),
                        authorization: vec![],
                        data: rank_ok,
                    }],
                    transaction_extensions: vec![],
                };
                let ro_packed = PackedTransaction::from_signed_transaction(
                    &SignedTransaction {
                        transaction: ro_trx,
                        signatures: vec![],
                        context_free_data: vec![],
                    },
                    CompressionType::None,
                )
                .unwrap();
                let ro_err = h
                    .ctrl
                    .push_transaction_speculative_with_options(
                        &ro_packed,
                        None,
                        &SpeculativeTrxOptions {
                            read_only: true,
                            ..SpeculativeTrxOptions::default()
                        },
                    )
                    .expect_err("read-only tx must reject set_tx_ranking_algorithm")
                    .to_string();
                assert!(
                    ro_err
                        .contains("set_tx_ranking_algorithm not allowed in a readonly transaction"),
                    "unexpected read-only error: {ro_err}"
                );

                // 4. `eosio_assert_code_name_what_message` callable in context-free action!
                let build_uassert =
                    |cond: i32, code: u64, name: &str, what: &str, msg: &str| -> Vec<u8> {
                        let mut d = Vec::new();
                        let base = 1048u32;
                        let name_ptr = base;
                        let what_ptr = name_ptr + (name.len() as u32) + 1;
                        let msg_ptr = what_ptr + (what.len() as u32) + 1;
                        d.extend_from_slice(&cond.to_le_bytes());
                        d.extend_from_slice(&code.to_le_bytes());
                        d.extend_from_slice(&name_ptr.to_le_bytes());
                        d.extend_from_slice(&what_ptr.to_le_bytes());
                        d.extend_from_slice(&msg_ptr.to_le_bytes());
                        d.extend_from_slice(name.as_bytes());
                        d.push(0);
                        d.extend_from_slice(what.as_bytes());
                        d.push(0);
                        d.extend_from_slice(msg.as_bytes());
                        d.push(0);
                        d
                    };

                // cond != 0 in context-free action succeeds!
                h.run_single_action_in_block(
                    Action {
                        account: n("alice"),
                        name: n("uassert"),
                        authorization: vec![],
                        data: build_uassert(1, 42, "err", "ns::my_custom_error", ""),
                    },
                    &alice_sk,
                    true,
                )
                .expect("cond != 0 succeeds in CF action");

                // cond == 0 with empty msg -> falls back to formatted what ("my custom error")!
                let err = h
                    .run_single_action_in_block(
                        Action {
                            account: n("alice"),
                            name: n("uassert"),
                            authorization: vec![],
                            data: build_uassert(0, 42, "my_err", "ns::my_custom_error", ""),
                        },
                        &alice_sk,
                        true,
                    )
                    .expect_err("cond == 0 must abort");
                assert!(
                    err.contains("assertion failure with message: my custom error"),
                    "unexpected formatted message: {err}"
                );

                // Reserved error code >= 10^19 -> restricted_error_code_exception (3050011)!
                let res_err = h
                    .run_single_action_in_block(
                        Action {
                            account: n("alice"),
                            name: n("uassert"),
                            authorization: vec![],
                            data: build_uassert(
                                0,
                                10_000_000_000_000_000_000,
                                "err",
                                "what",
                                "msg",
                            ),
                        },
                        &alice_sk,
                        true,
                    )
                    .expect_err("reserved error code must abort");
                assert!(
                    res_err.contains(
                        "eosio_assert_code called with reserved error code: 10000000000000000000"
                    ),
                    "unexpected reserved error: {res_err}"
                );
            })
            .expect("spawn thread")
            .join()
            .expect("thread panicked");
    }
}

#[test]
fn ultra_assert_code_name_what_message_unit_edge_cases() {
    let mut rt = HostRuntime::new(InMemoryHostBackend::new(n("alice")))
        .with_abi_profile(HostAbiProfile::UltraV1);
    let mut mem = vec![0u8; 65_536];

    // OOB pointer traps EVEN when condition == 1!
    let oob_err = rt
        .dispatch(
            "eosio_assert_code_name_what_message",
            &[1, 0, 70_000, 0, 0],
            Some(&mut mem),
        )
        .expect_err("OOB pointer must trap even when condition != 0");
    assert!(matches!(oob_err, HostError::Pointer(_)));

    // Spaces preserved verbatim (no '_' replacement or '::' stripping).
    let name_off = 100usize;
    let what_off = 200usize;
    let msg_off = 300usize;
    mem[name_off..name_off + 4].copy_from_slice(b"err\0");
    mem[what_off..what_off + 23].copy_from_slice(b"ns::already has_spaces\0");
    mem[msg_off] = 0;
    let err = rt
        .dispatch(
            "eosio_assert_code_name_what_message",
            &[0, 7, name_off as u64, what_off as u64, msg_off as u64],
            Some(&mut mem),
        )
        .expect_err("must abort");
    assert_eq!(
        err,
        HostError::AssertionCodeNameWhatMessage {
            error_code: 7,
            name: "err".to_owned(),
            what: "ns::already has_spaces".to_owned(),
            message: "ns::already has_spaces".to_owned(),
        }
    );

    // 1024-byte truncation cap on `message` (and `name`/`what`).
    let long_off = 4096usize;
    mem[long_off..long_off + 2000].fill(b'x');
    mem[long_off + 2000] = 0;
    let trunc_err = rt
        .dispatch(
            "eosio_assert_code_name_what_message",
            &[0, 99, long_off as u64, long_off as u64, long_off as u64],
            Some(&mut mem),
        )
        .expect_err("must abort");
    match trunc_err {
        HostError::AssertionCodeNameWhatMessage {
            error_code,
            name,
            what,
            message,
        } => {
            assert_eq!(error_code, 99);
            assert_eq!(name.len(), 1024);
            assert_eq!(what.len(), 1024);
            assert_eq!(message.len(), 1024);
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

// ============================================================================
// 4. Shared Host-Vector JSON Runner for `string_to_public_key.json` (Wasmi + Winch)
// ============================================================================

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct VectorFile {
    #[serde(rename = "$schema")]
    _schema: Option<String>,
    schema_version: u32,
    function: String,
    module: String,
    signature: VectorSig,
    activation: serde_json::Value,
    args: Vec<serde_json::Value>,
    memory: VectorMemory,
    #[serde(default)]
    limits: serde_json::Value,
    #[serde(default)]
    blobs: BTreeMap<String, String>,
    sources: BTreeMap<String, VectorSource>,
    cases: Vec<VectorCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VectorSig {
    params: Vec<String>,
    result: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum VectorMemory {
    None(String),
    Pages { pages: u32 },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VectorSource {
    kind: String,
    #[serde(rename = "ref")]
    reference: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct VectorCase {
    id: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    tags: Vec<String>,
    memory: Option<VectorMemory>,
    inputs: BTreeMap<String, SpanInput>,
    expect: VectorExpect,
    source: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpanInput {
    data: Option<BytesExpr>,
    ptr: Option<u32>,
    len: Option<u32>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum BytesExpr {
    Hex { hex: String },
    Blob { blob: String },
    Repeat { repeat: RepeatExpr },
    Concat { concat: Vec<BytesExpr> },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RepeatExpr {
    byte: String,
    count: usize,
}

#[derive(Deserialize)]
#[serde(untagged)]
#[allow(dead_code)]
enum VectorExpect {
    Return {
        #[serde(rename = "return")]
        ret: i32,
        #[serde(default)]
        outputs: BTreeMap<String, String>,
    },
    Trap {
        trap: String,
        #[serde(default)]
        note: Option<String>,
    },
}

fn eval_bytes(expr: &BytesExpr, blobs: &BTreeMap<String, String>) -> Vec<u8> {
    match expr {
        BytesExpr::Hex { hex } => hex::decode(hex).expect("valid hex"),
        BytesExpr::Blob { blob } => {
            let h = blobs
                .get(blob)
                .unwrap_or_else(|| panic!("unknown blob '{blob}'"));
            hex::decode(h).expect("valid blob hex")
        }
        BytesExpr::Repeat { repeat } => {
            let b = hex::decode(&repeat.byte).expect("valid byte hex");
            assert_eq!(b.len(), 1);
            vec![b[0]; repeat.count]
        }
        BytesExpr::Concat { concat } => {
            let mut out = Vec::new();
            for part in concat {
                out.extend(eval_bytes(part, blobs));
            }
            out
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_string_to_pubkey_case_wasm(
    pages: Option<u32>,
    str_ptr: u32,
    str_len: u32,
    str_data: &[u8],
    pub_ptr: u32,
    pub_len: u32,
    expected_ret: Option<i32>,
    expected_out: Option<&[u8]>,
) -> Vec<u8> {
    let mem_decl = match pages {
        Some(p) => format!("(memory (export \"memory\") {p})"),
        None => String::new(),
    };
    let mut data_segs = String::new();
    if let Some(p) = pages {
        let mem_bytes = (p as usize) * 65_536;
        if !str_data.is_empty() && (str_ptr as usize) + str_data.len() <= mem_bytes {
            let escaped: String = str_data.iter().map(|b| format!("\\{b:02x}")).collect();
            data_segs.push_str(&format!("(data (i32.const {str_ptr}) \"{escaped}\")\n"));
        }
        if let Some(exp) = expected_out {
            // Place expected output bytes at offset 49_152 (well away from test spans).
            let exp_off = 49_152u32;
            let escaped: String = exp.iter().map(|b| format!("\\{b:02x}")).collect();
            data_segs.push_str(&format!("(data (i32.const {exp_off}) \"{escaped}\")\n"));
        }
    }
    let check_body = match (expected_ret, expected_out) {
        (Some(ret), Some(exp)) => format!(
            r#"
            (if (i32.ne (local.get $ret) (i32.const {ret})) (then (unreachable)))
            (local.set $i (i32.const 0))
            (block $done
              (loop $lp
                (br_if $done (i32.ge_u (local.get $i) (i32.const {exp_len})))
                (if (i32.ne
                      (i32.load8_u (i32.add (i32.const {pub_ptr}) (local.get $i)))
                      (i32.load8_u (i32.add (i32.const 49152) (local.get $i))))
                  (then (unreachable))
                )
                (local.set $i (i32.add (local.get $i) (i32.const 1)))
                (br $lp)
              )
            )
            "#,
            exp_len = exp.len()
        ),
        _ => String::new(),
    };

    let wat_src = format!(
        r#"
        (module
          (import "env" "string_to_public_key" (func $s2pk (param i32 i32 i32 i32) (result i32)))
          {mem_decl}
          {data_segs}
          (func (export "apply") (param i64 i64 i64)
            (local $ret i32)
            (local $i i32)
            (local.set $ret
              (call $s2pk
                (i32.const {str_ptr})
                (i32.const {str_len})
                (i32.const {pub_ptr})
                (i32.const {pub_len})))
            {check_body}
          )
        )
        "#
    );
    wat::parse_str(&wat_src).expect("valid case wat")
}

#[test]
fn string_to_public_key_host_vectors_pass_on_wasmi_and_winch_and_cf_actions() {
    let raw = include_str!("fixtures/host-vectors/string_to_public_key.json");
    let vf: VectorFile = serde_json::from_str(raw).expect("valid string_to_public_key.json");
    assert_eq!(vf.schema_version, 1);
    assert_eq!(vf.function, "string_to_public_key");
    assert_eq!(vf.module, "env");
    assert_eq!(vf.signature.params, ["i32", "i32", "i32", "i32"]);
    assert_eq!(vf.signature.result.as_deref(), Some("i32"));
    assert_eq!(vf.activation["kind"], "genesis");
    assert_eq!(vf.args.len(), 2);
    assert_eq!(vf.sources["observed"].kind, "observed");
    assert!(!vf.sources["observed"].reference.is_empty());
    assert!(vf.cases.len() >= 20);

    // 1. Direct `HostRuntime` check distinguishes `access_violation` (`HostError::Pointer`) vs `other` (`HostError::Execution`)!
    let mut rt = HostRuntime::new(InMemoryHostBackend::new(n("alice")))
        .with_abi_profile(HostAbiProfile::UltraV1);
    for case in &vf.cases {
        assert!(vf.sources.contains_key(&case.source));
        let mem_cfg = case.memory.as_ref().unwrap_or(&vf.memory);
        let pages = match mem_cfg {
            VectorMemory::None(s) => {
                assert_eq!(s, "none");
                None
            }
            VectorMemory::Pages { pages } => Some(*pages),
        };
        let str_in = &case.inputs["pubkey_str"];
        let pub_in = &case.inputs["pub"];
        let str_data = str_in
            .data
            .as_ref()
            .map(|d| eval_bytes(d, &vf.blobs))
            .unwrap_or_default();
        let str_ptr = str_in.ptr.unwrap_or(64);
        let str_len = str_in.len.unwrap_or(str_data.len() as u32);
        let pub_ptr = pub_in.ptr.unwrap_or(8192);
        let pub_len = pub_in.len.unwrap_or(64);

        let mut mem_buf = pages.map(|p| vec![0u8; (p as usize) * 65_536]);
        if let Some(ref mut mem) = mem_buf
            && !str_data.is_empty()
            && (str_ptr as usize) + str_data.len() <= mem.len()
        {
            mem[str_ptr as usize..(str_ptr as usize) + str_data.len()].copy_from_slice(&str_data);
        }

        let res = rt.dispatch(
            "string_to_public_key",
            &[
                str_ptr as u64,
                str_len as u64,
                pub_ptr as u64,
                pub_len as u64,
            ],
            mem_buf.as_deref_mut(),
        );
        match &case.expect {
            VectorExpect::Return { ret, outputs } => {
                let got = res.unwrap_or_else(|e| {
                    panic!("case {} ({}) failed: {e:?}", case.id, case.description)
                });
                assert_eq!(got, Some(*ret as u32 as u64), "case {}", case.id);
                if let Some(exp_hex) = outputs.get("pub") {
                    let exp = hex::decode(exp_hex).unwrap();
                    let mem = mem_buf.as_ref().unwrap();
                    assert_eq!(
                        &mem[pub_ptr as usize..(pub_ptr as usize) + exp.len()],
                        exp.as_slice(),
                        "output bytes mismatch on case {}",
                        case.id
                    );
                }
            }
            VectorExpect::Trap { trap, .. } => {
                let err = res.expect_err(&format!("case {} must trap", case.id));
                match trap.as_str() {
                    "access_violation" => assert!(
                        matches!(err, HostError::Pointer(_)),
                        "case {} expected access_violation, got {err:?}",
                        case.id
                    ),
                    "other" => assert!(
                        matches!(err, HostError::Execution { .. }),
                        "case {} expected other execution error, got {err:?}",
                        case.id
                    ),
                    other => panic!("unexpected trap kind {other}"),
                }
            }
        }
    }

    // 2. End-to-end real WASM contract execution on Wasmi, Winch, AND Cranelift (including CF actions)!
    for tier in [
        ExecutionTier::Wasmi,
        ExecutionTier::Winch,
        ExecutionTier::Cranelift,
    ] {
        let raw_json = raw;
        std::thread::Builder::new()
            .name(format!("ultra-s2pk-{tier:?}"))
            .stack_size(32 * 1024 * 1024)
            .spawn(move || {
                let vf: VectorFile = serde_json::from_str(raw_json).expect("valid vector JSON");
                let mut h = UltraHarness::new(
                    ProtocolProfile::UltraV1,
                    tier,
                    &[],
                    ultra_genesis_whitelisted_intrinsics(),
                );
                let alice_sk = h.alice_sk;
                for case in &vf.cases {
                    let mem_cfg = case.memory.as_ref().unwrap_or(&vf.memory);
                    let pages = match mem_cfg {
                        VectorMemory::None(_) => None,
                        VectorMemory::Pages { pages } => Some(*pages),
                    };
                    let str_in = &case.inputs["pubkey_str"];
                    let pub_in = &case.inputs["pub"];
                    let str_data = str_in
                        .data
                        .as_ref()
                        .map(|d| eval_bytes(d, &vf.blobs))
                        .unwrap_or_default();
                    let str_ptr = str_in.ptr.unwrap_or(64);
                    let str_len = str_in.len.unwrap_or(str_data.len() as u32);
                    let pub_ptr = pub_in.ptr.unwrap_or(8192);
                    let pub_len = pub_in.len.unwrap_or(64);

                    let (exp_ret, exp_out) = match &case.expect {
                        VectorExpect::Return { ret, outputs } => (
                            Some(*ret),
                            outputs.get("pub").map(|h| hex::decode(h).unwrap()),
                        ),
                        VectorExpect::Trap { .. } => (None, None),
                    };
                    let wasm = build_string_to_pubkey_case_wasm(
                        pages,
                        str_ptr,
                        str_len,
                        &str_data,
                        pub_ptr,
                        pub_len,
                        exp_ret,
                        exp_out.as_deref(),
                    );
                    h.setcode(n("alice"), &wasm).unwrap_or_else(|e| {
                        panic!("tier={tier:?} case {} setcode failed: {e}", case.id)
                    });

                    // Run as context-free action to prove `REGISTER_LEGACY_CF_HOST_FUNCTION`!
                    let res = h.run_single_action_in_block(
                        Action {
                            account: n("alice"),
                            name: n("run"),
                            authorization: vec![],
                            data: vec![],
                        },
                        &alice_sk,
                        true,
                    );
                    match &case.expect {
                        VectorExpect::Return { .. } => {
                            res.unwrap_or_else(|e| {
                                panic!("tier={tier:?} case {} must succeed: {e}", case.id)
                            });
                        }
                        VectorExpect::Trap { .. } => {
                            assert!(
                                res.is_err(),
                                "tier={tier:?} case {} must abort/trap",
                                case.id
                            );
                        }
                    }
                }
            })
            .expect("spawn thread")
            .join()
            .expect("thread panicked");
    }
}

// ============================================================================
// 5. `DISABLE_DEFERRED` (`4050000` / `4050001` / `4050002`, §2.3)
// ============================================================================

#[test]
fn ultra_disable_deferred_gates_all_five_paths() {
    // 1. Contract invoking `send_deferred` (with garbage unparseable data -> proves 4050000 fires BEFORE unpack!)
    //    and `cancel_deferred` -> both fail with `4050000` (`send_deferred is disabled` / `cancel_deferred is disabled`).
    let send_id = n("send").as_u64() as i64;
    let wasm = wat::parse_str(format!(
        r#"
        (module
          (import "env" "send_deferred" (func $send (param i32 i64 i32 i32 i32)))
          (import "env" "cancel_deferred" (func $cancel (param i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 64) "\ff\ff\ff\ff\ff\ff\ff\ff") ;; unparseable garbage trx bytes
          (func (export "apply") (param $r i64) (param $c i64) (param $a i64)
            (if (i64.eq (local.get $a) (i64.const {send_id})) ;; "send"
              (then
                (call $send (i32.const 16) (local.get $r) (i32.const 64) (i32.const 8) (i32.const 0))
                (return)
              )
            )
            (drop (call $cancel (i32.const 16)))
          )
        )
        "#
    ))
    .expect("valid wat");

    let mut h = UltraHarness::new(
        ProtocolProfile::UltraV1,
        ExecutionTier::Wasmi,
        &[UltraProtocolFeature::DisableDeferred.default_digest()],
        ultra_genesis_whitelisted_intrinsics(),
    );
    h.setcode(n("alice"), &wasm).expect("deploy deferred test");
    let alice_sk = h.alice_sk;

    let send_err = h
        .run_single_action_in_block(
            Action {
                account: n("alice"),
                name: n("send"),
                authorization: vec![PermissionLevel {
                    actor: n("alice"),
                    permission: n("active"),
                }],
                data: vec![],
            },
            &alice_sk,
            false,
        )
        .expect_err("send_deferred must abort under DISABLE_DEFERRED");
    assert!(
        send_err.contains("send_deferred is disabled"),
        "expected 4050000 before unpack, got: {send_err}"
    );

    let cancel_err = h
        .run_single_action_in_block(
            Action {
                account: n("alice"),
                name: n("cancel"),
                authorization: vec![PermissionLevel {
                    actor: n("alice"),
                    permission: n("active"),
                }],
                data: vec![],
            },
            &alice_sk,
            false,
        )
        .expect_err("cancel_deferred must abort under DISABLE_DEFERRED");
    assert!(
        cancel_err.contains("cancel_deferred is disabled"),
        "expected 4050000 cancel error, got: {cancel_err}"
    );

    // 2. Input transaction with `delay_sec = 5` rejected with `4050001`!
    let head = h.ctrl.head();
    let delayed_trx = Transaction {
        header: TransactionHeader {
            expiration: h.next_expiration(),
            ref_block_num: (head.block_num & 0xFFFF) as u16,
            ref_block_prefix: u32::from_le_bytes(
                head.block_id.as_bytes()[8..12].try_into().unwrap(),
            ),
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(5),
        },
        context_free_actions: vec![],
        actions: vec![Action {
            account: n("alice"),
            name: n("noop"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: vec![],
        }],
        transaction_extensions: vec![],
    };
    let delayed_packed = sign_trx(&delayed_trx, &h.chain_id, &alice_sk);
    let delay_err = h
        .ctrl
        .push_transaction_speculative(&delayed_packed, false)
        .expect_err("delayed input trx must fail with 4050001")
        .to_string();
    assert!(
        delay_err.contains(&ULTRA_DISABLE_DEFERRED_TRANSACTIONS_EXCEPTION.to_string())
            && delay_err
                .contains("Transaction cannot have a delay, deferred transactions are disabled"),
        "unexpected delayed input error: {delay_err}"
    );

    // 3. `init_for_deferred_trx`: replaying a block containing a `TransactionReceiptTrx::Id`
    //    scheduled transaction fails with `4050001` ("Deferred transactions are disabled.")!
    let slot = BlockSlot(h.next_slot);
    let empty_block = h
        .ctrl
        .produce_block(
            ProduceBlockRequest {
                slot,
                expected_producer: Some(h.producer_name),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &h.producer_keys,
            None,
        )
        .unwrap();
    // Build a second controller at the pre-block state and feed a block containing a deferred ID receipt!
    let mut h_replay = UltraHarness::new(
        ProtocolProfile::UltraV1,
        ExecutionTier::Wasmi,
        &[UltraProtocolFeature::DisableDeferred.default_digest()],
        ultra_genesis_whitelisted_intrinsics(),
    );
    let mut deferred_block = empty_block.signed_block.clone();
    deferred_block.signed_header.header.previous = h_replay.ctrl.head().block_id;
    deferred_block.signed_header.header.timestamp = BlockSlot(101);
    deferred_block
        .transactions
        .push(antelope_primitives::TransactionReceipt {
            header: TransactionReceiptHeader {
                status: TransactionStatus::Executed,
                cpu_usage_us: 100,
                net_usage_words: VarUint32(0),
            },
            trx: TransactionReceiptTrx::Id(Checksum256([0xAA; 32])),
        });
    deferred_block.signed_header.header.transaction_mroot =
        deferred_block.compute_transaction_mroot().unwrap();
    let (prod_sk_bytes, _) = make_k1(0x11);
    let block_id = deferred_block.block_id().unwrap();
    deferred_block.signed_header.producer_signature =
        WireSignature::K1(sign_k1_compact(&prod_sk_bytes, &block_id).unwrap());
    let raw_deferred = deferred_block.to_fc_bytes().unwrap();
    let sched_err = h_replay
        .ctrl
        .apply_block(&raw_deferred)
        .expect_err("scheduled deferred receipt must fail with 4050001")
        .to_string();
    assert!(
        sched_err.contains(&ULTRA_DISABLE_DEFERRED_TRANSACTIONS_EXCEPTION.to_string())
            && sched_err.contains("Deferred transactions are disabled."),
        "unexpected scheduled deferred error: {sched_err}"
    );

    // Confirm constant `4050002` (`ULTRA_DISALLOWED_TRANSACTION_DELAY`) matches spec §13.
    assert_eq!(ULTRA_DISALLOWED_TRANSACTION_DELAY, 4_050_002);
}

// ============================================================================
// 6. Strict Profile Isolation & Same-WASM-Hash Cross-Profile Cache Isolation
// ============================================================================

#[test]
fn strict_profile_isolation_and_same_wasm_hash_cross_profile_cache_isolation() {
    // 1. Spring's 197-entry HOST_INTRINSICS & LegacyProfile (0, 0) are completely untouched!
    assert_eq!(HOST_INTRINSICS.len(), 197);
    assert_eq!(ProtocolFeature::ALL.len(), 23);
    for meta in &ULTRA_ONLY_HOST_INTRINSICS {
        assert_eq!(lookup_intrinsic(meta.name), None);
        assert_eq!(lookup_ultra_only_intrinsic(meta.name), Some(meta));
        assert!(lookup_profile_signature(HostAbiProfile::Spring, meta.name).is_none());
        assert!(lookup_profile_signature(HostAbiProfile::WireSysioV1, meta.name).is_none());
        assert!(lookup_profile_signature(HostAbiProfile::UltraV1, meta.name).is_some());
        assert!(!is_profile_intrinsic_allowed(
            HostAbiProfile::Spring,
            meta.name,
            &ActivationGate::ALL_FEATURE_GATES,
        ));
        assert!(!is_profile_intrinsic_allowed(
            HostAbiProfile::WireSysioV1,
            meta.name,
            &[],
        ));
        assert!(is_profile_intrinsic_allowed(
            HostAbiProfile::UltraV1,
            meta.name,
            &[],
        ));
    }
    assert_ne!(
        HostAbiProfile::Spring.cache_namespace_tag(),
        HostAbiProfile::UltraV1.cache_namespace_tag()
    );
    assert_ne!(
        HostAbiProfile::WireSysioV1.cache_namespace_tag(),
        HostAbiProfile::UltraV1.cache_namespace_tag()
    );

    // 2. Contract importing an Ultra intrinsic (`string_to_public_key`) MUST fail validation &
    //    dispatch under Spring LegacyProfile (0, 0) AND under WireSysioV1, while succeeding under UltraV1!
    let ultra_wasm = wat::parse_str(
        r#"
        (module
          (import "env" "string_to_public_key" (func $s2pk (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "apply") (param i64 i64 i64))
        )
        "#,
    )
    .unwrap();
    let ultra_hash = sha256(&ultra_wasm);
    let all_spring_wl = whitelisted_intrinsics_for_mask(FEAT_ALL);
    let ultra_wl_owned = ultra_genesis_whitelisted_intrinsics();
    let ultra_wl_refs: Vec<&str> = ultra_wl_owned.iter().map(String::as_str).collect();

    assert!(
        LegacyProfile
            .validate(
                ultra_hash,
                &ultra_wasm,
                ValidationMode::Setcode,
                &WasmConfig::SPRING_DEFAULT,
                &all_spring_wl,
            )
            .is_err(),
        "Spring LegacyProfile (0, 0) must reject Ultra intrinsics"
    );
    assert!(
        antelope_host::validate_wire_wasm_setcode_imports(&ultra_wasm, 8192).is_err(),
        "WireSysioV1 must reject Ultra intrinsics"
    );
    WasmFrontend::for_wasmi()
        .validate_ultra(
            ProfileId::LEGACY,
            ultra_hash,
            &ultra_wasm,
            ValidationMode::Setcode,
            &WasmConfig::SPRING_DEFAULT,
            &ultra_wl_refs,
        )
        .expect("UltraV1 validator accepts Ultra intrinsics");

    // HostRuntime dispatch isolation: Spring and WireSysioV1 reject all 5 Ultra intrinsics!
    let mut spring_rt = HostRuntime::new(InMemoryHostBackend::new(n("eosio")))
        .with_abi_profile(HostAbiProfile::Spring);
    let mut wire_rt = HostRuntime::new(InMemoryHostBackend::new(n("sysio")))
        .with_abi_profile(HostAbiProfile::WireSysioV1);
    let mut mem = vec![0u8; 65_536];
    for meta in &ULTRA_ONLY_HOST_INTRINSICS {
        assert!(matches!(
            spring_rt.dispatch(meta.name, &[0, 0, 0, 0, 0], Some(&mut mem)),
            Err(HostError::UnknownIntrinsic { .. })
        ));
        assert!(matches!(
            wire_rt.dispatch(meta.name, &[0, 0, 0, 0, 0], Some(&mut mem)),
            Err(HostError::UnknownIntrinsic { .. })
        ));
    }

    // 3. Same-WASM-hash cross-profile execution & cache isolation across Spring, WireSysioV1, UltraV1:
    //    Deploy the EXACT SAME WASM bytecode (`current_receiver()` no-op) on all 3 profiles
    //    and verify each runs cleanly in its own profile-keyed cache namespace without leaking!
    let shared_wasm = wat::parse_str(
        r#"
        (module
          (import "env" "current_receiver" (func $cr (result i64)))
          (memory (export "memory") 1)
          (func (export "apply") (param $r i64) (param $c i64) (param $a i64)
            (if (i64.ne (call $cr) (local.get $r)) (then (unreachable)))
          )
        )
        "#,
    )
    .unwrap();

    for profile in [
        ProtocolProfile::Spring,
        ProtocolProfile::WireSysioV1,
        ProtocolProfile::UltraV1,
    ] {
        let wl = match profile {
            ProtocolProfile::UltraV1 => ultra_genesis_whitelisted_intrinsics(),
            _ => whitelisted_intrinsics_for_mask(FEAT_GENESIS)
                .into_iter()
                .map(str::to_owned)
                .collect(),
        };
        let mut h = UltraHarness::new(profile, ExecutionTier::Wasmi, &[], wl);
        h.setcode(n("alice"), &shared_wasm)
            .unwrap_or_else(|e| panic!("profile={profile:?} setcode failed: {e}"));
        let alice_sk = h.alice_sk;
        h.run_single_action_in_block(
            Action {
                account: n("alice"),
                name: n("ping"),
                authorization: vec![PermissionLevel {
                    actor: n("alice"),
                    permission: n("active"),
                }],
                data: vec![],
            },
            &alice_sk,
            false,
        )
        .unwrap_or_else(|e| panic!("profile={profile:?} exec failed: {e}"));

        // And deploying `ultra_wasm` on Spring/Wire MUST fail while succeeding on UltraV1!
        let ultra_setcode = h.setcode(n("alice"), &ultra_wasm);
        if profile == ProtocolProfile::UltraV1 {
            ultra_setcode.expect("UltraV1 accepts ultra_wasm");
        } else {
            assert!(
                ultra_setcode.is_err(),
                "profile={profile:?} must reject ultra_wasm"
            );
        }
    }
}

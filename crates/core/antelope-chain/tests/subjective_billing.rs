//! End-to-end integration tests for Spring-compatible subjective CPU billing,
//! the SB-08 verified-authorization anti-griefing guard, per-account subjective
//! billing whitelists, lane toggles, live-update preservation, and consensus safety.

use std::collections::BTreeSet;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainController, ChainError, ChainPermissionRow,
    EOSIO_ACCOUNT, ExecutionTier, ProduceBlockRequest, ProtocolFeature, SavannaChainController,
    SpeculativeTrxOptions, SubjectiveBillingConfig, SubjectiveBillingLane, SubjectiveBillingUpdate,
    put_chain_permission, well_known_name,
};
use antelope_crypto::{
    LocalKeyStore, PrivateKey, bls_public_key_from_secret, bls_secret_key_from_seed, sha256,
};
use antelope_finality::{FinalityCore, FinalizerAuthority, FinalizerPolicy, SavannaBootstrapState};
use antelope_primitives::codec::{FcEncode, FcWriter};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FinalityExtension, FinalityLeafNode, ForkExtensions,
    HeaderExtension, IdentitySpec, IncrementalMerkleTree, KeyWeight, Name, NetworkSpec,
    PackedTransaction, PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule,
    ProposerPolicy, QcClaim, SignedTransaction, TimingSpec, Transaction, TransactionHeader,
    VarUint32, WireBlsPublicKey, WirePublicKey,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
    CodeRow, DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow, ProtocolStateRow,
    Ratio, ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{ChainState, MemBackend, ReversibleLimits, SINGLETON_KEY, StorageSlot};

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid antelope name")
}

fn deterministic_scalar(tag: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag
            .wrapping_mul(17)
            .wrapping_add((i as u8).wrapping_mul(31))
            .wrapping_add(1);
    }
    s[0] &= 0x3F;
    s[31] |= 1;
    s
}

fn default_test_spec(chain_tag: u8) -> ChainSpec {
    ChainSpec {
        network: NetworkSpec {
            name: "subjective-billing-test".to_string(),
            chain_id: Checksum256::from_bytes([chain_tag; 32]),
        },
        timing: TimingSpec {
            block_interval_ms: 500,
            epoch_ms: 946_684_800_000,
            blocks_per_round: 12,
        },
        identity: IdentitySpec {
            system_account: EOSIO_ACCOUNT,
            system_account_prefix: "eosio.".to_string(),
            default_key_prefix: "EOS".to_string(),
        },
        extensions: ForkExtensions::default(),
    }
}

fn default_chain_config() -> ChainConfig {
    ChainConfig {
        max_block_net_usage: 1_048_576,
        target_block_net_usage_pct: 1000,
        max_transaction_net_usage: 524_288,
        base_per_transaction_net_usage: 12,
        net_usage_leeway: 0,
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

fn single_key_auth(pk: WirePublicKey) -> Authority {
    Authority {
        threshold: 1,
        keys: vec![KeyWeight { key: pk, weight: 1 }],
        accounts: vec![],
        waits: vec![],
    }
}

fn test_contract_wat() -> String {
    let fail_act = n("fail").as_u64() as i64;
    let spin_act = n("spin").as_u64() as i64;
    format!(
        r#"
(module
  (import "env" "eosio_assert" (func $eosio_assert (param i32 i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "intentional test failure\00")
  (func (export "apply") (param $receiver i64) (param $code i64) (param $action i64)
    (if (i64.eq (local.get $action) (i64.const {fail_act}))
      (then
        (call $eosio_assert (i32.const 0) (i32.const 0))
      )
    )
    (if (i64.eq (local.get $action) (i64.const {spin_act}))
      (then
        (loop $l (br $l))
      )
    )
  )
)
"#
    )
}

fn deploy_wat(state: &mut ChainState<MemBackend>, account: Name, wat_src: &str, block_num: u32) {
    let wasm = wat::parse_str(wat_src).expect("valid WAT");
    let hash = *sha256(&wasm).as_bytes();
    state
        .put_code(&CodeRow {
            code_hash: hash,
            code: wasm,
            code_ref_count: 1,
            first_block_used: block_num,
            vm_type: 0,
            vm_version: 0,
        })
        .unwrap();
    let mut meta = state
        .get_account_metadata(account.as_u64())
        .unwrap()
        .expect("account metadata seeded");
    meta.code_hash = hash;
    meta.code_sequence = 1;
    state.put_account_metadata(&meta).unwrap();
}

fn seed_account(
    state: &mut ChainState<MemBackend>,
    name: Name,
    pk: &WirePublicKey,
    privileged: bool,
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
            net_weight,
            cpu_weight,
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
            ram_usage: 4096,
        })
        .unwrap();
}

fn encode_v8_savanna_state_bytes(
    bootstrap: &SavannaBootstrapState,
    genesis_block_num: u32,
) -> Vec<u8> {
    let mut bs = FcWriter::new();
    bs.write_u8(0);
    bs.write_u8(1);
    bootstrap.block_id.fc_encode(&mut bs).unwrap();
    bootstrap.header.fc_encode(&mut bs).unwrap();
    bs.write_u8(1);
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
    bs.write_u8(1);
    bootstrap.active_proposer_policy.fc_encode(&mut bs).unwrap();
    bs.write_u8(0);
    bs.write_u8(0);
    bs.write_varuint32(0);
    bs.write_u8(0);
    bs.write_u8(0);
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
    bs.write_u8(1);
    tree.fc_encode(&mut bs).unwrap();
    bs.write_varuint32(1);
    root.fc_encode(&mut bs).unwrap();
    bs.into_bytes()
}

struct TestCluster {
    spec: ChainSpec,
    genesis_slot: BlockSlot,
    genesis_block_num: u32,
    genesis_id: Checksum256,
    producer_signer: LocalKeyStore,
    alice_sk: PrivateKey,
    bob_sk: PrivateKey,
    carol_sk: PrivateKey,
    smallcpu_sk: PrivateKey,
    peer_ctrl: SavannaChainController<MemBackend>,
    local_ctrl: SavannaChainController<MemBackend>,
}

impl TestCluster {
    fn new() -> Self {
        Self::with_tier(ExecutionTier::Wasmi)
    }

    fn with_tier(tier: ExecutionTier) -> Self {
        let spec = default_test_spec(0x94);
        let genesis_slot = BlockSlot::new(20_000);
        let genesis_block_num = 100u32;

        let prod_sk = PrivateKey::K1(deterministic_scalar(1));
        let prod_pk = prod_sk.public_key();
        let alice_sk = PrivateKey::K1(deterministic_scalar(2));
        let bob_sk = PrivateKey::K1(deterministic_scalar(3));
        let carol_sk = PrivateKey::K1(deterministic_scalar(4));
        let smallcpu_sk = PrivateKey::K1(deterministic_scalar(5));
        let contract_sk = PrivateKey::K1(deterministic_scalar(6));

        let mut producer_signer = LocalKeyStore::new();
        producer_signer.insert_block_key(prod_sk);

        let bls_pk = bls_public_key_from_secret(
            &bls_secret_key_from_seed(b"subjective-billing-test-bls-seed-0001").unwrap(),
        )
        .unwrap();

        let producers = vec![ProducerAuthority {
            producer_name: n("proda"),
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: prod_pk.clone(),
                    weight: 1,
                }],
            }),
        }];
        let active_finalizer_policy = FinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![FinalizerAuthority {
                description: "fin1".to_string(),
                weight: 1,
                public_key: bls_pk,
            }],
        };

        let accounts: Vec<(Name, WirePublicKey, bool, i64, i64)> = vec![
            (EOSIO_ACCOUNT, prod_pk.clone(), true, -1, -1),
            (n("eosio.prods"), prod_pk.clone(), false, -1, -1),
            (n("proda"), prod_pk, false, -1, -1),
            (n("alice"), alice_sk.public_key(), false, -1, -1),
            (n("bob"), bob_sk.public_key(), false, -1, -1),
            (n("carol"), carol_sk.public_key(), false, -1, -1),
            // Finite-CPU account: cpu_weight = 50 / 100_000_000_000 =>
            // virtual_cpu_limit = 200_000 * 1000, window = 172_800 =>
            // avail = (172_800 * 200_000_000 * 50) / 100_000_000_000 = 17_280 us
            // (plenty for valid txs in debug builds, deterministically exhaustible via subjective billing).
            (n("smallcpu"), smallcpu_sk.public_key(), false, -1, 50),
            (n("testcontract"), contract_sk.public_key(), false, -1, -1),
        ];

        let contract_wat = test_contract_wat();
        let build_one = || -> (SavannaChainController<MemBackend>, Checksum256) {
            let chain_id = spec.network.chain_id;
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
            let activated = [
                ProtocolFeature::OnlyBillFirstAuthorizer,
                ProtocolFeature::Savanna,
            ];
            let activated_set: BTreeSet<Checksum256> =
                activated.iter().map(|f| f.default_digest()).collect();
            let bootstrap = SavannaBootstrapState {
                block_id: genesis_id,
                header: genesis_header,
                activated_protocol_features: activated_set,
                core,
                active_finalizer_policy: active_finalizer_policy.clone(),
                active_proposer_policy,
                latest_proposed_proposer_policy: None,
                latest_pending_proposer_policy: None,
                proposed_finalizer_policies: vec![],
                pending_finalizer_policy: None,
                latest_qc_claim_block_active_finalizer_policy: None,
                finalizer_policy_generation: active_finalizer_policy.generation,
                last_pending_finalizer_policy_digest: fin_policy_digest,
                last_pending_finalizer_policy_start_timestamp: genesis_slot,
            };

            let mut state = ChainState::new_in_memory(ReversibleLimits::default());
            let raw_bs = encode_v8_savanna_state_bytes(&bootstrap, genesis_block_num);
            state
                .put_slot(StorageSlot::BlockState, SINGLETON_KEY.to_vec(), raw_bs)
                .unwrap();
            let cfg = default_chain_config();
            state
                .put_global_property(&GlobalPropertyRow {
                    proposed_schedule_block_num: None,
                    proposed_schedule: antelope_state::types::ProducerAuthoritySchedule {
                        version: 1,
                        producers: vec![],
                    },
                    configuration: cfg,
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
                    activated_protocol_features: activated
                        .iter()
                        .map(|f| ActivatedProtocolFeature {
                            feature_digest: *f.default_digest().as_bytes(),
                            activation_block_num: genesis_block_num,
                        })
                        .collect(),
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
                .put_block_summary(
                    (genesis_block_num & 0xFFFF) as u16,
                    &BlockSummaryRow {
                        block_id: *genesis_id.as_bytes(),
                    },
                )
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
                    account_cpu_usage_average_window: 172_800,
                    account_net_usage_average_window: 172_800,
                })
                .unwrap();
            state
                .put_resource_limits_state(&ResourceLimitsStateRow {
                    average_block_net_usage: UsageAccumulator {
                        last_ordinal: 0,
                        value_ex: 0,
                        consumed: 0,
                    },
                    average_block_cpu_usage: UsageAccumulator {
                        last_ordinal: 0,
                        value_ex: 0,
                        consumed: 0,
                    },
                    pending_net_usage: 0,
                    pending_cpu_usage: 0,
                    total_net_weight: 100_000_000_000,
                    total_cpu_weight: 100_000_000_000,
                    total_ram_bytes: 1_000_000_000,
                    virtual_net_limit: 1_048_576 * 1000,
                    virtual_cpu_limit: 200_000 * 1000,
                })
                .unwrap();

            for (name, pk, privileged, net_w, cpu_w) in &accounts {
                seed_account(&mut state, *name, pk, *privileged, *net_w, *cpu_w);
            }
            deploy_wat(
                &mut state,
                n("testcontract"),
                &contract_wat,
                genesis_block_num,
            );

            let blk = state.open_block_session().unwrap();
            blk.commit_block(genesis_block_num, genesis_id).unwrap();
            state
                .commit_irreversible_with_sync(genesis_block_num, false)
                .unwrap();

            let mut ctrl =
                SavannaChainController::from_chain_state_with_tier(spec.clone(), state, tier)
                    .unwrap();
            // The default wall-clock limit for one transaction is 30 ms. A debug build on a busy CI
            // runner can exceed that when the first block runs the freshly seeded testcontract WASM
            // (issue #164). Tests here that are about deadlines set their own in the request.
            ctrl.set_max_transaction_time_us(30_000_000);
            (ctrl, genesis_id)
        };

        let (peer_ctrl, genesis_id) = build_one();
        let (local_ctrl, _) = build_one();
        Self {
            spec,
            genesis_slot,
            genesis_block_num,
            genesis_id,
            producer_signer,
            alice_sk,
            bob_sk,
            carol_sk,
            smallcpu_sk,
            peer_ctrl,
            local_ctrl,
        }
    }

    fn make_trx(
        &self,
        actor: Name,
        action: Name,
        signer: Option<&PrivateKey>,
        nonce: u32,
        slot_offset: u32,
    ) -> PackedTransaction {
        let target_slot = BlockSlot::new(self.genesis_slot.as_u32() + slot_offset);
        let target_sec =
            (self.spec.timing.slot_to_timestamp_us(target_slot).unwrap() / 1_000_000) as u32;
        let prefix = u32::from_le_bytes(self.genesis_id.as_bytes()[8..12].try_into().unwrap());
        let trx = Transaction {
            header: TransactionHeader {
                expiration: target_sec + 600,
                ref_block_num: (self.genesis_block_num & 0xFFFF) as u16,
                ref_block_prefix: prefix,
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: vec![],
            actions: vec![Action {
                account: n("testcontract"),
                name: action,
                authorization: vec![PermissionLevel {
                    actor,
                    permission: n("active"),
                }],
                data: nonce.to_le_bytes().to_vec(),
            }],
            transaction_extensions: vec![],
        };
        let signatures = match signer {
            Some(sk) => {
                let digest = trx.sig_digest(&self.spec.network.chain_id, &[]).unwrap();
                vec![sk.sign_digest(&digest).unwrap()]
            }
            None => vec![],
        };
        let stx = SignedTransaction {
            transaction: trx,
            signatures,
            context_free_data: vec![],
        };
        PackedTransaction::from_signed_transaction(&stx, CompressionType::None).unwrap()
    }

    fn api_opts() -> SpeculativeTrxOptions {
        SpeculativeTrxOptions {
            subjective_billing_lane: SubjectiveBillingLane::Api,
            ..SpeculativeTrxOptions::default()
        }
    }

    fn p2p_opts() -> SpeculativeTrxOptions {
        SpeculativeTrxOptions {
            subjective_billing_lane: SubjectiveBillingLane::P2p,
            ..SpeculativeTrxOptions::default()
        }
    }

    fn produce_on(
        ctrl: &mut SavannaChainController<MemBackend>,
        signer: &LocalKeyStore,
        slot: BlockSlot,
        candidates: Vec<PackedTransaction>,
    ) -> antelope_chain::ProducedBlockOutcome {
        Self::produce_on_with_lanes(ctrl, signer, slot, candidates, &[], None)
    }

    fn produce_on_with_lanes(
        ctrl: &mut SavannaChainController<MemBackend>,
        signer: &LocalKeyStore,
        slot: BlockSlot,
        candidates: Vec<PackedTransaction>,
        candidate_lanes: &[SubjectiveBillingLane],
        production_deadline: Option<Instant>,
    ) -> antelope_chain::ProducedBlockOutcome {
        ctrl.produce_block_with_pre_recovered_and_lanes(
            ProduceBlockRequest {
                slot,
                expected_producer: Some(n("proda")),
                qc: None,
                qc_proof: None,
                candidate_transactions: candidates,
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline,
            },
            &[],
            candidate_lanes,
            signer,
            None,
        )
        .expect("produce_block succeeds")
    }
}

/// Test #1 (SB-08 Anti-Griefing + non-vacuous back-to-back pairing):
/// On the SAME victim account `alice`:
/// 1) Unsigned AND wrong-signature transactions naming `alice` (on both API and Producing lanes)
///    are rejected before execution with ZERO subjective CPU charged and ZERO failure count added.
/// 2) Back-to-back, a properly signed (`authorization_verified == true`) failing transaction from
///    `alice` actively charges subjective CPU and increments `failures_in_window` — proving
///    subjective billing was enabled during step 1.
#[test]
fn sb08_anti_griefing_unverified_auth_zero_bill_then_verified_failure_bills() {
    let mut cluster = TestCluster::new();
    cluster
        .local_ctrl
        .set_subjective_billing_config(SubjectiveBillingConfig {
            disable_subjective_api_billing: false,
            subjective_cpu_leeway_us: 0,
            subjective_account_max_failures: 3,
            ..SubjectiveBillingConfig::default()
        })
        .unwrap();

    let alice = n("alice");

    // Step 1a: Unsigned txs naming victim `alice` on API lane -> rejected with ZERO bill/failures.
    for nonce in 1..=5 {
        let unsigned = cluster.make_trx(alice, n("fail"), None, nonce, 1);
        let err = cluster
            .local_ctrl
            .push_transaction_speculative_with_options(&unsigned, None, &TestCluster::api_opts())
            .expect_err("unsigned tx must fail auth");
        assert!(
            !matches!(err, ChainError::TxCpuUsageExceeded { .. }),
            "unsigned tx must fail auth, not subjective throttle: {err}"
        );
    }
    let snap = cluster.local_ctrl.subjective_billing_snapshot(Some(alice));
    let acct = snap.account.as_ref().unwrap();
    assert_eq!(acct.subjective_cpu_bill_us, 0);
    assert_eq!(acct.failures_in_window, 0);
    assert_eq!(cluster.local_ctrl.subjective_cpu_bill_for_account(alice), 0);

    // Step 1b: Wrong-signature txs (signed by bob_sk) naming victim `alice` -> ZERO bill/failures.
    for nonce in 10..=14 {
        let wrong_sig = cluster.make_trx(alice, n("fail"), Some(&cluster.bob_sk), nonce, 1);
        let err = cluster
            .local_ctrl
            .push_transaction_speculative_with_options(&wrong_sig, None, &TestCluster::api_opts())
            .expect_err("wrong-sig tx must fail auth");
        assert!(
            !matches!(err, ChainError::TxCpuUsageExceeded { .. }),
            "wrong-sig tx must fail auth, not subjective throttle: {err}"
        );
    }
    let snap = cluster.local_ctrl.subjective_billing_snapshot(Some(alice));
    let acct = snap.account.as_ref().unwrap();
    assert_eq!(acct.subjective_cpu_bill_us, 0);
    assert_eq!(acct.failures_in_window, 0);

    // Step 1c: Unsigned & wrong-sig txs naming `alice` during block production -> ZERO bill/failures.
    let unsigned_prod = cluster.make_trx(alice, n("fail"), None, 20, 1);
    let wrong_sig_prod = cluster.make_trx(alice, n("fail"), Some(&cluster.bob_sk), 21, 1);
    let produced = TestCluster::produce_on(
        &mut cluster.local_ctrl,
        &cluster.producer_signer,
        BlockSlot::new(cluster.genesis_slot.as_u32() + 1),
        vec![unsigned_prod, wrong_sig_prod],
    );
    assert_eq!(produced.rejected_transactions.len(), 2);
    assert!(produced.rejected_transactions.iter().all(|r| r.permanent));
    let snap = cluster.local_ctrl.subjective_billing_snapshot(Some(alice));
    let acct = snap.account.as_ref().unwrap();
    assert_eq!(acct.subjective_cpu_bill_us, 0);
    assert_eq!(acct.failures_in_window, 0);

    // Step 2 (non-vacuous proof): Back-to-back on the SAME `alice` account, a properly signed
    // failing tx DOES charge subjective CPU and increment failures_in_window!
    let signed_fail = cluster.make_trx(alice, n("fail"), Some(&cluster.alice_sk), 30, 2);
    cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&signed_fail, None, &TestCluster::api_opts())
        .expect_err("WASM eosio_assert must fail");

    let snap = cluster.local_ctrl.subjective_billing_snapshot(Some(alice));
    let acct = snap.account.as_ref().unwrap();
    let bill_after_verified = acct.subjective_cpu_bill_us;
    assert!(
        bill_after_verified >= 100,
        "verified failure must charge subjective CPU (>= min 100us), got {}",
        bill_after_verified
    );
    assert_eq!(acct.failures_in_window, 1);
    assert_eq!(
        cluster.local_ctrl.subjective_cpu_bill_for_account(alice),
        bill_after_verified
    );

    // Step 3 (SB-08 post-failure reset check): on the SAME controller with head time held fixed
    // (alice is NOT throttled because max_failures == 3 > 1), submit another unsigned tx and
    // another wrong-signature tx naming `alice`. Both MUST fail authorization (not throttle) and
    // leave `subjective_cpu_bill_us` and `failures_in_window` at their exact post-failure values,
    // proving `authorization_verified` is reset to `false` on every attempt!
    let post_unsigned = cluster.make_trx(alice, n("fail"), None, 31, 2);
    let err = cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&post_unsigned, None, &TestCluster::api_opts())
        .expect_err("post-failure unsigned tx must fail auth");
    assert!(
        !matches!(err, ChainError::TxCpuUsageExceeded { .. }),
        "post-failure unsigned tx must fail auth, not subjective throttle: {err}"
    );
    let post_wrong_sig = cluster.make_trx(alice, n("fail"), Some(&cluster.bob_sk), 32, 2);
    let err = cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&post_wrong_sig, None, &TestCluster::api_opts())
        .expect_err("post-failure wrong-sig tx must fail auth");
    assert!(
        !matches!(err, ChainError::TxCpuUsageExceeded { .. }),
        "post-failure wrong-sig tx must fail auth, not subjective throttle: {err}"
    );
    let snap_after = cluster.local_ctrl.subjective_billing_snapshot(Some(alice));
    let acct_after = snap_after.account.as_ref().unwrap();
    assert_eq!(
        acct_after.subjective_cpu_bill_us, bill_after_verified,
        "post-failure unverified txs must NOT add any subjective CPU bill"
    );
    assert_eq!(
        acct_after.failures_in_window, 1,
        "post-failure unverified txs must NOT increment failures_in_window"
    );
}

/// Test #2: Verified failure billing + decay + max-failures throttle + permanent mempool drop
/// during block production + finite-CPU deduction exhaustion.
#[test]
fn verified_failure_billing_decay_max_failures_throttle_and_cpu_deduction() {
    let mut cluster = TestCluster::new();
    cluster
        .local_ctrl
        .set_subjective_billing_config(SubjectiveBillingConfig {
            disable_subjective_api_billing: false,
            subjective_account_max_failures: 3,
            subjective_account_max_failures_window_size: 1,
            subjective_account_decay_time_minutes: 2,
            ..SubjectiveBillingConfig::default()
        })
        .unwrap();

    let alice = n("alice");

    // Trigger 3 verified failures on pending block 101.
    for nonce in 1..=3 {
        let fail_tx = cluster.make_trx(alice, n("fail"), Some(&cluster.alice_sk), nonce, 1);
        cluster
            .local_ctrl
            .push_transaction_speculative_with_options(&fail_tx, None, &TestCluster::api_opts())
            .expect_err("failing action");
    }
    let snap = cluster.local_ctrl.subjective_billing_snapshot(Some(alice));
    let initial_bill = snap.account.as_ref().unwrap().subjective_cpu_bill_us;
    assert!(initial_bill >= 300, "expected >= 300us, got {initial_bill}");
    assert_eq!(snap.account.as_ref().unwrap().failures_in_window, 3);
    assert!(snap.account.as_ref().unwrap().throttled);

    // 4th tx (even valid `ok`) is throttled with TxCpuUsageExceeded (3080004).
    let valid_tx = cluster.make_trx(alice, n("ok"), Some(&cluster.alice_sk), 4, 1);
    let err = cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&valid_tx, None, &TestCluster::api_opts())
        .expect_err("throttled account must be rejected");
    assert!(
        matches!(err, ChainError::TxCpuUsageExceeded { .. }),
        "expected TxCpuUsageExceeded (3080004), got {err}"
    );

    // During local block production for block 101, throttled candidate is dropped PERMANENTLY
    // from mempool so it doesn't re-run every block.
    let produced_101 = TestCluster::produce_on(
        &mut cluster.local_ctrl,
        &cluster.producer_signer,
        BlockSlot::new(cluster.genesis_slot.as_u32() + 1),
        vec![valid_tx],
    );
    assert!(produced_101.included_trx_ids.is_empty());
    assert_eq!(produced_101.rejected_transactions.len(), 1);
    assert!(
        produced_101.rejected_transactions[0].permanent,
        "throttled account rejection during production must be permanent mempool drop"
    );
    assert!(
        produced_101.rejected_transactions[0]
            .reason
            .contains("tx_cpu_usage_exceeded"),
        "{}",
        produced_101.rejected_transactions[0].reason
    );

    // Advance 1 minute (120 slots @ 500ms) -> failure window (1 block) expired AND bill decayed ~50%.
    let slot_half = BlockSlot::new(cluster.genesis_slot.as_u32() + 1 + 120);
    TestCluster::produce_on(
        &mut cluster.local_ctrl,
        &cluster.producer_signer,
        slot_half,
        vec![],
    );
    let half_bill = cluster.local_ctrl.subjective_cpu_bill_for_account(alice);
    assert!(
        half_bill > 0 && half_bill < initial_bill,
        "expected decayed bill in (0, {initial_bill}), got {half_bill}"
    );
    let snap_half = cluster.local_ctrl.subjective_billing_snapshot(Some(alice));
    assert_eq!(snap_half.account.as_ref().unwrap().failures_in_window, 0);
    assert!(!snap_half.account.as_ref().unwrap().throttled);

    // Advance another 1 minute (total >= 2 minutes) -> bill decays completely to 0 and table prunes.
    let slot_full = BlockSlot::new(slot_half.as_u32() + 120);
    TestCluster::produce_on(
        &mut cluster.local_ctrl,
        &cluster.producer_signer,
        slot_full,
        vec![],
    );
    assert_eq!(cluster.local_ctrl.subjective_cpu_bill_for_account(alice), 0);
    assert_eq!(
        cluster
            .local_ctrl
            .subjective_billing()
            .tracked_account_count(),
        0
    );

    // Finite-CPU subjective deduction test on `smallcpu` (avail ~17_280 us):
    // Set leeway = 0 and raise max_failures so CPU deduction exhaustion triggers at >= 17_280 us
    // before failure throttle.
    cluster
        .local_ctrl
        .update_subjective_billing(&SubjectiveBillingUpdate {
            subjective_cpu_leeway_us: Some(0),
            subjective_account_max_failures: Some(500),
            ..SubjectiveBillingUpdate::default()
        })
        .unwrap();
    let smallcpu = n("smallcpu");
    let offset = slot_full.as_u32() - cluster.genesis_slot.as_u32() + 1;
    for nonce in 100..400 {
        if cluster.local_ctrl.subjective_cpu_bill_for_account(smallcpu) >= 17_280 {
            break;
        }
        let f = cluster.make_trx(
            smallcpu,
            n("fail"),
            Some(&cluster.smallcpu_sk),
            nonce,
            offset,
        );
        let _ = cluster
            .local_ctrl
            .push_transaction_speculative_with_options(&f, None, &TestCluster::api_opts());
    }
    assert!(
        cluster.local_ctrl.subjective_cpu_bill_for_account(smallcpu) >= 17_280,
        "smallcpu should have accrued >= 17_280 us subjective bill"
    );
    let ok_small = cluster.make_trx(smallcpu, n("ok"), Some(&cluster.smallcpu_sk), 500, offset);
    let err = cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&ok_small, None, &TestCluster::api_opts())
        .expect_err("subjectively exhausted finite-CPU account must fail");
    assert!(
        matches!(err, ChainError::TxCpuUsageExceeded { .. }),
        "expected TxCpuUsageExceeded after subjective deduction, got {err}"
    );
}

/// Test #3: Per-account whitelist (`disable_subjective_account_billing`), lane toggles
/// (`disable_subjective_api_billing`, `disable_subjective_p2p_billing`), Spring defaults
/// (`disable_api && disable_p2p` disables billing across API, P2P, and block production),
/// per-tx origin lane enforcement during block production, and master kill switch
/// (`disable_subjective_billing`).
#[test]
fn whitelists_and_lane_toggles_match_spring_semantics() {
    let mut cluster = TestCluster::new();
    let alice = n("alice");
    let bob = n("bob");
    let carol = n("carol");

    // Default config: disable_subjective_api_billing = true, disable_subjective_p2p_billing = true,
    // disable_subjective_billing = false.
    // Matching Spring `producer_plugin.cpp:1457`, when both API and P2P billing are disabled,
    // subjective billing is disabled across API, P2P, AND local block production.
    let cfg = cluster.local_ctrl.subjective_billing_config();
    assert!(!cfg.disable_subjective_billing);
    assert!(cfg.disable_subjective_api_billing);
    assert!(cfg.disable_subjective_p2p_billing);

    // API lane skipped while disable_subjective_api_billing == true.
    let api_fail = cluster.make_trx(alice, n("fail"), Some(&cluster.alice_sk), 1, 1);
    let _ = cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&api_fail, None, &TestCluster::api_opts());
    assert_eq!(cluster.local_ctrl.subjective_cpu_bill_for_account(alice), 0);

    // P2P lane skipped while disable_subjective_p2p_billing == true.
    let p2p_fail = cluster.make_trx(alice, n("fail"), Some(&cluster.alice_sk), 2, 1);
    let _ = cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&p2p_fail, None, &TestCluster::p2p_opts());
    assert_eq!(cluster.local_ctrl.subjective_cpu_bill_for_account(alice), 0);

    // Local block production also produces ZERO bills under Spring defaults (both lanes disabled).
    let default_prod_api = cluster.make_trx(alice, n("fail"), Some(&cluster.alice_sk), 3, 1);
    let default_prod_p2p = cluster.make_trx(bob, n("fail"), Some(&cluster.bob_sk), 4, 1);
    TestCluster::produce_on_with_lanes(
        &mut cluster.local_ctrl,
        &cluster.producer_signer,
        BlockSlot::new(cluster.genesis_slot.as_u32() + 1),
        vec![default_prod_api, default_prod_p2p],
        &[SubjectiveBillingLane::Api, SubjectiveBillingLane::P2p],
        None,
    );
    assert_eq!(cluster.local_ctrl.subjective_cpu_bill_for_account(alice), 0);
    assert_eq!(cluster.local_ctrl.subjective_cpu_bill_for_account(bob), 0);

    // Enable ONLY API billing (`disable_api = false, disable_p2p = true`) and exempt `carol`.
    // During block production, `Api`-origin failing tx for `alice` IS billed, while `P2p`-origin
    // failing tx for `bob` AND `Api`-origin failing tx for exempt `carol` get ZERO bill!
    cluster
        .local_ctrl
        .update_subjective_billing(&SubjectiveBillingUpdate {
            disable_subjective_api_billing: Some(false),
            disable_subjective_p2p_billing: Some(true),
            add_exempt_accounts: vec![carol],
            ..SubjectiveBillingUpdate::default()
        })
        .unwrap();
    let prod_api_alice = cluster.make_trx(alice, n("fail"), Some(&cluster.alice_sk), 5, 2);
    let prod_p2p_bob = cluster.make_trx(bob, n("fail"), Some(&cluster.bob_sk), 6, 2);
    let prod_api_carol = cluster.make_trx(carol, n("fail"), Some(&cluster.carol_sk), 7, 2);
    TestCluster::produce_on_with_lanes(
        &mut cluster.local_ctrl,
        &cluster.producer_signer,
        BlockSlot::new(cluster.genesis_slot.as_u32() + 2),
        vec![prod_api_alice, prod_p2p_bob, prod_api_carol],
        &[
            SubjectiveBillingLane::Api,
            SubjectiveBillingLane::P2p,
            SubjectiveBillingLane::Api,
        ],
        None,
    );
    assert!(
        cluster.local_ctrl.subjective_cpu_bill_for_account(alice) >= 100,
        "API-origin failure during production must bill non-exempt alice when API billing enabled"
    );
    assert_eq!(
        cluster.local_ctrl.subjective_cpu_bill_for_account(bob),
        0,
        "P2P-origin failure during production must NOT bill bob when P2P billing is disabled"
    );
    assert_eq!(
        cluster.local_ctrl.subjective_cpu_bill_for_account(carol),
        0,
        "exempt carol must NOT be billed during production"
    );

    // Flip to ONLY P2P billing (`disable_api = true, disable_p2p = false`) and clear `alice`.
    // Now `P2p`-origin failing tx for `bob` IS billed during production while `Api`-origin failing
    // tx for `alice` gets ZERO bill!
    cluster
        .local_ctrl
        .update_subjective_billing(&SubjectiveBillingUpdate {
            disable_subjective_api_billing: Some(true),
            disable_subjective_p2p_billing: Some(false),
            clear_accounts: vec![alice],
            ..SubjectiveBillingUpdate::default()
        })
        .unwrap();
    let prod_api_alice2 = cluster.make_trx(alice, n("fail"), Some(&cluster.alice_sk), 8, 3);
    let prod_p2p_bob2 = cluster.make_trx(bob, n("fail"), Some(&cluster.bob_sk), 9, 3);
    TestCluster::produce_on_with_lanes(
        &mut cluster.local_ctrl,
        &cluster.producer_signer,
        BlockSlot::new(cluster.genesis_slot.as_u32() + 3),
        vec![prod_api_alice2, prod_p2p_bob2],
        &[SubjectiveBillingLane::Api, SubjectiveBillingLane::P2p],
        None,
    );
    assert_eq!(
        cluster.local_ctrl.subjective_cpu_bill_for_account(alice),
        0,
        "API-origin failure during production must NOT bill alice when API billing is disabled"
    );
    assert!(
        cluster.local_ctrl.subjective_cpu_bill_for_account(bob) >= 100,
        "P2P-origin failure during production must bill non-exempt bob when P2P billing enabled"
    );

    // Speculative P2P push also bills non-exempt `alice` and skips exempt `carol`.
    let p2p_fail_a = cluster.make_trx(alice, n("fail"), Some(&cluster.alice_sk), 10, 4);
    let p2p_fail_c = cluster.make_trx(carol, n("fail"), Some(&cluster.carol_sk), 11, 4);
    let _ = cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&p2p_fail_a, None, &TestCluster::p2p_opts());
    let _ = cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&p2p_fail_c, None, &TestCluster::p2p_opts());
    assert!(cluster.local_ctrl.subjective_cpu_bill_for_account(alice) >= 100);
    assert_eq!(cluster.local_ctrl.subjective_cpu_bill_for_account(carol), 0);

    // Master kill switch `disable_subjective_billing = true` disables all charging & reporting
    // even when both API and P2P lanes are enabled.
    cluster
        .local_ctrl
        .update_subjective_billing(&SubjectiveBillingUpdate {
            disable_subjective_billing: Some(true),
            disable_subjective_api_billing: Some(false),
            disable_subjective_p2p_billing: Some(false),
            clear_accounts: vec![alice],
            ..SubjectiveBillingUpdate::default()
        })
        .unwrap();
    let prod_fail_disabled = cluster.make_trx(alice, n("fail"), Some(&cluster.alice_sk), 12, 4);
    TestCluster::produce_on_with_lanes(
        &mut cluster.local_ctrl,
        &cluster.producer_signer,
        BlockSlot::new(cluster.genesis_slot.as_u32() + 4),
        vec![prod_fail_disabled],
        &[SubjectiveBillingLane::Api],
        None,
    );
    assert_eq!(cluster.local_ctrl.subjective_cpu_bill_for_account(alice), 0);
}

/// Test #4 (Live Update Preservation):
/// Accrue subjective bills on accounts A (`alice`) and B (`bob`); add account C (`carol`) to
/// `disable_subjective_account_billing`, toggle settings, and clear ONLY A -> verify B's accrued
/// subjective CPU bill and failure count are 100% preserved!
#[test]
fn live_update_preserves_unrelated_accounts_bills_and_failure_counts() {
    let mut cluster = TestCluster::new();
    cluster
        .local_ctrl
        .set_subjective_billing_config(SubjectiveBillingConfig {
            disable_subjective_api_billing: false,
            subjective_account_max_failures: 5,
            ..SubjectiveBillingConfig::default()
        })
        .unwrap();

    let alice = n("alice");
    let bob = n("bob");
    let carol = n("carol");

    for nonce in 1..=2 {
        let fa = cluster.make_trx(alice, n("fail"), Some(&cluster.alice_sk), nonce, 1);
        let fb = cluster.make_trx(bob, n("fail"), Some(&cluster.bob_sk), nonce + 10, 1);
        let _ = cluster
            .local_ctrl
            .push_transaction_speculative_with_options(&fa, None, &TestCluster::api_opts());
        let _ = cluster
            .local_ctrl
            .push_transaction_speculative_with_options(&fb, None, &TestCluster::api_opts());
    }

    let bob_before = cluster
        .local_ctrl
        .subjective_billing_snapshot(Some(bob))
        .account
        .unwrap();
    assert!(bob_before.subjective_cpu_bill_us >= 200);
    assert_eq!(bob_before.failures_in_window, 2);

    // Live update: add carol exemption, adjust leeway & max_failures, selectively clear alice.
    cluster
        .local_ctrl
        .update_subjective_billing(&SubjectiveBillingUpdate {
            add_exempt_accounts: vec![carol],
            subjective_cpu_leeway_us: Some(50_000),
            subjective_account_max_failures: Some(4),
            clear_accounts: vec![alice],
            ..SubjectiveBillingUpdate::default()
        })
        .unwrap();

    // Alice cleared, Carol exempt, Bob 100% preserved!
    let alice_after = cluster
        .local_ctrl
        .subjective_billing_snapshot(Some(alice))
        .account
        .unwrap();
    assert_eq!(alice_after.subjective_cpu_bill_us, 0);
    assert_eq!(alice_after.failures_in_window, 0);

    let carol_after = cluster
        .local_ctrl
        .subjective_billing_snapshot(Some(carol))
        .account
        .unwrap();
    assert!(carol_after.exempt);

    let bob_after = cluster
        .local_ctrl
        .subjective_billing_snapshot(Some(bob))
        .account
        .unwrap();
    assert_eq!(
        bob_after.subjective_cpu_bill_us,
        bob_before.subjective_cpu_bill_us
    );
    assert_eq!(bob_after.failures_in_window, bob_before.failures_in_window);
}

/// Test #5 (Consensus Safety & Read Isolation):
/// A peer-received block (and fork switch / replay) containing transactions from accounts that are
/// subjectively throttled AND subjectively CPU-exhausted locally MUST still validate and commit
/// cleanly with identical `action_mroot`, and read-only transactions + `get_account_info` remain
/// completely unaffected.
#[test]
fn consensus_safety_peer_block_fork_switch_and_read_isolation() {
    let mut cluster = TestCluster::new();
    cluster
        .local_ctrl
        .set_subjective_billing_config(SubjectiveBillingConfig {
            disable_subjective_api_billing: false,
            subjective_cpu_leeway_us: 0,
            subjective_account_max_failures: 3,
            ..SubjectiveBillingConfig::default()
        })
        .unwrap();

    let alice = n("alice");
    let smallcpu = n("smallcpu");

    // Throttle `alice` (3 verified failures) and exhaust `smallcpu` subjectively on `local_ctrl`.
    for nonce in 1..=3 {
        let fa = cluster.make_trx(alice, n("fail"), Some(&cluster.alice_sk), nonce, 1);
        let _ = cluster
            .local_ctrl
            .push_transaction_speculative_with_options(&fa, None, &TestCluster::api_opts());
    }
    // Exhaust `smallcpu` subjectively on `local_ctrl` (with high max_failures first), then restore max_failures = 3.
    cluster
        .local_ctrl
        .update_subjective_billing(&SubjectiveBillingUpdate {
            subjective_account_max_failures: Some(500),
            ..SubjectiveBillingUpdate::default()
        })
        .unwrap();
    for nonce in 10..300 {
        if cluster.local_ctrl.subjective_cpu_bill_for_account(smallcpu) >= 17_280 {
            break;
        }
        let fs = cluster.make_trx(smallcpu, n("fail"), Some(&cluster.smallcpu_sk), nonce, 1);
        let _ = cluster
            .local_ctrl
            .push_transaction_speculative_with_options(&fs, None, &TestCluster::api_opts());
    }
    cluster
        .local_ctrl
        .update_subjective_billing(&SubjectiveBillingUpdate {
            subjective_account_max_failures: Some(3),
            ..SubjectiveBillingUpdate::default()
        })
        .unwrap();

    // Confirm both are rejected locally on speculative admission.
    let valid_alice = cluster.make_trx(alice, n("ok"), Some(&cluster.alice_sk), 50, 1);
    let valid_small = cluster.make_trx(smallcpu, n("ok"), Some(&cluster.smallcpu_sk), 51, 1);
    assert!(matches!(
        cluster
            .local_ctrl
            .push_transaction_speculative_with_options(
                &valid_alice,
                None,
                &TestCluster::api_opts()
            ),
        Err(ChainError::TxCpuUsageExceeded { .. })
    ));
    assert!(matches!(
        cluster
            .local_ctrl
            .push_transaction_speculative_with_options(
                &valid_small,
                None,
                &TestCluster::api_opts()
            ),
        Err(ChainError::TxCpuUsageExceeded { .. })
    ));

    // Read isolation: read-only transaction & get_account_info are completely unaffected!
    let ro_trx = {
        let mut t = cluster
            .make_trx(alice, n("ok"), None, 52, 1)
            .unpack_transaction()
            .unwrap();
        t.actions[0].authorization.clear();
        let stx = SignedTransaction {
            transaction: t,
            signatures: vec![],
            context_free_data: vec![],
        };
        PackedTransaction::from_signed_transaction(&stx, CompressionType::None).unwrap()
    };
    cluster
        .local_ctrl
        .push_transaction_speculative(&ro_trx, true)
        .expect("read-only transaction must bypass subjective billing");
    let acct_info = cluster
        .local_ctrl
        .get_account_info(alice)
        .unwrap()
        .expect("alice account info");
    assert_eq!(acct_info.account_name, alice);

    // Policy-free peer produces block 101 containing BOTH `valid_alice` and `valid_small`.
    let peer_block_101 = TestCluster::produce_on(
        &mut cluster.peer_ctrl,
        &cluster.producer_signer,
        BlockSlot::new(cluster.genesis_slot.as_u32() + 1),
        vec![valid_alice.clone(), valid_small.clone()],
    );
    assert_eq!(peer_block_101.included_trx_ids.len(), 2);

    // Local node (with both accounts throttled & exhausted!) MUST apply the peer block cleanly
    // with exact consensus equivalence (`action_mroot`).
    let applied_101 = cluster
        .local_ctrl
        .apply_block_detailed(&peer_block_101.raw_signed_block)
        .expect("peer block must bypass subjective billing");
    assert_eq!(applied_101.outcome.transactions_applied, 2);
    assert_eq!(
        applied_101.outcome.action_mroot,
        peer_block_101.detailed.outcome.action_mroot
    );

    // Fork switch / replay test: pop head block 101 and re-apply the same block -> still commits!
    cluster
        .local_ctrl
        .pop_head_block()
        .expect("pop head block for fork switch");
    assert_eq!(
        cluster.local_ctrl.head().block_num,
        cluster.genesis_block_num
    );
    let reapplied_101 = cluster
        .local_ctrl
        .apply_block_detailed(&peer_block_101.raw_signed_block)
        .expect("fork switch / replay must bypass subjective billing");
    assert_eq!(
        reapplied_101.outcome.action_mroot,
        peer_block_101.detailed.outcome.action_mroot
    );
}

/// Test #6: Pending speculative transaction subjective bill is cleared cleanly when that
/// transaction commits via a peer-received block (`apply_block_detailed`) OR via local block
/// production (`produce_block`), preventing any double-charge.
#[test]
fn pending_speculative_bill_clears_on_peer_block_and_local_production_without_double_charge() {
    let mut cluster = TestCluster::new();
    cluster
        .local_ctrl
        .set_subjective_billing_config(SubjectiveBillingConfig {
            disable_subjective_api_billing: false,
            ..SubjectiveBillingConfig::default()
        })
        .unwrap();

    let alice = n("alice");

    // 1) Push valid speculative tx #1 via API -> tracked in pending ledger with non-zero bill.
    let tx1 = cluster.make_trx(alice, n("ok"), Some(&cluster.alice_sk), 1, 1);
    cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&tx1, None, &TestCluster::api_opts())
        .expect("valid speculative tx1 succeeds");
    assert_eq!(
        cluster
            .local_ctrl
            .subjective_billing()
            .pending_transaction_count(),
        1
    );
    let pending_bill_1 = cluster.local_ctrl.subjective_cpu_bill_for_account(alice);
    assert!(
        pending_bill_1 >= 100,
        "speculative success must record pending subjective CPU bill, got {pending_bill_1}"
    );
    assert_eq!(
        cluster
            .local_ctrl
            .subjective_billing_snapshot(Some(alice))
            .account
            .unwrap()
            .failures_in_window,
        0
    );

    // Peer produces block 101 containing tx1; local applies peer block -> pending bill cleared!
    let peer_blk_101 = TestCluster::produce_on(
        &mut cluster.peer_ctrl,
        &cluster.producer_signer,
        BlockSlot::new(cluster.genesis_slot.as_u32() + 1),
        vec![tx1],
    );
    assert_eq!(peer_blk_101.included_trx_ids.len(), 1);
    cluster
        .local_ctrl
        .apply_block_detailed(&peer_blk_101.raw_signed_block)
        .expect("peer block applies cleanly");
    assert_eq!(
        cluster
            .local_ctrl
            .subjective_billing()
            .pending_transaction_count(),
        0,
        "peer block commit must remove tx1 from pending subjective ledger"
    );
    assert_eq!(
        cluster.local_ctrl.subjective_cpu_bill_for_account(alice),
        0,
        "alice pending subjective bill must drop to 0 once tx1 is committed on-chain"
    );

    // 2) Push valid speculative tx #2 via API -> tracked in pending ledger, then produced locally.
    let tx2 = cluster.make_trx(alice, n("ok"), Some(&cluster.alice_sk), 2, 2);
    cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&tx2, None, &TestCluster::api_opts())
        .expect("valid speculative tx2 succeeds");
    assert_eq!(
        cluster
            .local_ctrl
            .subjective_billing()
            .pending_transaction_count(),
        1
    );
    assert!(cluster.local_ctrl.subjective_cpu_bill_for_account(alice) >= 100);

    let local_blk_102 = TestCluster::produce_on(
        &mut cluster.local_ctrl,
        &cluster.producer_signer,
        BlockSlot::new(cluster.genesis_slot.as_u32() + 2),
        vec![tx2],
    );
    assert_eq!(local_blk_102.included_trx_ids.len(), 1);
    assert_eq!(
        cluster
            .local_ctrl
            .subjective_billing()
            .pending_transaction_count(),
        0,
        "local block production commit must clear tx2 from pending subjective ledger"
    );
    assert_eq!(
        cluster.local_ctrl.subjective_cpu_bill_for_account(alice),
        0,
        "no double-charge after tx2 commits locally"
    );
}

/// Test #7: Produced block transaction receipt `cpu_usage_us` stays strictly objective (never
/// inflated by the account's local subjective bill), and an independent peer validates the
/// produced block with identical `action_mroot`.
#[test]
fn produced_block_receipt_cpu_usage_is_objective_and_peer_agrees() {
    let mut cluster = TestCluster::new();
    cluster
        .local_ctrl
        .set_subjective_billing_config(SubjectiveBillingConfig {
            disable_subjective_api_billing: false,
            subjective_account_max_failures: 200,
            ..SubjectiveBillingConfig::default()
        })
        .unwrap();

    let alice = n("alice");

    // Accrue a large subjective bill (>= 20_000 us) on alice via verified failures.
    for nonce in 1..200 {
        if cluster.local_ctrl.subjective_cpu_bill_for_account(alice) >= 20_000 {
            break;
        }
        let f = cluster.make_trx(alice, n("fail"), Some(&cluster.alice_sk), nonce, 1);
        let _ = cluster
            .local_ctrl
            .push_transaction_speculative_with_options(&f, None, &TestCluster::api_opts());
    }
    let accrued_bill = cluster.local_ctrl.subjective_cpu_bill_for_account(alice);
    assert!(
        accrued_bill >= 20_000,
        "expected alice subjective bill >= 20_000us, got {accrued_bill}"
    );

    // Produce a block containing a valid `ok` transaction from alice.
    let valid_alice = cluster.make_trx(alice, n("ok"), Some(&cluster.alice_sk), 500, 1);
    let produced = TestCluster::produce_on(
        &mut cluster.local_ctrl,
        &cluster.producer_signer,
        BlockSlot::new(cluster.genesis_slot.as_u32() + 1),
        vec![valid_alice],
    );
    assert_eq!(produced.included_trx_ids.len(), 1);
    assert_eq!(produced.signed_block.transactions.len(), 1);
    let receipt_cpu_us = u64::from(produced.signed_block.transactions[0].header.cpu_usage_us);
    assert!(
        receipt_cpu_us >= 100 && receipt_cpu_us < accrued_bill,
        "block receipt cpu_usage_us ({receipt_cpu_us}us) must be objective and NOT inflated by subjective bill ({accrued_bill}us)"
    );

    // Policy-free peer validates and commits the produced block with identical `action_mroot`.
    let peer_applied = cluster
        .peer_ctrl
        .apply_block_detailed(&produced.raw_signed_block)
        .expect("peer must validate block produced by subjectively-billed node");
    assert_eq!(peer_applied.outcome.transactions_applied, 1);
    assert_eq!(
        peer_applied.outcome.action_mroot,
        produced.detailed.outcome.action_mroot
    );
}

/// Test #8 (Spring `transaction_context.cpp:229` powerup leeway math):
/// `effective_limit = (avail - subjective_bill + subjective_cpu_leeway_us).max(0)`.
/// When `subjective_bill >= avail` on finite-CPU `smallcpu` (`avail = 17_280 us`), default
/// `subjective_cpu_leeway_us = 31_000 us` still allows a small powerup transaction to execute;
/// lowering leeway to `0` OR accruing past `avail + leeway` (`48_280 us`) enforces
/// `TxCpuUsageExceeded` (`3080004`).
#[test]
fn subjective_cpu_leeway_allows_powerup_when_bill_exceeds_avail_and_enforces_past_leeway() {
    let mut cluster = TestCluster::new();
    cluster
        .local_ctrl
        .set_subjective_billing_config(SubjectiveBillingConfig {
            disable_subjective_api_billing: false,
            subjective_cpu_leeway_us: 31_000,
            subjective_account_max_failures: 500,
            ..SubjectiveBillingConfig::default()
        })
        .unwrap();

    let smallcpu = n("smallcpu");

    // Accrue verified failure bill on `smallcpu` until `bill >= 17_280` (exceeding avail!),
    // while `avail - bill + 31_000` remains well above a small `ok` tx's cost.
    for nonce in 1..400 {
        if cluster.local_ctrl.subjective_cpu_bill_for_account(smallcpu) >= 17_280 {
            break;
        }
        let f = cluster.make_trx(smallcpu, n("fail"), Some(&cluster.smallcpu_sk), nonce, 1);
        let _ = cluster
            .local_ctrl
            .push_transaction_speculative_with_options(&f, None, &TestCluster::api_opts());
    }
    let bill_above_avail = cluster.local_ctrl.subjective_cpu_bill_for_account(smallcpu);
    assert!(
        (17_280..17_280 + 20_000).contains(&bill_above_avail),
        "expected bill >= avail (17_280) and well below avail+leeway, got {bill_above_avail}"
    );

    // With default 31 ms leeway, a small valid tx STILL succeeds (powerup leeway)!
    let powerup_tx = cluster.make_trx(smallcpu, n("ok"), Some(&cluster.smallcpu_sk), 500, 1);
    cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&powerup_tx, None, &TestCluster::api_opts())
        .expect("powerup tx must succeed while avail - bill + leeway covers execution");

    // Lower leeway to 0 -> the same account is immediately exhausted with TxCpuUsageExceeded!
    cluster
        .local_ctrl
        .update_subjective_billing(&SubjectiveBillingUpdate {
            subjective_cpu_leeway_us: Some(0),
            ..SubjectiveBillingUpdate::default()
        })
        .unwrap();
    let blocked_tx = cluster.make_trx(smallcpu, n("ok"), Some(&cluster.smallcpu_sk), 501, 1);
    let err = cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&blocked_tx, None, &TestCluster::api_opts())
        .expect_err("zero leeway must enforce exhaustion when bill >= avail");
    assert!(
        matches!(err, ChainError::TxCpuUsageExceeded { .. }),
        "expected TxCpuUsageExceeded with zero leeway, got {err}"
    );

    // Restore 31 ms leeway and accrue past `avail + leeway` (48_280 us) -> now exhausted EVEN
    // with the 31 ms leeway!
    cluster
        .local_ctrl
        .update_subjective_billing(&SubjectiveBillingUpdate {
            subjective_cpu_leeway_us: Some(31_000),
            ..SubjectiveBillingUpdate::default()
        })
        .unwrap();
    for nonce in 600..1200 {
        if cluster.local_ctrl.subjective_cpu_bill_for_account(smallcpu) >= 17_280 + 31_000 {
            break;
        }
        let f = cluster.make_trx(smallcpu, n("fail"), Some(&cluster.smallcpu_sk), nonce, 1);
        let _ = cluster
            .local_ctrl
            .push_transaction_speculative_with_options(&f, None, &TestCluster::api_opts());
    }
    assert!(
        cluster.local_ctrl.subjective_cpu_bill_for_account(smallcpu) >= 17_280 + 31_000,
        "smallcpu bill must exceed avail + leeway"
    );
    let past_leeway_tx = cluster.make_trx(smallcpu, n("ok"), Some(&cluster.smallcpu_sk), 1300, 1);
    let err = cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&past_leeway_tx, None, &TestCluster::api_opts())
        .expect_err("bill >= avail + leeway must enforce TxCpuUsageExceeded");
    assert!(
        matches!(err, ChainError::TxCpuUsageExceeded { .. }),
        "expected TxCpuUsageExceeded once bill >= avail + leeway, got {err}"
    );
}

/// Test #9: Node-caused cutoffs (cooperative `cancel`, tight `hard_deadline` mid-execution, and
/// tight `production_deadline`) NEVER charge subjective CPU or increment `failures_in_window`, and
/// a full pending subjective-billing ledger refuses new speculative admission rather than silently
/// admitting unbilled transactions.
#[test]
fn node_caused_deadline_cancel_and_pending_ledger_cap_do_not_charge_victim() {
    let mut cluster = TestCluster::new();
    cluster
        .local_ctrl
        .set_subjective_billing_config(SubjectiveBillingConfig {
            disable_subjective_api_billing: false,
            subjective_account_max_failures: 3,
            ..SubjectiveBillingConfig::default()
        })
        .unwrap();

    let alice = n("alice");
    let bob = n("bob");

    // Warm the WASM cache via a read-only tx so `spin` enters WASM execution deterministically
    // and hits `hard_deadline` / `production_deadline` mid-execution.
    let warmup_ro = {
        let mut t = cluster
            .make_trx(alice, n("ok"), None, 999, 1)
            .unpack_transaction()
            .unwrap();
        t.actions[0].authorization.clear();
        let stx = SignedTransaction {
            transaction: t,
            signatures: vec![],
            context_free_data: vec![],
        };
        PackedTransaction::from_signed_transaction(&stx, CompressionType::None).unwrap()
    };
    cluster
        .local_ctrl
        .push_transaction_speculative(&warmup_ro, true)
        .expect("read-only warm-up succeeds");

    // 1) Pre-cancelled speculative push of a properly signed tx -> rejected, ZERO subjective bill.
    let spin_cancel = cluster.make_trx(alice, n("spin"), Some(&cluster.alice_sk), 1, 1);
    let cancel_opts = SpeculativeTrxOptions {
        cancel: Some(Arc::new(AtomicBool::new(true))),
        subjective_billing_lane: SubjectiveBillingLane::Api,
        ..SpeculativeTrxOptions::default()
    };
    cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&spin_cancel, None, &cancel_opts)
        .expect_err("cancelled speculative tx must fail");
    let snap = cluster.local_ctrl.subjective_billing_snapshot(Some(alice));
    let acct = snap.account.as_ref().unwrap();
    assert_eq!(acct.subjective_cpu_bill_us, 0);
    assert_eq!(acct.failures_in_window, 0);

    // 2) Tight `hard_deadline` firing mid-WASM on a properly signed `spin` tx -> ZERO subjective bill.
    let spin_hard = cluster.make_trx(alice, n("spin"), Some(&cluster.alice_sk), 2, 1);
    let hard_opts = SpeculativeTrxOptions {
        hard_deadline: Some(Instant::now() + Duration::from_millis(5)),
        subjective_billing_lane: SubjectiveBillingLane::Api,
        ..SpeculativeTrxOptions::default()
    };
    cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&spin_hard, None, &hard_opts)
        .expect_err("hard_deadline must abort spinning tx");
    let snap = cluster.local_ctrl.subjective_billing_snapshot(Some(alice));
    let acct = snap.account.as_ref().unwrap();
    assert_eq!(
        acct.subjective_cpu_bill_us, 0,
        "node-caused hard_deadline cutoff must NOT charge subjective CPU"
    );
    assert_eq!(
        acct.failures_in_window, 0,
        "node-caused hard_deadline cutoff must NOT increment failures_in_window"
    );

    // 3) Tight `production_deadline` during local block production on a properly signed `spin` tx ->
    //    rejected transiently (`!permanent`), ZERO subjective bill and ZERO failure count.
    let spin_prod = cluster.make_trx(alice, n("spin"), Some(&cluster.alice_sk), 3, 1);
    let produced = TestCluster::produce_on_with_lanes(
        &mut cluster.local_ctrl,
        &cluster.producer_signer,
        BlockSlot::new(cluster.genesis_slot.as_u32() + 1),
        vec![spin_prod],
        &[SubjectiveBillingLane::Api],
        Some(Instant::now() + Duration::from_millis(5)),
    );
    assert!(produced.included_trx_ids.is_empty());
    assert_eq!(produced.rejected_transactions.len(), 1);
    assert!(
        !produced.rejected_transactions[0].permanent,
        "production_deadline abort must be transient (not permanent mempool drop), got: {:?}",
        produced.rejected_transactions[0]
    );
    let snap = cluster.local_ctrl.subjective_billing_snapshot(Some(alice));
    let acct = snap.account.as_ref().unwrap();
    assert_eq!(
        acct.subjective_cpu_bill_us, 0,
        "production_deadline abort must NOT charge subjective CPU"
    );
    assert_eq!(
        acct.failures_in_window, 0,
        "production_deadline abort must NOT increment failures_in_window"
    );

    // 4) Pending subjective billing ledger cap: refuses speculative admission rather than silently
    //    admitting unbilled transactions when full!
    cluster
        .local_ctrl
        .subjective_billing_mut()
        .set_max_pending_trxs(1);
    let ok_alice = cluster.make_trx(alice, n("ok"), Some(&cluster.alice_sk), 10, 2);
    cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&ok_alice, None, &TestCluster::api_opts())
        .expect("first pending tx within cap succeeds");
    assert_eq!(
        cluster
            .local_ctrl
            .subjective_billing()
            .pending_transaction_count(),
        1
    );

    let ok_bob = cluster.make_trx(bob, n("ok"), Some(&cluster.bob_sk), 11, 2);
    let err = cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&ok_bob, None, &TestCluster::api_opts())
        .expect_err("second speculative tx must be refused when pending ledger is at capacity");
    assert!(
        matches!(err, ChainError::ValidationFailed { ref reason, .. } if reason.contains("pending transaction ledger is full")),
        "expected pending ledger capacity refusal, got: {err}"
    );
    assert_eq!(
        cluster
            .local_ctrl
            .subjective_billing()
            .pending_transaction_count(),
        1
    );
    assert_eq!(cluster.local_ctrl.subjective_cpu_bill_for_account(bob), 0);
}

/// Block production fails a transaction that is stopped at its own time limit, and records the
/// failure, on a compiled engine too. Those engines count whole ticks and can stop a transaction
/// a little before its limit, which is still the transaction's limit and not the block's.
#[test]
fn a_transaction_stopped_at_its_own_limit_in_production_fails_on_a_compiled_engine() {
    // On the small stack of a test thread the engine would fall back to the interpreter.
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(produce_looping_transactions_on_winch)
        .expect("spawn")
        .join()
        .expect("the test thread finishes");
}

fn produce_looping_transactions_on_winch() {
    const LOOPING: u32 = 8;
    let mut cluster = TestCluster::with_tier(ExecutionTier::Winch);
    let alice = n("alice");
    cluster
        .local_ctrl
        .set_subjective_billing_config(SubjectiveBillingConfig {
            disable_subjective_api_billing: false,
            subjective_account_max_failures: LOOPING + 1,
            subjective_account_max_failures_window_size: 10,
            ..SubjectiveBillingConfig::default()
        })
        .unwrap();
    // Compile the contract first, with the harness's generous limit.
    let warm_up = cluster.make_trx(alice, n("ok"), Some(&cluster.alice_sk), 0, 1);
    cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&warm_up, None, &TestCluster::api_opts())
        .expect("the contract runs");

    // A stopped transaction ends on a tick, so one that follows it directly starts with the ticks.
    // The short transaction in between makes each looping one start at another point in a tick.
    let candidates = (1..=LOOPING)
        .flat_map(|nonce| [(n("ok"), nonce), (n("spin"), nonce)])
        .map(|(action, nonce)| cluster.make_trx(alice, action, Some(&cluster.alice_sk), nonce, 1))
        .collect();
    let produced = cluster
        .local_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(cluster.genesis_slot.as_u32() + 1),
                expected_producer: Some(n("proda")),
                qc: None,
                qc_proof: None,
                candidate_transactions: candidates,
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: Some(50_000),
                production_deadline: None,
            },
            &cluster.producer_signer,
            None,
        )
        .expect("produce_block succeeds");

    assert_eq!(cluster.local_ctrl.wasm_cache_stats().stack_fallbacks, 0);
    // On a busy machine a short transaction can run out of time as well, so these are not exact.
    assert!(produced.rejected_transactions.len() >= LOOPING as usize);
    for rejected in &produced.rejected_transactions {
        assert!(rejected.permanent, "deferred: {}", rejected.reason);
    }
    let failures = cluster
        .local_ctrl
        .subjective_billing_snapshot(Some(alice))
        .account
        .map_or(0, |account| account.failures_in_window);
    assert!(failures >= LOOPING, "{failures} failures recorded");
}

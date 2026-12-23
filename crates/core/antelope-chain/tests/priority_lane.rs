//! Producer priority lane (`docs/priority-lane.md`): the lane runs first within its CPU and NET
//! shares and its per-transaction CPU cap; whatever the lane cannot take, and every lane attempt
//! that is stopped or fails, goes back to FIFO at its arrival position, where FIFO alone decides
//! whether the transaction fails; an attempt that was the transaction's own doing is charged to
//! its accounts' subjective CPU and never lifted again; without lifted candidates the block is
//! the FIFO block; and every produced block validates on a peer like any other.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::time::{Duration, Instant};

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, BlockExhaustedThresholds, ChainPermissionRow,
    EOSIO_ACCOUNT, ExecutionTier, MIN_PRIORITY_LANE_TRX_CPU_US, PriorityLane, PriorityLaneLimits,
    ProduceBlockRequest, ProducedBlockOutcome, ProtocolFeature, SavannaChainController,
    SubjectiveBillingLane, SubjectiveBillingUpdate, put_chain_permission, well_known_name,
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
            name: "priority-lane-test".to_string(),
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

/// `spin` loops until the deadline stops it; `burn` loops as many times as the first 4 bytes of
/// its data say; `make` stores row `1` in `flag`; `need` fails unless row `1` exists; `wrfail`
/// stores row `2` in `flag` and then fails unless row `1` exists; `absent` fails if row `2`
/// exists; every other action is a no-op.
fn test_contract_wat() -> String {
    let spin_act = n("spin").as_u64() as i64;
    let burn_act = n("burn").as_u64() as i64;
    let make_act = n("make").as_u64() as i64;
    let need_act = n("need").as_u64() as i64;
    let wrfail_act = n("wrfail").as_u64() as i64;
    let absent_act = n("absent").as_u64() as i64;
    let flag_table = n("flag").as_u64() as i64;
    format!(
        r#"
(module
  (import "env" "read_action_data" (func $read (param i32 i32) (result i32)))
  (import "env" "db_store_i64" (func $store (param i64 i64 i64 i64 i32 i32) (result i32)))
  (import "env" "db_find_i64" (func $find (param i64 i64 i64 i64) (result i32)))
  (memory (export "memory") 1)
  (func (export "apply") (param $receiver i64) (param $code i64) (param $action i64)
    (local $left i32)
    (if (i64.eq (local.get $action) (i64.const {make_act}))
      (then
        (drop (call $store (local.get $receiver) (i64.const {flag_table})
          (local.get $receiver) (i64.const 1) (i32.const 0) (i32.const 1)))
      )
    )
    (if (i64.eq (local.get $action) (i64.const {need_act}))
      (then
        (if (i32.lt_s
              (call $find (local.get $receiver) (local.get $receiver)
                (i64.const {flag_table}) (i64.const 1))
              (i32.const 0))
          (then unreachable))
      )
    )
    (if (i64.eq (local.get $action) (i64.const {wrfail_act}))
      (then
        (drop (call $store (local.get $receiver) (i64.const {flag_table})
          (local.get $receiver) (i64.const 2) (i32.const 0) (i32.const 1)))
        (if (i32.lt_s
              (call $find (local.get $receiver) (local.get $receiver)
                (i64.const {flag_table}) (i64.const 1))
              (i32.const 0))
          (then unreachable))
      )
    )
    (if (i64.eq (local.get $action) (i64.const {absent_act}))
      (then
        (if (i32.ge_s
              (call $find (local.get $receiver) (local.get $receiver)
                (i64.const {flag_table}) (i64.const 2))
              (i32.const 0))
          (then unreachable))
      )
    )
    (if (i64.eq (local.get $action) (i64.const {spin_act}))
      (then
        (loop $l (br $l))
      )
    )
    (if (i64.eq (local.get $action) (i64.const {burn_act}))
      (then
        (drop (call $read (i32.const 0) (i32.const 4)))
        (local.set $left (i32.load (i32.const 0)))
        (loop $l
          (local.set $left (i32.sub (local.get $left) (i32.const 1)))
          (br_if $l (i32.gt_s (local.get $left) (i32.const 0))))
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
    user_keys: BTreeMap<Name, PrivateKey>,
    peer_ctrl: SavannaChainController<MemBackend>,
    local_ctrl: SavannaChainController<MemBackend>,
}

impl TestCluster {
    fn new() -> Self {
        Self::with_tier_and_accounts(ExecutionTier::Wasmi, &[])
    }

    fn with_tier_and_accounts(tier: ExecutionTier, extra_accounts: &[&str]) -> Self {
        let spec = default_test_spec(0x94);
        let genesis_slot = BlockSlot::new(20_000);
        let genesis_block_num = 100u32;

        let prod_sk = PrivateKey::K1(deterministic_scalar(1));
        let prod_pk = prod_sk.public_key();
        let alice_sk = PrivateKey::K1(deterministic_scalar(2));
        let bob_sk = PrivateKey::K1(deterministic_scalar(3));
        let carol_sk = PrivateKey::K1(deterministic_scalar(4));
        let contract_sk = PrivateKey::K1(deterministic_scalar(6));

        let mut producer_signer = LocalKeyStore::new();
        producer_signer.insert_block_key(prod_sk);

        let bls_pk = bls_public_key_from_secret(
            &bls_secret_key_from_seed(b"priority-lane-test-bls-seed-00001").unwrap(),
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

        let mut accounts: Vec<(Name, WirePublicKey, bool, i64, i64)> = vec![
            (EOSIO_ACCOUNT, prod_pk.clone(), true, -1, -1),
            (n("eosio.prods"), prod_pk.clone(), false, -1, -1),
            (n("proda"), prod_pk, false, -1, -1),
            (n("alice"), alice_sk.public_key(), false, -1, -1),
            (n("bob"), bob_sk.public_key(), false, -1, -1),
            (n("carol"), carol_sk.public_key(), false, -1, -1),
            (n("testcontract"), contract_sk.public_key(), false, -1, -1),
        ];
        let mut user_keys = BTreeMap::from([
            (n("alice"), alice_sk),
            (n("bob"), bob_sk),
            (n("carol"), carol_sk),
        ]);
        for (idx, acct) in extra_accounts.iter().enumerate() {
            let name = n(acct);
            let sk = PrivateKey::K1(deterministic_scalar(10 + idx as u8));
            accounts.push((name, sk.public_key(), false, -1, -1));
            user_keys.insert(name, sk);
        }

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
            user_keys,
            peer_ctrl,
            local_ctrl,
        }
    }

    /// One signed `testcontract::<action>` transaction authorized by `actor` with `pad` bytes
    /// of action data (to size its NET usage). `nonce` keeps transaction ids distinct.
    fn trx(&self, actor: &str, action: &str, nonce: u32, pad: usize) -> PackedTransaction {
        let sk = self
            .user_keys
            .get(&n(actor))
            .unwrap_or_else(|| panic!("no key for {actor}"));
        let target_sec = (self
            .spec
            .timing
            .slot_to_timestamp_us(BlockSlot::new(self.genesis_slot.as_u32() + 1))
            .unwrap()
            / 1_000_000) as u32;
        let prefix = u32::from_le_bytes(self.genesis_id.as_bytes()[8..12].try_into().unwrap());
        let mut data = nonce.to_le_bytes().to_vec();
        data.resize(4 + pad, 0);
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
                name: n(action),
                authorization: vec![PermissionLevel {
                    actor: n(actor),
                    permission: n("active"),
                }],
                data,
            }],
            transaction_extensions: vec![],
        };
        let digest = trx.sig_digest(&self.spec.network.chain_id, &[]).unwrap();
        let stx = SignedTransaction {
            transaction: trx,
            signatures: vec![sk.sign_digest(&digest).unwrap()],
            context_free_data: vec![],
        };
        PackedTransaction::from_signed_transaction(&stx, CompressionType::None).unwrap()
    }

    /// Produces the next block at `genesis_slot + slot_offset` on the local controller.
    fn request_at_slot(
        &self,
        slot_offset: u32,
        candidates: Vec<PackedTransaction>,
        max_transaction_time_us: Option<u64>,
    ) -> ProduceBlockRequest {
        ProduceBlockRequest {
            slot: BlockSlot::new(self.genesis_slot.as_u32() + slot_offset),
            expected_producer: Some(n("proda")),
            qc: None,
            qc_proof: None,
            candidate_transactions: candidates,
            additional_protocol_feature_activations: vec![],
            max_block_cpu_budget_us: None,
            max_transaction_time_us,
            production_deadline: None,
        }
    }

    /// Produces the next block on the local controller with `lane` covering the first
    /// candidates.
    fn request(
        &self,
        candidates: Vec<PackedTransaction>,
        max_transaction_time_us: Option<u64>,
    ) -> ProduceBlockRequest {
        self.request_at_slot(1, candidates, max_transaction_time_us)
    }

    /// Produces a block at `genesis_slot + slot_offset` on the local controller with `lane`,
    /// transactions limited to `max_transaction_time_us` like the node's `max_transaction_time`.
    /// The candidates came from peers, the origin the node bills subjective CPU for by default.
    fn produce_with_lane_at_slot(
        &mut self,
        slot_offset: u32,
        candidates: Vec<PackedTransaction>,
        lane: PriorityLane,
        max_transaction_time_us: Option<u64>,
    ) -> ProducedBlockOutcome {
        let origins = vec![SubjectiveBillingLane::P2p; candidates.len()];
        let req = self.request_at_slot(slot_offset, candidates, max_transaction_time_us);
        self.local_ctrl
            .produce_block_with_priority_lane(
                req,
                &[],
                &origins,
                &lane,
                &self.producer_signer,
                None,
            )
            .expect("produce_block_with_priority_lane succeeds")
    }

    /// Produces the next block on the local controller with `lane`, transactions limited to
    /// `max_transaction_time_us` like the node's `max_transaction_time`. The candidates came
    /// from peers, the origin the node bills subjective CPU for by default.
    fn produce_with_lane(
        &mut self,
        candidates: Vec<PackedTransaction>,
        lane: PriorityLane,
        max_transaction_time_us: Option<u64>,
    ) -> ProducedBlockOutcome {
        self.produce_with_lane_at_slot(1, candidates, lane, max_transaction_time_us)
    }

    /// Turns on subjective billing of peer transactions on the local controller (off by
    /// default, as in Spring), so lane attempts and failures are charged, and counts failures
    /// over 10 blocks so the produced block's ones are still visible after it.
    fn bill_peer_transactions(&mut self) {
        self.local_ctrl
            .update_subjective_billing(&SubjectiveBillingUpdate {
                disable_subjective_p2p_billing: Some(false),
                subjective_account_max_failures_window_size: Some(10),
                ..SubjectiveBillingUpdate::default()
            })
            .expect("enable p2p subjective billing");
    }

    /// Subjective CPU the local controller bills `account` for.
    fn subjective_bill(&self, account: &str) -> u64 {
        self.local_ctrl.subjective_cpu_bill_for_account(n(account))
    }

    /// A peer applies the produced block like any other.
    fn peer_applies(&mut self, produced: &ProducedBlockOutcome) {
        let applied = self
            .peer_ctrl
            .apply_block_detailed(&produced.raw_signed_block)
            .expect("peer applies the lane-produced block");
        assert_eq!(
            applied.outcome.action_mroot,
            produced.detailed.outcome.action_mroot
        );
    }
}

fn id(trx: &PackedTransaction) -> Checksum256 {
    trx.unpack_transaction().unwrap().id().unwrap()
}

fn ids(trxs: &[&PackedTransaction]) -> Vec<Checksum256> {
    trxs.iter().map(|trx| id(trx)).collect()
}

/// A lane of the first `len` candidates, with each candidate's arrival rank.
fn lane(
    len: usize,
    arrival: &[u64],
    cpu_pct: u8,
    net_pct: u8,
    max_trx_cpu_us: u64,
) -> PriorityLane {
    PriorityLane {
        len,
        arrival: arrival.to_vec(),
        limits: PriorityLaneLimits::new(cpu_pct, net_pct, max_trx_cpu_us).unwrap(),
    }
}

/// Ids of the transactions of the signed block, in block order.
fn block_trx_ids(out: &ProducedBlockOutcome) -> Vec<Checksum256> {
    out.signed_block
        .transactions
        .iter()
        .map(|receipt| match &receipt.trx {
            antelope_primitives::TransactionReceiptTrx::Packed(packed) => id(packed),
            other => panic!("unexpected receipt {other:?}"),
        })
        .collect()
}

fn rejection<'a>(out: &'a ProducedBlockOutcome, trx: &PackedTransaction) -> Vec<&'a str> {
    out.rejected_transactions
        .iter()
        .filter(|r| r.trx_id == id(trx))
        .map(|r| r.reason.as_str())
        .collect()
}

/// A lane with room runs its candidates first, then FIFO fills the block in arrival order.
#[test]
fn lane_with_room_includes_its_candidates_ahead_of_fifo() {
    let mut c = TestCluster::new();
    let a = c.trx("alice", "noop", 1, 0);
    let b = c.trx("carol", "noop", 2, 0);
    let fifo = c.trx("bob", "noop", 3, 0);
    let out = c.produce_with_lane(
        vec![a.clone(), b.clone(), fifo.clone()],
        lane(2, &[2, 3, 1], 25, 25, 30_000),
        None,
    );
    // Arrival order is fifo, a, b: the lane put a and b ahead of the earlier fifo.
    assert_eq!(out.included_trx_ids, ids(&[&a, &b, &fifo]));
    assert_eq!(block_trx_ids(&out), ids(&[&a, &b, &fifo]));
    let lane = out.priority_lane.clone().expect("lane outcome");
    assert_eq!(
        (lane.candidates, lane.included, lane.demoted, lane.deferred),
        (2, 2, 0, 0)
    );
    assert!(lane.stopped_trx_ids.is_empty());
    assert_eq!(lane.cpu_budget_us, 50_000);
    assert!(lane.cpu_us >= 200, "{lane:?}");
    let net: u64 = out.signed_block.transactions[..2]
        .iter()
        .map(|r| u64::from(r.header.net_usage_words.0) * 8)
        .sum();
    assert_eq!(lane.net_bytes, net);
    c.peer_applies(&out);
}

/// Without lifted candidates the lane entry point produces the FIFO block: same transactions in
/// the same order, same receipts and same action results. (Billed CPU is measured wall-clock
/// time, so it is the one receipt field two runs cannot share.) A node without
/// `[producer.priority_lane]` does not reach this entry point at all: it produces through
/// `produce_block_with_pre_recovered_and_lanes`, the `fifo` side here.
#[test]
fn empty_lane_produces_the_fifo_block() {
    let mut c = TestCluster::new();
    let trxs = vec![
        c.trx("alice", "noop", 1, 0),
        c.trx("bob", "noop", 2, 64),
        c.trx("carol", "noop", 3, 0),
    ];
    let fifo = c
        .peer_ctrl
        .produce_block_with_pre_recovered_and_lanes(
            c.request(trxs.clone(), None),
            &[],
            &[],
            &c.producer_signer,
            None,
        )
        .expect("FIFO block");
    let with_lane = c.produce_with_lane(trxs, lane(0, &[1, 2, 3], 25, 25, 30_000), None);
    assert_eq!(with_lane.included_trx_ids, fifo.included_trx_ids);
    assert_eq!(
        with_lane.detailed.outcome.action_mroot,
        fifo.detailed.outcome.action_mroot
    );
    let receipts = |out: &ProducedBlockOutcome| -> Vec<String> {
        out.signed_block
            .transactions
            .iter()
            .map(|r| {
                format!(
                    "{:?} {} {:?}",
                    r.header.status, r.header.net_usage_words.0, r.trx
                )
            })
            .collect()
    };
    assert_eq!(receipts(&with_lane), receipts(&fifo));
    assert_eq!(with_lane.priority_lane.map(|l| l.candidates), Some(0));
}

/// The lane cap is a block-side limit: a lane transaction past it is undone, charged to the lane
/// and to its accounts' subjective CPU, then runs again in FIFO at its arrival rank, where only
/// the node's own limits decide. Here the spin fails in FIFO on `max_transaction_time`, exactly
/// as it would with no lane, and the lane never failed or evicted it.
#[test]
fn lane_cap_stops_an_attempt_and_fifo_decides_the_transaction() {
    let cap_us = noop_lane_cap_us();
    let mut c = TestCluster::new();
    let spin = c.trx("alice", "spin", 1, 0);
    let cancel = c.trx("carol", "noop", 2, 0);
    let fifo = c.trx("bob", "noop", 3, 0);
    let started = Instant::now();
    let out = c.produce_with_lane(
        vec![spin.clone(), cancel.clone(), fifo.clone()],
        lane(2, &[2, 3, 1], 50, 50, cap_us),
        Some(100_000),
    );
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(block_trx_ids(&out), ids(&[&cancel, &fifo]));
    let lane = out.priority_lane.clone().expect("lane outcome");
    assert_eq!(
        (lane.included, lane.demoted, lane.deferred),
        (1, 1, 0),
        "{lane:?}"
    );
    assert_eq!(lane.stopped_trx_ids, ids(&[&spin]));
    assert!(lane.cpu_us >= cap_us && lane.cpu_us < 100_000, "{lane:?}");
    // One rejection, from the FIFO attempt under `max_transaction_time`.
    let reasons = rejection(&out, &spin);
    assert_eq!(reasons.len(), 1, "{reasons:?}");
    let spin_fifo = out
        .rejected_transactions
        .iter()
        .find(|r| r.trx_id == id(&spin))
        .unwrap();
    assert!(spin_fifo.permanent, "{spin_fifo:?}");

    // Without a lane the spin meets the same end.
    let no_lane = c
        .peer_ctrl
        .produce_block_with_pre_recovered_and_lanes(
            c.request(vec![spin.clone(), fifo.clone()], Some(100_000)),
            &[],
            &[],
            &c.producer_signer,
            None,
        )
        .expect("FIFO block");
    let fifo_end = no_lane
        .rejected_transactions
        .iter()
        .find(|r| r.trx_id == id(&spin))
        .expect("spin rejected in FIFO");
    assert!(fifo_end.permanent);
    // The same limit ends it; only the measured time in the message differs.
    for end in [fifo_end, spin_fifo] {
        assert!(
            end.reason
                .contains("reached node configured max-transaction-time 100000us"),
            "{end:?}"
        );
    }
}

/// CPU billed for `action` of alice with `nonce`, alone in a FIFO block of a fresh cluster.
fn billed_in_fifo(action: &str, nonce: u32) -> u64 {
    let mut c = TestCluster::new();
    let trx = c.trx("alice", action, nonce, 0);
    let out = c
        .peer_ctrl
        .produce_block_with_pre_recovered_and_lanes(
            c.request(vec![trx], None),
            &[],
            &[],
            &c.producer_signer,
            None,
        )
        .expect("FIFO block");
    let receipt = out
        .detailed
        .transaction_traces
        .first()
        .and_then(|trace| trace.receipt.as_ref())
        .unwrap_or_else(|| panic!("{action} not included: {:?}", out.rejected_transactions));
    u64::from(receipt.cpu_usage_us)
}

/// A lane cap, in whole 2 ms steps (1% of the 200 ms test block), that a `noop` stays well
/// under on this build and machine. Takes the minimum of 3 samples so a single OS scheduling
/// hiccup under parallel test execution does not inflate the calibrated cap.
fn noop_lane_cap_us() -> u64 {
    let noop_us = (1..=3)
        .map(|nonce| billed_in_fifo("noop", nonce))
        .min()
        .unwrap();
    let cap = (8 * noop_us).max(MIN_PRIORITY_LANE_TRX_CPU_US);
    let cap = cap.div_ceil(2_000) * 2_000;
    assert!(cap <= 20_000, "noop bills {} us here", cap / 8);
    cap
}

/// A lane transaction slower than the lane cap but within the node's own limits is stopped,
/// undone and charged to the lane and to its account, then included by FIFO at its arrival rank
/// in the same block, with no rejection. The cap and the work are sized from what this build
/// bills.
#[test]
fn lane_cap_overrun_is_included_by_fifo_in_the_same_block() {
    let cap_us = noop_lane_cap_us();
    let mut iterations = 1_000u32;
    while billed_in_fifo("burn", iterations) < 3 * cap_us {
        iterations = iterations.checked_mul(2).expect("burn calibration");
    }
    let mut c = TestCluster::new();
    c.bill_peer_transactions();
    let burn = c.trx("alice", "burn", iterations, 0);
    let other = c.trx("carol", "noop", 2, 0);
    let fifo = c.trx("bob", "noop", 3, 0);
    let out = c.produce_with_lane(
        vec![burn.clone(), other.clone(), fifo.clone()],
        lane(2, &[2, 3, 1], 50, 50, cap_us),
        None,
    );
    c.peer_applies(&out);
    assert_eq!(block_trx_ids(&out), ids(&[&other, &fifo, &burn]));
    assert!(
        out.rejected_transactions.is_empty(),
        "{:?}",
        out.rejected_transactions
    );
    let lane = out.priority_lane.as_ref().unwrap();
    assert_eq!((lane.candidates, lane.included, lane.demoted), (2, 1, 1));
    assert_eq!(lane.stopped_trx_ids, ids(&[&burn]));
    assert!(lane.cpu_us >= cap_us, "{lane:?}");
    // The stopped attempt is alice's to pay: her subjective bill holds at least the cap.
    assert!(
        c.subjective_bill("alice") >= cap_us,
        "{}",
        c.subjective_bill("alice")
    );
    assert_eq!(c.subjective_bill("carol"), 0);
    let billed = out
        .detailed
        .transaction_traces
        .iter()
        .find(|t| t.id == id(&burn))
        .and_then(|t| t.receipt.as_ref())
        .unwrap()
        .cpu_usage_us;
    assert!(u64::from(billed) > cap_us, "{billed}");
}

/// Once the lane's CPU share cannot hold another whole per-transaction cap, the rest of the
/// lane goes back to FIFO at its arrival ranks, and FIFO runs it in this same block.
#[test]
fn spent_lane_cpu_sends_the_rest_back_to_fifo_at_their_arrival() {
    let mut c = TestCluster::new();
    c.bill_peer_transactions();
    let cap_us = noop_lane_cap_us();
    let cpu_pct = u8::try_from(cap_us / 2_000).unwrap();
    let first = c.trx("alice", "noop", 1, 0);
    let second = c.trx("carol", "noop", 2, 0);
    let fifo = c.trx("bob", "noop", 3, 0);
    // The lane's share of the 200 ms block budget is exactly one cap: `first` takes it.
    let out = c.produce_with_lane(
        vec![first.clone(), second.clone(), fifo.clone()],
        lane(2, &[3, 2, 1], cpu_pct, 50, cap_us),
        None,
    );
    // `second` arrived after `fifo`, so it runs after it: not in lane order.
    assert_eq!(block_trx_ids(&out), ids(&[&first, &fifo, &second]));
    assert!(
        out.rejected_transactions.is_empty(),
        "{:?}",
        out.rejected_transactions
    );
    let lane = out.priority_lane.clone().expect("lane outcome");
    assert_eq!(lane.cpu_budget_us, cap_us);
    assert_eq!((lane.included, lane.demoted, lane.deferred), (1, 1, 0));
    // Sent back only because the lane was spent: it may be lifted again, and nobody pays.
    assert!(lane.stopped_trx_ids.is_empty());
    assert_eq!(c.subjective_bill("carol"), 0);
    c.peer_applies(&out);
}

/// A transaction too big for the whole lane NET share never locks the lane: it goes back to
/// FIFO, holds back only its own account's later lane transactions, and FIFO runs them all. It
/// is never lifted again.
#[test]
fn oversized_net_goes_back_to_fifo_without_locking_the_lane() {
    let mut c = TestCluster::new();
    // 1% of the 1 MiB block NET limit is 10_485 bytes.
    let big = c.trx("alice", "noop", 1, 12_000);
    let other = c.trx("carol", "noop", 2, 0);
    let later = c.trx("alice", "noop", 3, 0);
    let fifo = c.trx("bob", "noop", 4, 0);
    let out = c.produce_with_lane(
        vec![big.clone(), other.clone(), later.clone(), fifo.clone()],
        lane(3, &[5, 1, 6, 3], 50, 1, 30_000),
        None,
    );
    assert_eq!(block_trx_ids(&out), ids(&[&other, &fifo, &big, &later]));
    assert!(
        out.rejected_transactions.is_empty(),
        "{:?}",
        out.rejected_transactions
    );
    let lane = out.priority_lane.clone().expect("lane outcome");
    assert_eq!(lane.net_budget_bytes, 10_485);
    assert_eq!((lane.included, lane.demoted, lane.deferred), (1, 2, 0));
    // Only `big` can never fit; `later` was held back for this block only.
    assert_eq!(lane.stopped_trx_ids, ids(&[&big]));
    c.peer_applies(&out);
}

/// A lane transaction that depends on an earlier FIFO transaction of another account fails if
/// the lane runs it first. The lane undoes it and sends it back to FIFO at its arrival rank,
/// behind the transaction it needs, and FIFO includes it: the lane never failed, failure-billed
/// or evicted a transaction FIFO runs. The undone attempt is its account's to pay, and it is
/// never lifted again.
#[test]
fn lane_failure_goes_back_to_fifo_behind_what_it_needs() {
    let mut c = TestCluster::new();
    c.bill_peer_transactions();
    let make = c.trx("carol", "make", 1, 0);
    let need = c.trx("alice", "need", 2, 0);
    let fifo = c.trx("bob", "noop", 3, 0);
    let out = c.produce_with_lane(
        vec![need.clone(), make.clone(), fifo.clone()],
        lane(1, &[2, 1, 3], 25, 25, 30_000),
        None,
    );
    assert!(
        out.rejected_transactions.is_empty(),
        "{:?}",
        out.rejected_transactions
    );
    assert_eq!(block_trx_ids(&out), ids(&[&make, &need, &fifo]));
    let lane = out.priority_lane.clone().expect("lane outcome");
    assert_eq!(
        (lane.candidates, lane.included, lane.demoted, lane.deferred),
        (1, 0, 1, 0)
    );
    assert_eq!(lane.stopped_trx_ids, ids(&[&need]));
    assert!(lane.cpu_us > 0, "{lane:?}");
    assert!(c.subjective_bill("alice") > 0);
    // No failure counted for alice: FIFO, not the lane, decides failures.
    assert_eq!(
        c.local_ctrl
            .subjective_billing_snapshot(Some(n("alice")))
            .account
            .map(|a| a.failures_in_window),
        Some(0)
    );
    c.peer_applies(&out);
}

/// A lane transaction that fails on its own fails once, in FIFO, exactly as it would without a
/// lane: one permanent rejection, one failure.
#[test]
fn a_failing_lane_transaction_is_failed_by_fifo_once() {
    let mut c = TestCluster::new();
    c.bill_peer_transactions();
    let need = c.trx("alice", "need", 1, 0);
    let fifo = c.trx("bob", "noop", 2, 0);
    let out = c.produce_with_lane(
        vec![need.clone(), fifo.clone()],
        lane(1, &[2, 1], 25, 25, 30_000),
        None,
    );
    assert_eq!(block_trx_ids(&out), ids(&[&fifo]));
    let rejected: Vec<_> = out
        .rejected_transactions
        .iter()
        .filter(|r| r.trx_id == id(&need))
        .collect();
    assert_eq!(rejected.len(), 1, "{rejected:?}");
    assert!(rejected[0].permanent);
    let lane = out.priority_lane.clone().expect("lane outcome");
    assert_eq!((lane.included, lane.demoted), (0, 1));
    assert_eq!(lane.stopped_trx_ids, ids(&[&need]));
    assert_eq!(
        c.local_ctrl
            .subjective_billing_snapshot(Some(n("alice")))
            .account
            .map(|a| a.failures_in_window),
        Some(1)
    );
    c.peer_applies(&out);
}

/// A lane argument that does not describe the candidates is refused before anything runs.
#[test]
fn lane_arrival_ranks_must_match_the_candidates() {
    let mut c = TestCluster::new();
    let a = c.trx("alice", "noop", 1, 0);
    let req = c.request(vec![a], None);
    let err = c
        .local_ctrl
        .produce_block_with_priority_lane(
            req,
            &[],
            &[],
            &lane(1, &[], 25, 25, 30_000),
            &c.producer_signer,
            None,
        )
        .expect_err("mismatched lane refused");
    assert!(err.is_local_fault(), "{err:?}");
}

/// A late block start shrinks the lane: its CPU share is taken of the wall time left before the
/// production deadline too. A lane that can no longer hold one per-transaction cap sends its
/// candidates back to FIFO, unmarked and unbilled, and FIFO includes them in the same block.
#[test]
fn a_late_block_start_shrinks_the_lane_but_not_fifo() {
    let mut c = TestCluster::new();
    c.bill_peer_transactions();
    let lifted = c.trx("alice", "noop", 1, 0);
    let fifo = c.trx("bob", "noop", 2, 0);
    let candidates = vec![lifted.clone(), fifo.clone()];
    // 25% of the 100 ms left is 25 ms: less than one 30 ms cap.
    let mut req = c.request(candidates.clone(), None);
    req.production_deadline = Some(Instant::now() + Duration::from_millis(100));
    let origins = vec![SubjectiveBillingLane::P2p; candidates.len()];
    let out = c
        .local_ctrl
        .produce_block_with_priority_lane(
            req,
            &[],
            &origins,
            &lane(1, &[2, 1], 25, 25, 30_000),
            &c.producer_signer,
            None,
        )
        .expect("produce_block_with_priority_lane succeeds");
    assert_eq!(block_trx_ids(&out), ids(&[&fifo, &lifted]));
    let lane = out.priority_lane.clone().expect("lane outcome");
    assert!(lane.cpu_budget_us <= 25_000, "{lane:?}");
    assert_eq!((lane.included, lane.demoted, lane.cpu_us), (0, 1, 0));
    assert!(lane.stopped_trx_ids.is_empty());
    assert_eq!(c.subjective_bill("alice"), 0);
    c.peer_applies(&out);
}

/// On a compiled engine (Winch), every looping lane transaction stopped by `max_trx_cpu_us`
/// is classified by the armed limit rather than wall-clock `attempt_us >= cap_us`, charged
/// subjective CPU, recorded in `stopped_trx_ids`, and excluded from lifting on a subsequent
/// block.
#[test]
fn winch_looping_lane_transactions_are_stopped_billed_and_never_lifted_again() {
    // On the small stack of a default test thread Winch would fall back to the interpreter.
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(produce_looping_lane_transactions_on_winch)
        .expect("spawn")
        .join()
        .expect("the test thread finishes");
}

fn produce_looping_lane_transactions_on_winch() {
    const SPIN_ACCOUNTS: [&str; 6] = ["spina", "spinb", "spinc", "spind", "spine", "spinf"];
    const NOOP_ACCOUNTS: [&str; 6] = ["noopa", "noopb", "noopc", "noopd", "noope", "noopf"];
    const LANE_CAP_US: u64 = 10_000;
    const FIFO_MAX_TIME_US: u64 = 20_000;

    let mut extra_accounts = Vec::with_capacity(SPIN_ACCOUNTS.len() + NOOP_ACCOUNTS.len());
    extra_accounts.extend_from_slice(&SPIN_ACCOUNTS);
    extra_accounts.extend_from_slice(&NOOP_ACCOUNTS);

    let mut c = TestCluster::with_tier_and_accounts(ExecutionTier::Winch, &extra_accounts);
    // Pre-compile `testcontract` on Winch with the harness's generous limit.
    let warm_up = c.trx("alice", "noop", 0, 0);
    c.local_ctrl
        .push_transaction_speculative(&warm_up, false)
        .expect("the contract compiles and runs on Winch");
    assert_eq!(c.local_ctrl.wasm_cache_stats().stack_fallbacks, 0);

    c.bill_peer_transactions();

    // A stopped transaction ends on an epoch tick, so one that follows it directly starts in phase
    // with the ticker. Interleaving a short fast transaction (from an independent account so host
    // jitter on a noop can never hold back a spin) before each endlessly looping lane transaction
    // shifts the starting phase across the 1 ms tick boundary.
    let mut candidates = Vec::with_capacity(SPIN_ACCOUNTS.len() * 2);
    let mut noop_ids = Vec::with_capacity(SPIN_ACCOUNTS.len());
    let mut spins = Vec::with_capacity(SPIN_ACCOUNTS.len());
    let mut spin_ids = Vec::with_capacity(SPIN_ACCOUNTS.len());
    for (idx, (&noop_acct, &spin_acct)) in NOOP_ACCOUNTS.iter().zip(&SPIN_ACCOUNTS).enumerate() {
        let base = (idx as u32) * 2 + 1;
        let fast = c.trx(noop_acct, "noop", base, 0);
        let spin = c.trx(spin_acct, "spin", base + 1, 0);
        noop_ids.push(id(&fast));
        spin_ids.push(id(&spin));
        candidates.push(fast);
        candidates.push(spin.clone());
        spins.push(spin);
    }

    let ranks: Vec<u64> = (1..=candidates.len() as u64).collect();
    let out1 = c.produce_with_lane_at_slot(
        1,
        candidates,
        lane(SPIN_ACCOUNTS.len() * 2, &ranks, 50, 50, LANE_CAP_US),
        Some(FIFO_MAX_TIME_US),
    );
    assert_eq!(c.local_ctrl.wasm_cache_stats().stack_fallbacks, 0);

    let lane1 = out1.priority_lane.clone().expect("block 1 lane outcome");
    assert_eq!(
        lane1.candidates,
        (SPIN_ACCOUNTS.len() * 2) as u32,
        "{lane1:?}"
    );
    // On a heavily loaded host a short noop may also exceed the lane cap, so check the exact
    // invariants on every looping transaction rather than assuming zero host jitter on noops.
    assert!(
        lane1.demoted >= SPIN_ACCOUNTS.len() as u32 && lane1.deferred == 0,
        "{lane1:?}"
    );
    assert!(lane1.cpu_us > 0, "{lane1:?}");
    let included_set: BTreeSet<Checksum256> = block_trx_ids(&out1).into_iter().collect();
    for &noop_id in &noop_ids {
        assert!(
            included_set.contains(&noop_id),
            "noop {noop_id} must be included in block 1"
        );
    }
    for (&acct, &spin_id) in SPIN_ACCOUNTS.iter().zip(&spin_ids) {
        assert!(
            !included_set.contains(&spin_id),
            "looping spin {spin_id} must not be included"
        );
        assert!(
            lane1.stopped_trx_ids.contains(&spin_id),
            "looping lane transaction {spin_id} must be recorded in stopped_trx_ids: {lane1:?}"
        );
        assert!(
            c.subjective_bill(acct) > 0,
            "{acct} must be charged subjective CPU"
        );
        let rej = out1
            .rejected_transactions
            .iter()
            .find(|r| r.trx_id == spin_id)
            .unwrap_or_else(|| panic!("spin {spin_id} must fail in FIFO"));
        assert!(rej.permanent, "FIFO must permanently reject spin: {rej:?}");
    }
    c.peer_applies(&out1);

    // Subsequent block: honoring `stopped_trx_ids`, none of the stopped looping transactions are
    // lifted into the lane again, while a fresh transaction is lifted cleanly ahead of them.
    let stopped: BTreeSet<Checksum256> = lane1.stopped_trx_ids.iter().copied().collect();
    let fresh = c.trx("carol", "noop", 100, 0);
    let mut pool_with_ranks: Vec<(PackedTransaction, u64)> = spins
        .into_iter()
        .enumerate()
        .map(|(i, tx)| (tx, (i + 1) as u64))
        .collect();
    pool_with_ranks.push((fresh.clone(), (SPIN_ACCOUNTS.len() + 1) as u64));

    let (lifted, fifo): (Vec<_>, Vec<_>) = pool_with_ranks
        .into_iter()
        .partition(|(tx, _)| !stopped.contains(&id(tx)));
    assert_eq!(lifted.len(), 1, "stopped spins must not be lifted again");
    assert_eq!(id(&lifted[0].0), id(&fresh));

    let mut next_candidates = Vec::with_capacity(lifted.len() + fifo.len());
    let mut next_ranks = Vec::with_capacity(lifted.len() + fifo.len());
    for (tx, rank) in lifted.into_iter().chain(fifo) {
        next_candidates.push(tx);
        next_ranks.push(rank);
    }

    let out2 = c.produce_with_lane_at_slot(
        2,
        next_candidates,
        lane(1, &next_ranks, 50, 50, LANE_CAP_US),
        Some(FIFO_MAX_TIME_US),
    );
    assert_eq!(c.local_ctrl.wasm_cache_stats().stack_fallbacks, 0);
    let lane2 = out2.priority_lane.clone().expect("block 2 lane outcome");
    assert_eq!(
        (
            lane2.candidates,
            lane2.included,
            lane2.demoted,
            lane2.deferred
        ),
        (1, 1, 0, 0),
        "{lane2:?}"
    );
    assert!(lane2.stopped_trx_ids.is_empty());
    assert_eq!(block_trx_ids(&out2), ids(&[&fresh]));
    c.peer_applies(&out2);
}

/// A lifted lane transaction that writes a table row and then fails/aborts in the lane has its
/// write cleanly undone: earlier FIFO transactions do not see the aborted write, FIFO runs and
/// includes all transactions cleanly in arrival order, and a non-lane peer applies the block to
/// the exact same `action_mroot`.
#[test]
fn lane_write_then_fail_is_undone_before_fifo_and_peer_matches() {
    let mut c = TestCluster::new();
    c.bill_peer_transactions();
    let absent = c.trx("bob", "absent", 1, 0);
    let make = c.trx("carol", "make", 2, 0);
    let wrfail = c.trx("alice", "wrfail", 3, 0);

    // Arrival order is absent (1), make (2), wrfail (3). The lane tries wrfail first, where it
    // writes `flag` row 2 and then traps because `flag` row 1 does not exist yet.
    let out = c.produce_with_lane(
        vec![wrfail.clone(), absent.clone(), make.clone()],
        lane(1, &[3, 1, 2], 25, 25, 30_000),
        None,
    );
    assert!(
        out.rejected_transactions.is_empty(),
        "{:?}",
        out.rejected_transactions
    );
    // In FIFO, `absent` runs first and proves `flag` row 2 was undone, `make` creates row 1, and
    // `wrfail` writes row 2 and succeeds cleanly.
    assert_eq!(block_trx_ids(&out), ids(&[&absent, &make, &wrfail]));
    let lane = out.priority_lane.clone().expect("lane outcome");
    assert_eq!(
        (lane.candidates, lane.included, lane.demoted, lane.deferred),
        (1, 0, 1, 0),
        "{lane:?}"
    );
    assert_eq!(lane.stopped_trx_ids, ids(&[&wrfail]));
    assert!(lane.cpu_us > 0, "{lane:?}");
    assert!(c.subjective_bill("alice") > 0);
    assert_eq!(
        c.local_ctrl
            .subjective_billing_snapshot(Some(n("alice")))
            .account
            .map(|a| a.failures_in_window),
        Some(0)
    );
    c.peer_applies(&out);
}

// Block exhaustion (Spring `block_is_exhausted`): once a FIFO transaction could not fit in the
// block and the block has less CPU or NET left than its threshold, no further candidate is
// started; every one left is kept for the next block.

/// Block CPU budget of the block exhaustion tests, in microseconds: a `spin` is stopped by it,
/// and it leaves room for several `noop`s.
const EXHAUSTION_BLOCK_CPU_US: u64 = 40_000;

fn thresholds(cpu_us: u32, net_bytes: u32) -> BlockExhaustedThresholds {
    BlockExhaustedThresholds {
        max_block_cpu_usage_threshold_us: cpu_us,
        max_block_net_usage_threshold_bytes: net_bytes,
    }
}

/// A FIFO block of `candidates` at the next slot on `ctrl`, with `block_cpu_us` of block CPU.
fn produce_fifo(
    ctrl: &mut SavannaChainController<MemBackend>,
    signer: &LocalKeyStore,
    mut req: ProduceBlockRequest,
    block_cpu_us: Option<u64>,
) -> ProducedBlockOutcome {
    req.max_block_cpu_budget_us = block_cpu_us;
    ctrl.produce_block_with_pre_recovered_and_lanes(req, &[], &[], signer, None)
        .expect("FIFO block")
}

/// The one rejection of `trx` in `out`.
fn kept<'a>(
    out: &'a ProducedBlockOutcome,
    trx: &PackedTransaction,
) -> &'a antelope_chain::RejectedMempoolTransaction {
    let found: Vec<_> = out
        .rejected_transactions
        .iter()
        .filter(|r| r.trx_id == id(trx))
        .collect();
    assert_eq!(found.len(), 1, "{:?}", out.rejected_transactions);
    assert!(!found[0].permanent, "{:?}", found[0]);
    found[0]
}

/// A `spin` runs into the block's CPU limit. With less block CPU left than the threshold the
/// block is exhausted: the `noop`s behind it would fit, but they are not started, and all three
/// are kept for the next block.
#[test]
fn block_exhausted_below_the_cpu_threshold_starts_no_further_candidate() {
    let mut c = TestCluster::new();
    // More than the whole block budget: whatever is left is below the threshold.
    c.local_ctrl
        .set_block_exhausted_thresholds(thresholds(50_000, 0))
        .unwrap();
    let spin = c.trx("alice", "spin", 1, 0);
    let second = c.trx("bob", "noop", 2, 0);
    // Fails as soon as it runs: row `1` of `flag` does not exist.
    let failing = c.trx("carol", "need", 3, 0);
    let candidates = vec![spin.clone(), second.clone(), failing.clone()];
    let req = c.request(candidates.clone(), None);
    let out = produce_fifo(
        &mut c.local_ctrl,
        &c.producer_signer,
        req,
        Some(EXHAUSTION_BLOCK_CPU_US),
    );
    // Started, `second` would be in the block, and `failing` would be a permanent rejection
    // (`kept` checks that none is).
    assert!(block_trx_ids(&out).is_empty(), "{:?}", block_trx_ids(&out));
    assert_eq!(out.rejected_transactions.len(), 3);
    assert!(
        kept(&out, &spin)
            .reason
            .contains("block_cpu_usage_exceeded"),
        "{:?}",
        kept(&out, &spin)
    );
    for later in [&second, &failing] {
        let reason = &kept(&out, later).reason;
        assert!(reason.starts_with("block exhausted: "), "{reason}");
        assert!(reason.contains("thresholds 50000us, 0 bytes"), "{reason}");
    }
    c.peer_applies(&out);

    // The same candidates on a controller without thresholds: both are started.
    let mut c = TestCluster::new();
    let req = c.request(candidates, None);
    let started = produce_fifo(
        &mut c.local_ctrl,
        &c.producer_signer,
        req,
        Some(EXHAUSTION_BLOCK_CPU_US),
    );
    assert_eq!(block_trx_ids(&started), ids(&[&second]));
    let failed: Vec<_> = started
        .rejected_transactions
        .iter()
        .filter(|r| r.trx_id == id(&failing))
        .collect();
    assert_eq!(failed.len(), 1, "{:?}", started.rejected_transactions);
    assert!(failed[0].permanent, "{:?}", failed[0]);
}

/// The same block with more block CPU left than the threshold is not exhausted: a smaller
/// transaction might fit, so the `noop`s behind the `spin` run and are included.
#[test]
fn above_the_cpu_threshold_a_smaller_transaction_still_fits() {
    let mut c = TestCluster::new();
    c.local_ctrl
        .set_block_exhausted_thresholds(thresholds(1_000, 0))
        .unwrap();
    let spin = c.trx("alice", "spin", 1, 0);
    let second = c.trx("bob", "noop", 2, 0);
    let third = c.trx("carol", "noop", 3, 0);
    let req = c.request(vec![spin.clone(), second.clone(), third.clone()], None);
    let out = produce_fifo(
        &mut c.local_ctrl,
        &c.producer_signer,
        req,
        Some(EXHAUSTION_BLOCK_CPU_US),
    );
    assert_eq!(block_trx_ids(&out), ids(&[&second, &third]));
    assert_eq!(out.rejected_transactions.len(), 1);
    assert!(
        kept(&out, &spin)
            .reason
            .contains("block_cpu_usage_exceeded"),
        "{:?}",
        kept(&out, &spin)
    );
    c.peer_applies(&out);
}

/// Two big transactions leave less block NET than the third needs. With less block NET left
/// than the threshold the block is exhausted and the `noop` behind is not started; with more
/// left, it fits and is included.
#[test]
fn block_exhausted_below_the_net_threshold_starts_no_further_candidate() {
    let mut c = TestCluster::new();
    // Each takes a little over 500_000 of the 1_048_576 bytes: under 48_576 bytes are left.
    let big_a = c.trx("alice", "noop", 1, 500_000);
    let big_b = c.trx("bob", "noop", 2, 500_000);
    let too_big = c.trx("carol", "noop", 3, 60_000);
    let small = c.trx("alice", "noop", 4, 0);
    let candidates = vec![big_a.clone(), big_b.clone(), too_big.clone(), small.clone()];

    c.local_ctrl
        .set_block_exhausted_thresholds(thresholds(0, 60_000))
        .unwrap();
    let req = c.request(candidates.clone(), None);
    let out = produce_fifo(&mut c.local_ctrl, &c.producer_signer, req, None);
    assert_eq!(block_trx_ids(&out), ids(&[&big_a, &big_b]));
    // Billed CPU of the two large transactions, far from the 150 ms transaction limit.
    let billed: Vec<u32> = out
        .signed_block
        .transactions
        .iter()
        .map(|r| r.header.cpu_usage_us)
        .collect();
    println!("billed CPU of the large transactions: {billed:?} us");
    assert!(billed.iter().all(|&us| us < 75_000), "{billed:?}");
    assert_eq!(out.rejected_transactions.len(), 2);
    assert!(
        kept(&out, &too_big)
            .reason
            .contains("block NET budget exhausted"),
        "{:?}",
        kept(&out, &too_big)
    );
    let reason = &kept(&out, &small).reason;
    assert!(reason.starts_with("block exhausted: "), "{reason}");
    assert!(reason.contains("thresholds 0us, 60000 bytes"), "{reason}");

    // Spring's default of 1024 bytes is below what is left: the small one still fits.
    c.peer_ctrl
        .set_block_exhausted_thresholds(thresholds(0, 1_024))
        .unwrap();
    let req = c.request(candidates, None);
    let above = produce_fifo(&mut c.peer_ctrl, &c.producer_signer, req, None);
    assert_eq!(block_trx_ids(&above), ids(&[&big_a, &big_b, &small]));
    assert_eq!(above.rejected_transactions.len(), 1);
    assert!(
        kept(&above, &too_big)
            .reason
            .contains("block NET budget exhausted"),
        "{:?}",
        kept(&above, &too_big)
    );
}

/// With both thresholds `0` the block is never exhausted, whatever is left of it: the
/// candidates behind a transaction that could not fit all run, as on a controller that was
/// never given thresholds.
#[test]
fn zero_thresholds_never_end_the_block() {
    // Block CPU: the `noop`s behind a `spin` stopped by the block's CPU limit.
    let mut c = TestCluster::new();
    assert_eq!(c.peer_ctrl.block_exhausted_thresholds(), thresholds(0, 0));
    c.local_ctrl
        .set_block_exhausted_thresholds(thresholds(0, 0))
        .unwrap();
    let spin = c.trx("alice", "spin", 1, 0);
    let second = c.trx("bob", "noop", 2, 0);
    let third = c.trx("carol", "noop", 3, 0);
    let candidates = vec![spin.clone(), second.clone(), third.clone()];
    let req = c.request(candidates.clone(), None);
    let set = produce_fifo(
        &mut c.local_ctrl,
        &c.producer_signer,
        req,
        Some(EXHAUSTION_BLOCK_CPU_US),
    );
    let req = c.request(candidates, None);
    let unset = produce_fifo(
        &mut c.peer_ctrl,
        &c.producer_signer,
        req,
        Some(EXHAUSTION_BLOCK_CPU_US),
    );
    for out in [&set, &unset] {
        assert_eq!(block_trx_ids(out), ids(&[&second, &third]));
        assert_eq!(out.rejected_transactions.len(), 1);
        assert!(
            kept(out, &spin).reason.contains("block_cpu_usage_exceeded"),
            "{:?}",
            kept(out, &spin)
        );
    }

    // Block NET: the `noop` behind a transaction that needs more NET than the block has left.
    let mut c = TestCluster::new();
    c.local_ctrl
        .set_block_exhausted_thresholds(thresholds(0, 0))
        .unwrap();
    let big_a = c.trx("alice", "noop", 1, 500_000);
    let big_b = c.trx("bob", "noop", 2, 500_000);
    let too_big = c.trx("carol", "noop", 3, 60_000);
    let small = c.trx("alice", "noop", 4, 0);
    let candidates = vec![big_a.clone(), big_b.clone(), too_big.clone(), small.clone()];
    let req = c.request(candidates.clone(), None);
    let set = produce_fifo(&mut c.local_ctrl, &c.producer_signer, req, None);
    let req = c.request(candidates, None);
    let unset = produce_fifo(&mut c.peer_ctrl, &c.producer_signer, req, None);
    for out in [&set, &unset] {
        assert_eq!(block_trx_ids(out), ids(&[&big_a, &big_b, &small]));
        assert_eq!(out.rejected_transactions.len(), 1);
        assert!(
            kept(out, &too_big)
                .reason
                .contains("block NET budget exhausted"),
            "{:?}",
            kept(out, &too_big)
        );
    }
}

/// A block with less CPU left than the smallest transaction needs turns every candidate away
/// before starting it. With thresholds, the first one turned away ends the block: it keeps its
/// own reason, and the ones behind it are kept as candidates of an exhausted block. Without,
/// each is turned away in turn. No candidate is started either way: only the reasons differ.
#[test]
fn a_block_without_cpu_for_the_smallest_transaction_is_exhausted() {
    let mut c = TestCluster::new();
    c.local_ctrl
        .set_block_exhausted_thresholds(BlockExhaustedThresholds::SPRING_DEFAULT)
        .unwrap();
    let first = c.trx("alice", "noop", 1, 0);
    let second = c.trx("bob", "noop", 2, 0);
    let third = c.trx("carol", "noop", 3, 0);
    let candidates = vec![first.clone(), second.clone(), third.clone()];
    // Half the 100 us `min_transaction_cpu_usage`.
    let req = c.request(candidates.clone(), None);
    let out = produce_fifo(&mut c.local_ctrl, &c.producer_signer, req, Some(50));
    assert!(block_trx_ids(&out).is_empty(), "{:?}", block_trx_ids(&out));
    assert_eq!(out.rejected_transactions.len(), 3);
    assert_eq!(kept(&out, &first).reason, "block CPU budget exhausted");
    for later in [&second, &third] {
        let reason = &kept(&out, later).reason;
        assert!(reason.starts_with("block exhausted: "), "{reason}");
        assert!(reason.contains("thresholds 5000us, 1024 bytes"), "{reason}");
    }
    c.peer_applies(&out);

    // Without thresholds every candidate is turned away on its own, as before.
    let mut c = TestCluster::new();
    let req = c.request(candidates.clone(), None);
    let unset = produce_fifo(&mut c.local_ctrl, &c.producer_signer, req, Some(50));
    assert_eq!(unset.rejected_transactions.len(), 3);
    for trx in &candidates {
        assert_eq!(kept(&unset, trx).reason, "block CPU budget exhausted");
    }
}

/// A lane attempt stopped by the lane's own cap is not block exhaustion, even with a threshold
/// above the whole block: the block goes on, FIFO runs the stopped transaction and the rest,
/// and nothing is kept back.
#[test]
fn a_lane_cap_stop_does_not_end_the_block() {
    let cap_us = noop_lane_cap_us();
    let mut iterations = 1_000u32;
    while billed_in_fifo("burn", iterations) < 3 * cap_us {
        iterations = iterations.checked_mul(2).expect("burn calibration");
    }
    let mut c = TestCluster::new();
    // More than the 200 ms block: the block CPU left is always below the threshold.
    c.local_ctrl
        .set_block_exhausted_thresholds(thresholds(300_000, 0))
        .unwrap();
    let burn = c.trx("alice", "burn", iterations, 0);
    let other = c.trx("carol", "noop", 2, 0);
    let fifo = c.trx("bob", "noop", 3, 0);
    let out = c.produce_with_lane(
        vec![burn.clone(), other.clone(), fifo.clone()],
        lane(2, &[2, 3, 1], 50, 50, cap_us),
        None,
    );
    assert_eq!(block_trx_ids(&out), ids(&[&other, &fifo, &burn]));
    assert!(
        out.rejected_transactions.is_empty(),
        "{:?}",
        out.rejected_transactions
    );
    let lane = out.priority_lane.as_ref().unwrap();
    assert_eq!((lane.candidates, lane.included, lane.demoted), (2, 1, 1));
    assert_eq!(lane.stopped_trx_ids, ids(&[&burn]));
    c.peer_applies(&out);
}

/// Once a FIFO transaction exhausted the block, a lane candidate that went back to FIFO is kept
/// for the next block like every other candidate left, and the lane's own account of the block
/// is what it was.
#[test]
fn an_exhausted_block_keeps_lane_candidates_sent_back_to_fifo() {
    let mut c = TestCluster::new();
    c.bill_peer_transactions();
    c.local_ctrl
        .set_block_exhausted_thresholds(thresholds(50_000, 0))
        .unwrap();
    let lifted = c.trx("carol", "noop", 1, 0);
    let spin = c.trx("alice", "spin", 2, 0);
    let fifo = c.trx("bob", "noop", 3, 0);
    let candidates = vec![lifted.clone(), spin.clone(), fifo.clone()];
    // 1% of the block budget cannot hold one 30 ms cap: the lane sends `lifted` back to FIFO
    // without running it, behind the earlier `spin`.
    let mut req = c.request(candidates.clone(), None);
    req.max_block_cpu_budget_us = Some(EXHAUSTION_BLOCK_CPU_US);
    let origins = vec![SubjectiveBillingLane::P2p; candidates.len()];
    let out = c
        .local_ctrl
        .produce_block_with_priority_lane(
            req,
            &[],
            &origins,
            &lane(1, &[2, 1, 3], 1, 25, 30_000),
            &c.producer_signer,
            None,
        )
        .expect("produce_block_with_priority_lane succeeds");
    assert!(block_trx_ids(&out).is_empty(), "{:?}", block_trx_ids(&out));
    assert_eq!(out.rejected_transactions.len(), 3);
    assert!(
        kept(&out, &spin)
            .reason
            .contains("block_cpu_usage_exceeded"),
        "{:?}",
        kept(&out, &spin)
    );
    for later in [&lifted, &fifo] {
        let reason = &kept(&out, later).reason;
        assert!(reason.starts_with("block exhausted: "), "{reason}");
    }
    let lane = out.priority_lane.clone().expect("lane outcome");
    assert_eq!(
        (lane.candidates, lane.included, lane.demoted, lane.deferred),
        (1, 0, 1, 0)
    );
    assert_eq!(lane.cpu_us, 0);
    assert!(lane.stopped_trx_ids.is_empty());
    // Nobody pays for a transaction the block did not start or could not fit.
    for account in ["alice", "bob", "carol"] {
        assert_eq!(c.subjective_bill(account), 0, "{account}");
    }
    c.peer_applies(&out);
}

/// Spring's range check: the CPU threshold must be below one block interval (500 ms here). A
/// refused value leaves the thresholds as they were.
#[test]
fn block_exhausted_cpu_threshold_must_be_below_the_block_interval() {
    let mut c = TestCluster::new();
    c.local_ctrl
        .set_block_exhausted_thresholds(thresholds(499_999, u32::MAX))
        .unwrap();
    let err = c
        .local_ctrl
        .set_block_exhausted_thresholds(thresholds(500_000, 0))
        .expect_err("one block interval is refused");
    assert_eq!(
        err.to_string(),
        "max_block_cpu_usage_threshold_us 500000 must be 0 .. 500000"
    );
    assert_eq!(
        c.local_ctrl.block_exhausted_thresholds(),
        thresholds(499_999, u32::MAX)
    );
    assert_eq!(
        BlockExhaustedThresholds::SPRING_DEFAULT,
        thresholds(5_000, 1_024)
    );
}

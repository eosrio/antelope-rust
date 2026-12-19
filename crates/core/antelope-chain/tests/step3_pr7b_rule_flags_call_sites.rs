//! Step 3 PR 7b — per-transaction and per-action `RuleFlags` call sites, exercised on BOTH sides
//! of each authorization/billing feature's activation block.
//!
//! Every scenario builds a fresh Savanna chain where the target feature is NOT active at genesis,
//! then:
//! - block `#2` (`N - 1`) PREACTIVATES the target and runs the probe transactions: preactivation
//!   alone must change nothing, so the pre-activation behaviour is observed;
//! - block `#3` (`N`) activates the target in its header (the producer schedules every
//!   preactivated digest) and runs the probe transactions again: the activation block's own
//!   transactions must observe the post-activation behaviour.
//!
//! Every produced block is replayed on an independent follower controller through the
//! validation path (`apply_block_detailed`), which must reproduce the block id, action merkle
//! root, transaction count and per-block `RuleFlags` byte-for-byte.

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainController, ChainPermissionRow, EOSIO_ACCOUNT,
    PermissionLevelWeight, ProduceBlockRequest, ProducedBlockOutcome, ProtocolFeature,
    SavannaChainController, eos_percent, put_chain_permission, well_known_name as n,
};
use antelope_crypto::{
    LocalKeyStore, PrivateKey, bls_public_key_from_secret, bls_secret_key_from_seed, sha256,
};
use antelope_finality::{FinalityCore, FinalizerAuthority, FinalizerPolicy};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FcDecode, FcEncode, FcWriter, FinalityExtension,
    FinalityLeafNode, HeaderExtension, KeyWeight, Name, PackedTransaction, PermissionLevel,
    ProducerAuthority, ProducerAuthoritySchedule, ProposerPolicy, QcClaim, SavannaValidState,
    SignedTransaction, Transaction, TransactionHeader, VarUint32,
};
use antelope_state::{
    ChainState, MemBackend, ReversibleLimits,
    types::{
        AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
        CodeRow, DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow,
        ProtocolStateRow, Ratio, ResourceLimitsConfigRow, ResourceLimitsRow,
        ResourceLimitsStateRow, ResourceUsageRow, UsageAccumulator, WasmConfig as StateWasmConfig,
    },
};
use antelope_wasm_frontend::{FEAT_GENESIS, WasmConfig, whitelisted_intrinsics_for_mask};

const BASE_GENESIS_SLOT: BlockSlot = BlockSlot(2_000_000);
/// Delay used for every deferred/delayed transaction so none of them ever becomes due inside the
/// test window.
const LONG_DELAY_SEC: u32 = 3_600;
/// `sender_id` used by the probe contract's `send_deferred` call.
const PROBE_SENDER_ID: u128 = 1;

fn test_key() -> PrivateKey {
    PrivateKey::from_k1_bytes([0x31u8; 32]).unwrap()
}

fn spring_test_spec() -> ChainSpec {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../specs/vaulta.toml");
    ChainSpec::from_toml_file(&path).expect("load spring spec")
}

fn name_i64(name: &str) -> i64 {
    n(name).as_u64() as i64
}

fn wat_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("\\{b:02x}")).collect()
}

/// Privileged `eosio` contract:
/// - `preact` with a 32-byte payload calls `preactivate_feature`;
/// - any `setcode` that reaches the WASM (i.e. only when `FORWARD_SETCODE` forwards it) aborts.
fn eosio_wasm() -> Vec<u8> {
    let wat = format!(
        r#"
(module
  (import "env" "read_action_data" (func $read (param i32 i32) (result i32)))
  (import "env" "preactivate_feature" (func $preact (param i32)))
  (import "env" "eosio_assert" (func $assert (param i32 i32)))
  (memory 1)
  (data (i32.const 0) "forwarded setcode reached eosio wasm\00")
  (func (export "apply") (param $recv i64) (param $code i64) (param $act i64)
    (if (i64.eq (local.get $act) (i64.const {setcode}))
      (then (call $assert (i32.const 0) (i32.const 0))))
    (if (i64.eq (local.get $act) (i64.const {preact}))
      (then
        (if (i32.eq (call $read (i32.const 64) (i32.const 64)) (i32.const 32))
          (then (call $preact (i32.const 64))))))))
"#,
        setcode = name_i64("setcode"),
        preact = name_i64("preact"),
    );
    wat::parse_str(&wat).expect("compile eosio probe wasm")
}

/// The deferred transaction scheduled by the probe contract's `senddef` action.
fn probe_deferred_trx() -> Transaction {
    Transaction {
        header: TransactionHeader {
            expiration: 0,
            ref_block_num: 0,
            ref_block_prefix: 0,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(LONG_DELAY_SEC),
        },
        context_free_actions: Vec::new(),
        actions: vec![Action {
            account: n("alice"),
            name: n("next"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        }],
        transaction_extensions: Vec::new(),
    }
}

/// Unprivileged probe contract deployed on both `alice` and `bob`:
/// - `ping` on its own account notifies `bob`; the notified `bob` stores a row billed to `alice`
///   (keyed by the 8-byte action payload) — a RAM increase of another account in notify context;
/// - `senddef` schedules [`probe_deferred_trx`] with `sender_id = 1`, payer = receiver,
///   `replace_existing = 1`.
fn probe_wasm() -> Vec<u8> {
    let deferred = probe_deferred_trx().to_fc_bytes().unwrap();
    let wat = format!(
        r#"
(module
  (import "env" "read_action_data" (func $read (param i32 i32) (result i32)))
  (import "env" "require_recipient" (func $notify (param i64)))
  (import "env" "db_store_i64" (func $store (param i64 i64 i64 i64 i32 i32) (result i32)))
  (import "env" "send_deferred" (func $defer (param i32 i64 i32 i32 i32)))
  (memory 1)
  (data (i32.const 16) "\01\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00")
  (data (i32.const 1024) "{deferred}")
  (func (export "apply") (param $recv i64) (param $code i64) (param $act i64)
    (if (i64.eq (local.get $act) (i64.const {ping}))
      (then
        (if (i64.eq (local.get $recv) (local.get $code))
          (then (call $notify (i64.const {bob})))
          (else
            (drop (call $read (i32.const 64) (i32.const 8)))
            (drop (call $store
              (local.get $recv)
              (i64.const {table})
              (i64.const {alice})
              (i64.load (i32.const 64))
              (i32.const 64)
              (i32.const 8)))))))
    (if (i64.eq (local.get $act) (i64.const {senddef}))
      (then
        (call $defer (i32.const 16) (local.get $recv) (i32.const 1024) (i32.const {len}) (i32.const 1))))))
"#,
        deferred = wat_bytes(&deferred),
        ping = name_i64("ping"),
        bob = name_i64("bob"),
        table = name_i64("ramrows"),
        alice = name_i64("alice"),
        senddef = name_i64("senddef"),
        len = deferred.len(),
    );
    wat::parse_str(&wat).expect("compile probe wasm")
}

fn build_state(spec: &ChainSpec, initial_features: &[ProtocolFeature]) -> ChainState<MemBackend> {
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
            num_supported_key_types: 2,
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

    let eosio_code = eosio_wasm();
    let eosio_code_hash = sha256(&eosio_code);
    state
        .put_code(&CodeRow {
            code_hash: eosio_code_hash.0,
            vm_type: 0,
            vm_version: 0,
            code_ref_count: 1,
            first_block_used: 1,
            code: eosio_code,
        })
        .unwrap();
    let probe_code = probe_wasm();
    let probe_code_hash = sha256(&probe_code);
    state
        .put_code(&CodeRow {
            code_hash: probe_code_hash.0,
            vm_type: 0,
            vm_version: 0,
            code_ref_count: 2,
            first_block_used: 1,
            code: probe_code,
        })
        .unwrap();

    let key_auth = Authority {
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
        (n("alice"), false, probe_code_hash.0),
        (n("bob"), false, probe_code_hash.0),
        (n("carol"), false, [0u8; 32]),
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
                last_code_update: if code_hash == [0u8; 32] {
                    0
                } else {
                    updated_us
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
        // `active` is satisfied by the key OR by the account's own `eosio.code`, so contracts may
        // schedule deferred transactions on their own behalf.
        let mut active = key_auth.clone();
        if acct != EOSIO_ACCOUNT {
            active.accounts.push(PermissionLevelWeight {
                permission: PermissionLevel {
                    actor: acct,
                    permission: n("eosio.code"),
                },
                weight: 1,
            });
        }
        for (perm, parent, auth) in [
            (n("owner"), 0, key_auth.clone()),
            (n("active"), n("owner").as_u64(), active),
        ] {
            put_chain_permission(
                &mut state,
                &ChainPermissionRow {
                    owner: acct.as_u64(),
                    name: perm.as_u64(),
                    parent,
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
                ram_usage: 0,
                net_usage: UsageAccumulator::default(),
                cpu_usage: UsageAccumulator::default(),
            })
            .unwrap();
    }
    // A permission that exists ONLY on `bob` (probe for `ONLY_LINK_TO_EXISTING_PERMISSION`).
    put_chain_permission(
        &mut state,
        &ChainPermissionRow {
            owner: n("bob").as_u64(),
            name: n("bobperm").as_u64(),
            parent: n("active").as_u64(),
            last_updated: updated_us,
            last_used: updated_us,
            auth: key_auth,
        },
    )
    .unwrap();

    state.flush_uncommitted_to_finalized().unwrap();
    state.set_committed_lib_block_num(1);
    state
}

/// Producer + independent follower sharing one genesis where `target` (plus every feature that
/// depends on it) is NOT yet active.
struct Harness {
    spec: ChainSpec,
    producer: SavannaChainController<MemBackend>,
    follower: SavannaChainController<MemBackend>,
    signer: LocalKeyStore,
    target: ProtocolFeature,
    tx_nonce: u8,
}

impl Harness {
    fn new(target: ProtocolFeature) -> Self {
        let spec = spring_test_spec();
        let initial: Vec<ProtocolFeature> = ProtocolFeature::ALL
            .into_iter()
            .filter(|f| {
                *f != target
                    && !f.dependencies().contains(&target)
                    // Keep deferred transactions enabled and Savanna-era features out of the way
                    // unless they are the feature under test.
                    && !matches!(
                        f,
                        ProtocolFeature::DisableDeferredTrxsStage1
                            | ProtocolFeature::DisableDeferredTrxsStage2
                            | ProtocolFeature::Savanna
                    )
            })
            .collect();
        assert!(initial.contains(&ProtocolFeature::PreactivateFeature));
        let producer =
            SavannaChainController::from_chain_state(spec.clone(), build_state(&spec, &initial))
                .unwrap();
        let follower =
            SavannaChainController::from_chain_state(spec.clone(), build_state(&spec, &initial))
                .unwrap();
        assert!(!producer.features().is_activated(target));
        let mut signer = LocalKeyStore::new();
        signer.insert_block_key(test_key());
        Self {
            spec,
            producer,
            follower,
            signer,
            target,
            tx_nonce: 0,
        }
    }

    fn next_slot(&self) -> BlockSlot {
        BlockSlot(self.producer.head().slot.as_u32() + 1)
    }

    /// Signs a transaction (all authorizers share the test key) referencing the producer's head.
    fn tx(&mut self, actions: Vec<Action>, delay_sec: u32) -> PackedTransaction {
        // Make every transaction unique without touching contract-visible payloads.
        self.tx_nonce = self.tx_nonce.wrapping_add(1);
        let slot = self.next_slot();
        let now_sec = (self.spec.timing.slot_to_timestamp_us(slot).unwrap() / 1_000_000) as u32;
        let mut header = TransactionHeader {
            expiration: now_sec + 600 + u32::from(self.tx_nonce),
            ref_block_num: 0,
            ref_block_prefix: 0,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(delay_sec),
        };
        header.set_reference_block(&self.producer.head().block_id);
        let trx = Transaction {
            header,
            context_free_actions: Vec::new(),
            actions,
            transaction_extensions: Vec::new(),
        };
        let digest = trx.sig_digest(&self.spec.network.chain_id, &[]).unwrap();
        let sig = test_key().sign_digest(&digest).unwrap();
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

    /// Produces the next block, then replays it on the follower and asserts byte-for-byte parity
    /// of the validation path with the production path.
    fn produce(&mut self, candidate_transactions: Vec<PackedTransaction>) -> ProducedBlockOutcome {
        let req = ProduceBlockRequest {
            slot: self.next_slot(),
            expected_producer: Some(EOSIO_ACCOUNT),
            qc: None,
            qc_proof: None,
            candidate_transactions,
            additional_protocol_feature_activations: Vec::new(),
            max_block_cpu_budget_us: None,
            // First blocks run the freshly seeded eosio/probe contracts; use the chain's own
            // `max_transaction_cpu_usage` instead of the 30 ms speculative default (issue #164).
            max_transaction_time_us: Some(150_000),
            production_deadline: None,
        };
        let prod = self
            .producer
            .produce_block(req, &self.signer, None)
            .expect("produce block");
        assert_eq!(
            prod.detailed
                .rule_flags
                .verify_matches_feature_set(self.producer.features()),
            Ok(())
        );
        let applied = self
            .follower
            .apply_block_detailed(&prod.raw_signed_block)
            .expect("follower applies produced block");
        assert_eq!(applied.outcome.block_id, prod.detailed.outcome.block_id);
        assert_eq!(
            applied.outcome.action_mroot,
            prod.detailed.outcome.action_mroot
        );
        assert_eq!(
            applied.outcome.transactions_applied,
            prod.detailed.outcome.transactions_applied
        );
        assert_eq!(applied.rule_flags, prod.detailed.rule_flags);
        assert_eq!(
            applied
                .rule_flags
                .verify_matches_feature_set(self.follower.features()),
            Ok(())
        );
        for (a, b) in applied
            .transaction_traces
            .iter()
            .zip(&prod.detailed.transaction_traces)
        {
            assert_eq!(a.id, b.id);
            assert_eq!(a.receipt, b.receipt);
        }
        prod
    }

    /// Block `N - 1`: preactivates the target alongside `probes`; asserts the target is still
    /// inactive in this block's flags.
    fn produce_preactivation_block(
        &mut self,
        probes: Vec<PackedTransaction>,
    ) -> ProducedBlockOutcome {
        let preact = self.tx(vec![preactivate_action(self.target.default_digest())], 0);
        let mut txs = vec![preact];
        txs.extend(probes);
        let prod = self.produce(txs);
        assert!(
            !prod.included_trx_ids.is_empty(),
            "preactivation tx must be included"
        );
        assert!(
            !prod.detailed.rule_flags.is_core_activated(self.target),
            "preactivation alone must not flip {:?}",
            self.target
        );
        prod
    }

    /// Block `N`: the producer activates the preactivated target in this block's header; asserts
    /// the activation block's own flags already carry it.
    fn produce_activation_block(&mut self, probes: Vec<PackedTransaction>) -> ProducedBlockOutcome {
        let prod = self.produce(probes);
        assert!(
            prod.detailed.rule_flags.is_core_activated(self.target),
            "activation block must apply {:?} to its own transactions",
            self.target
        );
        assert_eq!(
            self.producer.features().activation_block(self.target),
            Some(prod.detailed.outcome.block_num)
        );
        prod
    }

    fn usage(&self, acct: Name) -> ResourceUsageRow {
        let p = self
            .producer
            .state()
            .get_resource_usage(acct.as_u64())
            .unwrap()
            .unwrap();
        let f = self
            .follower
            .state()
            .get_resource_usage(acct.as_u64())
            .unwrap()
            .unwrap();
        assert_eq!(p, f, "producer/follower resource usage diverged for {acct}");
        p
    }
}

fn included(prod: &ProducedBlockOutcome, trx: &PackedTransaction) -> bool {
    let id = trx.unpack_transaction().unwrap().id().unwrap();
    prod.included_trx_ids.contains(&id)
}

fn rejection<'a>(prod: &'a ProducedBlockOutcome, trx: &PackedTransaction) -> Option<&'a str> {
    let id = trx.unpack_transaction().unwrap().id().unwrap();
    prod.rejected_transactions
        .iter()
        .find(|r| r.trx_id == id)
        .map(|r| r.reason.as_str())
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

fn active(actor: Name) -> PermissionLevel {
    PermissionLevel {
        actor,
        permission: n("active"),
    }
}

fn noop_action(authorizers: &[Name], tag: u8) -> Action {
    Action {
        account: EOSIO_ACCOUNT,
        name: n("noop"),
        authorization: authorizers.iter().copied().map(active).collect(),
        data: vec![tag],
    }
}

fn linkauth_action(account: Name, code: Name, msg_type: Name, requirement: Name) -> Action {
    let mut w = FcWriter::new();
    for name in [account, code, msg_type, requirement] {
        name.fc_encode(&mut w).unwrap();
    }
    Action {
        account: EOSIO_ACCOUNT,
        name: n("linkauth"),
        authorization: vec![active(account)],
        data: w.into_bytes(),
    }
}

fn setcode_action(account: Name, code: &[u8]) -> Action {
    let mut w = FcWriter::new();
    account.fc_encode(&mut w).unwrap();
    0u8.fc_encode(&mut w).unwrap();
    0u8.fc_encode(&mut w).unwrap();
    code.to_vec().fc_encode(&mut w).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: n("setcode"),
        authorization: vec![active(account)],
        data: w.into_bytes(),
    }
}

fn canceldelay_action(canceling: Name, trx_id: Checksum256) -> Action {
    let mut w = FcWriter::new();
    active(canceling).fc_encode(&mut w).unwrap();
    trx_id.fc_encode(&mut w).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: n("canceldelay"),
        authorization: vec![active(canceling)],
        data: w.into_bytes(),
    }
}

fn probe_action(name: &str, data: Vec<u8>) -> Action {
    Action {
        account: n("alice"),
        name: n(name),
        authorization: vec![active(n("alice"))],
        data,
    }
}

fn delayed_input_row_exists(
    ctrl: &SavannaChainController<MemBackend>,
    trx: &PackedTransaction,
) -> bool {
    let id = trx.unpack_transaction().unwrap().id().unwrap();
    ctrl.state()
        .get_generated_transaction(&id.0)
        .unwrap()
        .is_some()
}

fn probe_deferred_row(ctrl: &SavannaChainController<MemBackend>) -> Option<Transaction> {
    ctrl.state()
        .get_generated_transaction_by_sender_id(n("alice").as_u64(), PROBE_SENDER_ID)
        .unwrap()
        .map(|row| Transaction::from_fc_bytes(&row.packed_trx).unwrap())
}

/// `native.rs` `setcode` dispatch: `ctx.rule_flags.forward_setcode_enabled()`.
#[test]
fn forward_setcode_before_and_after_activation_block() {
    let mut h = Harness::new(ProtocolFeature::ForwardSetcode);
    let code_a =
        wat::parse_str(r#"(module (memory 1) (func (export "apply") (param i64 i64 i64)))"#)
            .unwrap();
    let code_b = wat::parse_str(
        r#"(module (memory 1) (global i32 (i32.const 7)) (func (export "apply") (param i64 i64 i64)))"#,
    )
    .unwrap();

    // N - 1: native setcode only; the eosio WASM is never reached.
    let before = h.tx(vec![setcode_action(n("carol"), &code_a)], 0);
    let prod = h.produce_preactivation_block(vec![before.clone()]);
    assert!(included(&prod, &before), "{:?}", prod.rejected_transactions);

    // N: setcode is forwarded to the eosio WASM, which aborts.
    let after = h.tx(vec![setcode_action(n("carol"), &code_b)], 0);
    let prod = h.produce_activation_block(vec![after.clone()]);
    let reason = rejection(&prod, &after).expect("forwarded setcode must be rejected");
    assert!(reason.contains("forwarded setcode"), "{reason}");
}

/// `exec.rs` billing sites: `env.rule_flags.only_bill_first_authorizer_enabled()` (CPU/NET
/// usage update, limits pre-check, billed-account collection).
#[test]
fn only_bill_first_authorizer_before_and_after_activation_block() {
    let mut h = Harness::new(ProtocolFeature::OnlyBillFirstAuthorizer);
    let (alice, bob) = (n("alice"), n("bob"));

    // N - 1: every authorizer is billed.
    let bob_before = h.usage(bob);
    let before = h.tx(vec![noop_action(&[alice, bob], 1)], 0);
    let prod = h.produce_preactivation_block(vec![before.clone()]);
    assert!(included(&prod, &before), "{:?}", prod.rejected_transactions);
    let bob_mid = h.usage(bob);
    assert_ne!(
        bob_before, bob_mid,
        "second authorizer must be billed before activation"
    );

    // N: only the first authorizer is billed.
    let alice_mid = h.usage(alice);
    let after = h.tx(vec![noop_action(&[alice, bob], 2)], 0);
    let prod = h.produce_activation_block(vec![after.clone()]);
    assert!(included(&prod, &after), "{:?}", prod.rejected_transactions);
    assert_eq!(
        h.usage(bob),
        bob_mid,
        "second authorizer must not be billed in block N"
    );
    assert_ne!(
        h.usage(alice),
        alice_mid,
        "first authorizer is still billed in block N"
    );
}

/// `exec.rs` per-action check: `env.rule_flags.ram_restrictions_enabled()` (post-action RAM
/// increase in notify context).
#[test]
fn ram_restrictions_before_and_after_activation_block() {
    let mut h = Harness::new(ProtocolFeature::RamRestrictions);
    let alice = n("alice");

    // N - 1: notified `bob` may bill `alice` (authorized on the action).
    let ram0 = h.usage(alice).ram_usage;
    let before = h.tx(vec![probe_action("ping", 1u64.to_le_bytes().to_vec())], 0);
    let prod = h.produce_preactivation_block(vec![before.clone()]);
    assert!(included(&prod, &before), "{:?}", prod.rejected_transactions);
    let ram1 = h.usage(alice).ram_usage;
    assert!(
        ram1 > ram0,
        "row billed to alice in notify context before activation"
    );

    // N: the same RAM increase in notify context is rejected.
    let after = h.tx(vec![probe_action("ping", 2u64.to_le_bytes().to_vec())], 0);
    let prod = h.produce_activation_block(vec![after.clone()]);
    let reason = rejection(&prod, &after).expect("notify-context RAM increase must be rejected");
    assert!(reason.contains("in notify context"), "{reason}");
    assert_eq!(h.usage(alice).ram_usage, ram1);
}

/// `exec.rs` authorization config: `env.rule_flags.fix_linkauth_restriction_enabled()`.
#[test]
fn fix_linkauth_restriction_before_and_after_activation_block() {
    let mut h = Harness::new(ProtocolFeature::FixLinkauthRestriction);
    let (alice, bob) = (n("alice"), n("bob"));

    // N - 1: linking a non-system contract's `updateauth` action is refused.
    let before = h.tx(
        vec![linkauth_action(alice, bob, n("updateauth"), n("active"))],
        0,
    );
    let prod = h.produce_preactivation_block(vec![before.clone()]);
    let reason = rejection(&prod, &before).expect("restricted linkauth must be rejected");
    assert!(reason.contains("to a minimum permission"), "{reason}");

    // N: allowed for non-system contracts (still refused for the system contract).
    let after = h.tx(
        vec![linkauth_action(alice, bob, n("updateauth"), n("active"))],
        0,
    );
    let system = h.tx(
        vec![linkauth_action(
            alice,
            EOSIO_ACCOUNT,
            n("updateauth"),
            n("active"),
        )],
        0,
    );
    let prod = h.produce_activation_block(vec![after.clone(), system.clone()]);
    assert!(included(&prod, &after), "{:?}", prod.rejected_transactions);
    assert!(rejection(&prod, &system).is_some());
}

/// `ONLY_LINK_TO_EXISTING_PERMISSION` in `native.rs` (`apply_linkauth`):
/// `ctx.rule_flags.only_link_to_existing_permission_enabled()`.
///
/// Matches Spring `eosio_contract.cpp:382-394`:
/// - Before activation (`N - 1`): falls back to a chain-wide `by_name` lookup, so a requirement
///   owned only by another account (`bobperm` on `bob`) is accepted, while a permission absent
///   across all accounts (`ghostperm`) is still rejected.
/// - At activation (`N`): enforces owner-scoped `by_owner` lookup, rejecting `bobperm` on `alice`.
/// - `eosio.any` and `alice`'s own `active` permission are accepted on both sides.
#[test]
fn only_link_to_existing_permission_before_and_after_activation_block() {
    let mut h = Harness::new(ProtocolFeature::OnlyLinkToExistingPermission);
    let (alice, bob) = (n("alice"), n("bob"));
    let eosio_any = n("eosio.any");

    // N - 1 (pre-activation): foreign `bobperm` succeeds via by_name lookup; non-existent
    // `ghostperm` still fails; own `active` and `eosio.any` succeed.
    let pre_foreign = h.tx(
        vec![linkauth_action(alice, bob, n("typea"), n("bobperm"))],
        0,
    );
    let pre_missing = h.tx(
        vec![linkauth_action(alice, bob, n("typemiss"), n("ghostperm"))],
        0,
    );
    let pre_own = h.tx(
        vec![linkauth_action(alice, bob, n("typeb"), n("active"))],
        0,
    );
    let pre_any = h.tx(
        vec![linkauth_action(alice, bob, n("typeany"), eosio_any)],
        0,
    );
    let prod = h.produce_preactivation_block(vec![
        pre_foreign.clone(),
        pre_missing.clone(),
        pre_own.clone(),
        pre_any.clone(),
    ]);
    assert!(
        included(&prod, &pre_foreign),
        "pre-activation must accept permission existing on another account: {:?}",
        prod.rejected_transactions
    );
    let reason = rejection(&prod, &pre_missing)
        .expect("pre-activation must still reject permission absent on every account");
    assert!(reason.contains("missing"), "{reason}");
    assert!(
        included(&prod, &pre_own),
        "{:?}",
        prod.rejected_transactions
    );
    assert!(
        included(&prod, &pre_any),
        "{:?}",
        prod.rejected_transactions
    );

    // N (activation block): owner-scoped lookup now rejects `bobperm` on `alice`, while still
    // rejecting `ghostperm` and accepting `active` and `eosio.any`.
    let post_foreign = h.tx(
        vec![linkauth_action(alice, bob, n("typec"), n("bobperm"))],
        0,
    );
    let post_missing = h.tx(
        vec![linkauth_action(alice, bob, n("typemiss2"), n("ghostperm"))],
        0,
    );
    let post_own = h.tx(
        vec![linkauth_action(alice, bob, n("typed"), n("active"))],
        0,
    );
    let post_any = h.tx(
        vec![linkauth_action(alice, bob, n("typeany2"), eosio_any)],
        0,
    );
    let prod = h.produce_activation_block(vec![
        post_foreign.clone(),
        post_missing.clone(),
        post_own.clone(),
        post_any.clone(),
    ]);
    let reason = rejection(&prod, &post_foreign)
        .expect("post-activation must reject requirement owned only by another account");
    assert!(reason.contains("missing"), "{reason}");
    let reason = rejection(&prod, &post_missing)
        .expect("post-activation must reject permission absent on every account");
    assert!(reason.contains("missing"), "{reason}");
    assert!(
        included(&prod, &post_own),
        "{:?}",
        prod.rejected_transactions
    );
    assert!(
        included(&prod, &post_any),
        "{:?}",
        prod.rejected_transactions
    );
}

/// `deferred_host.rs` replacement: `self.tx.rule_flags.replace_deferred_enabled()` (production
/// path: replacing is refused before activation, refunds the old row after).
#[test]
fn replace_deferred_before_and_after_activation_block() {
    let mut h = Harness::new(ProtocolFeature::ReplaceDeferred);

    // N - 1: first send schedules; a replacing send is refused.
    let create = h.tx(vec![probe_action("senddef", vec![1])], 0);
    let replace = h.tx(vec![probe_action("senddef", vec![2])], 0);
    let prod = h.produce_preactivation_block(vec![create.clone(), replace.clone()]);
    assert!(included(&prod, &create), "{:?}", prod.rejected_transactions);
    let reason = rejection(&prod, &replace).expect("replacement refused before activation");
    assert!(reason.contains("temporarily disabled"), "{reason}");
    let first_row = h
        .producer
        .state()
        .get_generated_transaction_by_sender_id(n("alice").as_u64(), PROBE_SENDER_ID)
        .unwrap()
        .expect("scheduled");

    // N: replacing is allowed; the new row is keyed by its own id.
    let replace = h.tx(vec![probe_action("senddef", vec![3])], 0);
    let prod = h.produce_activation_block(vec![replace.clone()]);
    assert!(
        included(&prod, &replace),
        "{:?}",
        prod.rejected_transactions
    );
    let row = h
        .producer
        .state()
        .get_generated_transaction_by_sender_id(n("alice").as_u64(), PROBE_SENDER_ID)
        .unwrap()
        .expect("replaced");
    assert_ne!(row.trx_id, first_row.trx_id);
    assert_eq!(row.trx_id, sha256(&row.packed_trx).0);
    assert!(
        h.producer
            .state()
            .get_generated_transaction(&first_row.trx_id)
            .unwrap()
            .is_none()
    );
}

/// `deferred_host.rs` generation context + `exec.rs` implicit `onblock` / deferred scheduling:
/// `rule_flags.no_duplicate_deferred_id_enabled()`.
#[test]
fn no_duplicate_deferred_id_before_and_after_activation_block() {
    let mut h = Harness::new(ProtocolFeature::NoDuplicateDeferredId);
    assert!(h.producer.rule_flags().replace_deferred_enabled());

    // N - 1: the scheduled header carries TaPoS/expiration and no generation context.
    let before = h.tx(vec![probe_action("senddef", vec![1])], 0);
    let prod = h.produce_preactivation_block(vec![before.clone()]);
    assert!(included(&prod, &before), "{:?}", prod.rejected_transactions);
    let trx = probe_deferred_row(&h.producer).expect("scheduled");
    assert_eq!(probe_deferred_row(&h.follower), Some(trx.clone()));
    assert_ne!(trx.header.expiration, 0);
    assert_ne!(trx.header.ref_block_prefix, 0);
    assert!(trx.transaction_extensions.is_empty());

    // N: zeroed header plus the deferred generation context extension.
    let after = h.tx(vec![probe_action("senddef", vec![2])], 0);
    let prod = h.produce_activation_block(vec![after.clone()]);
    assert!(included(&prod, &after), "{:?}", prod.rejected_transactions);
    let trx = probe_deferred_row(&h.producer).expect("replaced");
    assert_eq!(probe_deferred_row(&h.follower), Some(trx.clone()));
    assert_eq!(
        (
            trx.header.expiration,
            trx.header.ref_block_num,
            trx.header.ref_block_prefix
        ),
        (0, 0, 0)
    );
    assert_eq!(trx.transaction_extensions.len(), 1);
    assert_eq!(trx.transaction_extensions[0].kind, 0);
}

/// `exec.rs` input-transaction admission (production, validation and speculative paths) and
/// `native.rs` `canceldelay`: `rule_flags.disable_deferred_trxs_stage1_enabled()`.
#[test]
fn disable_deferred_trxs_stage_1_before_and_after_activation_block() {
    let mut h = Harness::new(ProtocolFeature::DisableDeferredTrxsStage1);
    let alice = n("alice");

    // N - 1: delayed input is accepted and `canceldelay` removes it.
    let delayed_a = h.tx(vec![noop_action(&[alice], 1)], LONG_DELAY_SEC);
    let delayed_b = h.tx(vec![noop_action(&[alice], 2)], LONG_DELAY_SEC);
    let id_a = delayed_a.unpack_transaction().unwrap().id().unwrap();
    let cancel_a = h.tx(vec![canceldelay_action(alice, id_a)], 0);
    let prod =
        h.produce_preactivation_block(vec![delayed_a.clone(), delayed_b.clone(), cancel_a.clone()]);
    for trx in [&delayed_a, &delayed_b, &cancel_a] {
        assert!(included(&prod, trx), "{:?}", prod.rejected_transactions);
    }
    for ctrl in [&h.producer, &h.follower] {
        assert!(!delayed_input_row_exists(ctrl, &delayed_a));
        assert!(delayed_input_row_exists(ctrl, &delayed_b));
    }
    // Speculative admission reads the head's flags (preactivated only => still accepted).
    let speculative = h.tx(vec![noop_action(&[alice], 3)], LONG_DELAY_SEC);
    h.producer
        .push_transaction_speculative(&speculative, false)
        .expect("speculative delayed tx accepted before activation");

    // N: delayed input is rejected and `canceldelay` becomes a no-op.
    let delayed_c = h.tx(vec![noop_action(&[alice], 4)], LONG_DELAY_SEC);
    let id_b = delayed_b.unpack_transaction().unwrap().id().unwrap();
    let cancel_b = h.tx(vec![canceldelay_action(alice, id_b)], 0);
    let prod = h.produce_activation_block(vec![delayed_c.clone(), cancel_b.clone()]);
    let reason = rejection(&prod, &delayed_c).expect("delayed input rejected in block N");
    assert!(reason.contains("DISABLE_DEFERRED_TRXS_STAGE_1"), "{reason}");
    assert!(
        included(&prod, &cancel_b),
        "{:?}",
        prod.rejected_transactions
    );
    for ctrl in [&h.producer, &h.follower] {
        assert!(delayed_input_row_exists(ctrl, &delayed_b));
    }
    let speculative = h.tx(vec![noop_action(&[alice], 5)], LONG_DELAY_SEC);
    let err = h
        .producer
        .push_transaction_speculative(&speculative, false)
        .expect_err("speculative delayed tx rejected once the head activated stage 1");
    assert!(
        err.to_string().contains("DISABLE_DEFERRED_TRXS_STAGE_1"),
        "{err}"
    );
}

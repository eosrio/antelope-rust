//! Targeted Spring-parity & security regression tests for Phase 0 PRR Wave 1D fixes in
//! `antelope-chain`:
//! - `PRR-002`: `set_resource_limits` defers `total_*` updates until `finish_block` (`process_account_limit_updates`).
//! - `PRR-003`: Implicit `eosio::onblock` bills `cfg.min_transaction_cpu_usage` to `eosio` & block pending CPU.
//! - `PRR-012` / `PRR-039`: Per-transaction shared deadline, speculative zero-CPU account rejection,
//!   and producer permanent-vs-transient failure classification.
//! - `PRR-018`: `finish_block` syncs `resource_limits_config_object` elastic block params via `eos_percent`.
//! - `PRR-020`: Spring pre-scheduled action ordinals, chronological notification/inline interleaving,
//!   `closest_unnotified_ancestor_action_ordinal`, and ordinal-ordered `action_traces`.
//! - `PRR-021`: Unsorted multi-key authorities consume higher-weight keys first.
//! - `PRR-022`: `eosio::canceldelay` validates GTO existence (`sender == EMPTY`), `canceling_auth`
//!   membership, and propagates deferred tx wait credit.
//! - `PRR-023`: `send_inline` / `send_context_free_inline` require strictly `< max_inline_action_size`.
//! - `PRR-027`: `check_transaction_authorization` traps on missing declared permissions and both
//!   intrinsics trap on unsupported key tags; every `authorization_exception` answers `false`,
//!   which for `check_permission_authorization` includes a missing or empty-named permission.
//! - `PRR-060`: SHiP `build_ship_block_deltas_ordered` emits no-op updates and splits same-block
//!   remove+recreate into `removed (present=false)` + `created (present=true)`.
//! - `PRR-086`: Pre-`RAM_RESTRICTIONS` enforces payer authorization on `db_*` RAM charges.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use antelope_chain::authority::{
    AuthCheckConfig, Authority, DeferredTxLookupRecord, PermissionLookup, PermissionRecord,
    WaitWeight, check_actions_authorization, check_permission_authorization,
};
use antelope_chain::ship::build_ship_block_deltas_ordered;
use antelope_chain::state_adapter::{
    eos_percent, process_account_limit_updates, sync_resource_limits_block_parameters,
    verify_account_ram_usage_with_pending,
};
use antelope_chain::{
    ApplyActionParams, ApplyHostBackend, ChainController, ChainError, ExecutionTier, FeatureSet,
    ProduceBlockRequest, ProtocolFeature, SavannaChainController, ScheduledHostEvent,
};
use antelope_crypto::{
    BlsPublicKey, CanonicalCheckMode, LocalKeyStore, PrivateKey, bls_public_key_from_secret,
    bls_secret_key_from_seed, recover_k1, sign_k1_compact,
};
use antelope_finality::{
    FinalityCore, FinalizerAuthority as FinAuthority, FinalizerPolicy as FinPolicy,
    SavannaBootstrapState,
};
use antelope_host::{HostBackend, HostError};
use antelope_primitives::codec::{FcEncode, FcWriter};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FinalityExtension, ForkExtensions, HeaderExtension, IdentitySpec,
    KeyWeight, Name, NetworkSpec, PackedTransaction, PermissionLevel, ProducerAuthority,
    ProducerAuthoritySchedule, ProposerPolicy, QcClaim, SignedTransaction, TimingSpec, Transaction,
    TransactionHeader, VarUint32, WireBlsPublicKey, WirePublicKey, WireSignature,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, Authority as StateAuthority, BlockSummaryRow, ChainConfig,
    CodeRow, DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow,
    KeyWeight as StateKeyWeight, PermissionLevel as StatePermLevel,
    PermissionLevelWeight as StatePermLevelWeight, PermissionRow, ProtocolStateRow,
    PublicKey as StatePubKey, Ratio, ResourceLimitsConfigRow, ResourceLimitsRow,
    ResourceLimitsStateRow, ResourceUsageRow, UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{
    ChainState, MemBackend, ReversibleLimits, SINGLETON_KEY, StateStore, StorageSlot,
};

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid antelope name")
}

fn make_k1_pk(seed: u8) -> WirePublicKey {
    let sk = [seed; 32];
    let probe = Checksum256::from_bytes([0x42; 32]);
    let sig = sign_k1_compact(&sk, &probe).expect("sign probe");
    let pk = recover_k1(&probe, &sig, CanonicalCheckMode::EnforceCanonical).expect("recover");
    WirePublicKey::K1(pk)
}

fn dummy_trx(actions: Vec<Action>) -> Transaction {
    Transaction {
        header: TransactionHeader {
            expiration: 1_900_000_000,
            ref_block_num: 0,
            ref_block_prefix: 0,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        },
        context_free_actions: vec![],
        actions,
        transaction_extensions: vec![],
    }
}

fn make_host_params<'a>(
    features: &'a FeatureSet,
    act: &'a Action,
    trx: &'a Transaction,
    receiver: Name,
    privileged: bool,
    max_inline_action_size: u32,
) -> ApplyActionParams<'a> {
    ApplyActionParams {
        features,
        timing: TimingSpec {
            block_interval_ms: 500,
            epoch_ms: 946_684_800_000,
            blocks_per_round: 12,
        },
        active_producers: &[],
        last_proposed_producers: &[],
        next_proposer_version: 1,
        receiver,
        act,
        sender: Name::EMPTY,
        context_free: false,
        privileged,
        read_only: false,
        block_num: 10,
        pending_block_time_us: 10_000_000,
        publication_time_us: 10_000_000,
        trx,
        context_free_data: &[],
        max_action_return_value_size: 256,
        max_inline_action_size,
        max_authority_depth: 6,
        max_transaction_delay_sec: 3_888_000,
        contracts_console: false,
        is_speculative_block: false,
        already_notified: BTreeSet::new(),
    }
}

fn seed_account(state: &mut ChainState<MemBackend>, acct: Name, pk: &WirePublicKey) {
    state
        .put_account(&AccountRow {
            name: acct.as_u64(),
            creation_date: 1,
            abi: vec![],
        })
        .unwrap();
    let WirePublicKey::K1(k1) = pk else {
        panic!("expected K1");
    };
    let auth = StateAuthority {
        threshold: 1,
        keys: vec![StateKeyWeight {
            key: StatePubKey::K1(*k1),
            weight: 1,
        }],
        accounts: vec![],
        waits: vec![],
    };
    state
        .put_permission(&PermissionRow {
            owner: acct.as_u64(),
            name: n("owner").as_u64(),
            parent: 0,
            auth: auth.clone(),
            last_updated: 0,
            last_used: 0,
        })
        .unwrap();
    state
        .put_permission(&PermissionRow {
            owner: acct.as_u64(),
            name: n("active").as_u64(),
            parent: n("owner").as_u64(),
            auth,
            last_updated: 0,
            last_used: 0,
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
    state
        .put_resource_limits(&ResourceLimitsRow {
            owner: acct.as_u64(),
            net_weight: 100,
            cpu_weight: 100,
            ram_bytes: 10_000,
        })
        .unwrap();
}

#[test]
fn prr002_set_resource_limits_defers_totals_until_finish_block() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let alice = n("alice");
    let eosio = n("eosio");
    let pk = make_k1_pk(1);
    seed_account(&mut state, eosio, &pk);
    seed_account(&mut state, alice, &pk);
    state
        .put_resource_limits_state(&ResourceLimitsStateRow {
            average_block_net_usage: UsageAccumulator::default(),
            average_block_cpu_usage: UsageAccumulator::default(),
            pending_net_usage: 0,
            pending_cpu_usage: 0,
            total_net_weight: 200,
            total_cpu_weight: 200,
            total_ram_bytes: 20_000,
            virtual_net_limit: 1_048_576,
            virtual_cpu_limit: 200_000,
        })
        .unwrap();

    let features = FeatureSet::all_savanna_active(1);
    let act = Action {
        account: eosio,
        name: n("setlim"),
        authorization: vec![],
        data: vec![],
    };
    let trx = dummy_trx(vec![act.clone()]);

    let mut tx_pending = BTreeMap::new();
    let block_pending = BTreeMap::new();
    {
        let mut backend = ApplyHostBackend::new(
            &mut state,
            make_host_params(&features, &act, &trx, eosio, true, 524_288),
        )
        .with_pending_limits(&mut tx_pending, &block_pending);
        backend
            .set_resource_limits(alice, 50_000, 500, 700)
            .unwrap();
        // `get_resource_limits` MUST immediately reflect pending row!
        assert_eq!(
            backend.get_resource_limits(alice).unwrap(),
            (50_000, 500, 700)
        );
    }

    // Committed state AND `rls.total_*` MUST remain completely unchanged mid-block!
    let rls_mid = state.get_resource_limits_state().unwrap().unwrap();
    assert_eq!(rls_mid.total_ram_bytes, 20_000);
    assert_eq!(rls_mid.total_net_weight, 200);
    assert_eq!(rls_mid.total_cpu_weight, 200);
    let committed_mid = state.get_resource_limits(alice.as_u64()).unwrap().unwrap();
    assert_eq!(committed_mid.ram_bytes, 10_000);

    // RAM check MUST honor the pending row before `finish_block`!
    let mut ru = state.get_resource_usage(alice.as_u64()).unwrap().unwrap();
    ru.ram_usage = 40_000;
    state.put_resource_usage(&ru).unwrap();
    verify_account_ram_usage_with_pending(&state, alice, tx_pending.get(&alice.as_u64()), 10)
        .expect("pending 50_000 quota satisfies 40_000 usage");

    // At `finish_block`, `process_account_limit_updates` folds pending deltas into committed rows & totals!
    process_account_limit_updates(&mut state, &tx_pending, 10).unwrap();
    let rls_post = state.get_resource_limits_state().unwrap().unwrap();
    assert_eq!(rls_post.total_ram_bytes, 60_000);
    assert_eq!(rls_post.total_net_weight, 600);
    assert_eq!(rls_post.total_cpu_weight, 800);
    let committed_post = state.get_resource_limits(alice.as_u64()).unwrap().unwrap();
    assert_eq!(
        (
            committed_post.ram_bytes,
            committed_post.net_weight,
            committed_post.cpu_weight
        ),
        (50_000, 500, 700)
    );
}

#[test]
fn prr018_sync_resource_limits_block_parameters_updates_on_change_only() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let mut blk = state.open_block_session().unwrap();
    let initial_cfg = ResourceLimitsConfigRow {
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
    };
    blk.put_resource_limits_config(&initial_cfg).unwrap();
    blk.commit_block(1, Checksum256([1u8; 32])).unwrap();

    // Unchanged config MUST NOT emit a spurious dirty write!
    let chain_cfg = ChainConfig {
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
    {
        let mut b2 = state.open_block_session().unwrap();
        sync_resource_limits_block_parameters(&mut b2, &chain_cfg, 500).unwrap();
        assert!(
            b2.uncommitted_table_diffs_ordered().unwrap().is_empty(),
            "unchanged block parameters must emit zero spurious SHiP deltas"
        );
    }

    // Governance change: `max_block_cpu_usage = 300_000`, `target_block_cpu_usage_pct = 2_500` (25%)
    let mut updated_cfg = chain_cfg;
    updated_cfg.max_block_cpu_usage = 300_000;
    updated_cfg.target_block_cpu_usage_pct = 2_500;
    {
        let mut b3 = state.open_block_session().unwrap();
        sync_resource_limits_block_parameters(&mut b3, &updated_cfg, 500).unwrap();
        let rl = b3.get_resource_limits_config().unwrap().unwrap();
        assert_eq!(rl.cpu_limit_parameters.max, 300_000);
        assert_eq!(rl.cpu_limit_parameters.target, eos_percent(300_000, 2_500));
        assert_eq!(rl.cpu_limit_parameters.target, 75_000);
        assert_eq!(rl.cpu_limit_parameters.periods, 120);
    }
}

#[test]
fn prr021_unsorted_multi_key_authority_consumes_highest_weight_key_first() {
    struct MapLookup {
        perms: BTreeMap<PermissionLevel, PermissionRecord>,
    }
    impl PermissionLookup for MapLookup {
        fn find_permission(&self, level: PermissionLevel) -> Option<PermissionRecord> {
            self.perms.get(&level).cloned()
        }
        fn find_linked_permission(&self, _: Name, _: Name, _: Name) -> Option<Name> {
            None
        }
    }

    let k_low = make_k1_pk(2);
    let k_high = make_k1_pk(3);
    let alice_active = PermissionLevel {
        actor: n("alice"),
        permission: n("active"),
    };
    let mut perms = BTreeMap::new();
    // Deliberately ascending weights `[1, 2]` with `threshold = 2`!
    // Spring sorts descending by weight -> `k_high` (weight 2) satisfies threshold alone,
    // making `k_low` an unused irrelevant signature!
    perms.insert(
        alice_active,
        PermissionRecord {
            owner: n("alice"),
            name: n("active"),
            parent: None,
            auth: Authority {
                threshold: 2,
                keys: vec![
                    KeyWeight {
                        key: k_low.clone(),
                        weight: 1,
                    },
                    KeyWeight {
                        key: k_high.clone(),
                        weight: 2,
                    },
                ],
                accounts: vec![],
                waits: vec![],
            },
        },
    );
    let lookup = MapLookup { perms };
    let act = Action {
        account: n("eosio.token"),
        name: n("transfer"),
        authorization: vec![alice_active],
        data: vec![],
    };
    let mut provided = BTreeSet::new();
    provided.insert(k_low);
    provided.insert(k_high);
    let cfg = AuthCheckConfig {
        max_authority_depth: 6,
        max_transaction_delay_sec: 3_888_000,
        provided_delay_us: 0,
        allow_unused_keys: false,
        fix_linkauth_restriction_activated: true,
        block_num: 1,
    };
    let err = check_actions_authorization(
        &lookup,
        &[act],
        &provided,
        &BTreeSet::new(),
        &BTreeSet::new(),
        &cfg,
    )
    .expect_err(
        "descending weight order must satisfy threshold with k_high alone and reject unused k_low",
    );
    assert!(
        err.to_string().contains("irrelevant unused signature"),
        "unexpected error: {err}"
    );
}

#[test]
fn prr022_canceldelay_validates_gto_sender_auth_and_wait_credit() {
    struct DeferredLookup {
        perms: BTreeMap<PermissionLevel, PermissionRecord>,
        gtos: BTreeMap<Checksum256, DeferredTxLookupRecord>,
    }
    impl PermissionLookup for DeferredLookup {
        fn find_permission(&self, level: PermissionLevel) -> Option<PermissionRecord> {
            self.perms.get(&level).cloned()
        }
        fn find_linked_permission(&self, _: Name, _: Name, _: Name) -> Option<Name> {
            None
        }
        fn find_deferred_transaction(
            &self,
            trx_id: &Checksum256,
        ) -> Option<DeferredTxLookupRecord> {
            self.gtos.get(trx_id).cloned()
        }
    }

    let alice_active = PermissionLevel {
        actor: n("alice"),
        permission: n("active"),
    };
    let bob_active = PermissionLevel {
        actor: n("bob"),
        permission: n("active"),
    };
    let mut perms = BTreeMap::new();
    // `alice@active` requires a 60s wait weight!
    perms.insert(
        alice_active,
        PermissionRecord {
            owner: n("alice"),
            name: n("active"),
            parent: None,
            auth: Authority {
                threshold: 1,
                keys: vec![],
                accounts: vec![],
                waits: vec![WaitWeight {
                    wait_sec: 60,
                    weight: 1,
                }],
            },
        },
    );
    perms.insert(
        bob_active,
        PermissionRecord {
            owner: n("bob"),
            name: n("active"),
            parent: None,
            auth: Authority {
                threshold: 1,
                keys: vec![],
                accounts: vec![],
                waits: vec![WaitWeight {
                    wait_sec: 0,
                    weight: 1,
                }],
            },
        },
    );

    let orig_trx = dummy_trx(vec![Action {
        account: n("eosio.token"),
        name: n("transfer"),
        authorization: vec![alice_active],
        data: vec![],
    }]);
    let orig_id = orig_trx.id().unwrap();
    let orig_packed = orig_trx.to_fc_bytes().unwrap();

    let encode_canceldelay = |canceling: PermissionLevel, id: Checksum256| {
        let mut w = FcWriter::new();
        canceling.fc_encode(&mut w).unwrap();
        id.fc_encode(&mut w).unwrap();
        Action {
            account: n("eosio"),
            name: n("canceldelay"),
            authorization: vec![canceling],
            data: w.into_bytes(),
        }
    };

    let cfg = AuthCheckConfig {
        max_authority_depth: 6,
        max_transaction_delay_sec: 3_888_000,
        provided_delay_us: 0,
        allow_unused_keys: false,
        fix_linkauth_restriction_activated: true,
        block_num: 1,
    };

    // 1. Missing GTO -> MUST fail!
    let empty_lookup = DeferredLookup {
        perms: perms.clone(),
        gtos: BTreeMap::new(),
    };
    assert!(
        check_actions_authorization(
            &empty_lookup,
            &[encode_canceldelay(alice_active, orig_id)],
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
            &cfg,
        )
        .is_err()
    );

    // 2. GTO with non-empty `sender` (contract-generated deferred trx) -> MUST fail!
    let mut bad_sender_gtos = BTreeMap::new();
    bad_sender_gtos.insert(
        orig_id,
        DeferredTxLookupRecord {
            sender: n("bob"),
            published_us: 1_000_000,
            delay_until_us: 61_000_000,
            packed_trx: orig_packed.clone(),
        },
    );
    let bad_sender_lookup = DeferredLookup {
        perms: perms.clone(),
        gtos: bad_sender_gtos,
    };
    assert!(
        check_actions_authorization(
            &bad_sender_lookup,
            &[encode_canceldelay(alice_active, orig_id)],
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
            &cfg,
        )
        .is_err()
    );

    // 3. Valid delayed GTO (`sender == EMPTY`, 60s delay):
    //    - `bob@active` is NOT in `orig_trx` -> MUST fail!
    //    - `alice@active` IS in `orig_trx` AND inherits 60s wait credit -> MUST SUCCEED!
    let mut valid_gtos = BTreeMap::new();
    valid_gtos.insert(
        orig_id,
        DeferredTxLookupRecord {
            sender: Name::EMPTY,
            published_us: 1_000_000,
            delay_until_us: 61_000_000,
            packed_trx: orig_packed,
        },
    );
    let valid_lookup = DeferredLookup {
        perms,
        gtos: valid_gtos,
    };
    assert!(
        check_actions_authorization(
            &valid_lookup,
            &[encode_canceldelay(bob_active, orig_id)],
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
            &cfg,
        )
        .is_err()
    );
    check_actions_authorization(
        &valid_lookup,
        &[encode_canceldelay(alice_active, orig_id)],
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &cfg,
    )
    .expect("valid canceldelay must inherit deferred tx delay_until - published wait credit");
}

#[test]
fn prr023_send_inline_and_cfa_reject_exact_max_size_and_preserve_interleaved_order() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let alice = n("alice");
    let bob = n("bob");
    let pk = make_k1_pk(4);
    seed_account(&mut state, alice, &pk);
    seed_account(&mut state, bob, &pk);

    let features = FeatureSet::all_savanna_active(1);
    let act = Action {
        account: alice,
        name: n("run"),
        authorization: vec![],
        data: vec![],
    };
    let trx = dummy_trx(vec![act.clone()]);

    let inline_act = Action {
        account: bob,
        name: n("ping"),
        authorization: vec![],
        data: vec![1, 2, 3, 4],
    };
    let packed = inline_act.to_fc_bytes().unwrap();
    let exact_len = packed.len() as u32;

    // Exact `== max_inline_action_size` MUST FAIL for both `send_inline` and `send_context_free_inline`!
    {
        let mut backend = ApplyHostBackend::new(
            &mut state,
            make_host_params(&features, &act, &trx, alice, true, exact_len),
        );
        assert!(backend.send_inline(&packed).is_err());
        assert!(backend.send_context_free_inline(&packed).is_err());
    }

    // `max_inline_action_size = exact_len + 1` MUST SUCCEED and preserve interleaved event order (PRR-020)!
    {
        let mut backend = ApplyHostBackend::new(
            &mut state,
            make_host_params(&features, &act, &trx, alice, true, exact_len + 1),
        );
        backend.send_inline(&packed).unwrap();
        backend.require_recipient(bob).unwrap();
        backend.send_context_free_inline(&packed).unwrap();
        let outputs = backend.into_outputs();
        assert_eq!(outputs.scheduled_events.len(), 3);
        assert!(matches!(
            outputs.scheduled_events[0],
            ScheduledHostEvent::Inline(_)
        ));
        assert!(matches!(
            outputs.scheduled_events[1],
            ScheduledHostEvent::Notify(r) if r == bob
        ));
        assert!(matches!(
            outputs.scheduled_events[2],
            ScheduledHostEvent::CfaInline(_)
        ));
    }
}

#[test]
fn prr027_host_auth_intrinsics_trap_on_missing_permission_and_unsupported_key_tag() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let alice = n("alice");
    let pk_alice = make_k1_pk(5);
    let pk_other = make_k1_pk(6);
    seed_account(&mut state, alice, &pk_alice);

    let features = FeatureSet::all_savanna_active(1);
    let host_act = Action {
        account: alice,
        name: n("check"),
        authorization: vec![],
        data: vec![],
    };
    let host_trx = dummy_trx(vec![host_act.clone()]);

    let mut backend = ApplyHostBackend::new(
        &mut state,
        make_host_params(&features, &host_act, &host_trx, alice, false, 524_288),
    )
    .with_num_supported_key_types(3);

    // 1. Existing permission with wrong key -> `Ok(false)` (authorization_exception)
    let valid_trx = dummy_trx(vec![Action {
        account: alice,
        name: n("hi"),
        authorization: vec![PermissionLevel {
            actor: alice,
            permission: n("active"),
        }],
        data: vec![],
    }]);
    let valid_trx_bytes = valid_trx.to_fc_bytes().unwrap();
    let wrong_keys_bytes = vec![pk_other.clone()].to_fc_bytes().unwrap();
    let right_keys_bytes = vec![pk_alice.clone()].to_fc_bytes().unwrap();
    assert!(
        !backend
            .check_transaction_authorization(&valid_trx_bytes, &wrong_keys_bytes, &[])
            .unwrap()
    );
    assert!(
        backend
            .check_transaction_authorization(&valid_trx_bytes, &right_keys_bytes, &[])
            .unwrap()
    );

    // 2. Non-existent declared permission -> MUST TRAP (`Err(HostError::Execution)`)!
    let missing_perm_trx = dummy_trx(vec![Action {
        account: alice,
        name: n("hi"),
        authorization: vec![PermissionLevel {
            actor: n("ghost"),
            permission: n("active"),
        }],
        data: vec![],
    }]);
    let missing_bytes = missing_perm_trx.to_fc_bytes().unwrap();
    assert!(matches!(
        backend.check_transaction_authorization(&missing_bytes, &right_keys_bytes, &[]),
        Err(HostError::Execution { .. })
    ));

    // 3. Unsupported key type tag (`Em` = tag 3 when `num_supported_key_types == 3`) -> MUST TRAP!
    let tag3_keys = vec![WirePublicKey::Em([0x02; 33])].to_fc_bytes().unwrap();
    assert!(matches!(
        backend.check_transaction_authorization(&valid_trx_bytes, &tag3_keys, &[]),
        Err(HostError::Execution { .. })
    ));
    assert!(matches!(
        backend.check_permission_authorization(alice, n("active"), &tag3_keys, &[], 0),
        Err(HostError::Execution { .. })
    ));

    // 4. `check_permission_authorization` on a non-existent or empty-named permission answers
    //    false: Spring's checker looks it up with `find_permission`, a missing row adds no
    //    weight, and `unsatisfied_authorization` / `invalid_permission` are both caught.
    for (account, permission) in [
        (alice, n("nonexistent")),
        (alice, Name::EMPTY),
        (Name::EMPTY, n("active")),
    ] {
        assert!(
            !backend
                .check_permission_authorization(account, permission, &right_keys_bytes, &[], 0)
                .unwrap(),
            "{account}@{permission} must answer false"
        );
    }
    // And direct `authority::check_permission_authorization` answers false as well.
    let lookup = antelope_chain::StatePermissionLookup(&state);
    let cfg = AuthCheckConfig {
        max_authority_depth: 6,
        max_transaction_delay_sec: 3_888_000,
        provided_delay_us: 0,
        allow_unused_keys: false,
        fix_linkauth_restriction_activated: true,
        block_num: 1,
    };
    assert!(
        !check_permission_authorization(
            &lookup,
            alice,
            n("nonexistent"),
            &BTreeSet::new(),
            &BTreeSet::new(),
            &cfg
        )
        .unwrap()
    );
}

/// Spring raises `irrelevant_auth_exception` (an `authorization_exception`) when a native
/// `eosio` auth action declares more than one authorization or an actor other than the
/// affected account (`authorization_manager.cpp:329-437`), so
/// `check_transaction_authorization` answers `false` rather than trapping.
#[test]
fn prr027_native_auth_action_shape_failures_return_false_like_spring() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let alice = n("alice");
    let pk_alice = make_k1_pk(5);
    seed_account(&mut state, alice, &pk_alice);

    let features = FeatureSet::all_savanna_active(1);
    let host_act = Action {
        account: alice,
        name: n("check"),
        authorization: vec![],
        data: vec![],
    };
    let host_trx = dummy_trx(vec![host_act.clone()]);
    let mut backend = ApplyHostBackend::new(
        &mut state,
        make_host_params(&features, &host_act, &host_trx, alice, false, 524_288),
    )
    .with_num_supported_key_types(3);
    let keys = vec![pk_alice.clone()].to_fc_bytes().unwrap();

    let names = |list: &[Name]| -> Vec<u8> {
        list.iter()
            .flat_map(|name| name.as_u64().to_le_bytes())
            .collect()
    };
    let active = PermissionLevel {
        actor: alice,
        permission: n("active"),
    };
    let owner = PermissionLevel {
        actor: alice,
        permission: n("owner"),
    };
    let stranger = PermissionLevel {
        actor: n("ghost"),
        permission: n("active"),
    };

    // threshold 1, no keys, no accounts, no waits
    let mut updateauth = names(&[alice, n("active"), n("owner")]);
    updateauth.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0]);
    let deleteauth = names(&[alice, n("custom")]);
    let linkauth = names(&[alice, n("token"), n("transfer"), n("active")]);
    let unlinkauth = names(&[alice, n("token"), n("transfer")]);
    let mut canceldelay = names(&[alice, n("active")]);
    canceldelay.extend_from_slice(&[7u8; 32]);

    let cases: [(&str, Vec<u8>, bool); 5] = [
        ("updateauth", updateauth, true),
        ("deleteauth", deleteauth, true),
        ("linkauth", linkauth, true),
        ("unlinkauth", unlinkauth, true),
        // canceldelay has no "actor must be the account" rule in Spring.
        ("canceldelay", canceldelay, false),
    ];
    for (action, data, has_actor_rule) in cases {
        let two_auths = dummy_trx(vec![Action {
            account: n("eosio"),
            name: n(action),
            authorization: vec![active, owner],
            data: data.clone(),
        }]);
        assert!(
            !backend
                .check_transaction_authorization(&two_auths.to_fc_bytes().unwrap(), &keys, &[])
                .unwrap(),
            "{action} with two declared authorizations must answer false"
        );
        if has_actor_rule {
            let wrong_actor = dummy_trx(vec![Action {
                account: n("eosio"),
                name: n(action),
                authorization: vec![stranger],
                data,
            }]);
            assert!(
                !backend
                    .check_transaction_authorization(
                        &wrong_actor.to_fc_bytes().unwrap(),
                        &keys,
                        &[]
                    )
                    .unwrap(),
                "{action} declared by another actor must answer false"
            );
        }
    }

    // Spring's `find_permission` / `get_permission` raise `invalid_permission` (an
    // `authorization_exception`) for an empty permission name, before any lookup
    // (`authorization_manager.cpp:267-277`).
    let mut empty_target = names(&[alice, Name::EMPTY, n("owner")]);
    empty_target.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0]);
    let mut empty_parent = names(&[alice, n("fresh"), Name::EMPTY]);
    empty_parent.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0]);
    for (label, action, data, auth) in [
        (
            "updateauth with an empty permission name",
            "updateauth",
            empty_target,
            owner,
        ),
        (
            "updateauth creating under an empty parent",
            "updateauth",
            empty_parent,
            owner,
        ),
        (
            "deleteauth with an empty permission name",
            "deleteauth",
            names(&[alice, Name::EMPTY]),
            owner,
        ),
        (
            "updateauth declared with an empty permission",
            "updateauth",
            {
                let mut data = names(&[alice, n("active"), n("owner")]);
                data.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0]);
                data
            },
            PermissionLevel {
                actor: alice,
                permission: Name::EMPTY,
            },
        ),
    ] {
        let trx = dummy_trx(vec![Action {
            account: n("eosio"),
            name: n(action),
            authorization: vec![auth],
            data,
        }]);
        assert!(
            !backend
                .check_transaction_authorization(&trx.to_fc_bytes().unwrap(), &keys, &[])
                .unwrap(),
            "{label} must answer false"
        );
    }
}

#[test]
fn prr060_ship_deltas_emit_noop_updates_and_split_same_block_recreate() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let (code, scope, table, payer) = (
        n("eosio").as_u64(),
        n("eosio").as_u64(),
        n("global").as_u64(),
        n("eosio").as_u64(),
    );

    {
        let mut b1 = state.open_block_session().unwrap();
        b1.kv_store(code, scope, table, payer, 1, b"singleton_v1")
            .unwrap();
        b1.kv_store(code, scope, table, payer, 2, b"queue_old")
            .unwrap();
        b1.commit_block(1, Checksum256([1u8; 32])).unwrap();
    }

    let mut b2 = state.open_block_session().unwrap();
    // 1. No-op singleton rewrite (`b"singleton_v1"` -> `b"singleton_v1"`)
    b2.kv_update(code, scope, table, 1, payer, b"singleton_v1")
        .unwrap();
    // 2. Same-block remove + recreate with identical bytes (`b"queue_old"` -> deleted -> `b"queue_old"`)
    b2.kv_remove(code, scope, table, 2).unwrap();
    b2.kv_store(code, scope, table, payer, 2, b"queue_old")
        .unwrap();

    let diffs = b2.uncommitted_table_diffs_ordered().unwrap();
    let ship = build_ship_block_deltas_ordered(2, Checksum256([2u8; 32]), &diffs).unwrap();
    let rows = &ship
        .table("contract_row")
        .expect("contract_row deltas emitted")
        .rows;

    // Exact Spring 3-phase ordering:
    //   [0] modified pk=1 (`present = true`) — no-op write preserved!
    //   [1] removed  pk=2 (`present = false`) — old object removed!
    //   [2] created  pk=2 (`present = true`) — new object created!
    assert_eq!(rows.len(), 3, "expected 1 modified + 1 removed + 1 created");
    assert!(rows[0].present, "row 0 must be modified present=true");
    assert!(!rows[1].present, "row 1 must be removed present=false");
    assert!(rows[2].present, "row 2 must be recreated present=true");
    assert_eq!(
        rows[1].data, rows[2].data,
        "recreated payload matches old payload"
    );
}

#[test]
fn prr086_pre_ram_restrictions_requires_payer_auth_on_db_charges() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let alice = n("alice");
    let bob = n("bob");
    let pk = make_k1_pk(7);
    seed_account(&mut state, alice, &pk);
    seed_account(&mut state, bob, &pk);

    // Deactivate `RAM_RESTRICTIONS` to exercise pre-activation behavior.
    let mut features = FeatureSet::all_savanna_active(1);
    features.deactivate(ProtocolFeature::RamRestrictions);

    // Action authorized ONLY by `alice`, NOT `bob`.
    let act = Action {
        account: alice,
        name: n("store"),
        authorization: vec![PermissionLevel {
            actor: alice,
            permission: n("active"),
        }],
        data: vec![],
    };
    let trx = dummy_trx(vec![act.clone()]);

    let mut backend = ApplyHostBackend::new(
        &mut state,
        make_host_params(&features, &act, &trx, alice, false, 524_288),
    );
    // Charging RAM to unauthorized `bob` pre-RAM_RESTRICTIONS MUST fail with `MissingAuthority`!
    let err = backend
        .db_store_i64(alice, n("items"), bob, 1, b"payload")
        .expect_err("pre-RAM_RESTRICTIONS must reject unauthorized payer");
    assert!(
        matches!(err, HostError::MissingAuthority { account } if account == bob),
        "expected MissingAuthority(bob), got {err:?}"
    );
    // Charging RAM to `alice` (receiver / authorized) MUST succeed!
    assert!(
        backend
            .db_store_i64(alice, n("items"), alice, 2, b"payload")
            .is_ok()
    );
}

// ============================================================================
// End-to-End SavannaChainController Tests for PRR-003, PRR-012, PRR-019, PRR-020, PRR-039
// ============================================================================

fn make_k1_pair(seed: u8) -> ([u8; 32], WirePublicKey) {
    let sk = [seed; 32];
    let probe = Checksum256::from_bytes([0x42; 32]);
    let sig = sign_k1_compact(&sk, &probe).expect("sign probe");
    let pk = recover_k1(&probe, &sig, CanonicalCheckMode::EnforceCanonical).expect("recover");
    (sk, WirePublicKey::K1(pk))
}

fn push_u32_leb(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn push_i32_leb(out: &mut Vec<u8>, mut v: i32) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
        out.push(if done { b } else { b | 0x80 });
        if done {
            break;
        }
    }
}

fn push_i64_leb(out: &mut Vec<u8>, mut v: i64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
        out.push(if done { b } else { b | 0x80 });
        if done {
            break;
        }
    }
}

fn push_wasm_str(out: &mut Vec<u8>, s: &str) {
    push_u32_leb(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

fn push_wasm_sec(wasm: &mut Vec<u8>, id: u8, payload: &[u8]) {
    wasm.push(id);
    push_u32_leb(wasm, payload.len() as u32);
    wasm.extend_from_slice(payload);
}

fn encode_v8_bs(bootstrap: &SavannaBootstrapState) -> Vec<u8> {
    let mut bs = FcWriter::new();
    bs.write_u8(0);
    bs.write_u8(1);
    bootstrap.block_id.fc_encode(&mut bs).unwrap();
    bootstrap.header.fc_encode(&mut bs).unwrap();
    bs.write_u8(1);
    bs.write_varuint32(0);
    let links = bootstrap.core.links().to_vec();
    bs.write_varuint32(links.len() as u32);
    for l in &links {
        bs.write_raw(&l.source_block_num.to_le_bytes());
        bs.write_raw(&l.target_block_num.to_le_bytes());
        bs.write_u8(u8::from(l.is_strong));
    }
    let refs = bootstrap.core.refs().to_vec();
    bs.write_varuint32(refs.len() as u32);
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
    bs.write_varuint32(bootstrap.active_finalizer_policy.finalizers.len() as u32);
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
    let mut tree = antelope_primitives::IncrementalMerkleTree::default();
    let leaf = antelope_primitives::FinalityLeafNode::new(
        100,
        bootstrap.header.timestamp,
        BlockSlot::new(0),
        Checksum256::ZERO,
        Checksum256::ZERO,
    );
    tree.append(leaf.digest().unwrap());
    let root = tree.root();
    bs.write_u8(1);
    tree.fc_encode(&mut bs).unwrap();
    bs.write_varuint32(1);
    root.fc_encode(&mut bs).unwrap();
    bs.into_bytes()
}

struct E2eEnv {
    spec: ChainSpec,
    chain_id: Checksum256,
    genesis_id: Checksum256,
    genesis_slot: BlockSlot,
    eosio_sk: [u8; 32],
    alice_sk: [u8; 32],
    zero_cpu_sk: [u8; 32],
    ctrl: SavannaChainController<MemBackend>,
}

fn build_e2e_env(tier: ExecutionTier) -> E2eEnv {
    let chain_id = Checksum256::from_bytes([0x66; 32]);
    let timing = TimingSpec {
        block_interval_ms: 500,
        epoch_ms: 946_684_800_000,
        blocks_per_round: 12,
    };
    let spec = ChainSpec {
        network: NetworkSpec {
            name: "prr-e2e".into(),
            chain_id,
        },
        timing,
        identity: IdentitySpec {
            system_account: n("eosio"),
            system_account_prefix: "eosio.".into(),
            default_key_prefix: "EOS".into(),
        },
        extensions: ForkExtensions::default(),
    };
    let (eosio_sk, eosio_pk) = make_k1_pair(0x11);
    let (alice_sk, alice_pk) = make_k1_pair(0x22);
    let (_bob_sk, bob_pk) = make_k1_pair(0x33);
    let (_carol_sk, carol_pk) = make_k1_pair(0x44);
    let (zero_cpu_sk, zero_cpu_pk) = make_k1_pair(0x55);

    let fin_sk = bls_secret_key_from_seed(b"prr-e2e-finalizer-seed-000000001").unwrap();
    let fin_pk: BlsPublicKey = bls_public_key_from_secret(&fin_sk).unwrap();
    let fin_pol = FinPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinAuthority {
            description: "fin1".into(),
            weight: 1,
            public_key: fin_pk,
        }],
    };
    let fin_digest = fin_pol.digest().unwrap();
    let genesis_slot = BlockSlot::new(1000);
    let prod_auth = ProducerAuthority {
        producer_name: n("eosio"),
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: eosio_pk.clone(),
                weight: 1,
            }],
        }),
    };
    let active_prop = ProposerPolicy {
        proposal_time: genesis_slot,
        proposer_schedule: ProducerAuthoritySchedule {
            version: 1,
            producers: vec![prod_auth],
        },
    };
    let mut prev_99 = [0u8; 32];
    prev_99[0..4].copy_from_slice(&99u32.to_be_bytes());
    let genesis_header = BlockHeader {
        timestamp: genesis_slot,
        producer: n("eosio"),
        confirmed: 0,
        previous: Checksum256::from_bytes(prev_99),
        transaction_mroot: Checksum256::ZERO,
        action_mroot: Checksum256::ZERO,
        schedule_version: 1u32 << 31,
        new_producers: None,
        header_extensions: vec![
            HeaderExtension::Finality(FinalityExtension {
                qc_claim: QcClaim {
                    block_num: 100,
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
    let bootstrap = SavannaBootstrapState {
        block_id: genesis_id,
        header: genesis_header,
        activated_protocol_features: BTreeSet::new(),
        core: FinalityCore::create_for_genesis_block(genesis_id, genesis_slot),
        active_finalizer_policy: fin_pol,
        active_proposer_policy: active_prop,
        latest_proposed_proposer_policy: None,
        latest_pending_proposer_policy: None,
        proposed_finalizer_policies: vec![],
        pending_finalizer_policy: None,
        latest_qc_claim_block_active_finalizer_policy: None,
        finalizer_policy_generation: 1,
        last_pending_finalizer_policy_digest: fin_digest,
        last_pending_finalizer_policy_start_timestamp: genesis_slot,
    };

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state.set_block_state_raw(encode_v8_bs(&bootstrap)).unwrap();
    state
        .put_block_summary(
            100u16,
            &BlockSummaryRow {
                block_id: *genesis_id.as_bytes(),
            },
        )
        .unwrap();
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: antelope_state::types::ProducerAuthoritySchedule {
                version: 1,
                producers: vec![],
            },
            configuration: ChainConfig {
                max_block_net_usage: 1_048_576,
                target_block_net_usage_pct: 1000,
                max_transaction_net_usage: 524_288,
                base_per_transaction_net_usage: 12,
                net_usage_leeway: 500,
                context_free_discount_net_usage_num: 20,
                context_free_discount_net_usage_den: 100,
                max_block_cpu_usage: 200_000,
                target_block_cpu_usage_pct: 1000,
                max_transaction_cpu_usage: 150_000,
                min_transaction_cpu_usage: 100,
                max_transaction_lifetime: 3600,
                deferred_trx_expiration_window: 600,
                max_transaction_delay: 3_888_000,
                max_inline_action_size: 524_288,
                max_inline_action_depth: 6,
                max_authority_depth: 6,
                max_action_return_value_size: 256,
            },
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
        .put_dynamic_global_property(&DynamicGlobalPropertyRow {
            global_action_sequence: 0,
        })
        .unwrap();
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: vec![],
            preactivated_protocol_features: vec![],
            whitelisted_intrinsics: vec![],
            num_supported_key_types: 3,
        })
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
                last_ordinal: 100,
                value_ex: 0,
                consumed: 0,
            },
            average_block_cpu_usage: UsageAccumulator {
                last_ordinal: 100,
                value_ex: 0,
                consumed: 0,
            },
            pending_net_usage: 0,
            pending_cpu_usage: 0,
            total_net_weight: 1_000_000,
            total_cpu_weight: 1_000_000,
            total_ram_bytes: 64 * 1024 * 1024,
            virtual_net_limit: 1_048_576,
            virtual_cpu_limit: 200_000,
        })
        .unwrap();

    let mut seed_full = |acct: Name,
                         pk: &WirePublicKey,
                         priv_flag: bool,
                         cpu_w: i64,
                         code_perm_actor: Option<Name>| {
        seed_account(&mut state, acct, pk);
        state
            .put_account_metadata(&AccountMetadataRow {
                name: acct.as_u64(),
                recv_sequence: 0,
                auth_sequence: 0,
                code_sequence: 0,
                abi_sequence: 0,
                code_hash: [0u8; 32],
                last_code_update: 0,
                flags: u32::from(priv_flag),
                vm_type: 0,
                vm_version: 0,
            })
            .unwrap();
        state
            .put_resource_limits(&ResourceLimitsRow {
                owner: acct.as_u64(),
                net_weight: if cpu_w < 0 { -1 } else { 100_000 },
                cpu_weight: cpu_w,
                ram_bytes: -1,
            })
            .unwrap();
        if let Some(code_actor) = code_perm_actor {
            let WirePublicKey::K1(k1) = pk else {
                panic!("K1");
            };
            state
                .put_permission(&PermissionRow {
                    owner: acct.as_u64(),
                    name: n("active").as_u64(),
                    parent: n("owner").as_u64(),
                    last_updated: 0,
                    last_used: 0,
                    auth: StateAuthority {
                        threshold: 1,
                        keys: vec![StateKeyWeight {
                            key: StatePubKey::K1(*k1),
                            weight: 1,
                        }],
                        accounts: vec![StatePermLevelWeight {
                            permission: StatePermLevel {
                                actor: code_actor.as_u64(),
                                permission: n("eosio.code").as_u64(),
                            },
                            weight: 1,
                        }],
                        waits: vec![],
                    },
                })
                .unwrap();
        }
    };
    seed_full(n("eosio"), &eosio_pk, true, -1, None);
    seed_full(n("eosio.prods"), &eosio_pk, false, -1, None);
    seed_full(n("alice"), &alice_pk, false, 100_000, Some(n("alice")));
    seed_full(n("bob"), &bob_pk, false, 100_000, Some(n("bob")));
    seed_full(n("carol"), &carol_pk, false, 100_000, None);
    seed_full(n("zerocpu"), &zero_cpu_pk, false, 0, None);

    let _ = (SINGLETON_KEY, StorageSlot::Account);
    let ctrl = SavannaChainController::from_chain_state_with_tier(spec.clone(), state, tier)
        .expect("bootstrap controller");
    E2eEnv {
        spec,
        chain_id,
        genesis_id,
        genesis_slot,
        eosio_sk,
        alice_sk,
        zero_cpu_sk,
        ctrl,
    }
}

fn deploy_direct(ctrl: &mut SavannaChainController<MemBackend>, acct: Name, wasm: &[u8]) {
    let hash = antelope_crypto::sha256(wasm);
    ctrl.state_mut()
        .put_code(&CodeRow {
            code_hash: *hash.as_bytes(),
            vm_type: 0,
            vm_version: 0,
            code_ref_count: 1,
            first_block_used: 100,
            code: wasm.to_vec(),
        })
        .unwrap();
    let mut meta = ctrl
        .state()
        .get_account_metadata(acct.as_u64())
        .unwrap()
        .unwrap();
    meta.code_hash = *hash.as_bytes();
    meta.code_sequence = meta.code_sequence.saturating_add(1);
    ctrl.state_mut().put_account_metadata(&meta).unwrap();
}

fn sign_pack_trx(env: &E2eEnv, actions: Vec<Action>, signers: &[[u8; 32]]) -> PackedTransaction {
    let exp_sec = (env
        .spec
        .timing
        .slot_to_timestamp_us(env.genesis_slot)
        .unwrap()
        / 1_000_000) as u32
        + 600;
    let mut header = TransactionHeader {
        expiration: exp_sec,
        ref_block_num: 0,
        ref_block_prefix: 0,
        max_net_usage_words: VarUint32(0),
        max_cpu_usage_ms: 0,
        delay_sec: VarUint32(0),
    };
    header.set_reference_block(&env.genesis_id);
    let trx = Transaction {
        header,
        context_free_actions: vec![],
        actions,
        transaction_extensions: vec![],
    };
    let digest = trx.sig_digest(&env.chain_id, &[]).unwrap();
    let sigs: Vec<WireSignature> = signers
        .iter()
        .map(|sk| WireSignature::K1(sign_k1_compact(sk, &digest).unwrap()))
        .collect();
    let stx = SignedTransaction {
        transaction: trx,
        signatures: sigs,
        context_free_data: vec![],
    };
    PackedTransaction::from_signed_transaction(&stx, CompressionType::None).unwrap()
}

/// Infinite-loop WASM contract (for testing shared per-tx deadlines in PRR-012 / PRR-039).
fn build_spin_contract() -> Vec<u8> {
    let mut wasm = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
    // type 0: (i64, i64, i64) -> ()
    let mut ty = vec![1, 0x60, 3, 0x7E, 0x7E, 0x7E, 0];
    push_wasm_sec(&mut wasm, 1, &ty);
    ty.clear();
    // func 0: type 0
    push_wasm_sec(&mut wasm, 3, &[1, 0]);
    // memory 1 page
    push_wasm_sec(&mut wasm, 5, &[1, 0x00, 1]);
    // export apply + memory
    let mut exp = vec![2];
    push_wasm_str(&mut exp, "apply");
    exp.extend_from_slice(&[0x00, 0]);
    push_wasm_str(&mut exp, "memory");
    exp.extend_from_slice(&[0x02, 0]);
    push_wasm_sec(&mut wasm, 7, &exp);
    // body: loop { br 0 } end
    let body = vec![0x00, 0x03, 0x40, 0x0C, 0x00, 0x0B, 0x0B];
    let mut code = vec![1];
    push_u32_leb(&mut code, body.len() as u32);
    code.extend_from_slice(&body);
    push_wasm_sec(&mut wasm, 10, &code);
    wasm
}

#[test]
fn prr003_implicit_onblock_bills_min_cpu_and_decrements_producer_budget() {
    let mut env = build_e2e_env(ExecutionTier::Wasmi);
    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(PrivateKey::K1(env.eosio_sk));
    let slot = BlockSlot::new(env.genesis_slot.as_u32() + 1);

    let produced = env
        .ctrl
        .produce_block(
            ProduceBlockRequest {
                slot,
                expected_producer: Some(n("eosio")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("produce empty block");

    let onblock = produced
        .detailed
        .onblock_trace
        .as_ref()
        .expect("onblock trace present");
    assert_eq!(
        onblock.receipt.expect("onblock receipt").cpu_usage_us,
        100,
        "PRR-003: onblock receipt must carry cfg.min_transaction_cpu_usage (100us)"
    );
    let eosio_usage = env
        .ctrl
        .state()
        .get_resource_usage(n("eosio").as_u64())
        .unwrap()
        .unwrap();
    assert_eq!(eosio_usage.cpu_usage.last_ordinal, slot.as_u32());
    assert_eq!(eosio_usage.cpu_usage.consumed, 100);
    let rls = env
        .ctrl
        .state()
        .get_resource_limits_state()
        .unwrap()
        .unwrap();
    assert_eq!(rls.average_block_cpu_usage.consumed, 100);

    // Block CPU budget == 150us: after onblock consumes 100us, only 50us (< min 100us) remains,
    // so a candidate transaction MUST be deferred as transient (`permanent = false`)!
    let next_slot = BlockSlot::new(slot.as_u32() + 1);
    let tx_act = Action {
        account: n("alice"),
        name: n("noop"),
        authorization: vec![PermissionLevel {
            actor: n("alice"),
            permission: n("active"),
        }],
        data: vec![],
    };
    let packed = sign_pack_trx(&env, vec![tx_act], &[env.alice_sk]);
    let prod2 = env
        .ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: next_slot,
                expected_producer: Some(n("eosio")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![packed],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: Some(150),
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .unwrap();
    assert!(prod2.included_trx_ids.is_empty());
    assert_eq!(prod2.rejected_transactions.len(), 1);
    assert!(
        !prod2.rejected_transactions[0].permanent,
        "block CPU exhaustion after onblock billing must defer transiently"
    );
}

#[test]
fn prr012_and_prr039_zero_cpu_rejected_shared_deadline_and_permanent_overrun() {
    let mut env = build_e2e_env(ExecutionTier::Wasmi);
    let spin_wasm = build_spin_contract();
    deploy_direct(&mut env.ctrl, n("alice"), &spin_wasm);

    // 1. PRR-012: Zero-CPU account (`zerocpu`) signed speculative push MUST fail: the leeway lets
    //    it start, but once its actions have run it still has no CPU to pay with (as in Spring).
    let zero_act = Action {
        account: n("bob"),
        name: n("noop"),
        authorization: vec![PermissionLevel {
            actor: n("zerocpu"),
            permission: n("active"),
        }],
        data: vec![],
    };
    let zero_packed = sign_pack_trx(&env, vec![zero_act], &[env.zero_cpu_sk]);
    let err = env
        .ctrl
        .push_transaction_speculative(&zero_packed, false)
        .expect_err("zero-CPU account must be rejected by speculative push");
    assert!(
        err.to_string().contains("billed CPU time"),
        "unexpected error: {err}"
    );

    // 2. PRR-012: Multi-action read-only tx targeting spinning contract shares ONE deadline (15ms),
    //    NOT `K * 30s`!
    env.ctrl.set_read_only_max_transaction_time_us(15_000);
    let ro_actions: Vec<Action> = (0..5)
        .map(|_| Action {
            account: n("alice"),
            name: n("spin"),
            authorization: vec![],
            data: vec![],
        })
        .collect();
    let ro_packed = sign_pack_trx(&env, ro_actions, &[]);
    let t0 = std::time::Instant::now();
    let ro_err = env
        .ctrl
        .push_transaction_speculative(&ro_packed, true)
        .expect_err("spinning read-only tx must abort on shared tx deadline");
    let elapsed_ms = t0.elapsed().as_millis();
    assert!(
        elapsed_ms < 2_000,
        "5-action spinning read-only tx took {elapsed_ms}ms (must abort near 15ms, not 5 * 30s!)"
    );
    assert!(
        ro_err.to_string().contains("tx_cpu_usage_exceeded")
            && ro_err
                .to_string()
                .contains("reached node configured max-transaction-time 15000us"),
        "unexpected error: {ro_err}"
    );

    // 3. PRR-039: In block production, a spinning tx exceeding its own `max_transaction_time_us`
    //    (15ms) while `max_block_cpu_budget_us` is ample (200ms) MUST be classified `permanent = true`!
    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(PrivateKey::K1(env.eosio_sk));
    let spin_signed = sign_pack_trx(
        &env,
        vec![Action {
            account: n("alice"),
            name: n("spin"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: vec![],
        }],
        &[env.alice_sk],
    );
    let prod = env
        .ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(env.genesis_slot.as_u32() + 1),
                expected_producer: Some(n("eosio")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![spin_signed],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: Some(200_000),
                max_transaction_time_us: Some(15_000),
                production_deadline: None,
            },
            &signer,
            None,
        )
        .unwrap();
    assert!(prod.included_trx_ids.is_empty());
    assert_eq!(prod.rejected_transactions.len(), 1);
    assert!(
        prod.rejected_transactions[0].permanent,
        "PRR-039: self-budget deadline overrun must be PERMANENT, not infinitely retried! got {:?}",
        prod.rejected_transactions[0]
    );
}

/// Issue #241: a speculative transaction stopped by its deadline reports the Spring exception
/// that belongs to the limit that armed the deadline, with the billed time and the limit.
#[test]
fn issue_241_deadline_errors_follow_the_limit_that_armed_them() {
    use antelope_chain::SpeculativeTrxOptions;

    let mut env = build_e2e_env(ExecutionTier::Wasmi);
    deploy_direct(&mut env.ctrl, n("alice"), &build_spin_contract());
    let spin_action = |max_cpu_usage_ms: u8| {
        let mut header = TransactionHeader {
            expiration: (env
                .spec
                .timing
                .slot_to_timestamp_us(env.genesis_slot)
                .unwrap()
                / 1_000_000) as u32
                + 600,
            ref_block_num: 0,
            ref_block_prefix: 0,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms,
            delay_sec: VarUint32(0),
        };
        header.set_reference_block(&env.genesis_id);
        let trx = Transaction {
            header,
            context_free_actions: vec![],
            actions: vec![Action {
                account: n("alice"),
                name: n("spin"),
                authorization: vec![PermissionLevel {
                    actor: n("alice"),
                    permission: n("active"),
                }],
                data: vec![],
            }],
            transaction_extensions: vec![],
        };
        let digest = trx.sig_digest(&env.chain_id, &[]).unwrap();
        let stx = SignedTransaction {
            transaction: trx,
            signatures: vec![WireSignature::K1(
                sign_k1_compact(&env.alice_sk, &digest).unwrap(),
            )],
            context_free_data: vec![],
        };
        PackedTransaction::from_signed_transaction(&stx, CompressionType::None).unwrap()
    };

    // Header `max_cpu_usage_ms` wins over the node limit: `tx_cpu_usage_exceeded` reports it.
    env.ctrl.set_max_transaction_time_us(150_000);
    let header_limited = spin_action(5);
    let err = env
        .ctrl
        .push_transaction_speculative(&header_limited, false)
        .expect_err("header max_cpu_usage_ms must stop the spinning transaction");
    assert!(
        matches!(err, ChainError::TxCpuUsageExceeded { .. }),
        "{err}"
    );
    let msg = err.to_string();
    assert!(msg.contains("was executing for too long"), "{msg}");
    assert!(
        msg.contains("reached trx specified max_cpu_usage_ms 5000us"),
        "{msg}"
    );

    // The node's `max-transaction-time` is also `tx_cpu_usage_exceeded`.
    env.ctrl.set_max_transaction_time_us(5_000);
    let node_limited = spin_action(0);
    let err = env
        .ctrl
        .push_transaction_speculative(&node_limited, false)
        .expect_err("node max-transaction-time must stop the spinning transaction");
    assert!(
        matches!(err, ChainError::TxCpuUsageExceeded { .. }),
        "{err}"
    );
    let msg = err.to_string();
    assert!(
        msg.contains("reached node configured max-transaction-time 5000us"),
        "{msg}"
    );

    // A zero-CPU account runs on its leeway; exhausting it is `leeway_deadline_exception`.
    env.ctrl.set_max_transaction_time_us(150_000);
    env.ctrl.set_subjective_cpu_leeway_us(5_000).unwrap();
    let leeway_limited = sign_pack_trx(&env, vec![zero_cpu_spin_action(9)], &[env.zero_cpu_sk]);
    let err = env
        .ctrl
        .push_transaction_speculative(&leeway_limited, false)
        .expect_err("leeway must stop the zero-CPU account's spinning transaction");
    assert!(
        matches!(err, ChainError::LeewayDeadlineException { .. }),
        "{err}"
    );
    assert!(
        err.to_string()
            .contains("unable to complete by deadline, but it is possible it could have succeeded"),
        "{err}"
    );

    // A caller's wall-clock deadline is `deadline_exception`.
    env.ctrl
        .update_subjective_billing(&antelope_chain::SubjectiveBillingUpdate {
            clear_accounts: vec![n("zerocpu")],
            ..antelope_chain::SubjectiveBillingUpdate::default()
        })
        .unwrap();
    let alice_limited = spin_action(0);
    let live_cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cancel_flag = std::sync::Arc::clone(&live_cancel);
    let trigger = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(25));
        cancel_flag.store(true, std::sync::atomic::Ordering::Release);
    });
    let err = env
        .ctrl
        .push_transaction_speculative_with_options(
            &alice_limited,
            None,
            &SpeculativeTrxOptions {
                cancel: Some(live_cancel),
                ..SpeculativeTrxOptions::default()
            },
        )
        .expect_err("a cancelled transaction must stop on the caller's deadline");
    trigger.join().unwrap();
    assert!(matches!(err, ChainError::DeadlineExceeded { .. }), "{err}");

    // The on-chain `max_transaction_cpu_usage` is `tx_cpu_usage_exceeded` reporting that limit.
    let mut gp = env.ctrl.state().get_global_property().unwrap().unwrap();
    gp.configuration.max_transaction_cpu_usage = 5_000;
    env.ctrl.state_mut().put_global_property(&gp).unwrap();
    let on_chain_limited = spin_action(0);
    let err = env
        .ctrl
        .push_transaction_speculative(&on_chain_limited, false)
        .expect_err("on-chain max_transaction_cpu_usage must stop the spinning transaction");
    assert!(
        matches!(err, ChainError::TxCpuUsageExceeded { .. }),
        "{err}"
    );
    assert!(
        err.to_string()
            .contains("reached on chain max_transaction_cpu_usage 5000us"),
        "{err}"
    );
    gp.configuration.max_transaction_cpu_usage = 150_000;
    env.ctrl.state_mut().put_global_property(&gp).unwrap();

    // The CPU left in the block is `block_cpu_usage_exceeded`, deferred by block production.
    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(PrivateKey::K1(env.eosio_sk));
    let block_limited = spin_action(0);
    let produced = env
        .ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(env.genesis_slot.as_u32() + 1),
                expected_producer: Some(n("eosio")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![block_limited],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: Some(5_000),
                max_transaction_time_us: Some(150_000),
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("produce_block");
    assert!(produced.included_trx_ids.is_empty());
    assert_eq!(produced.rejected_transactions.len(), 1);
    let rejected = &produced.rejected_transactions[0];
    assert!(!rejected.permanent, "{rejected:?}");
    assert!(
        rejected.reason.contains("block_cpu_usage_exceeded"),
        "{rejected:?}"
    );
    assert!(
        rejected
            .reason
            .contains("not enough time left in block to complete executing transaction"),
        "{rejected:?}"
    );
}

/// Builds a mock privileged `eosio` contract that grants `zerocpu` CPU/NET weight ONLY on
/// `eosio::powerup` (never on implicit `eosio::onblock`). If action data starts with a 4-byte
/// little-endian `u32` iteration count, it executes that many loop iterations before granting
/// limits so tests can calibrate deterministic execution cost.
fn build_mock_powerup_contract(target: Name) -> Vec<u8> {
    wat::parse_str(format!(
        r#"(module
             (import "env" "action_data_size" (func $action_data_size (result i32)))
             (import "env" "read_action_data" (func $read_action_data (param i32 i32) (result i32)))
             (import "env" "set_resource_limits" (func $set_resource_limits (param i64 i64 i64 i64)))
             (memory (export "memory") 1)
             (func (export "apply") (param i64 i64 i64)
               (local $iters i32)
               (if (i64.eq (local.get 2) (i64.const {powerup}))
                 (then
                   (if (i32.ge_u (call $action_data_size) (i32.const 4))
                     (then
                       (drop (call $read_action_data (i32.const 0) (i32.const 4)))
                       (local.set $iters (i32.load (i32.const 0)))
                       (block $done
                         (loop $spin
                           (br_if $done (i32.eqz (local.get $iters)))
                           (local.set $iters (i32.sub (local.get $iters) (i32.const 1)))
                           (br $spin)))))
                   (call $set_resource_limits
                     (i64.const {target}) (i64.const -1) (i64.const 100000) (i64.const 100000))))))"#,
        powerup = n("powerup").as_u64() as i64,
        target = target.as_u64() as i64,
    ))
    .expect("valid WAT")
}

/// Spring checks the billed accounts up front with the subjective leeway added ("Add leeway to
/// allow powerup", `transaction_context.cpp:227`) and the objective limits once the actions have
/// run: an account with no CPU left may rent some in the very transaction it signs. Privileged
/// `eosio` stands in for `eosio::powerup` and gives `zerocpu` CPU weight ONLY on `action ==
/// powerup` so implicit `eosio::onblock` leaves `zerocpu` at zero CPU before producer admission.
#[test]
fn prr012_zero_cpu_account_rents_cpu_in_its_own_transaction() {
    let mut env = build_e2e_env(ExecutionTier::Wasmi);
    let powerup_wasm = build_mock_powerup_contract(n("zerocpu"));
    deploy_direct(&mut env.ctrl, n("eosio"), &powerup_wasm);

    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(PrivateKey::K1(env.eosio_sk));

    // Confirm implicit `eosio::onblock` does NOT grant `zerocpu` CPU.
    let empty_prod = env
        .ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(env.genesis_slot.as_u32() + 1),
                expected_producer: Some(n("eosio")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .unwrap();
    assert!(empty_prod.included_trx_ids.is_empty());
    assert_eq!(
        env.ctrl
            .state()
            .get_resource_limits(n("zerocpu").as_u64())
            .unwrap()
            .unwrap()
            .cpu_weight,
        0,
        "implicit eosio::onblock must leave zerocpu at cpu_weight == 0"
    );

    let powerup = Action {
        account: n("eosio"),
        name: n("powerup"),
        authorization: vec![PermissionLevel {
            actor: n("zerocpu"),
            permission: n("active"),
        }],
        data: vec![],
    };
    let packed = sign_pack_trx(&env, vec![powerup], &[env.zero_cpu_sk]);
    let trace = env
        .ctrl
        .push_transaction_speculative(&packed, false)
        .expect("a zero-CPU account must be able to rent CPU in its own transaction");
    let receipt = trace.receipt.expect("receipt");
    assert!(
        receipt.cpu_usage_us >= 100,
        "billed at least min_transaction_cpu_usage, got {}",
        receipt.cpu_usage_us
    );

    // Explicitly verify `zerocpu` still has `cpu_weight == 0` right before producer admission.
    assert_eq!(
        env.ctrl
            .state()
            .get_resource_limits(n("zerocpu").as_u64())
            .unwrap()
            .unwrap()
            .cpu_weight,
        0,
        "zerocpu must still have cpu_weight == 0 immediately before produce_block"
    );

    // A producer admits `zerocpu` at 0 CPU via leeway and includes the renewal.
    let prod = env
        .ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(env.genesis_slot.as_u32() + 2),
                expected_producer: Some(n("eosio")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![packed],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .unwrap();
    assert!(
        prod.rejected_transactions.is_empty(),
        "rejected: {:?}",
        prod.rejected_transactions
    );
    assert_eq!(prod.included_trx_ids.len(), 1);
    assert_eq!(
        env.ctrl
            .state()
            .get_resource_limits(n("zerocpu").as_u64())
            .unwrap()
            .unwrap()
            .cpu_weight,
        100_000,
        "committed powerup block must raise zerocpu cpu_weight to 100_000"
    );
}

/// Regression for PR #127 review Finding 3: a zero-CPU account that signs an action without
/// renting CPU (`bob::noop`) MUST be permanently rejected during `produce_block` by the final
/// objective CPU billing check (never left queued for retries).
#[test]
fn prr012_zero_cpu_noop_permanently_rejected_during_produce_block() {
    let mut env = build_e2e_env(ExecutionTier::Wasmi);
    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(PrivateKey::K1(env.eosio_sk));

    let zero_act = Action {
        account: n("bob"),
        name: n("noop"),
        authorization: vec![PermissionLevel {
            actor: n("zerocpu"),
            permission: n("active"),
        }],
        data: vec![],
    };
    let zero_packed = sign_pack_trx(&env, vec![zero_act], &[env.zero_cpu_sk]);

    let produced = env
        .ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(env.genesis_slot.as_u32() + 1),
                expected_producer: Some(n("eosio")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![zero_packed],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .unwrap();
    assert!(produced.included_trx_ids.is_empty());
    assert_eq!(produced.rejected_transactions.len(), 1);
    assert!(
        produced.rejected_transactions[0].permanent,
        "zero-CPU noop rejection during produce_block must be permanent, got {:?}",
        produced.rejected_transactions[0]
    );
    assert!(
        produced.rejected_transactions[0]
            .reason
            .contains("billed CPU time"),
        "expected final objective CPU billing error, got {:?}",
        produced.rejected_transactions[0]
    );
}

/// Regression for PR #127 review Finding 3: with `subjective_cpu_leeway_us == 0`, both speculative
/// push and `produce_block` reject a zero-CPU `powerup` up front BEFORE WASM executes.
#[test]
fn prr012_zero_leeway_rejects_zero_cpu_powerup_upfront() {
    let mut env = build_e2e_env(ExecutionTier::Wasmi);
    let powerup_wasm = build_mock_powerup_contract(n("zerocpu"));
    deploy_direct(&mut env.ctrl, n("eosio"), &powerup_wasm);
    env.ctrl.set_subjective_cpu_leeway_us(0).unwrap();

    let powerup = Action {
        account: n("eosio"),
        name: n("powerup"),
        authorization: vec![PermissionLevel {
            actor: n("zerocpu"),
            permission: n("active"),
        }],
        data: vec![],
    };
    let packed = sign_pack_trx(&env, vec![powerup], &[env.zero_cpu_sk]);

    let spec_err = env
        .ctrl
        .push_transaction_speculative(&packed, false)
        .expect_err("zero leeway must reject zero-CPU powerup up front speculatively");
    assert!(
        spec_err.to_string().contains("CPU limit"),
        "expected up-front CPU limit rejection, got: {spec_err}"
    );
    assert!(
        spec_err.to_string().contains("leeway"),
        "expected leeway details in up-front rejection, got: {spec_err}"
    );

    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(PrivateKey::K1(env.eosio_sk));
    let produced = env
        .ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(env.genesis_slot.as_u32() + 1),
                expected_producer: Some(n("eosio")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![packed],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .unwrap();
    assert!(produced.included_trx_ids.is_empty());
    assert_eq!(produced.rejected_transactions.len(), 1);
    assert!(
        produced.rejected_transactions[0].permanent,
        "zero-leeway up-front rejection in produce_block must be permanent, got {:?}",
        produced.rejected_transactions[0]
    );
    assert!(
        produced.rejected_transactions[0]
            .reason
            .contains("CPU limit"),
        "expected up-front CPU limit rejection, got {:?}",
        produced.rejected_transactions[0]
    );
    assert_eq!(
        env.ctrl
            .state()
            .get_resource_limits(n("zerocpu").as_u64())
            .unwrap()
            .unwrap()
            .cpu_weight,
        0,
        "powerup WASM must never have run when rejected up front"
    );
}

/// An action of the spinning contract on `alice`, signed by the zero-CPU account. `nonce` makes
/// each transaction distinct.
fn zero_cpu_spin_action(nonce: u8) -> Action {
    Action {
        account: n("alice"),
        name: n("spin"),
        authorization: vec![PermissionLevel {
            actor: n("zerocpu"),
            permission: n("active"),
        }],
        data: vec![nonce],
    }
}

fn zero_cpu_leeway_debt_us(env: &E2eEnv) -> u64 {
    env.ctrl
        .subjective_billing_snapshot(Some(n("zerocpu")))
        .account
        .expect("account status")
        .leeway_debt_us
}

const LEEWAY_USED_UP: &str = "used up by earlier failed transactions";

/// Follow-up to PR #127: with the default settings subjective billing is off on both lanes (as in
/// Spring), so a failed attempt by a zero-CPU account is billed nothing. Without leeway debt every
/// attempt would run for a full leeway again. With it, the account gets one leeway of failed
/// execution, and its next attempt is refused before any contract code runs.
#[test]
fn prr012_zero_cpu_spin_gets_one_leeway_then_is_refused_up_front() {
    use antelope_chain::SubjectiveBillingUpdate;

    let mut env = build_e2e_env(ExecutionTier::Wasmi);
    deploy_direct(&mut env.ctrl, n("alice"), &build_spin_contract());
    let cfg = env.ctrl.subjective_billing_snapshot(None).config;
    assert!(
        !cfg.disable_subjective_billing
            && cfg.disable_subjective_api_billing
            && cfg.disable_subjective_p2p_billing,
        "this test is about the default settings: {cfg:?}"
    );
    const LEEWAY_US: u64 = 5_000;
    env.ctrl
        .set_subjective_cpu_leeway_us(LEEWAY_US as i32)
        .unwrap();
    assert_eq!(zero_cpu_leeway_debt_us(&env), 0);

    // First attempt: admitted on the leeway, spins until the leeway runs out, fails.
    let first = sign_pack_trx(&env, vec![zero_cpu_spin_action(1)], &[env.zero_cpu_sk]);
    let first_err = env
        .ctrl
        .push_transaction_speculative(&first, false)
        .expect_err("a spinning transaction from a zero-CPU account must fail");
    assert!(
        !first_err.to_string().contains(LEEWAY_USED_UP),
        "the first attempt must run, not be refused up front: {first_err}"
    );
    assert_eq!(
        zero_cpu_leeway_debt_us(&env),
        LEEWAY_US,
        "an attempt that ran to the end of the leeway uses up all of it"
    );
    // It is not a subjective bill: billing is still off on this lane.
    let status = env
        .ctrl
        .subjective_billing_snapshot(Some(n("zerocpu")))
        .account
        .unwrap();
    assert_eq!(status.raw_subjective_cpu_bill_us, 0);
    assert_eq!(status.failures_in_window, 0);

    // Second attempt: refused up front, and a refusal costs the account nothing more.
    let second = sign_pack_trx(&env, vec![zero_cpu_spin_action(2)], &[env.zero_cpu_sk]);
    let second_err = env
        .ctrl
        .push_transaction_speculative(&second, false)
        .expect_err("the second attempt must be refused");
    assert!(
        second_err.to_string().contains(LEEWAY_USED_UP),
        "expected the up-front leeway refusal, got: {second_err}"
    );
    assert_eq!(zero_cpu_leeway_debt_us(&env), LEEWAY_US);

    // Another account is not affected.
    assert_eq!(
        env.ctrl
            .subjective_billing_snapshot(Some(n("alice")))
            .account
            .unwrap()
            .leeway_debt_us,
        0
    );

    // An operator can clear the account; it then gets its leeway back.
    env.ctrl
        .update_subjective_billing(&SubjectiveBillingUpdate {
            clear_accounts: vec![n("zerocpu")],
            ..SubjectiveBillingUpdate::default()
        })
        .unwrap();
    assert_eq!(zero_cpu_leeway_debt_us(&env), 0);
    let third = sign_pack_trx(&env, vec![zero_cpu_spin_action(3)], &[env.zero_cpu_sk]);
    let third_err = env
        .ctrl
        .push_transaction_speculative(&third, false)
        .expect_err("still a spinning transaction");
    assert!(
        !third_err.to_string().contains(LEEWAY_USED_UP),
        "after the clear the attempt must run again: {third_err}"
    );
}

/// A cheap failed attempt uses up only what it ran, so the account can still rent CPU afterwards,
/// and a transaction that succeeds is never counted.
#[test]
fn prr012_cheap_failure_leaves_room_to_rent_and_success_adds_no_leeway_debt() {
    let mut env = build_e2e_env(ExecutionTier::Wasmi);
    deploy_direct(
        &mut env.ctrl,
        n("eosio"),
        &build_mock_powerup_contract(n("zerocpu")),
    );
    const LEEWAY_US: u64 = 150_000;
    env.ctrl.set_max_transaction_time_us(LEEWAY_US);
    env.ctrl
        .set_subjective_cpu_leeway_us(LEEWAY_US as i32)
        .unwrap();

    let noop = Action {
        account: n("bob"),
        name: n("noop"),
        authorization: vec![PermissionLevel {
            actor: n("zerocpu"),
            permission: n("active"),
        }],
        data: vec![],
    };
    let noop_packed = sign_pack_trx(&env, vec![noop], &[env.zero_cpu_sk]);
    env.ctrl
        .push_transaction_speculative(&noop_packed, false)
        .expect_err("a zero-CPU account that rents nothing cannot pay");
    let debt_after_failure = zero_cpu_leeway_debt_us(&env);
    assert!(
        debt_after_failure > 0 && debt_after_failure < LEEWAY_US,
        "a cheap failure uses up part of the leeway, got {debt_after_failure}us"
    );

    let powerup = Action {
        account: n("eosio"),
        name: n("powerup"),
        authorization: vec![PermissionLevel {
            actor: n("zerocpu"),
            permission: n("active"),
        }],
        data: vec![],
    };
    let powerup_packed = sign_pack_trx(&env, vec![powerup], &[env.zero_cpu_sk]);
    env.ctrl
        .push_transaction_speculative(&powerup_packed, false)
        .expect("the account must still be able to rent CPU after a cheap failure");
    assert_eq!(
        zero_cpu_leeway_debt_us(&env),
        debt_after_failure,
        "a transaction that succeeds adds no leeway debt"
    );
}

/// The master switch and the per-account exemption both turn leeway debt off, leaving Spring's
/// behaviour: every attempt gets the full leeway.
#[test]
fn prr012_leeway_debt_is_off_under_the_master_switch_and_for_exempt_accounts() {
    use antelope_chain::{SubjectiveBillingConfig, SubjectiveBillingUpdate};

    for exempt_instead_of_master in [false, true] {
        let mut env = build_e2e_env(ExecutionTier::Wasmi);
        deploy_direct(&mut env.ctrl, n("alice"), &build_spin_contract());
        env.ctrl
            .set_subjective_billing_config(SubjectiveBillingConfig {
                disable_subjective_billing: !exempt_instead_of_master,
                subjective_cpu_leeway_us: 5_000,
                ..SubjectiveBillingConfig::default()
            })
            .unwrap();
        if exempt_instead_of_master {
            env.ctrl
                .update_subjective_billing(&SubjectiveBillingUpdate {
                    add_exempt_accounts: vec![n("zerocpu")],
                    ..SubjectiveBillingUpdate::default()
                })
                .unwrap();
        }
        for nonce in 1..=3u8 {
            let packed = sign_pack_trx(&env, vec![zero_cpu_spin_action(nonce)], &[env.zero_cpu_sk]);
            let err = env
                .ctrl
                .push_transaction_speculative(&packed, false)
                .expect_err("a spinning transaction from a zero-CPU account must fail");
            assert!(
                !err.to_string().contains(LEEWAY_USED_UP),
                "exempt={exempt_instead_of_master} attempt {nonce} must run: {err}"
            );
            assert_eq!(zero_cpu_leeway_debt_us(&env), 0);
        }
    }
}

/// The same rule in local block production: the first failed candidate uses up the leeway, the
/// next candidate billed to the same account is refused before it runs, both permanently.
#[test]
fn prr012_produce_block_counts_leeway_overrun_and_refuses_the_next_candidate() {
    let mut env = build_e2e_env(ExecutionTier::Wasmi);
    deploy_direct(&mut env.ctrl, n("alice"), &build_spin_contract());
    const LEEWAY_US: u64 = 5_000;
    env.ctrl
        .set_subjective_cpu_leeway_us(LEEWAY_US as i32)
        .unwrap();
    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(PrivateKey::K1(env.eosio_sk));

    let first = sign_pack_trx(&env, vec![zero_cpu_spin_action(1)], &[env.zero_cpu_sk]);
    let second = sign_pack_trx(&env, vec![zero_cpu_spin_action(2)], &[env.zero_cpu_sk]);
    let produced = env
        .ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(env.genesis_slot.as_u32() + 1),
                expected_producer: Some(n("eosio")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![first, second],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .unwrap();
    assert!(produced.included_trx_ids.is_empty());
    assert_eq!(
        produced.rejected_transactions.len(),
        2,
        "{:?}",
        produced.rejected_transactions
    );
    let (ran, refused) = (
        &produced.rejected_transactions[0],
        &produced.rejected_transactions[1],
    );
    assert!(ran.permanent && refused.permanent, "{ran:?} / {refused:?}");
    assert!(
        !ran.reason.contains(LEEWAY_USED_UP),
        "the first candidate must run: {ran:?}"
    );
    assert!(
        refused.reason.contains(LEEWAY_USED_UP),
        "the second candidate must be refused up front: {refused:?}"
    );
    assert_eq!(zero_cpu_leeway_debt_us(&env), LEEWAY_US);
}

/// Regression for PR #127 review Finding 2: when subjective billing is enabled, `produce_block`
/// MUST exclude the candidate transaction's own pending speculative bill when computing its
/// production CPU cap, while STILL counting other pending transactions for the same account.
#[test]
fn prr012_produce_block_excludes_candidate_own_pending_subjective_bill() {
    use antelope_chain::{
        SpeculativeTrxOptions, SubjectiveBillingConfig, SubjectiveBillingLane,
        SubjectiveBillingUpdate,
    };

    let make_powerup = |env: &E2eEnv, iters: u32, nonce: u32| {
        let mut data = Vec::with_capacity(8);
        data.extend_from_slice(&iters.to_le_bytes());
        data.extend_from_slice(&nonce.to_le_bytes());
        sign_pack_trx(
            env,
            vec![Action {
                account: n("eosio"),
                name: n("powerup"),
                authorization: vec![PermissionLevel {
                    actor: n("zerocpu"),
                    permission: n("active"),
                }],
                data,
            }],
            &[env.zero_cpu_sk],
        )
    };

    // Part A: Zero-CPU renewal accepted speculatively with API subjective billing enabled is
    // included by `produce_block` even when leeway < 2 * pending_cpu_us (so double-counting its
    // own pending bill would starve and evict it).
    let mut env = build_e2e_env(ExecutionTier::Wasmi);
    let powerup_wasm = build_mock_powerup_contract(n("zerocpu"));
    deploy_direct(&mut env.ctrl, n("eosio"), &powerup_wasm);

    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(PrivateKey::K1(env.eosio_sk));

    // Warm WASM cache via an empty block (`eosio::onblock`) and verify zerocpu stays at 0 CPU.
    env.ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(env.genesis_slot.as_u32() + 1),
                expected_producer: Some(n("eosio")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .unwrap();
    assert_eq!(
        env.ctrl
            .state()
            .get_resource_limits(n("zerocpu").as_u64())
            .unwrap()
            .unwrap()
            .cpu_weight,
        0
    );

    // Calibrate a deterministic Wasmi loop taking ~10-20ms on this machine via dry_run.
    env.ctrl.set_max_transaction_time_us(150_000);
    env.ctrl
        .set_subjective_billing_config(SubjectiveBillingConfig {
            disable_subjective_api_billing: false,
            subjective_cpu_leeway_us: 150_000,
            ..SubjectiveBillingConfig::default()
        })
        .unwrap();
    let mut iters = 1_000u32;
    let dry_opts = SpeculativeTrxOptions {
        dry_run: true,
        ..SpeculativeTrxOptions::default()
    };
    for _ in 0..20 {
        // Take the fastest of three probes. A busy machine only ever makes a probe slower, so
        // one slow probe must not end the calibration with too few iterations (issue #164: the
        // real run then took under the 5 ms the assertions below need).
        let mut elapsed_us = u64::MAX;
        for nonce in 997..=999 {
            let probe = make_powerup(&env, iters, nonce);
            let trace = env
                .ctrl
                .push_transaction_speculative_with_options(&probe, None, &dry_opts)
                .expect("dry_run powerup calibration succeeds");
            elapsed_us = elapsed_us.min(u64::from(trace.receipt.expect("receipt").cpu_usage_us));
        }
        if elapsed_us >= 10_000 || iters >= 100_000_000 {
            break;
        }
        iters = iters.saturating_mul(2);
    }

    let api_opts = SpeculativeTrxOptions {
        subjective_billing_lane: SubjectiveBillingLane::Api,
        ..SpeculativeTrxOptions::default()
    };
    let tx_powerup = make_powerup(&env, iters, 1);
    let tx_powerup_id = tx_powerup.unpack_transaction().unwrap().id().unwrap();
    let spec_trace = env
        .ctrl
        .push_transaction_speculative_with_options(&tx_powerup, None, &api_opts)
        .expect("speculative powerup succeeds with API subjective billing enabled");
    let pending_us = u64::from(spec_trace.receipt.expect("receipt").cpu_usage_us);
    assert!(
        pending_us >= 5_000,
        "calibrated powerup should record >= 5ms pending CPU, got {pending_us}us"
    );
    assert_eq!(env.ctrl.subjective_billing().pending_transaction_count(), 1);
    let now_us = env
        .spec
        .timing
        .slot_to_timestamp_us(BlockSlot::new(env.genesis_slot.as_u32() + 2))
        .unwrap();
    assert_eq!(
        env.ctrl.subjective_billing().get_subjective_bill_for_lane(
            SubjectiveBillingLane::Api,
            n("zerocpu"),
            now_us
        ),
        pending_us
    );
    assert_eq!(
        env.ctrl
            .subjective_billing()
            .get_subjective_bill_for_lane_excluding_tx(
                SubjectiveBillingLane::Api,
                n("zerocpu"),
                now_us,
                Some(tx_powerup_id),
            ),
        0,
        "excluding candidate's own trx_id must remove its own pending bill"
    );

    // Set leeway strictly below `2 * pending_us` (1.7x pending_us): without excluding its own
    // pending bill, production would cap it at `0 - pending_us + 1.7*pending_us = 0.7*pending_us`
    // and permanently evict it; with exclusion it gets the full `1.7*pending_us` leeway.
    let tight_leeway_us = i32::try_from((pending_us.saturating_mul(17) / 10).min(150_000)).unwrap();
    env.ctrl
        .update_subjective_billing(&SubjectiveBillingUpdate {
            subjective_cpu_leeway_us: Some(tight_leeway_us),
            ..SubjectiveBillingUpdate::default()
        })
        .unwrap();
    assert_eq!(
        env.ctrl
            .state()
            .get_resource_limits(n("zerocpu").as_u64())
            .unwrap()
            .unwrap()
            .cpu_weight,
        0,
        "zerocpu must still have 0 CPU immediately before produce_block"
    );

    let prod = env
        .ctrl
        .produce_block_with_pre_recovered_and_lanes(
            ProduceBlockRequest {
                slot: BlockSlot::new(env.genesis_slot.as_u32() + 2),
                expected_producer: Some(n("eosio")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![tx_powerup],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &[],
            &[SubjectiveBillingLane::Api],
            &signer,
            None,
        )
        .unwrap();
    assert!(
        prod.rejected_transactions.is_empty(),
        "candidate must not be evicted by its own pending subjective bill: {:?}",
        prod.rejected_transactions
    );
    assert_eq!(prod.included_trx_ids, vec![tx_powerup_id]);
    assert_eq!(env.ctrl.subjective_billing().pending_transaction_count(), 0);
    assert_eq!(
        env.ctrl
            .state()
            .get_resource_limits(n("zerocpu").as_u64())
            .unwrap()
            .unwrap()
            .cpu_weight,
        100_000
    );

    // Part B: A DIFFERENT pending transaction (`tx_other`) for `zerocpu` MUST still be counted
    // during `produce_block` when evaluating `tx_second`.
    let mut env2 = build_e2e_env(ExecutionTier::Wasmi);
    deploy_direct(&mut env2.ctrl, n("eosio"), &powerup_wasm);
    env2.ctrl
        .set_subjective_billing_config(SubjectiveBillingConfig {
            disable_subjective_api_billing: false,
            subjective_cpu_leeway_us: 31_000,
            ..SubjectiveBillingConfig::default()
        })
        .unwrap();

    let tx_other = make_powerup(&env2, 1, 10);
    let spec_other = env2
        .ctrl
        .push_transaction_speculative_with_options(&tx_other, None, &api_opts)
        .expect("tx_other succeeds speculatively");
    let pending_other_us = u64::from(spec_other.receipt.expect("receipt").cpu_usage_us);
    assert!(pending_other_us >= 100);

    // Lower leeway to exact `pending_other_us`: for any OTHER candidate `tx_second`,
    // `avail (0) - pending_other_us + leeway (pending_other_us) == 0 < min_cpu (100)`.
    env2.ctrl
        .update_subjective_billing(&SubjectiveBillingUpdate {
            subjective_cpu_leeway_us: Some(i32::try_from(pending_other_us).unwrap()),
            ..SubjectiveBillingUpdate::default()
        })
        .unwrap();

    let tx_second = make_powerup(&env2, 1, 11);
    let mut signer2 = LocalKeyStore::new();
    signer2.insert_block_key(PrivateKey::K1(env2.eosio_sk));
    let prod2 = env2
        .ctrl
        .produce_block_with_pre_recovered_and_lanes(
            ProduceBlockRequest {
                slot: BlockSlot::new(env2.genesis_slot.as_u32() + 1),
                expected_producer: Some(n("eosio")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![tx_second],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &[],
            &[SubjectiveBillingLane::Api],
            &signer2,
            None,
        )
        .unwrap();
    assert!(prod2.included_trx_ids.is_empty());
    assert_eq!(prod2.rejected_transactions.len(), 1);
    assert!(
        prod2.rejected_transactions[0].permanent,
        "other pending tx's subjective bill must still reject tx_second permanently: {:?}",
        prod2.rejected_transactions[0]
    );
    assert!(
        prod2.rejected_transactions[0]
            .reason
            .contains("account CPU limit after subjective billing"),
        "expected subjective billing rejection from tx_other, got {:?}",
        prod2.rejected_transactions[0]
    );
    assert_eq!(
        env2.ctrl
            .state()
            .get_resource_limits(n("zerocpu").as_u64())
            .unwrap()
            .unwrap()
            .cpu_weight,
        0
    );

    // Part C: Two back-to-back speculative transactions (`tx_1`, `tx_2`) from the SAME finite-CPU
    // account (`alice`) included in the SAME `produce_block` with `leeway == 0`: once `tx_1` is
    // objectively billed in the pending block, `tx_2` MUST NOT double-count `tx_1`'s pending bill.
    let mut env3 = build_e2e_env(ExecutionTier::Wasmi);
    let work_wasm = wat::parse_str(
        r#"(module
             (import "env" "action_data_size" (func $action_data_size (result i32)))
             (import "env" "read_action_data" (func $read_action_data (param i32 i32) (result i32)))
             (memory (export "memory") 1)
             (func (export "apply") (param i64 i64 i64)
               (local $iters i32)
               (if (i32.ge_u (call $action_data_size) (i32.const 4))
                 (then
                   (drop (call $read_action_data (i32.const 0) (i32.const 4)))
                   (local.set $iters (i32.load (i32.const 0)))
                   (block $done
                     (loop $spin
                       (br_if $done (i32.eqz (local.get $iters)))
                       (local.set $iters (i32.sub (local.get $iters) (i32.const 1)))
                       (br $spin)))))))"#,
    )
    .expect("valid WAT");
    deploy_direct(&mut env3.ctrl, n("bob"), &work_wasm);

    let make_work = |env: &E2eEnv, loop_iters: u32, nonce: u32| {
        let mut data = Vec::with_capacity(8);
        data.extend_from_slice(&loop_iters.to_le_bytes());
        data.extend_from_slice(&nonce.to_le_bytes());
        sign_pack_trx(
            env,
            vec![Action {
                account: n("bob"),
                name: n("work"),
                authorization: vec![PermissionLevel {
                    actor: n("alice"),
                    permission: n("active"),
                }],
                data,
            }],
            &[env.alice_sk],
        )
    };

    // Warm WASM cache on `env3`, then push `tx_1` speculatively to record its exact pending bill.
    env3.ctrl.set_max_transaction_time_us(150_000);
    let probe_tx = make_work(&env3, 1, 900);
    let _ = env3
        .ctrl
        .push_transaction_speculative_with_options(&probe_tx, None, &dry_opts)
        .expect("warmup dry_run succeeds");

    env3.ctrl
        .set_subjective_billing_config(SubjectiveBillingConfig {
            disable_subjective_api_billing: false,
            subjective_cpu_leeway_us: 0,
            ..SubjectiveBillingConfig::default()
        })
        .unwrap();

    let tx_1 = make_work(&env3, iters, 1);
    let tx_2 = make_work(&env3, 0, 2);
    let tx_1_id = tx_1.unpack_transaction().unwrap().id().unwrap();
    let tx_2_id = tx_2.unpack_transaction().unwrap().id().unwrap();
    let t1_trace = env3
        .ctrl
        .push_transaction_speculative_with_options(&tx_1, None, &api_opts)
        .expect("tx_1 succeeds speculatively");
    let t1_pending_us = u64::from(t1_trace.receipt.expect("receipt").cpu_usage_us);
    assert!(
        t1_pending_us >= 5_000,
        "expected calibrated tx_1 pending bill >= 5ms, got {t1_pending_us}us"
    );

    // Give `alice` exact objective CPU `avail = 1.6 * t1_pending_us`:
    // `avail = (virtual_cpu_limit * window * cpu_weight) / total_cpu_weight`.
    // With `virtual_cpu_limit = 200_000` and `window = 172_800`, setting
    // `total_cpu_weight = 200_000 * 172_800` makes `avail == cpu_weight` microseconds.
    // Because `t1_pending_us < target_avail_us < 2 * t1_pending_us`, double-counting `tx_1`'s
    // pending bill after `tx_1` is objectively billed in the block would starve and evict `tx_2`.
    let target_avail_us = t1_pending_us.saturating_mul(16) / 10;
    let mut rls = env3
        .ctrl
        .state()
        .get_resource_limits_state()
        .unwrap()
        .unwrap();
    rls.total_cpu_weight = 200_000u64 * 172_800u64;
    env3.ctrl
        .state_mut()
        .put_resource_limits_state(&rls)
        .unwrap();
    env3.ctrl
        .state_mut()
        .put_resource_limits(&ResourceLimitsRow {
            owner: n("alice").as_u64(),
            net_weight: -1,
            cpu_weight: target_avail_us as i64,
            ram_bytes: -1,
        })
        .unwrap();
    assert!(t1_pending_us * 2 > target_avail_us);

    env3.ctrl
        .push_transaction_speculative_with_options(&tx_2, None, &api_opts)
        .expect("tx_2 succeeds speculatively in remaining avail");
    assert_eq!(
        env3.ctrl.subjective_billing().pending_transaction_count(),
        2
    );

    let mut signer3 = LocalKeyStore::new();
    signer3.insert_block_key(PrivateKey::K1(env3.eosio_sk));
    let prod3 = env3
        .ctrl
        .produce_block_with_pre_recovered_and_lanes(
            ProduceBlockRequest {
                slot: BlockSlot::new(env3.genesis_slot.as_u32() + 1),
                expected_producer: Some(n("eosio")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![tx_1, tx_2],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &[],
            &[SubjectiveBillingLane::Api, SubjectiveBillingLane::Api],
            &signer3,
            None,
        )
        .unwrap();
    assert!(
        prod3.rejected_transactions.is_empty(),
        "both tx_1 and tx_2 must be included without double-counting tx_1's pending bill: {:?}",
        prod3.rejected_transactions
    );
    assert_eq!(prod3.included_trx_ids, vec![tx_1_id, tx_2_id]);
    assert_eq!(
        env3.ctrl.subjective_billing().pending_transaction_count(),
        0
    );
}

/// Builds a WASM contract that:
/// 1. `itr = db_find_i64(receiver, receiver, tbl, 1)` (expected `0`),
/// 2. `db_remove_i64(itr)`,
/// 3. `memory.grow(-1)` (triggers `NegativeMemoryGrowFallback` on Winch!),
/// 4. Writes `itr` (`i32` LE) to `set_action_return_value`.
fn build_prr019_neggrow_contract(tbl: Name) -> Vec<u8> {
    let mut wasm = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
    // Types:
    //  0: (i64, i64, i64) -> ()                     apply
    //  1: (i64, i64, i64, i64) -> (i32)             db_find_i64
    //  2: (i32) -> ()                               db_remove_i64
    //  3: (i32, i32) -> ()                          set_action_return_value
    let mut ty = Vec::new();
    push_u32_leb(&mut ty, 4);
    ty.extend_from_slice(&[0x60, 3, 0x7E, 0x7E, 0x7E, 0]);
    ty.extend_from_slice(&[0x60, 4, 0x7E, 0x7E, 0x7E, 0x7E, 1, 0x7F]);
    ty.extend_from_slice(&[0x60, 1, 0x7F, 0]);
    ty.extend_from_slice(&[0x60, 2, 0x7F, 0x7F, 0]);
    push_wasm_sec(&mut wasm, 1, &ty);

    // Imports: 0=db_find_i64, 1=db_remove_i64, 2=set_action_return_value
    let mut imp = Vec::new();
    push_u32_leb(&mut imp, 3);
    for (name, tidx) in [
        ("db_find_i64", 1u32),
        ("db_remove_i64", 2),
        ("set_action_return_value", 3),
    ] {
        push_wasm_str(&mut imp, "env");
        push_wasm_str(&mut imp, name);
        imp.push(0x00);
        push_u32_leb(&mut imp, tidx);
    }
    push_wasm_sec(&mut wasm, 2, &imp);

    // Function 3: apply (type 0)
    push_wasm_sec(&mut wasm, 3, &[1, 0]);
    // Memory: 2 pages initial
    push_wasm_sec(&mut wasm, 5, &[1, 0x00, 2]);
    // Exports
    let mut exp = vec![2];
    push_wasm_str(&mut exp, "apply");
    exp.extend_from_slice(&[0x00, 3]);
    push_wasm_str(&mut exp, "memory");
    exp.extend_from_slice(&[0x02, 0]);
    push_wasm_sec(&mut wasm, 7, &exp);

    // Body (1 local: i32 `itr` at index 3):
    let mut ops = Vec::new();
    // itr = db_find_i64(local 0, local 0, tbl, 1)
    ops.extend_from_slice(&[0x20, 0, 0x20, 0, 0x42]);
    push_i64_leb(&mut ops, tbl.as_u64() as i64);
    ops.push(0x42);
    push_i64_leb(&mut ops, 1);
    ops.extend_from_slice(&[0x10, 0, 0x22, 3]); // call 0, local.tee 3
    // db_remove_i64(itr)
    ops.extend_from_slice(&[0x10, 1]);
    // drop(memory.grow(-1))
    ops.push(0x41);
    push_i32_leb(&mut ops, -1);
    ops.extend_from_slice(&[0x40, 0x00, 0x1A]); // memory.grow 0; drop
    // mem[0..4] = itr
    ops.extend_from_slice(&[0x41, 0, 0x20, 3, 0x36, 2, 0]);
    // set_action_return_value(0, 4)
    ops.extend_from_slice(&[0x41, 0, 0x41, 4, 0x10, 2, 0x0B]);

    let mut body = vec![1, 1, 0x7F]; // 1 local group: 1x i32
    body.extend_from_slice(&ops);
    let mut code = vec![1];
    push_u32_leb(&mut code, body.len() as u32);
    code.extend_from_slice(&body);
    push_wasm_sec(&mut wasm, 10, &code);
    wasm
}

#[test]
fn prr019_negative_memory_grow_fallback_restores_iterator_cache_on_winch() {
    let tbl = n("rows");
    let wasm = build_prr019_neggrow_contract(tbl);

    let run_on_tier = |tier: ExecutionTier, wasm_bytes: Vec<u8>| -> i32 {
        // Spawn with a 16 MiB OS stack so Winch runs natively (`stack_fallback_count == 0`,
        // PRR-075) and ACTUALLY triggers the `NegativeMemoryGrowFallback` retry path!
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                let mut env = build_e2e_env(tier);
                let alice = n("alice");
                deploy_direct(&mut env.ctrl, alice, &wasm_bytes);
                // Seed row pk=1 AND account `ram_usage` so `db_remove_i64` refunds RAM cleanly!
                let deltas = env
                    .ctrl
                    .state_mut()
                    .kv_store(
                        alice.as_u64(),
                        alice.as_u64(),
                        tbl.as_u64(),
                        alice.as_u64(),
                        1,
                        b"val",
                    )
                    .unwrap();
                let total_ram: u64 = deltas
                    .as_slice()
                    .iter()
                    .map(|d| u64::try_from(d.delta.max(0)).unwrap())
                    .sum();
                let mut ru = env
                    .ctrl
                    .state()
                    .get_resource_usage(alice.as_u64())
                    .unwrap()
                    .unwrap();
                ru.ram_usage = ru.ram_usage.saturating_add(total_ram);
                env.ctrl.state_mut().put_resource_usage(&ru).unwrap();

                let packed = sign_pack_trx(
                    &env,
                    vec![Action {
                        account: alice,
                        name: n("test"),
                        authorization: vec![PermissionLevel {
                            actor: alice,
                            permission: n("active"),
                        }],
                        data: vec![],
                    }],
                    &[env.alice_sk],
                );
                let trace = env
                    .ctrl
                    .push_transaction_speculative(&packed, false)
                    .expect("neggrow fallback tx must succeed");
                i32::from_le_bytes(
                    trace.action_traces[0].return_value[0..4]
                        .try_into()
                        .expect("4-byte itr"),
                )
            })
            .expect("spawn 16 MiB stack thread")
            .join()
            .expect("tier thread join")
    };

    let wasmi_itr = run_on_tier(ExecutionTier::Wasmi, wasm.clone());
    let winch_itr = run_on_tier(ExecutionTier::Winch, wasm);
    assert_eq!(wasmi_itr, 0, "Wasmi must return itr=0");
    assert_eq!(
        winch_itr, 0,
        "PRR-019: Winch NegativeMemoryGrowFallback retry must restore iterator cache and return itr=0, not 1!"
    );
}

/// Builds a contract for `PRR-020`:
/// - `alice` calls `require_recipient(bob)` on action `first` or `second`.
/// - `bob` (notified receiver!) sends inline action `carol::ping` (authorized by `bob@active`)
///   ONLY when notified of `alice::first`.
fn build_prr020_alice_contract(bob: Name) -> Vec<u8> {
    let mut wasm = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
    // types: 0=(i64,i64,i64)->(), 1=(i64)->()
    push_wasm_sec(
        &mut wasm,
        1,
        &[2, 0x60, 3, 0x7E, 0x7E, 0x7E, 0, 0x60, 1, 0x7E, 0],
    );
    let mut imp = vec![1];
    push_wasm_str(&mut imp, "env");
    push_wasm_str(&mut imp, "require_recipient");
    imp.extend_from_slice(&[0x00, 1]);
    push_wasm_sec(&mut wasm, 2, &imp);
    push_wasm_sec(&mut wasm, 3, &[1, 0]);
    push_wasm_sec(&mut wasm, 5, &[1, 0x00, 1]);
    let mut exp = vec![2];
    push_wasm_str(&mut exp, "apply");
    exp.extend_from_slice(&[0x00, 1]);
    push_wasm_str(&mut exp, "memory");
    exp.extend_from_slice(&[0x02, 0]);
    push_wasm_sec(&mut wasm, 7, &exp);
    // require_recipient(bob)
    let mut ops = vec![0x42];
    push_i64_leb(&mut ops, bob.as_u64() as i64);
    ops.extend_from_slice(&[0x10, 0, 0x0B]);
    let mut body = vec![0];
    body.extend_from_slice(&ops);
    let mut code = vec![1];
    push_u32_leb(&mut code, body.len() as u32);
    code.extend_from_slice(&body);
    push_wasm_sec(&mut wasm, 10, &code);
    wasm
}

fn build_prr020_bob_contract(first_action: Name, inline_payload: &[u8]) -> Vec<u8> {
    let mut wasm = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
    // types: 0=(i64,i64,i64)->(), 1=(i32,i32)->()
    push_wasm_sec(
        &mut wasm,
        1,
        &[2, 0x60, 3, 0x7E, 0x7E, 0x7E, 0, 0x60, 2, 0x7F, 0x7F, 0],
    );
    let mut imp = vec![1];
    push_wasm_str(&mut imp, "env");
    push_wasm_str(&mut imp, "send_inline");
    imp.extend_from_slice(&[0x00, 1]);
    push_wasm_sec(&mut wasm, 2, &imp);
    push_wasm_sec(&mut wasm, 3, &[1, 0]);
    push_wasm_sec(&mut wasm, 5, &[1, 0x00, 1]);
    let mut exp = vec![2];
    push_wasm_str(&mut exp, "apply");
    exp.extend_from_slice(&[0x00, 1]);
    push_wasm_str(&mut exp, "memory");
    exp.extend_from_slice(&[0x02, 0]);
    push_wasm_sec(&mut wasm, 7, &exp);
    // if (action == first_action) { send_inline(0, inline_payload.len()) }
    let mut ops = vec![0x20, 2, 0x42];
    push_i64_leb(&mut ops, first_action.as_u64() as i64);
    ops.extend_from_slice(&[0x51, 0x04, 0x40, 0x41, 0, 0x41]);
    push_i32_leb(&mut ops, inline_payload.len() as i32);
    ops.extend_from_slice(&[0x10, 0, 0x0B, 0x0B]);
    let mut body = vec![0];
    body.extend_from_slice(&ops);
    let mut code = vec![1];
    push_u32_leb(&mut code, body.len() as u32);
    code.extend_from_slice(&body);
    push_wasm_sec(&mut wasm, 10, &code);
    // data segment at offset 0 = inline_payload
    let mut data = vec![1, 0, 0x41, 0, 0x0B];
    push_u32_leb(&mut data, inline_payload.len() as u32);
    data.extend_from_slice(inline_payload);
    push_wasm_sec(&mut wasm, 11, &data);
    wasm
}

#[test]
fn prr020_multi_action_notify_and_inline_from_notify_match_spring_ordinals() {
    let mut env = build_e2e_env(ExecutionTier::Wasmi);
    let alice = n("alice");
    let bob = n("bob");
    let carol = n("carol");

    let inline_act = Action {
        account: carol,
        name: n("ping"),
        authorization: vec![PermissionLevel {
            actor: bob,
            permission: n("active"),
        }],
        data: vec![],
    };
    let inline_bytes = inline_act.to_fc_bytes().unwrap();

    deploy_direct(&mut env.ctrl, alice, &build_prr020_alice_contract(bob));
    deploy_direct(
        &mut env.ctrl,
        bob,
        &build_prr020_bob_contract(n("first"), &inline_bytes),
    );

    // 2 top-level actions on `alice`:
    //   Spring pre-schedules top-level actions FIRST:
    //     ordinal 1: alice::first (creator=0, closest_unnotified=0)
    //     ordinal 2: alice::second (creator=0, closest_unnotified=0)
    //   Then executes ordinal 1 (`alice::first`):
    //     - calls `require_recipient(bob)` -> ordinal 3 (creator=1, closest_unnotified=1)
    //     - executes ordinal 3 (`bob` notify of `alice::first`):
    //       - calls `send_inline(carol::ping)` -> ordinal 4 (creator=3, closest_unnotified=1 — NOT 3!!)
    //     - executes ordinal 4 (`carol::ping`)
    //   Then executes ordinal 2 (`alice::second`):
    //     - calls `require_recipient(bob)` -> ordinal 5 (creator=2, closest_unnotified=2)
    //   `action_traces` MUST be in ordinal order `[1, 2, 3, 4, 5]`!
    let packed = sign_pack_trx(
        &env,
        vec![
            Action {
                account: alice,
                name: n("first"),
                authorization: vec![PermissionLevel {
                    actor: alice,
                    permission: n("active"),
                }],
                data: vec![],
            },
            Action {
                account: alice,
                name: n("second"),
                authorization: vec![PermissionLevel {
                    actor: alice,
                    permission: n("active"),
                }],
                data: vec![],
            },
        ],
        &[env.alice_sk],
    );

    let trace = env
        .ctrl
        .push_transaction_speculative(&packed, false)
        .expect("PRR-020 multi-action tx must succeed");
    let ts = &trace.action_traces;
    assert_eq!(ts.len(), 5, "expected 5 action traces, got {ts:?}");

    let summary: Vec<(u32, u32, u32, Name, Name)> = ts
        .iter()
        .map(|t| {
            (
                t.action_ordinal,
                t.creator_action_ordinal,
                t.closest_unnotified_ancestor_action_ordinal,
                t.receiver,
                t.act.name,
            )
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            (1, 0, 0, alice, n("first")),
            (2, 0, 0, alice, n("second")),
            (3, 1, 1, bob, n("first")),
            (4, 3, 1, carol, n("ping")), // closest_unnotified == 1 (alice::first), creator == 3 (bob notify)!
            (5, 2, 2, bob, n("second")),
        ],
        "PRR-020: action ordinals, ancestor links, and trace ordering must match Spring bit-for-bit!"
    );
}

/// Finite busy-loop WASM contract (`iters` iterations) for verifying that deterministic
/// `apply_block` (`ValidateReceipt`) ignores local wall-clock deadlines while speculative
/// admission strictly enforces `max_transaction_time_us`.
fn build_finite_busy_contract(iters: i32) -> Vec<u8> {
    let mut wasm = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
    push_wasm_sec(&mut wasm, 1, &[1, 0x60, 3, 0x7E, 0x7E, 0x7E, 0]);
    push_wasm_sec(&mut wasm, 3, &[1, 0]);
    push_wasm_sec(&mut wasm, 5, &[1, 0x00, 1]);
    let mut exp = vec![2];
    push_wasm_str(&mut exp, "apply");
    exp.extend_from_slice(&[0x00, 0]);
    push_wasm_str(&mut exp, "memory");
    exp.extend_from_slice(&[0x02, 0]);
    push_wasm_sec(&mut wasm, 7, &exp);
    // local 3: i32 = iters; loop { local 3 -= 1; br_if 0 (local 3 > 0) }
    let mut ops = vec![0x41];
    push_i32_leb(&mut ops, iters);
    ops.extend_from_slice(&[
        0x21, 3, // local.set 3
        0x03, 0x40, // loop
        0x20, 3, // local.get 3
        0x41, 1,    // i32.const 1
        0x6B, // i32.sub
        0x22, 3, // local.tee 3
        0x0D, 0x00, // br_if 0
        0x0B, // end loop
        0x0B, // end func
    ]);
    let mut body = vec![1, 1, 0x7F];
    body.extend_from_slice(&ops);
    let mut code = vec![1];
    push_u32_leb(&mut code, body.len() as u32);
    code.extend_from_slice(&body);
    push_wasm_sec(&mut wasm, 10, &code);
    wasm
}

#[test]
fn validate_receipt_block_apply_ignores_local_wall_clock_deadline() {
    // 30_000 iterations finishes well inside the 150 ms `max_transaction_cpu_usage` budget even
    // under contended debug CI runners while still easily exceeding a 1 us speculative deadline.
    let wasm = build_finite_busy_contract(30_000);
    let alice = n("alice");

    // Producer produces a valid block carrying a real finite-loop tx.
    let mut prod = build_e2e_env(ExecutionTier::Wasmi);
    deploy_direct(&mut prod.ctrl, alice, &wasm);
    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(PrivateKey::K1(prod.eosio_sk));
    let packed = sign_pack_trx(
        &prod,
        vec![Action {
            account: alice,
            name: n("busy"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: n("active"),
            }],
            data: vec![],
        }],
        &[prod.alice_sk],
    );
    let produced = prod
        .ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(prod.genesis_slot.as_u32() + 1),
                expected_producer: Some(n("eosio")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![packed.clone()],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: Some(200_000),
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("producer must include finite busy tx");
    assert_eq!(produced.signed_block.transactions.len(), 1);

    // Validator with a 1-microsecond subjective limit MUST still reject the tx speculatively
    // (PRR-012) AND MUST still accept the signed block during consensus `apply_block`
    // (Spring `explicit_billed_cpu_time == true`: wall clock never fails block validation).
    let mut val = build_e2e_env(ExecutionTier::Wasmi);
    deploy_direct(&mut val.ctrl, alice, &wasm);
    val.ctrl.set_max_transaction_time_us(1);

    let spec_err = val
        .ctrl
        .push_transaction_speculative(&packed, false)
        .expect_err("speculative 1us limit must reject finite busy tx");
    let spec_msg = spec_err.to_string();
    assert!(
        spec_msg.contains("tx_cpu_usage_exceeded")
            && spec_msg.contains("reached node configured max-transaction-time 1us"),
        "expected node max-transaction-time rejection, got: {spec_msg}"
    );

    let applied = val
        .ctrl
        .apply_block_detailed(&produced.raw_signed_block)
        .expect("consensus apply_block must ignore local wall-clock deadline");
    assert_eq!(
        applied.outcome.block_num,
        produced.detailed.outcome.block_num
    );
}

#[test]
fn prr054_defer_lib_commit_orders_block_log_before_state_finalization() {
    use antelope_crypto::bls_sign;
    use antelope_primitives::{DynamicBitset, Qc, QcSig, WireBlsSignature};

    let mut prod = build_e2e_env(ExecutionTier::Wasmi);
    let mut val = build_e2e_env(ExecutionTier::Wasmi);
    val.ctrl.set_defer_lib_commit(true);
    assert_eq!(val.ctrl.committed_lib_block_num(), 100);

    let fin_sk = bls_secret_key_from_seed(b"prr-e2e-finalizer-seed-000000001").unwrap();
    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(PrivateKey::K1(prod.eosio_sk));

    // Produce 3 consecutive blocks carrying strong 1-of-1 QCs so Savanna 2-chain finality
    // advances LIB from 100 -> 101 (at block 103).
    let mut prev_qc: Option<Qc> = None;
    let mut raw_blocks = Vec::new();
    for step in 1..=3u32 {
        let produced = prod
            .ctrl
            .produce_block(
                ProduceBlockRequest {
                    slot: BlockSlot::new(prod.genesis_slot.as_u32() + step),
                    expected_producer: Some(n("eosio")),
                    qc: prev_qc.take(),
                    qc_proof: None,
                    candidate_transactions: vec![],
                    additional_protocol_feature_activations: vec![],
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &signer,
                None,
            )
            .expect("produce block");
        let bls_sig = bls_sign(&fin_sk, produced.detailed.strong_digest.as_bytes()).unwrap();
        let mut bits = DynamicBitset::new(1);
        bits.set(0, true);
        prev_qc = Some(Qc {
            block_num: produced.detailed.outcome.block_num,
            active_policy_sig: QcSig {
                strong_votes: Some(bits),
                weak_votes: None,
                sig: WireBlsSignature(*bls_sig.as_bytes()),
            },
            pending_policy_sig: None,
        });
        raw_blocks.push(produced.raw_signed_block);
    }

    let mut latest_lib = 100u32;
    for raw in &raw_blocks {
        let applied = val.ctrl.apply_block_detailed(raw).expect("apply block");
        latest_lib = applied.outcome.last_irreversible_block_num;
        // With `set_defer_lib_commit(true)`, finalized state MUST NOT advance inside `apply_block`!
        assert_eq!(val.ctrl.committed_lib_block_num(), 100);
    }
    assert!(
        latest_lib >= 101,
        "2-chain Savanna QCs must advance LIB >= 101, got {latest_lib}"
    );
    assert_eq!(val.ctrl.committed_lib_block_num(), 100);

    // After the node durably appends & fsyncs blocks <= `latest_lib` to its block log,
    // `commit_irreversible_up_to` clamps cleanly to verified LIB and advances state.
    let committed = val
        .ctrl
        .commit_irreversible_up_to(999_999, true)
        .expect("commit deferred LIB");
    assert_eq!(committed, latest_lib);
    assert_eq!(val.ctrl.committed_lib_block_num(), latest_lib);
}

#[test]
fn prr058_controller_rejects_incomplete_snapshot_load_and_prr075_stack_helper() {
    use antelope_chain::{
        DEFAULT_EXECUTION_THREAD_STACK_BYTES, required_execution_thread_stack_bytes,
    };
    use antelope_state::{
        DurabilityMode, FinalizedBackend, META_SNAPSHOT_LOADING_KEY, StorageSlot, StorageWriteOp,
    };
    use antelope_wasm_frontend::WasmConfig;

    // PRR-075 re-export check: covers Spring (251) and Vaulta (1024) without a direct wasmtime dep.
    assert_eq!(DEFAULT_EXECUTION_THREAD_STACK_BYTES, 32 * 1024 * 1024);
    let spring_stack = required_execution_thread_stack_bytes(&WasmConfig::SPRING_DEFAULT);
    let vaulta_cfg = WasmConfig {
        max_call_depth: 1024,
        ..WasmConfig::SPRING_DEFAULT
    };
    let vaulta_stack = required_execution_thread_stack_bytes(&vaulta_cfg);
    assert!(spring_stack >= 8 * 1024 * 1024, "spring={spring_stack}");
    assert!(vaulta_stack >= 24 * 1024 * 1024, "vaulta={vaulta_stack}");
    assert!(vaulta_stack <= DEFAULT_EXECUTION_THREAD_STACK_BYTES);

    // PRR-058 controller bootstrap guard: refuses to open a backend with META_SNAPSHOT_LOADING_KEY.
    let backend = MemBackend::new();
    backend
        .apply_batch(
            &[StorageWriteOp::Put {
                slot: StorageSlot::SnapshotMeta,
                key: META_SNAPSHOT_LOADING_KEY.to_vec(),
                value: b"in_progress".to_vec(),
            }],
            Some(DurabilityMode::Durable),
        )
        .unwrap();
    let state = ChainState::with_backend(backend, ReversibleLimits::default());
    let spec = build_e2e_env(ExecutionTier::Wasmi).spec;
    let err = match SavannaChainController::from_chain_state(spec, state) {
        Ok(_) => panic!("controller must reject incomplete snapshot load"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("incomplete v8 snapshot load"),
        "unexpected error: {err}"
    );
}

// ============================================================================
// Phase 0 PRR Milestone 4 Core Hardening Regression Tests
// (A1 PRR-087, A2 PRR-088, B1 PRR-061, B2 PRR-059, B3 PRR-012,
//  C PRR-067 / PRR-044 / PRR-045 / PRR-064)
// ============================================================================

/// Builds a WASM contract that stores a 4-byte marker `(val: u32)` into `(receiver, receiver, tbl, pk=1)`
/// via `db_store_i64` (payer = `receiver`) whenever `action == trigger_action`.
fn build_db_store_marker_contract(trigger_action: Name, tbl: Name, marker: u32) -> Vec<u8> {
    let mut wasm = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
    // types:
    //  0: (i64, i64, i64) -> ()                     apply(receiver, code, action)
    //  1: (i64, i64, i64, i64, i32, i32) -> (i32)   db_store_i64(scope, table, payer, id, data, len)
    let mut ty = Vec::new();
    push_u32_leb(&mut ty, 2);
    ty.extend_from_slice(&[0x60, 3, 0x7E, 0x7E, 0x7E, 0]);
    ty.extend_from_slice(&[0x60, 6, 0x7E, 0x7E, 0x7E, 0x7E, 0x7F, 0x7F, 1, 0x7F]);
    push_wasm_sec(&mut wasm, 1, &ty);

    let mut imp = vec![1];
    push_wasm_str(&mut imp, "env");
    push_wasm_str(&mut imp, "db_store_i64");
    imp.extend_from_slice(&[0x00, 1]);
    push_wasm_sec(&mut wasm, 2, &imp);

    push_wasm_sec(&mut wasm, 3, &[1, 0]);
    push_wasm_sec(&mut wasm, 5, &[1, 0x00, 1]);

    let mut exp = vec![2];
    push_wasm_str(&mut exp, "apply");
    exp.extend_from_slice(&[0x00, 1]);
    push_wasm_str(&mut exp, "memory");
    exp.extend_from_slice(&[0x02, 0]);
    push_wasm_sec(&mut wasm, 7, &exp);

    // if (action == trigger_action) { drop(db_store_i64(receiver, tbl, receiver, 1, 0, 4)) }
    let mut ops = vec![0x20, 2, 0x42];
    push_i64_leb(&mut ops, trigger_action.as_u64() as i64);
    ops.extend_from_slice(&[0x51, 0x04, 0x40]); // i64.eq; if
    ops.extend_from_slice(&[0x20, 0, 0x42]); // scope = receiver, table = tbl
    push_i64_leb(&mut ops, tbl.as_u64() as i64);
    ops.extend_from_slice(&[0x20, 0, 0x42, 1, 0x41, 0, 0x41, 4, 0x10, 0, 0x1A]); // payer=receiver, id=1, ptr=0, len=4, call 0, drop
    ops.extend_from_slice(&[0x0B, 0x0B]); // end if, end func

    let mut body = vec![0];
    body.extend_from_slice(&ops);
    let mut code = vec![1];
    push_u32_leb(&mut code, body.len() as u32);
    code.extend_from_slice(&body);
    push_wasm_sec(&mut wasm, 10, &code);

    let marker_bytes = marker.to_le_bytes();
    let mut data = vec![1, 0, 0x41, 0, 0x0B];
    push_u32_leb(&mut data, marker_bytes.len() as u32);
    data.extend_from_slice(&marker_bytes);
    push_wasm_sec(&mut wasm, 11, &data);
    wasm
}

/// Builds a WASM contract that traps deterministically (`unreachable`) whenever `action == trap_action`.
fn build_trap_on_action_contract(trap_action: Name) -> Vec<u8> {
    let mut wasm = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
    push_wasm_sec(&mut wasm, 1, &[1, 0x60, 3, 0x7E, 0x7E, 0x7E, 0]);
    push_wasm_sec(&mut wasm, 3, &[1, 0]);
    push_wasm_sec(&mut wasm, 5, &[1, 0x00, 1]);
    let mut exp = vec![2];
    push_wasm_str(&mut exp, "apply");
    exp.extend_from_slice(&[0x00, 0]);
    push_wasm_str(&mut exp, "memory");
    exp.extend_from_slice(&[0x02, 0]);
    push_wasm_sec(&mut wasm, 7, &exp);

    let mut ops = vec![0x20, 2, 0x42];
    push_i64_leb(&mut ops, trap_action.as_u64() as i64);
    ops.extend_from_slice(&[0x51, 0x04, 0x40, 0x00, 0x0B, 0x0B]); // if (act == trap_action) { unreachable }
    let mut body = vec![0];
    body.extend_from_slice(&ops);
    let mut code = vec![1];
    push_u32_leb(&mut code, body.len() as u32);
    code.extend_from_slice(&body);
    push_wasm_sec(&mut wasm, 10, &code);
    wasm
}

/// Builds a valid Savanna signed block on top of `env.ctrl`'s current head containing a single
/// `TransactionReceiptTrx::Id(trx_id)` receipt with caller-supplied `receipt_header`.
fn build_signed_block_with_scheduled_receipt(
    env: &E2eEnv,
    slot: BlockSlot,
    trx_id: Checksum256,
    receipt_header: antelope_primitives::TransactionReceiptHeader,
) -> Vec<u8> {
    use antelope_primitives::{
        IncrementalMerkleTree, SignedBlock, SignedBlockHeader, TransactionReceipt,
        TransactionReceiptTrx,
    };

    let receipt = TransactionReceipt {
        header: receipt_header,
        trx: TransactionReceiptTrx::Id(trx_id),
    };
    let mut trx_tree = IncrementalMerkleTree::default();
    trx_tree.append(receipt.digest().expect("receipt digest"));
    let transaction_mroot = trx_tree.root();

    let qc_claim = env.ctrl.header_state().latest_qc_claim();
    let header_finality_mroot = env
        .ctrl
        .header_state()
        .finality_mroot_claim_for(env.ctrl.valid_state(), qc_claim)
        .expect("compute finality_mroot_claim");
    let applied = env
        .ctrl
        .header_state()
        .build_next_header_state(
            antelope_finality::NextHeaderBuildInput {
                timestamp: slot,
                producer: n("eosio"),
                transaction_mroot,
                qc_claim,
                finality_mroot_claim: header_finality_mroot,
                new_protocol_feature_activations: vec![],
                new_proposer_policy: None,
                new_finalizer_policy: None,
            },
            &env.spec.timing,
        )
        .expect("build next savanna header");

    let producer_signature =
        WireSignature::K1(sign_k1_compact(&env.eosio_sk, &applied.block_id).expect("sign block"));
    let signed_block = SignedBlock {
        signed_header: SignedBlockHeader {
            header: applied.state.header().clone(),
            producer_signature,
        },
        transactions: vec![receipt],
        block_extensions: vec![],
    };
    signed_block.to_fc_bytes().expect("encode signed block")
}

#[test]
fn prr087_onblock_unbounded_and_deterministic_vs_nondeterministic_classification() {
    use std::time::{Duration, Instant};

    let mut signer = LocalKeyStore::new();

    // 1. Producer with an already-expired `production_deadline` MUST STILL execute `eosio::onblock`
    //    to completion (unbounded!), mutating `eosio` contract state, while deferring candidate txs.
    let mut env = build_e2e_env(ExecutionTier::Wasmi);
    signer.insert_block_key(PrivateKey::K1(env.eosio_sk));
    let marker_tbl = n("onblk");
    deploy_direct(
        &mut env.ctrl,
        n("eosio"),
        &build_db_store_marker_contract(n("onblock"), marker_tbl, 0xCAFE_BABE),
    );
    let cand_tx = sign_pack_trx(
        &env,
        vec![Action {
            account: n("alice"),
            name: n("noop"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: vec![],
        }],
        &[env.alice_sk],
    );
    let past_deadline = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
    let produced = env
        .ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(env.genesis_slot.as_u32() + 1),
                expected_producer: Some(n("eosio")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![cand_tx],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: Some(past_deadline),
            },
            &signer,
            None,
        )
        .expect("expired production_deadline must not abort unbounded onblock");
    assert!(
        produced.detailed.onblock_trace.is_some(),
        "onblock must complete under expired production_deadline"
    );
    assert!(produced.detailed.onblock_error.is_none());
    let stored = env
        .ctrl
        .state()
        .kv_get(
            n("eosio").as_u64(),
            n("eosio").as_u64(),
            marker_tbl.as_u64(),
            1,
        )
        .unwrap()
        .expect("onblock marker row committed");
    assert_eq!(stored.value, 0xCAFE_BABEu32.to_le_bytes());
    assert!(produced.included_trx_ids.is_empty());
    assert_eq!(produced.rejected_transactions.len(), 1);
    assert!(!produced.rejected_transactions[0].permanent);

    // 2. Deterministically trapping `eosio::onblock`: producer rolls back `onblock`, records
    //    `onblock_error = Some(...)`, `onblock_trace = None`, signs cleanly, and validator agrees.
    let mut env_trap = build_e2e_env(ExecutionTier::Wasmi);
    let mut val_trap = build_e2e_env(ExecutionTier::Wasmi);
    let trap_wasm = build_trap_on_action_contract(n("onblock"));
    deploy_direct(&mut env_trap.ctrl, n("eosio"), &trap_wasm);
    deploy_direct(&mut val_trap.ctrl, n("eosio"), &trap_wasm);
    let trap_prod = env_trap
        .ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(env_trap.genesis_slot.as_u32() + 1),
                expected_producer: Some(n("eosio")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("deterministic onblock trap must roll back and still sign block");
    assert!(trap_prod.detailed.onblock_trace.is_none());
    assert!(trap_prod.detailed.onblock_trace_extras.is_none());
    assert!(
        trap_prod.detailed.onblock_error.is_some(),
        "PRR-087: deterministic onblock rollback must populate onblock_error"
    );
    let trap_applied = val_trap
        .ctrl
        .apply_block_detailed(&trap_prod.raw_signed_block)
        .expect("validator must accept block with deterministic onblock rollback");
    assert!(trap_applied.onblock_trace.is_none());
    assert!(trap_applied.onblock_error.is_some());

    // 3. Non-deterministic `onblock` failure (corrupt WASM bytecode failing frontend/engine prep):
    //    MUST abort block production (`Err`) and leave head & state completely untouched!
    let mut env_corrupt = build_e2e_env(ExecutionTier::Wasmi);
    deploy_direct(&mut env_corrupt.ctrl, n("eosio"), b"not-valid-wasm-bytes");
    let head_before = env_corrupt.ctrl.head();
    let err = env_corrupt
        .ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(env_corrupt.genesis_slot.as_u32() + 1),
                expected_producer: Some(n("eosio")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect_err("PRR-087: non-deterministic onblock failure must abort block production");
    assert!(
        err.to_string().contains("WASM") || err.to_string().contains("ValidationFailed"),
        "unexpected non-deterministic onblock error: {err}"
    );
    assert_eq!(env_corrupt.ctrl.head(), head_before);
}

#[test]
fn prr088_scheduled_transaction_receipt_id_full_state_machine() {
    use antelope_primitives::{TransactionReceiptHeader, TransactionStatus};
    use antelope_state::ram::generated_trx_billable_size;
    use antelope_state::types::GeneratedTransactionRow;

    let alice = n("alice");
    let bob = n("bob");
    let body_tbl = n("dbody");
    let err_tbl = n("derr");

    // Helper: seed a GeneratedTransactionRow + matching payer RAM usage so GTO removal refunds cleanly.
    let seed_gto = |ctrl: &mut SavannaChainController<MemBackend>,
                    trx: &Transaction,
                    sender: Name,
                    payer: Name,
                    published: i64,
                    delay_until: i64,
                    expiration: i64|
     -> (Checksum256, u64) {
        let trx_id = trx.id().unwrap();
        let packed = trx.to_fc_bytes().unwrap();
        let billable = generated_trx_billable_size(packed.len());
        ctrl.state_mut()
            .put_generated_transaction(&GeneratedTransactionRow {
                trx_id: *trx_id.as_bytes(),
                sender: sender.as_u64(),
                sender_id: 42,
                payer: payer.as_u64(),
                delay_until,
                expiration,
                published,
                packed_trx: packed,
            })
            .unwrap();
        if !payer.is_empty() {
            let mut ru = ctrl
                .state()
                .get_resource_usage(payer.as_u64())
                .unwrap()
                .unwrap();
            ru.ram_usage = ru.ram_usage.saturating_add(billable);
            ctrl.state_mut().put_resource_usage(&ru).unwrap();
        }
        (trx_id, billable)
    };

    let next_slot_time = |env: &E2eEnv| -> (BlockSlot, i64) {
        let slot = BlockSlot::new(env.genesis_slot.as_u32() + 1);
        let pbt = env.spec.timing.slot_to_timestamp_us(slot).unwrap();
        (slot, pbt)
    };

    // --- Branch 1: `DISABLE_DEFERRED_TRXS_STAGE_1` active -> retires as `Expired`, body NOT executed ---
    {
        let mut env = build_e2e_env(ExecutionTier::Wasmi);
        assert!(
            env.ctrl
                .features()
                .is_activated(ProtocolFeature::DisableDeferredTrxsStage1),
            "Savanna bootstrap activates DisableDeferredTrxsStage1"
        );
        deploy_direct(
            &mut env.ctrl,
            alice,
            &build_db_store_marker_contract(n("run"), body_tbl, 0x1111_1111),
        );
        let (slot, pbt) = next_slot_time(&env);
        let trx = dummy_trx(vec![Action {
            account: alice,
            name: n("run"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: n("active"),
            }],
            data: vec![],
        }]);
        let (trx_id, billable) = seed_gto(
            &mut env.ctrl,
            &trx,
            bob,
            alice,
            pbt - 2_000_000,
            pbt - 1_000_000,
            pbt + 60_000_000,
        );
        // Must REJECT `Executed` receipt under Stage 1!
        let bad_raw = build_signed_block_with_scheduled_receipt(
            &env,
            slot,
            trx_id,
            TransactionReceiptHeader {
                status: TransactionStatus::Executed,
                cpu_usage_us: 100,
                net_usage_words: VarUint32(0),
            },
        );
        assert!(env.ctrl.apply_block_detailed(&bad_raw).is_err());

        // Must ACCEPT `Expired` receipt, delete GTO, refund payer RAM, NOT execute body!
        let ok_raw = build_signed_block_with_scheduled_receipt(
            &env,
            slot,
            trx_id,
            TransactionReceiptHeader {
                status: TransactionStatus::Expired,
                cpu_usage_us: 0,
                net_usage_words: VarUint32(0),
            },
        );
        let detailed = env
            .ctrl
            .apply_block_detailed(&ok_raw)
            .expect("Stage-1 expired dtrx must succeed");
        assert!(
            env.ctrl
                .state()
                .get_generated_transaction(trx_id.as_bytes())
                .unwrap()
                .is_none()
        );
        assert!(
            env.ctrl
                .state()
                .kv_get(alice.as_u64(), alice.as_u64(), body_tbl.as_u64(), 1)
                .unwrap()
                .is_none(),
            "Stage-1 expired dtrx must NOT execute body"
        );
        assert_eq!(
            env.ctrl
                .state()
                .get_resource_usage(alice.as_u64())
                .unwrap()
                .unwrap()
                .ram_usage,
            0,
            "payer RAM must be refunded on GTO removal"
        );
        assert_eq!(detailed.ship_trace_extras.len(), 1);
        assert!(detailed.ship_trace_extras[0].partial_header.is_some());
        assert_eq!(
            detailed.ship_trace_extras[0].account_ram_delta,
            Some((alice, -(billable as i64)))
        );
    }

    // --- Branch 2: Pre-Stage-1 expired (`gto.expiration < pending_block_time_us`) -> `Expired` ---
    {
        let mut env = build_e2e_env(ExecutionTier::Wasmi);
        env.ctrl
            .features_mut()
            .deactivate(ProtocolFeature::DisableDeferredTrxsStage1);
        deploy_direct(
            &mut env.ctrl,
            alice,
            &build_db_store_marker_contract(n("run"), body_tbl, 0x2222_2222),
        );
        let (slot, pbt) = next_slot_time(&env);
        let trx = dummy_trx(vec![Action {
            account: alice,
            name: n("run"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: n("active"),
            }],
            data: vec![],
        }]);
        let (trx_id, _) = seed_gto(
            &mut env.ctrl,
            &trx,
            bob,
            alice,
            pbt - 10_000_000,
            pbt - 5_000_000,
            pbt - 1,
        );
        let bad_raw = build_signed_block_with_scheduled_receipt(
            &env,
            slot,
            trx_id,
            TransactionReceiptHeader {
                status: TransactionStatus::Executed,
                cpu_usage_us: 100,
                net_usage_words: VarUint32(0),
            },
        );
        assert!(env.ctrl.apply_block_detailed(&bad_raw).is_err());

        let ok_raw = build_signed_block_with_scheduled_receipt(
            &env,
            slot,
            trx_id,
            TransactionReceiptHeader {
                status: TransactionStatus::Expired,
                cpu_usage_us: 0,
                net_usage_words: VarUint32(0),
            },
        );
        env.ctrl
            .apply_block_detailed(&ok_raw)
            .expect("pre-Stage-1 expired dtrx must retire as Expired");
        assert!(
            env.ctrl
                .state()
                .kv_get(alice.as_u64(), alice.as_u64(), body_tbl.as_u64(), 1)
                .unwrap()
                .is_none()
        );
    }

    // --- Branch 3: Pre-Stage-1 not ready (`gto.delay_until > pending_block_time_us`) -> Err ---
    {
        let mut env = build_e2e_env(ExecutionTier::Wasmi);
        env.ctrl
            .features_mut()
            .deactivate(ProtocolFeature::DisableDeferredTrxsStage1);
        let (slot, pbt) = next_slot_time(&env);
        let trx = dummy_trx(vec![Action {
            account: alice,
            name: n("noop"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: n("active"),
            }],
            data: vec![],
        }]);
        let (trx_id, _) = seed_gto(
            &mut env.ctrl,
            &trx,
            bob,
            alice,
            pbt - 1_000_000,
            pbt + 1_000_000,
            pbt + 60_000_000,
        );
        let raw = build_signed_block_with_scheduled_receipt(
            &env,
            slot,
            trx_id,
            TransactionReceiptHeader {
                status: TransactionStatus::Executed,
                cpu_usage_us: 100,
                net_usage_words: VarUint32(0),
            },
        );
        let err = env
            .ctrl
            .apply_block_detailed(&raw)
            .expect_err("unready deferred tx must fail validation");
        assert!(
            err.to_string().contains("not ready"),
            "unexpected error: {err}"
        );
    }

    // --- Branch 4: Pre-Stage-1 healthy body -> `Executed` (rejects `SoftFail`/`HardFail`/`Expired`) ---
    {
        let mut env = build_e2e_env(ExecutionTier::Wasmi);
        env.ctrl
            .features_mut()
            .deactivate(ProtocolFeature::DisableDeferredTrxsStage1);
        deploy_direct(
            &mut env.ctrl,
            alice,
            &build_db_store_marker_contract(n("run"), body_tbl, 0x3333_3333),
        );
        let (slot, pbt) = next_slot_time(&env);
        let trx = dummy_trx(vec![Action {
            account: alice,
            name: n("run"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: n("active"),
            }],
            data: vec![],
        }]);
        let (trx_id, _) = seed_gto(
            &mut env.ctrl,
            &trx,
            bob,
            alice,
            pbt - 2_000_000,
            pbt,
            pbt + 60_000_000,
        );
        for bad_status in [
            TransactionStatus::SoftFail,
            TransactionStatus::HardFail,
            TransactionStatus::Expired,
        ] {
            let bad_raw = build_signed_block_with_scheduled_receipt(
                &env,
                slot,
                trx_id,
                TransactionReceiptHeader {
                    status: bad_status,
                    cpu_usage_us: 100,
                    net_usage_words: VarUint32(0),
                },
            );
            assert!(
                env.ctrl.apply_block_detailed(&bad_raw).is_err(),
                "healthy deferred body must reject receipt status {bad_status:?}"
            );
        }
        let ok_raw = build_signed_block_with_scheduled_receipt(
            &env,
            slot,
            trx_id,
            TransactionReceiptHeader {
                status: TransactionStatus::Executed,
                cpu_usage_us: 150,
                net_usage_words: VarUint32(0),
            },
        );
        let detailed = env
            .ctrl
            .apply_block_detailed(&ok_raw)
            .expect("healthy deferred body must execute cleanly");
        assert_eq!(
            env.ctrl
                .state()
                .kv_get(alice.as_u64(), alice.as_u64(), body_tbl.as_u64(), 1)
                .unwrap()
                .expect("body wrote marker")
                .value,
            0x3333_3333u32.to_le_bytes()
        );
        assert!(
            env.ctrl
                .state()
                .get_generated_transaction(trx_id.as_bytes())
                .unwrap()
                .is_none()
        );
        assert_eq!(detailed.transaction_traces.len(), 1);
        assert!(detailed.transaction_traces[0].scheduled);
        assert_eq!(
            detailed.transaction_traces[0].receipt.unwrap().cpu_usage_us,
            150
        );
    }

    // --- Branch 5: Trapping body + `bob` handles `eosio::onerror` -> `SoftFail` ---
    {
        let mut env = build_e2e_env(ExecutionTier::Wasmi);
        env.ctrl
            .features_mut()
            .deactivate(ProtocolFeature::DisableDeferredTrxsStage1);
        deploy_direct(
            &mut env.ctrl,
            alice,
            &build_trap_on_action_contract(n("boom")),
        );
        deploy_direct(
            &mut env.ctrl,
            bob,
            &build_db_store_marker_contract(n("onerror"), err_tbl, 0x50F7_FA11),
        );
        let (slot, pbt) = next_slot_time(&env);
        let trx = dummy_trx(vec![Action {
            account: alice,
            name: n("boom"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: n("active"),
            }],
            data: vec![],
        }]);
        let (trx_id, _) = seed_gto(
            &mut env.ctrl,
            &trx,
            bob,
            alice,
            pbt - 2_000_000,
            pbt,
            pbt + 60_000_000,
        );
        for bad_status in [TransactionStatus::Executed, TransactionStatus::HardFail] {
            let bad_raw = build_signed_block_with_scheduled_receipt(
                &env,
                slot,
                trx_id,
                TransactionReceiptHeader {
                    status: bad_status,
                    cpu_usage_us: 120,
                    net_usage_words: VarUint32(0),
                },
            );
            assert!(
                env.ctrl.apply_block_detailed(&bad_raw).is_err(),
                "soft-failed dtrx must reject receipt status {bad_status:?}"
            );
        }
        let ok_raw = build_signed_block_with_scheduled_receipt(
            &env,
            slot,
            trx_id,
            TransactionReceiptHeader {
                status: TransactionStatus::SoftFail,
                cpu_usage_us: 120,
                net_usage_words: VarUint32(0),
            },
        );
        let detailed = env
            .ctrl
            .apply_block_detailed(&ok_raw)
            .expect("soft-fail onerror path must succeed");
        assert_eq!(
            env.ctrl
                .state()
                .kv_get(bob.as_u64(), bob.as_u64(), err_tbl.as_u64(), 1)
                .unwrap()
                .expect("bob::onerror persisted side effect")
                .value,
            0x50F7_FA11u32.to_le_bytes()
        );
        assert!(
            env.ctrl
                .state()
                .get_generated_transaction(trx_id.as_bytes())
                .unwrap()
                .is_none()
        );
        assert_eq!(
            env.ctrl
                .state()
                .get_resource_usage(alice.as_u64())
                .unwrap()
                .unwrap()
                .ram_usage,
            0
        );
        assert!(
            detailed.ship_trace_extras[0].failed_dtrx_trace.is_some(),
            "SoftFail must attach inner failed_dtrx_trace in ShipTraceExtras"
        );
    }

    // --- Branch 6: Trapping body AND trapping `onerror` (and `sender == EMPTY`) -> `HardFail` ---
    for sender in [bob, Name::EMPTY] {
        let mut env = build_e2e_env(ExecutionTier::Wasmi);
        env.ctrl
            .features_mut()
            .deactivate(ProtocolFeature::DisableDeferredTrxsStage1);
        deploy_direct(
            &mut env.ctrl,
            alice,
            &build_trap_on_action_contract(n("boom")),
        );
        deploy_direct(
            &mut env.ctrl,
            bob,
            &build_trap_on_action_contract(n("onerror")),
        );
        let (slot, pbt) = next_slot_time(&env);
        let trx = dummy_trx(vec![Action {
            account: alice,
            name: n("boom"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: n("active"),
            }],
            data: vec![],
        }]);
        let (trx_id, _) = seed_gto(
            &mut env.ctrl,
            &trx,
            sender,
            alice,
            pbt - 2_000_000,
            pbt,
            pbt + 60_000_000,
        );
        for bad_status in [TransactionStatus::Executed, TransactionStatus::SoftFail] {
            let bad_raw = build_signed_block_with_scheduled_receipt(
                &env,
                slot,
                trx_id,
                TransactionReceiptHeader {
                    status: bad_status,
                    cpu_usage_us: 250,
                    net_usage_words: VarUint32(0),
                },
            );
            assert!(env.ctrl.apply_block_detailed(&bad_raw).is_err());
        }
        // HardFail charges the original authorizer, even after a trapping onerror.
        // A weight of 1 permits 172800 * 200000 / 1000000 = 34560 us.
        let state = env.ctrl.state();
        let limits = state.get_resource_limits(alice.as_u64()).unwrap().unwrap();
        let before_usage = state.get_resource_usage(alice.as_u64()).unwrap();
        let before_block = state.get_resource_limits_state().unwrap();
        let before_gto = state.get_generated_transaction(trx_id.as_bytes()).unwrap();
        for (cpu_usage_us, cpu_weight, expected) in [
            (34_561, 1, "account alice CPU"),
            (200_001, limits.cpu_weight, "block CPU"),
        ] {
            env.ctrl
                .state_mut()
                .put_resource_limits(&ResourceLimitsRow {
                    cpu_weight,
                    ..limits
                })
                .unwrap();
            let forged = build_signed_block_with_scheduled_receipt(
                &env,
                slot,
                trx_id,
                TransactionReceiptHeader {
                    status: TransactionStatus::HardFail,
                    cpu_usage_us,
                    net_usage_words: VarUint32(0),
                },
            );
            let err = env.ctrl.apply_block_detailed(&forged).unwrap_err();
            assert!(err.to_string().contains(expected), "{err}");
            let state = env.ctrl.state();
            assert_eq!(
                state.get_resource_usage(alice.as_u64()).unwrap(),
                before_usage
            );
            assert_eq!(state.get_resource_limits_state().unwrap(), before_block);
            assert_eq!(
                state.get_generated_transaction(trx_id.as_bytes()).unwrap(),
                before_gto
            );
        }

        let ok_raw = build_signed_block_with_scheduled_receipt(
            &env,
            slot,
            trx_id,
            TransactionReceiptHeader {
                status: TransactionStatus::HardFail,
                cpu_usage_us: 250,
                net_usage_words: VarUint32(0),
            },
        );
        let detailed = env
            .ctrl
            .apply_block_detailed(&ok_raw)
            .expect("hard-fail path must succeed");
        assert!(
            env.ctrl
                .state()
                .get_generated_transaction(trx_id.as_bytes())
                .unwrap()
                .is_none()
        );
        let alice_ru = env
            .ctrl
            .state()
            .get_resource_usage(alice.as_u64())
            .unwrap()
            .unwrap();
        assert_eq!(
            alice_ru.ram_usage, 0,
            "GTO payer RAM must still be refunded"
        );
        assert_eq!(
            alice_ru.cpu_usage.consumed, 250,
            "HardFail must bill cpu_usage_us to original trx billed accounts"
        );
        assert!(detailed.ship_trace_extras[0].except.is_some());
    }
}

/// Spring checks the explicit CPU bill of a scheduled transaction in
/// `transaction_context::init`, before it records the accounts to bill. A `HardFail`
/// receipt whose CPU is above the transaction's own cap (`max_transaction_cpu_usage`
/// or the header's `max_cpu_usage_ms`) therefore bills no account
/// (`transaction_context.cpp:167-181`, `controller.cpp:3008`).
#[test]
fn hard_fail_receipt_above_transaction_cpu_cap_bills_no_account_like_spring() {
    use antelope_primitives::{TransactionReceiptHeader, TransactionStatus};
    use antelope_state::ram::generated_trx_billable_size;
    use antelope_state::types::GeneratedTransactionRow;

    let alice = n("alice");
    // (header max_cpu_usage_ms, receipt cpu_usage_us, action, alice is billed)
    // The chain caps a transaction at 150_000 us and a block at 200_000 us.
    // `boom` traps; `fine` would execute successfully. Spring rejects an over-cap bill in
    // `transaction_context::init`, before any action runs, so `fine` hard-fails too.
    for (header_cpu_ms, cpu_usage_us, action, billed) in [
        (0u8, 150_000u32, "boom", true),
        (0, 150_001, "boom", false),
        (1, 1_000, "boom", true),
        (1, 1_001, "boom", false),
        (0, 150_001, "fine", false),
        (1, 1_001, "fine", false),
    ] {
        let mut env = build_e2e_env(ExecutionTier::Wasmi);
        env.ctrl
            .features_mut()
            .deactivate(ProtocolFeature::DisableDeferredTrxsStage1);
        deploy_direct(
            &mut env.ctrl,
            alice,
            &build_trap_on_action_contract(n("boom")),
        );
        let slot = BlockSlot::new(env.genesis_slot.as_u32() + 1);
        let pbt = env.spec.timing.slot_to_timestamp_us(slot).unwrap();
        let mut trx = dummy_trx(vec![Action {
            account: alice,
            name: n(action),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: n("active"),
            }],
            data: vec![],
        }]);
        trx.header.max_cpu_usage_ms = header_cpu_ms;
        let trx_id = trx.id().unwrap();
        let packed = trx.to_fc_bytes().unwrap();
        let billable = generated_trx_billable_size(packed.len());
        env.ctrl
            .state_mut()
            .put_generated_transaction(&GeneratedTransactionRow {
                trx_id: *trx_id.as_bytes(),
                sender: Name::EMPTY.as_u64(),
                sender_id: 42,
                payer: alice.as_u64(),
                delay_until: pbt,
                expiration: pbt + 60_000_000,
                published: pbt - 2_000_000,
                packed_trx: packed,
            })
            .unwrap();
        let mut payer_usage = env
            .ctrl
            .state()
            .get_resource_usage(alice.as_u64())
            .unwrap()
            .unwrap();
        payer_usage.ram_usage = payer_usage.ram_usage.saturating_add(billable);
        env.ctrl
            .state_mut()
            .put_resource_usage(&payer_usage)
            .unwrap();
        let before = env
            .ctrl
            .state()
            .get_resource_usage(alice.as_u64())
            .unwrap()
            .unwrap()
            .cpu_usage
            .consumed;
        let raw = build_signed_block_with_scheduled_receipt(
            &env,
            slot,
            trx_id,
            TransactionReceiptHeader {
                status: TransactionStatus::HardFail,
                cpu_usage_us,
                net_usage_words: VarUint32(0),
            },
        );
        let detailed = env
            .ctrl
            .apply_block_detailed(&raw)
            .expect("Spring accepts this hard-fail receipt");
        let failure = detailed
            .ship_trace_extras
            .iter()
            .filter_map(|extras| extras.except.as_deref())
            .next_back()
            .expect("hard-fail trace carries its failure reason");
        // An over-cap bill fails before the body runs, whatever the body would do.
        assert_eq!(
            failure.contains("greater than the maximum billable CPU time"),
            !billed,
            "header max_cpu_usage_ms={header_cpu_ms}, receipt cpu_usage_us={cpu_usage_us}, action={action}: {failure}"
        );
        let after = env
            .ctrl
            .state()
            .get_resource_usage(alice.as_u64())
            .unwrap()
            .unwrap()
            .cpu_usage
            .consumed;
        let expected = if billed {
            before + u64::from(cpu_usage_us)
        } else {
            before
        };
        assert_eq!(
            after, expected,
            "header max_cpu_usage_ms={header_cpu_ms}, receipt cpu_usage_us={cpu_usage_us}, action={action}"
        );
    }
}

#[test]
fn prr061_write_ship_full_state_deltas_streams_exact_snapshot_bytes() {
    use antelope_chain::{
        SHIP_TABLE_ORDER, ShipBlockDeltas, encode_ship_row_bytes, write_ship_full_state_deltas,
    };
    use antelope_state::{ChainbaseTable, Key256};

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let alice = n("alice");
    let tbl = n("items");
    let pk = make_k1_pk(9);

    let k256 = Key256([
        0x0102_0304_0506_0708_090A_0B0C_0D0E_0F10,
        0x1112_1314_1516_1718_191A_1B1C_1D1E_1F20,
    ]);

    {
        let mut blk = state.open_block_session().unwrap();
        seed_account(&mut blk, alice, &pk);
        blk.put_account_metadata(&AccountMetadataRow {
            name: alice.as_u64(),
            recv_sequence: 7,
            auth_sequence: 3,
            code_sequence: 1,
            abi_sequence: 1,
            code_hash: [0u8; 32],
            last_code_update: 0,
            flags: 0,
            vm_type: 0,
            vm_version: 0,
        })
        .unwrap();
        blk.kv_store(
            alice.as_u64(),
            alice.as_u64(),
            tbl.as_u64(),
            alice.as_u64(),
            10,
            b"row10",
        )
        .unwrap();
        blk.kv_store(
            alice.as_u64(),
            alice.as_u64(),
            tbl.as_u64(),
            alice.as_u64(),
            20,
            b"row20",
        )
        .unwrap();
        blk.idx256_store(
            alice.as_u64(),
            alice.as_u64(),
            tbl.as_u64(),
            alice.as_u64(),
            10,
            k256,
        )
        .unwrap();
        blk.commit_block(1, Checksum256([0xAA; 32])).unwrap();
    }

    // 1. Must FAIL CLOSED while reversible overlay is non-empty!
    let mut dummy_out = Vec::new();
    let err = write_ship_full_state_deltas(&state, 1, &mut dummy_out, &mut |_, _| {})
        .expect_err("must reject non-empty overlay");
    assert!(
        err.to_string()
            .contains("empty uncommitted/reversible overlay"),
        "unexpected error: {err}"
    );

    // 2. Finalize block 1 -> overlay becomes empty -> streaming full-state SHiP snapshot succeeds!
    state.commit_irreversible(1).unwrap();
    assert!(state.is_overlay_empty());

    let mut wire = Vec::new();
    let mut progress_calls: Vec<(&'static str, u64)> = Vec::new();
    let summary = write_ship_full_state_deltas(&state, 1, &mut wire, &mut |tbl_name, count| {
        progress_calls.push((tbl_name, count));
    })
    .expect("stream full-state SHiP deltas");

    assert_eq!(summary.uncompressed_bytes, wire.len() as u64);
    assert_eq!(progress_calls, summary.tables);

    // Lossless round-trip through exact Spring `pack_deltas` decoder (`ShipBlockDeltas::from_ship_bytes`)!
    let decoded = ShipBlockDeltas::from_ship_bytes(&wire).expect("decode streamed full-state wire");
    let decoded_names: Vec<&str> = decoded.tables.iter().map(|t| t.name.as_str()).collect();
    let expected_order: Vec<&str> = SHIP_TABLE_ORDER
        .iter()
        .filter_map(|t| t.ship_table_name())
        .filter(|name| decoded_names.contains(name))
        .collect();
    assert_eq!(
        decoded_names, expected_order,
        "emitted tables must follow exact Spring SHIP_TABLE_ORDER"
    );

    // Every full-state row must carry `present == true`.
    for t in &decoded.tables {
        assert!(!t.rows.is_empty());
        assert!(t.rows.iter().all(|r| r.present));
    }

    // Verify `contract_row` has both rows and `contract_index256` carries exact 16-byte half-reversal
    // matching `encode_ship_row_bytes` byte-for-byte!
    assert_eq!(decoded.table("contract_row").unwrap().rows.len(), 2);
    let idx256_rows = &decoded.table("contract_index256").unwrap().rows;
    assert_eq!(idx256_rows.len(), 1);
    assert_eq!(&idx256_rows[0].data[41..73], &k256.to_ship_bytes());

    let mut raw_idx256 = None;
    state
        .for_each_finalized_in_slot(StorageSlot::Index256, &mut |k: &[u8], v: &[u8]| {
            raw_idx256 = Some((k.to_vec(), v.to_vec()));
            Ok(())
        })
        .unwrap();
    let (rk, rv) = raw_idx256.unwrap();
    let encoded_direct = encode_ship_row_bytes(ChainbaseTable::Index256, &rk, &rv, 1).unwrap();
    assert_eq!(idx256_rows[0].data, encoded_direct);
}

#[test]
fn prr059_ship_trace_extras_aligned_and_transaction_trace_serde_unchanged() {
    let mut prod = build_e2e_env(ExecutionTier::Wasmi);
    let mut val = build_e2e_env(ExecutionTier::Wasmi);
    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(PrivateKey::K1(prod.eosio_sk));

    let packed = sign_pack_trx(
        &prod,
        vec![Action {
            account: n("alice"),
            name: n("ping"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: vec![],
        }],
        &[prod.alice_sk],
    );
    let produced = prod
        .ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(prod.genesis_slot.as_u32() + 1),
                expected_producer: Some(n("eosio")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![packed],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("produce block");

    let applied = val
        .ctrl
        .apply_block_detailed(&produced.raw_signed_block)
        .expect("apply block");

    for d in [&produced.detailed, &applied] {
        assert_eq!(d.onblock_trace.is_some(), d.onblock_trace_extras.is_some());
        assert_eq!(d.transaction_traces.len(), 1);
        assert_eq!(d.ship_trace_extras.len(), d.transaction_traces.len());
        let tr = &d.transaction_traces[0];
        let ex = &d.ship_trace_extras[0];
        assert_eq!(ex.action_elapsed_us.len(), tr.action_traces.len());
        assert_eq!(ex.action_errors.len(), tr.action_traces.len());
        assert!(ex.except.is_none());
        assert!(ex.error_code.is_none());

        // `TransactionTrace` serde schema MUST remain strictly identical (no extra keys).
        let json = serde_json::to_value(tr).expect("serialize TransactionTrace");
        let keys: BTreeSet<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let expected: BTreeSet<&str> = [
            "id",
            "block_num",
            "block_time",
            "receipt",
            "net_usage",
            "scheduled",
            "action_traces",
        ]
        .into_iter()
        .collect();
        assert_eq!(keys, expected);
    }
}

#[test]
fn prr012_speculative_options_dry_run_cancel_and_hard_deadline() {
    use antelope_chain::SpeculativeTrxOptions;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    let mut env = build_e2e_env(ExecutionTier::Wasmi);
    let alice = n("alice");
    let bob = n("bob");
    let marker_tbl = n("drytbl");

    deploy_direct(
        &mut env.ctrl,
        alice,
        &build_db_store_marker_contract(n("write"), marker_tbl, 0xDEAD_BEEF),
    );
    deploy_direct(&mut env.ctrl, bob, &build_spin_contract());

    // 1. Getters match setters.
    env.ctrl.set_max_transaction_time_us(123_456);
    env.ctrl.set_read_only_max_transaction_time_us(65_432);
    assert_eq!(env.ctrl.max_transaction_time_us(), 123_456);
    assert_eq!(env.ctrl.read_only_max_transaction_time_us(), 65_432);

    // 2. `dry_run: true` executes an UNSIGNED state-mutating tx, returns trace, and rolls back ALL writes!
    let unsigned_write = sign_pack_trx(
        &env,
        vec![Action {
            account: alice,
            name: n("write"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: n("active"),
            }],
            data: vec![],
        }],
        &[], // ZERO signatures!
    );
    assert!(
        env.ctrl
            .push_transaction_speculative(&unsigned_write, false)
            .is_err(),
        "normal speculative push must reject unsigned tx"
    );
    let dry_trace = env
        .ctrl
        .push_transaction_speculative_with_options(
            &unsigned_write,
            None,
            &SpeculativeTrxOptions {
                dry_run: true,
                ..SpeculativeTrxOptions::default()
            },
        )
        .expect("dry_run must execute unsigned tx");
    assert_eq!(dry_trace.action_traces.len(), 1);
    assert!(
        env.ctrl
            .state()
            .kv_get(alice.as_u64(), alice.as_u64(), marker_tbl.as_u64(), 1)
            .unwrap()
            .is_none(),
        "dry_run must roll back all DB mutations"
    );

    // `dry_run: true` MUST STILL reject non-existent declared permissions (Spring `check_but_dont_fail`).
    let missing_perm = sign_pack_trx(
        &env,
        vec![Action {
            account: alice,
            name: n("write"),
            authorization: vec![PermissionLevel {
                actor: n("ghostacct"),
                permission: n("active"),
            }],
            data: vec![],
        }],
        &[],
    );
    assert!(
        env.ctrl
            .push_transaction_speculative_with_options(
                &missing_perm,
                None,
                &SpeculativeTrxOptions {
                    dry_run: true,
                    ..SpeculativeTrxOptions::default()
                },
            )
            .is_err(),
        "dry_run must still fail on non-existent declared permission"
    );

    // 3. Cooperative `cancel` flag: pre-set aborts immediately; mid-loop thread signal aborts spin!
    env.ctrl.set_read_only_max_transaction_time_us(10_000_000);
    let spin_tx = sign_pack_trx(
        &env,
        vec![Action {
            account: bob,
            name: n("spin"),
            authorization: vec![],
            data: vec![],
        }],
        &[],
    );
    let preset_cancel = Arc::new(AtomicBool::new(true));
    assert!(
        env.ctrl
            .push_transaction_speculative_with_options(
                &spin_tx,
                None,
                &SpeculativeTrxOptions {
                    read_only: true,
                    cancel: Some(preset_cancel),
                    ..SpeculativeTrxOptions::default()
                },
            )
            .is_err()
    );

    let live_cancel = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&live_cancel);
    let handle = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(25));
        cancel_trigger.store(true, Ordering::Release);
    });
    let t0 = Instant::now();
    let cancel_err = env
        .ctrl
        .push_transaction_speculative_with_options(
            &spin_tx,
            None,
            &SpeculativeTrxOptions {
                read_only: true,
                cancel: Some(live_cancel),
                ..SpeculativeTrxOptions::default()
            },
        )
        .expect_err("cooperative cancel must abort spinning WASM mid-execution");
    handle.join().unwrap();
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "cancel took too long ({:?}): {cancel_err}",
        t0.elapsed()
    );

    // 4. `hard_deadline` in the past aborts immediately.
    let past = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
    assert!(
        env.ctrl
            .push_transaction_speculative_with_options(
                &spin_tx,
                None,
                &SpeculativeTrxOptions {
                    read_only: true,
                    hard_deadline: Some(past),
                    ..SpeculativeTrxOptions::default()
                },
            )
            .is_err()
    );
}

/// A transaction with a hard deadline must not wait past it for a contract to be compiled,
/// and giving up must not cost the contract its compile.
///
/// Needs the compiler binary: build it with
/// `cargo build -p antelope-wasm-wasmtime --bin antelope-cranelift-compiler`.
#[test]
fn cold_contract_compile_does_not_hold_a_transaction_past_its_hard_deadline() {
    use antelope_chain::SpeculativeTrxOptions;
    use std::time::{Duration, Instant};

    let mut env = build_e2e_env(ExecutionTier::Cranelift);
    let alice = n("alice");
    let write_tx = |env: &E2eEnv| {
        sign_pack_trx(
            env,
            vec![Action {
                account: alice,
                name: n("write"),
                authorization: vec![PermissionLevel {
                    actor: alice,
                    permission: n("active"),
                }],
                data: vec![],
            }],
            &[env.alice_sk],
        )
    };

    // The deadline has to pass while the compiler process is running, and how long that
    // takes depends on the machine. Each attempt deploys a contract nothing has compiled
    // yet and moves the deadline towards that window.
    let mut wait = Duration::from_millis(8);
    let mut interrupted = None;
    for attempt in 0..40u32 {
        deploy_direct(
            &mut env.ctrl,
            alice,
            &build_db_store_marker_contract(n("write"), n("coldtbl"), 0xC01D_0000 + attempt),
        );
        let tx = write_tx(&env);
        let t0 = Instant::now();
        let result = env.ctrl.push_transaction_speculative_with_options(
            &tx,
            None,
            &SpeculativeTrxOptions {
                dry_run: true,
                hard_deadline: Some(t0 + wait),
                ..SpeculativeTrxOptions::default()
            },
        );
        match result {
            // Compiled before the deadline.
            Ok(_) => wait /= 2,
            Err(e) if e.to_string().contains("was being compiled") => {
                interrupted = Some((t0.elapsed(), wait, tx));
                break;
            }
            // The deadline passed before the compile started.
            Err(e) => {
                let reason = e.to_string();
                assert!(
                    reason.contains("deadline exceeded"),
                    "a transaction out of time must fail on its deadline: {reason}"
                );
                wait = wait * 3 / 2 + Duration::from_millis(1);
            }
        }
    }
    let (took, wait, tx) = interrupted.expect(
        "no attempt ran out of time while its contract was being compiled; is the compiler \
         built? (cargo build -p antelope-wasm-wasmtime --bin antelope-cranelift-compiler)",
    );
    assert!(
        took < wait + Duration::from_millis(500),
        "the transaction was held for {took:?} with a hard deadline {wait:?} away"
    );

    // The compile went on. The same transaction with time to wait runs on the compiled
    // contract, which was not handed to Winch on the way.
    env.ctrl
        .push_transaction_speculative_with_options(
            &tx,
            None,
            &SpeculativeTrxOptions {
                dry_run: true,
                ..SpeculativeTrxOptions::default()
            },
        )
        .expect("the transaction runs once its contract is compiled");
    let (fallbacks, reason) = env.ctrl.winch_fallbacks();
    assert_eq!(fallbacks, 0, "contracts ran on Winch instead: {reason:?}");
}

/// A contract whose only action shrinks its memory, which makes the node compile it a
/// second time with software bounds checks and run the action again. `marker` makes each
/// one a contract nothing has compiled yet.
fn build_neggrow_marker_contract(marker: i64) -> Vec<u8> {
    let mut wasm = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
    // Type 0: (i64, i64, i64) -> (), the function is `apply`, and 2 pages of memory.
    push_wasm_sec(&mut wasm, 1, &[1, 0x60, 3, 0x7E, 0x7E, 0x7E, 0]);
    push_wasm_sec(&mut wasm, 3, &[1, 0]);
    push_wasm_sec(&mut wasm, 5, &[1, 0x00, 2]);
    let mut exp = vec![2];
    push_wasm_str(&mut exp, "apply");
    exp.extend_from_slice(&[0x00, 0]);
    push_wasm_str(&mut exp, "memory");
    exp.extend_from_slice(&[0x02, 0]);
    push_wasm_sec(&mut wasm, 7, &exp);

    // drop(marker); drop(memory.grow(-1))
    let mut body = vec![0, 0x42];
    push_i64_leb(&mut body, marker);
    body.extend_from_slice(&[0x1A, 0x41]);
    push_i32_leb(&mut body, -1);
    body.extend_from_slice(&[0x40, 0x00, 0x1A, 0x0B]);
    let mut code = vec![1];
    push_u32_leb(&mut code, body.len() as u32);
    code.extend_from_slice(&body);
    push_wasm_sec(&mut wasm, 10, &code);
    wasm
}

/// The second compilation of a contract that shrinks its memory is bounded by the hard
/// deadline like the first one.
///
/// Needs the compiler binary: build it with
/// `cargo build -p antelope-wasm-wasmtime --bin antelope-cranelift-compiler`.
#[test]
fn fallback_recompile_does_not_hold_a_transaction_past_its_hard_deadline() {
    use antelope_chain::SpeculativeTrxOptions;
    use std::time::{Duration, Instant};

    let mut env = build_e2e_env(ExecutionTier::Cranelift);
    let alice = n("alice");
    let shrink_tx = |env: &E2eEnv| {
        sign_pack_trx(
            env,
            vec![Action {
                account: alice,
                name: n("shrink"),
                authorization: vec![PermissionLevel {
                    actor: alice,
                    permission: n("active"),
                }],
                data: vec![],
            }],
            &[env.alice_sk],
        )
    };

    // The deadline has to pass during the second compile, after the first one has
    // finished and the action has run once. Each attempt deploys a contract nothing has
    // compiled yet and moves the deadline towards that window.
    let mut wait = Duration::from_millis(8);
    let mut interrupted = None;
    for attempt in 0..60i64 {
        deploy_direct(
            &mut env.ctrl,
            alice,
            &build_neggrow_marker_contract(0x5348_0000 + attempt),
        );
        let tx = shrink_tx(&env);
        let t0 = Instant::now();
        let result = env.ctrl.push_transaction_speculative_with_options(
            &tx,
            None,
            &SpeculativeTrxOptions {
                dry_run: true,
                hard_deadline: Some(t0 + wait),
                ..SpeculativeTrxOptions::default()
            },
        );
        match result {
            // Both compiles finished before the deadline.
            Ok(_) => wait /= 2,
            // A busy compiler also mentions the fallback retry. Only a wait for
            // the second compilation actually exercises the deadline bound.
            Err(e)
                if e.to_string()
                    .contains("was being compiled for its fallback retry") =>
            {
                interrupted = Some((t0.elapsed(), wait, tx));
                break;
            }
            // Compiles that earlier attempts gave up on are still running.
            Err(e) if e.to_string().contains("compiler busy") => {
                std::thread::sleep(Duration::from_millis(50));
            }
            // The deadline can also expire in the VM between the two compiles.
            // Keep calibrating. A VM trap alone cannot satisfy the assertion.
            Err(e) => {
                let reason = e.to_string();
                assert!(
                    reason.contains("deadline exceeded") || reason.contains("DeadlineExceeded"),
                    "a transaction out of time must fail on its deadline: {reason}"
                );
                wait = wait * 3 / 2 + Duration::from_millis(1);
            }
        }
    }
    let (took, wait, tx) = interrupted.expect(
        "no attempt ran out of time during its contract's second compile; is the compiler \
         built? (cargo build -p antelope-wasm-wasmtime --bin antelope-cranelift-compiler)",
    );
    assert!(
        took < wait + Duration::from_millis(500),
        "the transaction was held for {took:?} with a hard deadline {wait:?} away"
    );

    // The second compile went on. The same transaction with time to wait runs, and the
    // contract was not handed to Winch on the way.
    env.ctrl
        .push_transaction_speculative_with_options(
            &tx,
            None,
            &SpeculativeTrxOptions {
                dry_run: true,
                ..SpeculativeTrxOptions::default()
            },
        )
        .expect("the transaction runs once its contract is compiled");
    let (fallbacks, reason) = env.ctrl.winch_fallbacks();
    assert_eq!(fallbacks, 0, "contracts ran on Winch instead: {reason:?}");
}

#[test]
fn prr067_and_prr044_signer_refused_atomic_and_hook_exact_once_with_checkpoint_v2() {
    use antelope_crypto::{BlockSigner, CryptoError, bls_sign};
    use antelope_primitives::{DynamicBitset, Qc, QcSig, WireBlsSignature};
    use antelope_state::{BlockWriteSet, FinalizedBackend, StateCommitmentHook, StateError};
    use std::sync::{Arc, Mutex};

    // 1. PRR-067: BlockSigner returning `CryptoError::SigningRefused` leaves controller 100% untouched!
    struct RefusingSigner;
    impl BlockSigner for RefusingSigner {
        fn can_satisfy(&self, _authority: &BlockSigningAuthority) -> bool {
            true
        }

        fn sign_block_id(
            &self,
            _block_id: &Checksum256,
            _authority: &BlockSigningAuthority,
        ) -> Result<Vec<WireSignature>, CryptoError> {
            Err(CryptoError::SigningRefused("HA lease expired".into()))
        }
    }

    let mut env = build_e2e_env(ExecutionTier::Wasmi);
    let head_before = env.ctrl.head();
    let rev_before = env.ctrl.reversible_history_len();
    let refuse_err = env
        .ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(env.genesis_slot.as_u32() + 1),
                expected_producer: Some(n("eosio")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &RefusingSigner,
            None,
        )
        .expect_err("SigningRefused must fail produce_block");
    assert!(refuse_err.to_string().contains("HA lease expired"));
    assert_eq!(env.ctrl.head(), head_before);
    assert_eq!(env.ctrl.reversible_history_len(), rev_before);

    // 2. PRR-044 + Checkpoint v2: StateCommitmentHook under `set_defer_lib_commit(true)` +
    //    `pop_head_block` + `commit_irreversible_up_to` fires strictly ONCE per finalized block
    //    in ascending order (never double-fires), AND publishes `lib_block_time_us` in watermark!
    struct RecordingHook {
        seen: Arc<Mutex<Vec<u32>>>,
    }
    impl StateCommitmentHook for RecordingHook {
        fn on_irreversible_write_set(
            &mut self,
            write_set: &BlockWriteSet,
        ) -> Result<Option<Checksum256>, StateError> {
            self.seen.lock().unwrap().push(write_set.block_num);
            Ok(Some(write_set.block_id))
        }
    }

    let mut prod = build_e2e_env(ExecutionTier::Wasmi);
    let mut val = build_e2e_env(ExecutionTier::Wasmi);
    let hook_seen = Arc::new(Mutex::new(Vec::new()));
    val.ctrl.set_defer_lib_commit(true);
    val.ctrl.set_commitment_hook(Some(Box::new(RecordingHook {
        seen: Arc::clone(&hook_seen),
    })));

    let fin_sk = bls_secret_key_from_seed(b"prr-e2e-finalizer-seed-000000001").unwrap();
    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(PrivateKey::K1(prod.eosio_sk));

    let mut prev_qc: Option<Qc> = None;
    let mut raw_blocks = Vec::new();
    let mut expected_block_times = BTreeMap::new();
    for step in 1..=4u32 {
        let slot = BlockSlot::new(prod.genesis_slot.as_u32() + step);
        let produced = prod
            .ctrl
            .produce_block(
                ProduceBlockRequest {
                    slot,
                    expected_producer: Some(n("eosio")),
                    qc: prev_qc.take(),
                    qc_proof: None,
                    candidate_transactions: vec![],
                    additional_protocol_feature_activations: vec![],
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &signer,
                None,
            )
            .expect("produce block");
        let bn = produced.detailed.outcome.block_num;
        expected_block_times.insert(bn, prod.spec.timing.slot_to_timestamp_us(slot).unwrap());
        let bls_sig = bls_sign(&fin_sk, produced.detailed.strong_digest.as_bytes()).unwrap();
        let mut bits = DynamicBitset::new(1);
        bits.set(0, true);
        prev_qc = Some(Qc {
            block_num: bn,
            active_policy_sig: QcSig {
                strong_votes: Some(bits),
                weak_votes: None,
                sig: WireBlsSignature(*bls_sig.as_bytes()),
            },
            pending_policy_sig: None,
        });
        raw_blocks.push(produced.raw_signed_block);
    }

    // Apply blocks 101..=104 (104 advances LIB to 102). Also produce an extra reversible block 105
    // without a QC, apply it, pop 105, and confirm popped 105 never fires StateCommitmentHook,
    // while `commit_irreversible_up_to` never double-fires and persists Checkpoint v2!
    let mut latest_lib = 100u32;
    for raw in &raw_blocks {
        let applied = val.ctrl.apply_block_detailed(raw).expect("apply block");
        latest_lib = applied.outcome.last_irreversible_block_num;
    }
    assert!(latest_lib >= 102, "expected LIB >= 102, got {latest_lib}");

    let extra_105 = prod
        .ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(prod.genesis_slot.as_u32() + 5),
                expected_producer: Some(n("eosio")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("produce extra reversible block 105");
    val.ctrl
        .apply_block_detailed(&extra_105.raw_signed_block)
        .expect("apply reversible block 105");
    let popped = val.ctrl.pop_head_block().unwrap().expect("pop 105");
    assert_eq!(popped.0, 105);
    assert!(
        !hook_seen.lock().unwrap().contains(&105),
        "reverted block 105 must never fire StateCommitmentHook"
    );

    // Deferred LIB commit MUST NOT double-fire the hook, and MUST publish Checkpoint v2 watermark!
    let committed = val.ctrl.commit_irreversible_up_to(999_999, true).unwrap();
    assert_eq!(committed, latest_lib);
    let seen = hook_seen.lock().unwrap().clone();
    let expected_seq: Vec<u32> = (101..=latest_lib).collect();
    assert_eq!(
        seen, expected_seq,
        "StateCommitmentHook must fire strictly once per finalized block in ascending order"
    );

    let wm = val
        .ctrl
        .state()
        .backend()
        .read_watermark()
        .expect("read watermark");
    assert_eq!(wm.lib_block_num, latest_lib);
    assert_eq!(
        wm.lib_block_time_us,
        expected_block_times.get(&latest_lib).copied(),
        "Checkpoint v2 must publish exact lib_block_time_us"
    );
}

#[test]
fn prr045_and_prr064_budgeted_queries_paginate_cleanly_and_eosio_any_links() {
    use antelope_chain::{
        AccountsByAuthorizersRequest, Asset, ProducersQueryRequest, QueryBudget, TableBoundKey,
        TableIndexKind, TableRowsRequest, get_account_eosio_any_linked_actions,
        get_accounts_by_authorizers, get_accounts_by_authorizers_budgeted, get_currency_balance,
        get_currency_balance_budgeted, get_currency_stats, get_currency_stats_budgeted,
        get_producers_raw, get_producers_raw_budgeted, get_table_rows_raw,
        get_table_rows_raw_budgeted, symbol_code_to_u64,
    };
    use antelope_state::keys::Float64Key;
    use antelope_state::types::PermissionLinkRow;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let alice = n("alice");
    let bob = n("bob");
    let token = n("eosio.token");
    let eosio = n("eosio");
    let pk = make_k1_pk(10);
    seed_account(&mut state, alice, &pk);
    seed_account(&mut state, bob, &pk);

    // 1. Seed 5 contract rows in `(alice, alice, items)` for `get_table_rows_raw_budgeted`.
    let tbl = n("items");
    for k in 1..=5u64 {
        state
            .kv_store(
                alice.as_u64(),
                alice.as_u64(),
                tbl.as_u64(),
                alice.as_u64(),
                k,
                &k.to_le_bytes(),
            )
            .unwrap();
    }
    let full_rows = get_table_rows_raw(
        &state,
        &TableRowsRequest {
            code: alice,
            scope: alice.as_u64(),
            table: tbl,
            index_position: 1,
            index_kind: TableIndexKind::Primary,
            lower_bound: None,
            upper_bound: None,
            limit: 100,
            reverse: false,
            show_payer: false,
        },
    )
    .unwrap();
    assert_eq!(full_rows.rows.len(), 5);

    let mut paged_pks = Vec::new();
    let mut cursor: Option<TableBoundKey> = None;
    loop {
        let page = get_table_rows_raw_budgeted(
            &state,
            &TableRowsRequest {
                code: alice,
                scope: alice.as_u64(),
                table: tbl,
                index_position: 1,
                index_kind: TableIndexKind::Primary,
                lower_bound: cursor.clone(),
                upper_bound: None,
                limit: 100,
                reverse: false,
                show_payer: false,
            },
            &QueryBudget {
                max_scanned_rows: Some(2),
                ..QueryBudget::default()
            },
        )
        .unwrap();
        assert!(page.rows.len() <= 2);
        paged_pks.extend(page.rows.iter().map(|r| r.primary_key));
        if !page.more {
            break;
        }
        assert!(!page.next_key.is_empty(), "next_key set when more=true");
        cursor = Some(TableBoundKey::U64(page.next_key.parse::<u64>().unwrap()));
    }
    assert_eq!(paged_pks, vec![1, 2, 3, 4, 5]);

    // 2. Seed 3 balances in `(eosio.token, alice, accounts)` + 2 stat rows for currency budgeted queries.
    let accts_tbl = n("accounts").as_u64();
    let stat_tbl = n("stat").as_u64();
    for (idx, sym) in ["AAA", "BBB", "CCC"].iter().enumerate() {
        let asset = Asset {
            amount: ((idx + 1) * 10_000) as i64,
            precision: 4,
            symbol: (*sym).into(),
        };
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&asset.amount.to_le_bytes());
        bytes.extend_from_slice(&asset.raw_symbol().to_le_bytes());
        let sym_code = symbol_code_to_u64(sym).unwrap();
        state
            .kv_store(
                token.as_u64(),
                alice.as_u64(),
                accts_tbl,
                alice.as_u64(),
                sym_code,
                &bytes,
            )
            .unwrap();
    }
    let full_bal = get_currency_balance(&state, token, alice, None).unwrap();
    assert_eq!(full_bal.len(), 3);
    let capped_bal = get_currency_balance_budgeted(
        &state,
        token,
        alice,
        None,
        &QueryBudget {
            max_scanned_rows: Some(1),
            ..QueryBudget::default()
        },
    )
    .unwrap();
    assert_eq!(capped_bal.balances.len(), 1);
    assert!(capped_bal.more);
    assert!(capped_bal.next_key.is_some());

    let tlos_scope = symbol_code_to_u64("TLOS").unwrap();
    for (pk_val, sym) in [(1u64, "TLOS"), (2u64, "EOS")] {
        let asset = Asset {
            amount: 100_000,
            precision: 4,
            symbol: sym.into(),
        };
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&asset.amount.to_le_bytes());
        bytes.extend_from_slice(&asset.raw_symbol().to_le_bytes());
        bytes.extend_from_slice(&asset.amount.to_le_bytes());
        bytes.extend_from_slice(&asset.raw_symbol().to_le_bytes());
        bytes.extend_from_slice(&eosio.as_u64().to_le_bytes());
        state
            .kv_store(
                token.as_u64(),
                tlos_scope,
                stat_tbl,
                eosio.as_u64(),
                pk_val,
                &bytes,
            )
            .unwrap();
    }
    let full_stats = get_currency_stats(&state, token, "TLOS").unwrap();
    assert_eq!(full_stats.len(), 2);
    let capped_stats = get_currency_stats_budgeted(
        &state,
        token,
        "TLOS",
        &QueryBudget {
            max_scanned_rows: Some(1),
            ..QueryBudget::default()
        },
    )
    .unwrap();
    assert_eq!(capped_stats.stats.len(), 1);
    assert!(capped_stats.more);
    assert!(capped_stats.next_key.is_some());

    // 3. Seed 3 producer rows for `get_producers_raw_budgeted`.
    let prod_tbl = n("producers").as_u64();
    for (name_str, votes) in [("proda", -300.0f64), ("prodb", -200.0), ("prodc", -100.0)] {
        let pn = n(name_str);
        state
            .kv_store(
                eosio.as_u64(),
                eosio.as_u64(),
                prod_tbl,
                eosio.as_u64(),
                pn.as_u64(),
                &pn.as_u64().to_le_bytes(),
            )
            .unwrap();
        state
            .idx_double_store(
                eosio.as_u64(),
                eosio.as_u64(),
                prod_tbl,
                eosio.as_u64(),
                pn.as_u64(),
                Float64Key::new(votes).unwrap(),
            )
            .unwrap();
    }
    let full_prods = get_producers_raw(
        &state,
        &ProducersQueryRequest {
            lower_bound: Name::EMPTY,
            limit: 10,
        },
    )
    .unwrap();
    assert_eq!(full_prods.rows.len(), 3);
    let mut paged_prods = Vec::new();
    let mut prod_lb = Name::EMPTY;
    loop {
        let p = get_producers_raw_budgeted(
            &state,
            &ProducersQueryRequest {
                lower_bound: prod_lb,
                limit: 10,
            },
            &QueryBudget {
                max_scanned_rows: Some(1),
                ..QueryBudget::default()
            },
        )
        .unwrap();
        assert!(p.rows.len() <= 1);
        paged_prods.extend(p.rows);
        match p.more {
            Some(next) => prod_lb = next,
            None => break,
        }
    }
    assert_eq!(paged_prods, full_prods.rows);

    // 4. `get_accounts_by_authorizers_budgeted` paginates + respects cancel & deadline.
    let auth_req = AccountsByAuthorizersRequest {
        accounts: vec![],
        keys: vec![pk],
        limit: 100,
        lower_bound: None,
    };
    let full_auth = get_accounts_by_authorizers(&state, &auth_req).unwrap();
    assert_eq!(full_auth.accounts.len(), 4); // alice@{owner,active}, bob@{owner,active}
    let mut paged_auth = Vec::new();
    let mut auth_cur = None;
    loop {
        let p = get_accounts_by_authorizers_budgeted(
            &state,
            &AccountsByAuthorizersRequest {
                lower_bound: auth_cur.clone(),
                ..auth_req.clone()
            },
            &QueryBudget {
                max_scanned_rows: Some(1),
                ..QueryBudget::default()
            },
        )
        .unwrap();
        paged_auth.extend(p.accounts);
        match p.more {
            Some(c) => auth_cur = Some(c),
            None => break,
        }
    }
    assert_eq!(paged_auth, full_auth.accounts);

    // Cancel flag and expired deadline stop scanning cleanly with `more = true`!
    let cancelled = get_table_rows_raw_budgeted(
        &state,
        &TableRowsRequest {
            code: alice,
            scope: alice.as_u64(),
            table: tbl,
            index_position: 1,
            index_kind: TableIndexKind::Primary,
            lower_bound: None,
            upper_bound: None,
            limit: 100,
            reverse: false,
            show_payer: false,
        },
        &QueryBudget {
            cancel: Some(Arc::new(AtomicBool::new(true))),
            ..QueryBudget::default()
        },
    )
    .unwrap();
    assert!(cancelled.rows.is_empty());
    assert!(cancelled.more);

    let expired = get_table_rows_raw_budgeted(
        &state,
        &TableRowsRequest {
            code: alice,
            scope: alice.as_u64(),
            table: tbl,
            index_position: 1,
            index_kind: TableIndexKind::Primary,
            lower_bound: None,
            upper_bound: None,
            limit: 100,
            reverse: false,
            show_payer: false,
        },
        &QueryBudget {
            deadline: Some(Instant::now().checked_sub(Duration::from_secs(1)).unwrap()),
            ..QueryBudget::default()
        },
    )
    .unwrap();
    assert!(expired.rows.is_empty());
    assert!(expired.more);

    // 5. PRR-064: `get_account_eosio_any_linked_actions` returns exact `(code, action)` pairs
    //    linked to `eosio.any` and ignores non-`eosio.any` links.
    state
        .put_permission_link(&PermissionLinkRow {
            account: alice.as_u64(),
            code: token.as_u64(),
            message_type: n("transfer").as_u64(),
            required_permission: n("eosio.any").as_u64(),
        })
        .unwrap();
    state
        .put_permission_link(&PermissionLinkRow {
            account: alice.as_u64(),
            code: eosio.as_u64(),
            message_type: n("voteproducer").as_u64(),
            required_permission: n("active").as_u64(),
        })
        .unwrap();
    state
        .put_permission_link(&PermissionLinkRow {
            account: alice.as_u64(),
            code: bob.as_u64(),
            message_type: 0, // wildcard action
            required_permission: n("eosio.any").as_u64(),
        })
        .unwrap();

    let links = get_account_eosio_any_linked_actions(&state, alice).unwrap();
    assert_eq!(links, vec![(bob, Name::EMPTY), (token, n("transfer"))]);
}

/// Notifications share the parent's handles. A queued inline action has a fresh
/// namespace even when the receiver, code, table and transaction are identical.
#[test]
fn iterator_parity_inline_action_reopens_parent_rows_with_fresh_handles() {
    let alice = n("alice");
    let action = |name| Action {
        account: alice,
        name: n(name),
        authorization: vec![PermissionLevel {
            actor: alice,
            permission: n("active"),
        }],
        data: vec![],
    };
    let child = action("child").to_fc_bytes().unwrap();
    let mut packed = String::new();
    for byte in &child {
        use std::fmt::Write;
        write!(packed, "\\{byte:02x}").unwrap();
    }
    let wasm = wat::parse_str(format!(
        r#"
        (module
          (import "env" "db_store_i64" (func $store (param i64 i64 i64 i64 i32 i32) (result i32)))
          (import "env" "db_find_i64" (func $find (param i64 i64 i64 i64) (result i32)))
          (import "env" "db_get_i64" (func $get (param i32 i32 i32) (result i32)))
          (import "env" "db_end_i64" (func $end (param i64 i64 i64) (result i32)))
          (import "env" "send_inline" (func $send (param i32 i32)))
          (import "env" "set_action_return_value" (func $ret (param i32 i32)))
          (memory (export "memory") 1)
          (data (i32.const 32) "AB")
          (data (i32.const 64) "{packed}")
          (func (export "apply") (param $self i64) (param i64) (param $name i64)
            (if (i64.eq (local.get $name) (i64.const {parent}))
              (then
                ;; Allocate row 0 and end -2 in another table first.
                (drop (call $store (local.get $self) (i64.const 1) (local.get $self)
                                   (i64.const 7) (i32.const 32) (i32.const 1)))
                (drop (call $store (local.get $self) (i64.const 2) (local.get $self)
                                   (i64.const 7) (i32.const 33) (i32.const 1)))
                (call $send (i32.const 64) (i32.const {size}))))
            (i32.store (i32.const 0) (call $find (local.get $self) (local.get $self)
                                             (i64.const 2) (i64.const 7)))
            (i32.store (i32.const 4) (call $end (local.get $self) (local.get $self) (i64.const 2)))
            (drop (call $get (i32.load (i32.const 0)) (i32.const 8) (i32.const 1)))
            (call $ret (i32.const 0) (i32.const 9))))
        "#,
        size = child.len(),
        parent = n("parent").as_u64() as i64,
    ))
    .unwrap();
    // Produce once on the interpreter. Replaying this exact block tests
    // consensus behavior without charging cold JIT compilation against a
    // speculative transaction's local wall-clock deadline.
    let mut producer = build_e2e_env(ExecutionTier::Wasmi);
    deploy_direct(&mut producer.ctrl, alice, &wasm);
    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(PrivateKey::K1(producer.eosio_sk));
    let packed = sign_pack_trx(&producer, vec![action("parent")], &[producer.alice_sk]);
    let block = producer
        .ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(producer.genesis_slot.as_u32() + 1),
                expected_producer: Some(n("eosio")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![packed],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: Some(150_000),
                production_deadline: None,
            },
            &signer,
            None,
        )
        .unwrap();
    assert_eq!(block.signed_block.transactions.len(), 1);
    for tier in [
        ExecutionTier::Wasmi,
        ExecutionTier::Winch,
        ExecutionTier::Cranelift,
        ExecutionTier::Tiered,
        ExecutionTier::Lockstep,
    ] {
        let mut env = build_e2e_env(tier);
        deploy_direct(&mut env.ctrl, alice, &wasm);
        let applied = env
            .ctrl
            .apply_block_detailed(&block.raw_signed_block)
            .unwrap_or_else(|err| panic!("replay failed on {tier:?}: {err}"));
        assert_eq!(applied.transaction_traces.len(), 1);
        let trace = &applied.transaction_traces[0];
        assert_eq!(trace.action_traces.len(), 2);
        for (entry, (row, end)) in trace.action_traces.iter().zip([(1i32, -3i32), (0, -2)]) {
            let result = &entry.return_value;
            assert_eq!(&result[..4], row.to_le_bytes(), "{tier:?}");
            assert_eq!(&result[4..8], end.to_le_bytes(), "{tier:?}");
            assert_eq!(&result[8..], b"B", "{tier:?}");
        }
    }
}

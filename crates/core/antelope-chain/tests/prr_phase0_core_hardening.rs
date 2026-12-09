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
//! - `PRR-027`: `check_transaction_authorization` / `check_permission_authorization` trap on missing
//!   permissions and unsupported key tags, returning `false` only on `authorization_exception`.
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
    ApplyActionParams, ApplyHostBackend, ExecutionTier, FeatureSet, ProduceBlockRequest,
    ProtocolFeature, SavannaChainController, ScheduledHostEvent,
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
use antelope_state::{ChainState, MemBackend, ReversibleLimits, SINGLETON_KEY, StorageSlot};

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

    // 4. `check_permission_authorization` on non-existent `(account, permission)` -> MUST TRAP!
    assert!(matches!(
        backend.check_permission_authorization(alice, n("nonexistent"), &right_keys_bytes, &[], 0),
        Err(HostError::Execution { .. })
    ));
    // And direct `authority::check_permission_authorization` also returns `Err` on missing perm!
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
        check_permission_authorization(
            &lookup,
            alice,
            n("nonexistent"),
            &BTreeSet::new(),
            &BTreeSet::new(),
            &cfg
        )
        .is_err()
    );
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

    // 1. PRR-012: Zero-CPU account (`zerocpu`) signed speculative push MUST fail immediately!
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
        err.to_string().contains("CPU limit"),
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
        ro_err.to_string().contains("DeadlineExceeded") || ro_err.to_string().contains("deadline"),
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
    let wasm = build_finite_busy_contract(200_000);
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
        spec_msg.contains("deadline")
            || spec_msg.contains("DeadlineExceeded")
            || spec_msg.contains("exceeded max transaction time"),
        "expected deadline/max-time rejection, got: {spec_msg}"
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

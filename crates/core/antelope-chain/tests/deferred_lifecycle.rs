//! Signed blocks through the public controller. A synthetic Savanna snapshot lets us
//! exercise the shared execution path with historical deferred features independently.
use antelope_chain::{
    Authority, ChainPermissionRow, EOSIO_ACCOUNT, PermissionLevelWeight, ProduceBlockRequest,
    ProducedBlockOutcome, ProtocolFeature, SavannaChainController, SpeculativeTrxOptions,
    put_chain_permission, well_known_name as n,
};
use antelope_crypto::{
    LocalKeyStore, PrivateKey, bls_public_key_from_secret, bls_secret_key_from_seed, sha256,
};
use antelope_finality::{FinalityCore, FinalizerAuthority, FinalizerPolicy};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, Extension, FcEncode, FcWriter, FinalityExtension,
    FinalityLeafNode, HeaderExtension, KeyWeight, Name, PackedTransaction, PermissionLevel,
    ProducerAuthority, ProducerAuthoritySchedule, ProposerPolicy, QcClaim, SavannaValidState,
    SignedBlock, SignedBlockHeader, SignedTransaction, TimingSpec, Transaction, TransactionHeader,
    TransactionReceipt, TransactionReceiptHeader, TransactionReceiptTrx, TransactionStatus,
    VarUint32,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, BlockSummaryRow, ChainConfig, CodeRow,
    DynamicGlobalPropertyRow, GeneratedTransactionRow, GlobalPropertyRow, ResourceLimitsRow,
    ResourceUsageRow, WasmConfig,
};
use antelope_state::{ChainState, MemBackend, ReversibleLimits};

type Controller = SavannaChainController<MemBackend>;
// Spring generated_transaction_object.hpp fixed billable size before packed bytes.
const ROW_RAM: u64 = 272;
const GENESIS: BlockSlot = BlockSlot(100);
const TIMING: TimingSpec = TimingSpec::ANTELOPE_500MS;
const SENDER_ID: u128 = 0x9876_5432_1000_0000_89ab_cdef_0123_4567;

// Action data = uint128 sender_id, uint64 payer, uint32 replace_existing,
// packed transaction. A sender_id alone requests cancellation and returns its result.
const CONTRACT: &str = r#"
(module
  (import "env" "read_action_data" (func $read (param i32 i32) (result i32)))
  (import "env" "send_deferred" (func $send (param i32 i64 i32 i32 i32)))
  (import "env" "cancel_deferred" (func $cancel (param i32) (result i32)))
  (import "env" "set_action_return_value" (func $result (param i32 i32)))
  (memory 1)
  (func (export "apply") (param i64 i64 i64) (local $len i32)
    (local.set $len (call $read (i32.const 32) (i32.const 4096)))
    (if (i32.eq (local.get $len) (i32.const 16))
      (then
        (i32.store8 (i32.const 32) (call $cancel (i32.const 32)))
        (call $result (i32.const 32) (i32.const 1)))
      (else
        (call $send (i32.const 32) (i64.load (i32.const 48))
              (i32.const 60) (i32.sub (local.get $len) (i32.const 28))
              (i32.load (i32.const 56)))))))
"#;

fn key() -> PrivateKey {
    PrivateKey::K1([7; 32])
}

fn header(previous: Checksum256, timestamp: BlockSlot) -> BlockHeader {
    BlockHeader {
        previous,
        timestamp,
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
    }
}

fn genesis_state(state: &mut ChainState<MemBackend>) {
    let genesis = header(Checksum256::ZERO, GENESIS);
    let id = genesis.block_id().unwrap();
    let finalizers = FinalizerPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinalizerAuthority {
            description: "test".into(),
            public_key: bls_public_key_from_secret(&bls_secret_key_from_seed(&[42; 32]).unwrap())
                .unwrap(),
            weight: 1,
        }],
    };
    let proposers = ProposerPolicy {
        proposal_time: GENESIS,
        proposer_schedule: ProducerAuthoritySchedule {
            version: 1,
            producers: vec![ProducerAuthority {
                producer_name: EOSIO_ACCOUNT,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: key().public_key(),
                        weight: 1,
                    }],
                }),
            }],
        },
    };
    let features: Vec<_> = ProtocolFeature::ALL
        .into_iter()
        .take_while(|f| *f != ProtocolFeature::DisableDeferredTrxsStage1)
        .map(ProtocolFeature::default_digest)
        .collect();
    let valid = SavannaValidState::default()
        .advance(
            1,
            1,
            &FinalityLeafNode::new(
                1,
                GENESIS,
                BlockSlot(0),
                Checksum256::ZERO,
                Checksum256::ZERO,
            ),
        )
        .unwrap();

    let mut w = FcWriter::new();
    w.write_raw(&[0, 1]); // v8 snapshot, Savanna head only
    id.fc_encode(&mut w).unwrap();
    genesis.fc_encode(&mut w).unwrap();
    Some(features).fc_encode(&mut w).unwrap();
    FinalityCore::create_for_genesis_block(id, GENESIS)
        .fc_encode(&mut w)
        .unwrap();
    let policy_digest = finalizers.digest().unwrap();
    Some(finalizers).fc_encode(&mut w).unwrap();
    Some(proposers).fc_encode(&mut w).unwrap();
    w.write_raw(&[0; 5]); // no proposed, pending or historical policies
    1u32.fc_encode(&mut w).unwrap();
    policy_digest.fc_encode(&mut w).unwrap();
    GENESIS.fc_encode(&mut w).unwrap();
    Some(valid).fc_encode(&mut w).unwrap();
    state.set_block_state_raw(w.into_bytes()).unwrap();
    state
        .put_block_summary(1, &BlockSummaryRow { block_id: id.0 })
        .unwrap();
    state
        .put_dynamic_global_property(&DynamicGlobalPropertyRow {
            global_action_sequence: 0,
        })
        .unwrap();
}

fn chain() -> Controller {
    chain_with_contract(CONTRACT)
}

fn chain_with_contract(contract: &str) -> Controller {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    genesis_state(&mut state);
    let code = wat::parse_str(contract).unwrap();
    let hash = sha256(&code).0;
    state
        .put_code(&CodeRow {
            code_hash: hash,
            code,
            code_ref_count: 1,
            first_block_used: 1,
            vm_type: 0,
            vm_version: 0,
        })
        .unwrap();

    for actor in [EOSIO_ACCOUNT, n("alice"), n("bob")] {
        let name = actor.as_u64();
        state
            .put_account(&AccountRow {
                name,
                creation_date: 0,
                abi: vec![],
            })
            .unwrap();
        state
            .put_account_metadata(&AccountMetadataRow {
                name,
                recv_sequence: 0,
                auth_sequence: 0,
                code_sequence: 0,
                abi_sequence: 0,
                code_hash: if actor == n("alice") { hash } else { [0; 32] },
                last_code_update: 0,
                flags: 0,
                vm_type: 0,
                vm_version: 0,
            })
            .unwrap();
        let mut auth = Authority {
            threshold: 1,
            keys: vec![KeyWeight {
                key: key().public_key(),
                weight: 1,
            }],
            ..Default::default()
        };
        if actor == n("alice") {
            auth.accounts.push(PermissionLevelWeight {
                permission: PermissionLevel {
                    actor,
                    permission: n("eosio.code"),
                },
                weight: 1,
            });
        }
        put_chain_permission(
            &mut state,
            &ChainPermissionRow {
                owner: name,
                name: n("active").as_u64(),
                parent: n("owner").as_u64(),
                last_updated: 0,
                last_used: 0,
                auth,
            },
        )
        .unwrap();
        state
            .put_resource_usage(&ResourceUsageRow {
                owner: name,
                cpu_usage: Default::default(),
                net_usage: Default::default(),
                ram_usage: 0,
            })
            .unwrap();
        state
            .put_resource_limits(&ResourceLimitsRow {
                owner: name,
                net_weight: -1,
                cpu_weight: -1,
                ram_bytes: -1,
            })
            .unwrap();
    }
    let spec = ChainSpec {
        network: antelope_primitives::NetworkSpec {
            name: "deferred".into(),
            chain_id: sha256(b"deferred lifecycle test"),
        },
        timing: TIMING,
        identity: antelope_primitives::IdentitySpec {
            system_account: EOSIO_ACCOUNT,
            system_account_prefix: "eosio.".into(),
            default_key_prefix: "EOS".into(),
        },
        extensions: Default::default(),
    };
    state
        .put_global_property(&GlobalPropertyRow {
            chain_id: spec.network.chain_id.0,
            configuration: ChainConfig {
                max_block_net_usage: 1_048_576,
                max_transaction_net_usage: 524_288,
                base_per_transaction_net_usage: 12,
                context_free_discount_net_usage_num: 20,
                context_free_discount_net_usage_den: 100,
                max_block_cpu_usage: 200_000,
                max_transaction_cpu_usage: 150_000,
                min_transaction_cpu_usage: 100,
                max_transaction_lifetime: 3_600,
                deferred_trx_expiration_window: 90,
                max_transaction_delay: 3_888_000,
                max_inline_action_size: 524_288,
                max_inline_action_depth: 6,
                max_authority_depth: 6,
                max_action_return_value_size: 256,
                ..Default::default()
            },
            wasm_configuration: WasmConfig {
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
            ..Default::default()
        })
        .unwrap();
    SavannaChainController::from_chain_state(spec, state).unwrap()
}

fn ram(c: &Controller, payer: Name) -> u64 {
    c.state()
        .get_resource_usage(payer.as_u64())
        .unwrap()
        .unwrap()
        .ram_usage
}

fn action(account: Name, actor: Name, data: Vec<u8>) -> Action {
    Action {
        account,
        name: n("run"),
        data,
        authorization: vec![PermissionLevel {
            actor,
            permission: n("active"),
        }],
    }
}

fn sign(c: &Controller, mut trx: Transaction) -> PackedTransaction {
    let parent = c.header_state();
    trx.header.expiration =
        (TIMING.slot_to_timestamp_us(parent.timestamp()).unwrap() / 1_000_000) as u32 + 60;
    trx.header.set_reference_block(&parent.block_id());
    let digest = trx.sig_digest(&c.chain_id(), &[]).unwrap();
    PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: trx,
            signatures: vec![key().sign_digest(&digest).unwrap()],
            context_free_data: vec![],
        },
        CompressionType::None,
    )
    .unwrap()
}

fn produce(c: &mut Controller, inputs: Vec<PackedTransaction>) -> ProducedBlockOutcome {
    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(key());
    c.produce_block(
        ProduceBlockRequest {
            slot: BlockSlot(c.header_state().timestamp().0 + 1),
            expected_producer: Some(EOSIO_ACCOUNT),
            qc: None,
            qc_proof: None,
            candidate_transactions: inputs,
            additional_protocol_feature_activations: vec![],
            max_block_cpu_budget_us: None,
            max_transaction_time_us: Some(150_000),
            production_deadline: None,
        },
        &signer,
        None,
    )
    .unwrap()
}

fn delayed() -> Transaction {
    Transaction {
        header: TransactionHeader {
            delay_sec: VarUint32(2),
            ..Default::default()
        },
        context_free_actions: vec![Action {
            account: EOSIO_ACCOUNT,
            name: n("context"),
            ..Default::default()
        }],
        actions: vec![action(EOSIO_ACCOUNT, n("bob"), vec![1, 2, 3])],
        ..Default::default()
    }
}

fn send(payer: Name, replace: bool) -> Action {
    let inner = Transaction {
        header: TransactionHeader {
            expiration: 1234,
            ref_block_num: 5,
            ref_block_prefix: 6,
            delay_sec: VarUint32(30),
            ..Default::default()
        },
        actions: vec![action(
            EOSIO_ACCOUNT,
            n("alice"),
            vec![42; if replace { 160 } else { 1 }],
        )],
        ..Default::default()
    };
    let mut data = SENDER_ID.to_le_bytes().to_vec();
    data.extend(payer.as_u64().to_le_bytes());
    data.extend(u32::from(replace).to_le_bytes());
    data.extend(inner.to_fc_bytes().unwrap());
    action(n("alice"), payer, data)
}

fn cancel() -> Action {
    action(n("alice"), n("alice"), SENDER_ID.to_le_bytes().to_vec())
}

fn pending(c: &Controller) -> Option<GeneratedTransactionRow> {
    c.state()
        .get_generated_transaction_by_sender_id(n("alice").as_u64(), SENDER_ID)
        .unwrap()
}

fn input_words(input: &PackedTransaction, schedules: bool) -> VarUint32 {
    // Spring charges the base + 32-byte id to retire a deferred transaction.
    let initial =
        12 + input.unprunable_size().unwrap() + input.prunable_size().unwrap().div_ceil(5);
    VarUint32((initial + if schedules { 12 + 32 } else { 0 }).div_ceil(8))
}

fn invoke(c: &mut Controller, act: Action, schedules: bool) -> ProducedBlockOutcome {
    let input = sign(
        c,
        Transaction {
            actions: vec![act],
            ..Default::default()
        },
    );
    let words = input_words(&input, schedules);
    let block = produce(c, vec![input]);
    assert!(
        block.rejected_transactions.is_empty(),
        "{:?}",
        block.rejected_transactions
    );
    let receipt = block.signed_block.transactions[0].header;
    assert_eq!(receipt.status, TransactionStatus::Executed);
    assert_eq!(receipt.net_usage_words, words);
    assert!(block.detailed.transaction_traces[0].action_traces[0].executed_wasm);
    block
}

#[test]
fn wasm_replacement_refunds_original_payer_and_cancel_removes_both_indexes() {
    let mut c = chain();
    let alice = n("alice");
    let bob = n("bob");
    let sent = invoke(&mut c, send(bob, false), true);
    let first = pending(&c).unwrap();
    let first_cost = ROW_RAM + first.packed_trx.len() as u64;
    assert_eq!(first.payer, bob.as_u64());
    assert_eq!(ram(&c, bob), first_cost);
    assert_eq!(ram(&c, alice), 0);
    let replaced = invoke(&mut c, send(alice, true), true);
    let second = pending(&c).unwrap();
    let second_cost = ROW_RAM + second.packed_trx.len() as u64;
    assert_eq!(second.payer, alice.as_u64());
    assert_ne!(second.trx_id, first.trx_id);
    assert!(
        c.state()
            .get_generated_transaction(&first.trx_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(ram(&c, bob), 0);
    assert_eq!(ram(&c, alice), second_cost);
    let delta = &replaced.detailed.transaction_traces[0].action_traces[0].account_ram_deltas;
    assert_eq!(delta[&bob], -(first_cost as i64));
    assert_eq!(delta[&alice], second_cost as i64);
    let cancelled = invoke(&mut c, cancel(), false);
    assert_eq!(
        cancelled.detailed.transaction_traces[0].action_traces[0].return_value,
        [1]
    );
    assert_eq!(ram(&c, alice), 0);
    assert!(pending(&c).is_none());
    assert!(
        c.state()
            .get_generated_transaction(&second.trx_id)
            .unwrap()
            .is_none()
    );
    let mut peer = chain();
    for block in [sent, replaced, cancelled] {
        let replay = peer.apply_block_detailed(&block.raw_signed_block).unwrap();
        assert_eq!(replay.ship_deltas, block.detailed.ship_deltas);
    }
    assert_eq!(ram(&peer, alice), 0);
    assert_eq!(ram(&peer, bob), 0);
    assert!(pending(&peer).is_none());
}

// The producer accepts packed candidates, so build and sign standalone ID receipts
// to exercise retirement, including intentionally invalid receipt headers.
fn replay(
    c: &mut Controller,
    slot: u32,
    receipt: TransactionReceipt,
) -> Result<antelope_chain::DetailedBlockOutcome, antelope_chain::ChainError> {
    let mut block = SignedBlock {
        signed_header: SignedBlockHeader {
            header: header(c.header_state().block_id(), BlockSlot(slot)),
            producer_signature: antelope_primitives::WireSignature::K1([0; 65]),
        },
        transactions: vec![receipt],
        block_extensions: vec![],
    };
    block.signed_header.header.transaction_mroot = block.compute_transaction_mroot().unwrap();
    block.signed_header.producer_signature = key().sign_digest(&block.block_id().unwrap()).unwrap();
    c.apply_block_detailed(&block.to_fc_bytes().unwrap())
}

fn scheduled(id: Checksum256, status: TransactionStatus, words: u32) -> TransactionReceipt {
    TransactionReceipt {
        header: TransactionReceiptHeader {
            status,
            cpu_usage_us: 100,
            net_usage_words: VarUint32(words),
        },
        trx: TransactionReceiptTrx::Id(id),
    }
}

#[test]
fn delayed_input_executes_only_context_free_actions_until_retirement() {
    let mut producer = chain();
    let input = sign(&producer, delayed());
    let id = input.id().unwrap();
    let bob = n("bob");
    let block = produce(&mut producer, vec![input.clone()]);
    assert!(
        block.rejected_transactions.is_empty(),
        "{:?}",
        block.rejected_transactions
    );
    let receipt = &block.signed_block.transactions[0];
    assert_eq!(receipt.header.status, TransactionStatus::Delayed);
    assert_eq!(receipt.header.net_usage_words, input_words(&input, true));
    assert_eq!(
        receipt.trx,
        TransactionReceiptTrx::Packed(Box::new(input.clone()))
    );
    let mut peer = chain();
    let mut wrong = receipt.clone();
    wrong.header.status = TransactionStatus::Executed;
    let err = replay(&mut peer, 101, wrong).unwrap_err();
    assert!(err.to_string().contains("produced status Delayed"), "{err}");
    assert_eq!(ram(&peer, bob), 0);
    assert!(
        peer.state()
            .get_generated_transaction(&id.0)
            .unwrap()
            .is_none()
    );
    let detail = peer.apply_block_detailed(&block.raw_signed_block).unwrap();
    assert_eq!(
        detail.action_receipt_digests,
        block.detailed.action_receipt_digests
    );
    let sender_id = u128::from_le_bytes(id.0[16..].try_into().unwrap());
    let published = TIMING.slot_to_timestamp_us(BlockSlot(101)).unwrap();
    let expected = GeneratedTransactionRow {
        payer: bob.as_u64(),
        sender: 0,
        sender_id,
        trx_id: id.0,
        published,
        delay_until: published + 2_000_000,
        expiration: published + 92_000_000,
        packed_trx: input.packed_trx,
    };
    let cost = ROW_RAM + expected.packed_trx.len() as u64;
    for (c, result) in [(&producer, &block.detailed), (&peer, &detail)] {
        let trace = &result.transaction_traces[0];
        assert_eq!(trace.id, id);
        assert!(!trace.scheduled);
        assert_eq!(trace.receipt, Some(receipt.header));
        assert_eq!(trace.action_traces.len(), 1);
        assert!(trace.action_traces[0].context_free);
        assert_eq!(
            trace.action_traces[0].act,
            delayed().context_free_actions[0]
        );
        assert_eq!(
            result.ship_trace_extras[0].account_ram_delta,
            Some((bob, cost as i64))
        );
        assert_eq!(ram(c, bob), cost);
        assert_eq!(
            c.state()
                .get_generated_transaction_by_sender_id(0, sender_id)
                .unwrap()
                .unwrap(),
            expected
        );
    }

    let done = scheduled(id, TransactionStatus::Executed, 0);
    assert!(
        replay(&mut peer, 104, done.clone())
            .unwrap_err()
            .to_string()
            .contains("not ready")
    );
    assert_eq!(ram(&peer, bob), cost);
    let retired = replay(&mut peer, 105, done).unwrap();
    let trace = &retired.transaction_traces[0];
    assert!(trace.scheduled);
    assert_eq!(trace.action_traces.len(), 1);
    assert_eq!(trace.action_traces[0].action_ordinal, 1);
    assert_eq!(trace.action_traces[0].act, delayed().actions[0]);
    assert_eq!(
        retired.ship_trace_extras[0].account_ram_delta,
        Some((bob, -(cost as i64)))
    );
    assert_eq!(ram(&peer, bob), 0);
    assert!(
        peer.state()
            .get_generated_transaction_by_sender_id(0, sender_id)
            .unwrap()
            .is_none()
    );
}

#[test]
fn scheduled_wasm_send_prepays_retirement_net_and_binds_child_to_parent() {
    let mut c = chain();
    let bob = n("bob");
    let mut trx = delayed();
    trx.actions = vec![send(bob, false)];
    let input = sign(&c, trx);
    let parent = input.id().unwrap();
    let created = produce(&mut c, vec![input]);
    assert_eq!(created.included_trx_ids, [parent]);
    assert!(pending(&c).is_none());
    let billed = ram(&c, bob);
    assert!(
        replay(
            &mut c,
            105,
            scheduled(parent, TransactionStatus::Executed, 0)
        )
        .is_err()
    );
    assert!(pending(&c).is_none());
    assert_eq!(ram(&c, bob), billed);
    let result = replay(
        &mut c,
        105,
        scheduled(parent, TransactionStatus::Executed, 6),
    )
    .unwrap();
    let trace = &result.transaction_traces[0];
    assert!(trace.scheduled && trace.action_traces[0].executed_wasm);
    assert_eq!(trace.net_usage, 48);

    let row = pending(&c).unwrap();
    let mut data = parent.0.to_vec();
    data.extend(SENDER_ID.to_le_bytes());
    data.extend(n("alice").as_u64().to_le_bytes());
    let child = Transaction {
        header: TransactionHeader {
            delay_sec: VarUint32(30),
            ..Default::default()
        },
        actions: vec![action(EOSIO_ACCOUNT, n("alice"), vec![42])],
        transaction_extensions: vec![Extension { kind: 0, data }],
        ..Default::default()
    };
    assert_eq!(row.packed_trx, child.to_fc_bytes().unwrap());
    assert_eq!(row.trx_id, child.id().unwrap().0);
    assert_eq!(
        row.published,
        TIMING.slot_to_timestamp_us(BlockSlot(105)).unwrap()
    );
    assert_eq!(row.delay_until, row.published + 30_000_000);
    assert_eq!(row.expiration, row.delay_until + 90_000_000);
    assert_eq!(ram(&c, bob), ROW_RAM + row.packed_trx.len() as u64);
}

#[test]
fn speculation_and_failed_ram_checks_leave_no_generated_or_dedup_rows() {
    let mut c = chain();
    c.set_max_transaction_time_us(150_000);
    let input = sign(&c, delayed());
    let bob = n("bob");
    for opts in [
        SpeculativeTrxOptions {
            read_only: true,
            ..Default::default()
        },
        SpeculativeTrxOptions {
            dry_run: true,
            ..Default::default()
        },
    ] {
        let err = c
            .push_transaction_speculative_with_options(&input, None, &opts)
            .unwrap_err();
        assert!(err.to_string().contains("cannot be delayed"), "{err}");
    }
    let preview = c.push_transaction_speculative(&input, false).unwrap();
    assert_eq!(preview.receipt.unwrap().status, TransactionStatus::Delayed);
    assert_eq!(ram(&c, bob), 0);
    assert!(
        c.state()
            .get_generated_transaction(&preview.id.0)
            .unwrap()
            .is_none()
    );
    assert!(c.state().get_transaction(&preview.id.0).unwrap().is_none());

    c.state_mut()
        .put_resource_limits(&ResourceLimitsRow {
            owner: bob.as_u64(),
            net_weight: -1,
            cpu_weight: -1,
            ram_bytes: 1,
        })
        .unwrap();
    let wasm = sign(
        &c,
        Transaction {
            actions: vec![send(bob, false)],
            ..Default::default()
        },
    );
    let block = produce(&mut c, vec![input, wasm]);
    assert_eq!(block.rejected_transactions.len(), 2);
    for rejected in block.rejected_transactions {
        assert!(
            rejected.permanent && rejected.reason.contains("insufficient RAM"),
            "{rejected:?}"
        );
        assert!(
            c.state()
                .get_transaction(&rejected.trx_id.0)
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(ram(&c, bob), 0);
    assert!(pending(&c).is_none());
    assert!(
        c.state()
            .get_generated_transaction(&preview.id.0)
            .unwrap()
            .is_none()
    );
}

fn preactivate(c: &mut Controller, feature: ProtocolFeature) {
    let mut ps = c.state().get_protocol_state().unwrap().unwrap_or_default();
    ps.preactivated_protocol_features
        .push(feature.default_digest().0);
    c.state_mut().put_protocol_state(&ps).unwrap();
}

#[test]
fn stage_one_disables_host_calls_and_delays_then_stage_two_refunds_pending_rows() {
    let mut c = chain();
    let alice = n("alice");
    let bob = n("bob");
    invoke(&mut c, send(bob, false), true);
    let first = pending(&c).unwrap();
    let cost = ram(&c, bob);
    preactivate(&mut c, ProtocolFeature::DisableDeferredTrxsStage1);
    let noop = invoke(&mut c, send(alice, true), false);
    assert!(
        noop.detailed.transaction_traces[0].action_traces[0]
            .account_ram_deltas
            .is_empty()
    );
    let cancelled = invoke(&mut c, cancel(), false);
    assert_eq!(
        cancelled.detailed.transaction_traces[0].action_traces[0].return_value,
        [0]
    );
    let input = sign(&c, delayed());
    let rejected = produce(&mut c, vec![input]);
    assert!(rejected.included_trx_ids.is_empty());
    assert!(
        rejected.rejected_transactions[0]
            .reason
            .contains("DISABLE_DEFERRED_TRXS_STAGE_1")
    );
    assert_eq!(pending(&c).unwrap(), first);
    assert_eq!(ram(&c, alice), 0);
    assert_eq!(ram(&c, bob), cost);

    preactivate(&mut c, ProtocolFeature::DisableDeferredTrxsStage2);
    produce(&mut c, vec![]);
    assert!(pending(&c).is_none());
    assert!(
        c.state()
            .get_generated_transaction(&first.trx_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(ram(&c, bob), 0);
}

#[test]
fn canceldelay_requires_original_authorizer_and_refunds_delayed_input() {
    let mut c = chain();
    let mut trx = delayed();
    trx.context_free_actions.clear();
    let input = sign(&c, trx);
    let id = input.id().unwrap();
    let created = produce(&mut c, vec![input]);
    let trace = &created.detailed.transaction_traces[0];
    assert!(trace.action_traces.is_empty());
    assert_eq!(trace.receipt.unwrap().status, TransactionStatus::Delayed);
    let bob = n("bob");
    let cost = ram(&c, bob);
    assert!(cost > 0);

    let request = |actor| {
        let mut act = action(EOSIO_ACCOUNT, actor, vec![]);
        act.name = n("canceldelay");
        act.data = act.authorization[0].to_fc_bytes().unwrap();
        act.data.extend(id.0);
        sign(
            &c,
            Transaction {
                actions: vec![act],
                ..Default::default()
            },
        )
    };
    let invalid = request(n("alice"));
    let valid = request(bob);
    let cancelled = produce(&mut c, vec![invalid, valid.clone()]);
    assert_eq!(cancelled.included_trx_ids, [valid.id().unwrap()]);
    assert_eq!(cancelled.rejected_transactions.len(), 1);
    assert!(
        cancelled.rejected_transactions[0]
            .reason
            .contains("canceling_auth")
    );
    let delta = &cancelled.detailed.transaction_traces[0].action_traces[0].account_ram_deltas;
    assert_eq!(delta[&bob], -(cost as i64));
    assert_eq!(ram(&c, bob), 0);
    assert!(
        c.state()
            .get_generated_transaction(&id.0)
            .unwrap()
            .is_none()
    );
}

#[test]
fn forbidden_legacy_extensions_reject_the_block_except_when_retired_expired() {
    let mut trx = delayed();
    trx.header.expiration = 1;
    trx.transaction_extensions
        .push(antelope_primitives::Extension {
            kind: 0,
            data: vec![0; 56],
        });
    let id = trx.id().unwrap();
    let payer = n("bob");
    let pending = TIMING.slot_to_timestamp_us(BlockSlot(105)).unwrap();
    for expired in [false, true] {
        let mut c = chain();
        let row = GeneratedTransactionRow {
            trx_id: id.0,
            sender: 0,
            sender_id: u128::from_le_bytes(id.0[16..].try_into().unwrap()),
            payer: payer.as_u64(),
            published: pending - 2_000_000,
            delay_until: pending - 1,
            expiration: if expired { pending - 1 } else { pending + 1 },
            packed_trx: trx.to_fc_bytes().unwrap(),
        };
        let cost = ROW_RAM + row.packed_trx.len() as u64;
        let mut usage = c.state().get_resource_usage(row.payer).unwrap().unwrap();
        usage.ram_usage += cost;
        c.state_mut().put_resource_usage(&usage).unwrap();
        c.state_mut().put_generated_transaction(&row).unwrap();
        if expired {
            replay(&mut c, 105, scheduled(id, TransactionStatus::Expired, 0)).unwrap();
            assert_eq!(ram(&c, payer), 0);
        } else {
            let err =
                replay(&mut c, 105, scheduled(id, TransactionStatus::HardFail, 0)).unwrap_err();
            assert!(err.to_string().contains("nonzero-expiration"), "{err}");
            assert_eq!(ram(&c, payer), cost);
            assert_eq!(
                c.state().get_generated_transaction(&id.0).unwrap(),
                Some(row)
            );
        }
    }
}

fn set_block_net_remaining(c: &mut Controller, remaining: u64) {
    use antelope_state::types::{
        ElasticLimitParameters, ResourceLimitsConfigRow, ResourceLimitsStateRow,
    };

    c.state_mut()
        .put_resource_limits_config(&ResourceLimitsConfigRow {
            cpu_limit_parameters: ElasticLimitParameters {
                max: 200_000,
                ..Default::default()
            },
            net_limit_parameters: ElasticLimitParameters {
                max: 1_048_576,
                ..Default::default()
            },
            account_cpu_usage_average_window: 120,
            account_net_usage_average_window: 120,
        })
        .unwrap();
    c.state_mut()
        .put_resource_limits_state(&ResourceLimitsStateRow {
            pending_net_usage: 1_048_576 - remaining,
            virtual_net_limit: 1_048_576,
            virtual_cpu_limit: 200_000,
            ..Default::default()
        })
        .unwrap();
}

#[test]
fn producer_checks_cumulative_sends_before_duplicate_id_and_classifies_the_tightest_limit() {
    for limited_by_block in [true, false] {
        let mut c = chain();
        let alice = n("alice");
        let send_twice = Transaction {
            actions: vec![send(alice, false), send(alice, false)],
            ..Default::default()
        };
        let input = sign(&c, send_twice);
        // One send fits, but the next send must stop before duplicate-ID lookup.
        let cap = input_words(&input, true).0 * 8;
        set_block_net_remaining(&mut c, u64::from(cap));
        if !limited_by_block {
            // A transaction cap equal to remaining block space wins the tie.
            let mut gp = c.state().get_global_property().unwrap().unwrap();
            gp.configuration.max_transaction_net_usage = cap;
            c.state_mut().put_global_property(&gp).unwrap();
        }
        let id = input.id().unwrap();
        let block = produce(&mut c, vec![input]);
        assert_eq!(block.rejected_transactions.len(), 1);
        let failure = &block.rejected_transactions[0];
        assert_eq!(failure.permanent, !limited_by_block, "{failure:?}");
        let reason = if limited_by_block {
            "block NET budget"
        } else {
            "transaction net usage"
        };
        assert!(failure.reason.contains(reason), "{failure:?}");
        assert!(pending(&c).is_none());
        assert_eq!(ram(&c, alice), 0);
        assert!(c.state().get_transaction(&id.0).unwrap().is_none());
    }
}

fn seed_net_parent(c: &mut Controller, sender: Name, trx: Transaction) -> GeneratedTransactionRow {
    let now = TIMING.slot_to_timestamp_us(BlockSlot(105)).unwrap();
    let row = GeneratedTransactionRow {
        trx_id: trx.id().unwrap().0,
        sender: sender.as_u64(),
        sender_id: 77,
        payer: n("bob").as_u64(),
        published: now - 5_000_000,
        delay_until: now - 1,
        expiration: now + 1,
        packed_trx: trx.to_fc_bytes().unwrap(),
    };
    let mut usage = c.state().get_resource_usage(row.payer).unwrap().unwrap();
    usage.ram_usage += ROW_RAM + row.packed_trx.len() as u64;
    c.state_mut().put_resource_usage(&usage).unwrap();
    c.state_mut().put_generated_transaction(&row).unwrap();
    row
}

#[test]
fn scheduled_block_net_exhaustion_cannot_be_retired_as_hard_fail_or_soft_fail() {
    for (sender, status) in [
        (Name::EMPTY, TransactionStatus::HardFail),
        (n("bob"), TransactionStatus::SoftFail),
    ] {
        let mut c = chain();
        let mut parent = delayed();
        parent.actions = vec![send(n("bob"), false); 2];
        let row = seed_net_parent(&mut c, sender, parent);
        let before = ram(&c, n("bob"));
        // The second send crosses the rounded-down eager cap and would
        // otherwise hit the duplicate sender ID, allowing a failed receipt.
        set_block_net_remaining(&mut c, 87);
        let receipt = scheduled(Checksum256(row.trx_id), status, 0);
        let err = replay(&mut c, 105, receipt).unwrap_err();
        assert!(
            err.to_string()
                .contains("block NET budget exhausted (88 bytes > 80 bytes)"),
            "{err}"
        );
        assert_eq!(ram(&c, n("bob")), before);
        assert!(pending(&c).is_none());
        assert_eq!(
            c.state().get_generated_transaction(&row.trx_id).unwrap(),
            Some(row)
        );
    }
}

#[test]
fn onerror_send_exhausting_block_net_must_reject_the_block() {
    // The original receiver traps. The onerror notification schedules a child.
    let body = send(n("alice"), false);
    let child = &body.data[28..];
    let payload = child
        .iter()
        .map(|byte| format!("\\{byte:02x}"))
        .collect::<String>();
    let contract = format!(
        r#"(module
      (import "env" "send_deferred" (func $send (param i32 i64 i32 i32 i32)))
      (memory 1)
      (data (i32.const 16) "{payload}")
      (func (export "apply") (param i64 i64 i64)
        (if (i64.eq (local.get 0) (local.get 1)) (then unreachable))
        (call $send (i32.const 128) (local.get 0) (i32.const 16) (i32.const {}) (i32.const 0))))"#,
        child.len()
    );
    let mut c = chain_with_contract(&contract);
    let row = seed_net_parent(
        &mut c,
        n("alice"),
        Transaction {
            actions: vec![body],
            ..Default::default()
        },
    );
    set_block_net_remaining(&mut c, 44);
    let id = Checksum256(row.trx_id);
    let err = replay(&mut c, 105, scheduled(id, TransactionStatus::HardFail, 0)).unwrap_err();
    assert!(
        err.to_string()
            .contains("block NET budget exhausted (44 bytes > 40 bytes)"),
        "{err}"
    );
    assert_eq!(
        c.state().get_generated_transaction(&row.trx_id).unwrap(),
        Some(row)
    );
    assert_eq!(ram(&c, n("alice")), 0);

    set_block_net_remaining(&mut c, 48);
    replay(&mut c, 105, scheduled(id, TransactionStatus::SoftFail, 6)).unwrap();
    assert!(ram(&c, n("alice")) > ROW_RAM);
}

#[test]
fn header_wins_block_net_tie_but_account_leeway_must_be_strictly_lower() {
    // Bob has zero available NET. Only the leeway is available at send time.
    for (header_words, leeway, block_exhausted) in [(5, 40, false), (0, 39, false), (0, 40, true)] {
        let mut c = chain();
        let bob = n("bob");
        set_block_net_remaining(&mut c, 40);
        let mut gp = c.state().get_global_property().unwrap().unwrap();
        gp.configuration.net_usage_leeway = leeway;
        c.state_mut().put_global_property(&gp).unwrap();
        let mut limits = c
            .state()
            .get_resource_limits(bob.as_u64())
            .unwrap()
            .unwrap();
        limits.net_weight = 0;
        c.state_mut().put_resource_limits(&limits).unwrap();
        let mut resources = c.state().get_resource_limits_state().unwrap().unwrap();
        resources.total_net_weight = 1;
        c.state_mut().put_resource_limits_state(&resources).unwrap();
        let mut parent = delayed();
        parent.header.max_net_usage_words = VarUint32(header_words);
        parent.actions = vec![send(bob, false)];
        let row = seed_net_parent(&mut c, Name::EMPTY, parent);
        let receipt = scheduled(Checksum256(row.trx_id), TransactionStatus::HardFail, 0);
        let result = replay(&mut c, 105, receipt);
        if block_exhausted {
            let err = result.unwrap_err();
            assert!(err.to_string().contains("block NET budget"), "{err}");
        } else {
            let detail = result.unwrap();
            let err = detail.ship_trace_extras[0].except.as_deref().unwrap();
            assert!(err.contains("transaction net usage"), "{err}");
        }
    }
}

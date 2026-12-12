//! WAX Testnet legacy receipt and host-call vectors. See docs/wax-deferred-vectors.md.
//! The historical actions drive individual host calls against minimal account state.
//! These tests do not require a snapshot, contract binaries, or network access.

use antelope_chain::{
    ApplyActionParams, ApplyHostBackend, Authority, ChainPermissionRow, FeatureSet,
    NetBillingConfig, PermissionLevelWeight, ProtocolFeature, build_onblock_transaction,
    bytes_to_net_usage_words, calculate_initial_net_usage, compute_block_action_mroot,
    exec::build_onerror_transaction, put_chain_permission, verify_block_body_integrity,
    well_known_name as name,
};
use antelope_host::HostBackend;
use antelope_primitives::{
    Action, ActionReceipt, BlockHeader, Checksum256, FcDecode, FcEncode, FcReader, FcWriter, Name,
    PermissionLevel, SignedBlock, TimingSpec, Transaction, TransactionReceiptTrx,
    TransactionStatus, VarUint32,
};
use antelope_state::{
    ChainState, MemBackend, ReversibleLimits,
    types::{AccountRow, ChainConfig, GlobalPropertyRow, ResourceUsageRow},
};
use serde::Deserialize;

const TIMING: TimingSpec = TimingSpec::ANTELOPE_500MS;

#[derive(Deserialize)]
struct Vectors {
    timer: Vector,
    onerror: Vector,
    setrand: Vector,
}

#[derive(Deserialize)]
struct Vector {
    id: Checksum256,
    previous_header: String,
    signed_block: String,
    receipts: Vec<ActionReceipt>,
}

fn vectors() -> Vectors {
    serde_json::from_str(include_str!("fixtures/wax_deferred_vectors.json")).unwrap()
}

fn time_us(block: &SignedBlock) -> i64 {
    TIMING
        .slot_to_timestamp_us(block.signed_header.header.timestamp)
        .unwrap()
}

impl Vector {
    fn block(&self, height: u32) -> SignedBlock {
        let bytes = hex::decode(&self.signed_block).unwrap();
        let block = SignedBlock::from_fc_bytes(&bytes).unwrap();
        assert_eq!(block.to_fc_bytes().unwrap(), bytes);
        assert_eq!(block.block_num(), height);
        assert_eq!(block.block_id().unwrap(), self.id);
        verify_block_body_integrity(&block).unwrap();
        block
    }

    fn check_actions(&self, block: &SignedBlock, actions: &[(Name, &Action)]) {
        let previous =
            BlockHeader::from_fc_bytes(&hex::decode(&self.previous_header).unwrap()).unwrap();
        let header = &block.signed_header.header;
        assert_eq!(previous.block_id().unwrap(), header.previous);
        let onblock =
            build_onblock_transaction(&previous, true, time_us(block), &header.previous).unwrap();

        assert_eq!(self.receipts.len(), actions.len() + 1);
        let ordered =
            std::iter::once((name("eosio"), &onblock.actions[0])).chain(actions.iter().copied());
        let mut leaves = Vec::new();
        for (receipt, (receiver, act)) in self.receipts.iter().zip(ordered) {
            assert_eq!(receipt.receiver, receiver);
            assert_eq!(receipt.act_digest, act.digest(&[]).unwrap(), "{}", act.name);
            leaves.push(receipt.digest_legacy().unwrap());
        }
        assert_eq!(
            compute_block_action_mroot(&leaves, false),
            header.action_mroot
        );
    }
}

// Seed only the contract's active permission, RAM balance and billing parameters.
fn contract_state(actor: Name) -> ChainState<MemBackend> {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: Default::default(),
            configuration: ChainConfig {
                base_per_transaction_net_usage: 12,
                deferred_trx_expiration_window: 600,
                ..Default::default()
            },
            chain_id: [0; 32],
            wasm_configuration: Default::default(),
        })
        .unwrap();
    state
        .put_account(&AccountRow {
            name: actor.as_u64(),
            creation_date: 0,
            abi: vec![],
        })
        .unwrap();
    state
        .put_resource_usage(&ResourceUsageRow {
            owner: actor.as_u64(),
            ram_usage: 0,
            cpu_usage: Default::default(),
            net_usage: Default::default(),
        })
        .unwrap();
    put_chain_permission(
        &mut state,
        &ChainPermissionRow {
            owner: actor.as_u64(),
            name: name("active").as_u64(),
            parent: name("owner").as_u64(),
            last_used: 0,
            last_updated: 0,
            auth: Authority {
                threshold: 1,
                accounts: vec![PermissionLevelWeight {
                    permission: PermissionLevel {
                        actor,
                        permission: name("eosio.code"),
                    },
                    weight: 1,
                }],
                ..Default::default()
            },
        },
    )
    .unwrap();
    state
}

fn wax_features() -> FeatureSet {
    let mut features = FeatureSet::empty();
    for (feature, height) in [
        (ProtocolFeature::ReplaceDeferred, 4_797_701),
        (ProtocolFeature::NoDuplicateDeferredId, 4_797_723),
        (ProtocolFeature::RamRestrictions, 4_797_753),
        (ProtocolFeature::RestrictActionToSelf, 4_797_793),
        (ProtocolFeature::FixLinkauthRestriction, 4_797_812),
        (ProtocolFeature::ActionReturnValue, 191_486_126),
    ] {
        features.activate(feature, height).unwrap();
    }
    features
}

fn params<'a>(
    features: &'a FeatureSet,
    block: &SignedBlock,
    trx: &'a Transaction,
    act: &'a Action,
) -> ApplyActionParams<'a> {
    ApplyActionParams {
        features,
        timing: TIMING,
        active_producers: &[],
        last_proposed_producers: &[],
        next_proposer_version: block.signed_header.header.schedule_version + 1,
        receiver: act.account,
        act,
        sender: Name::EMPTY,
        context_free: false,
        privileged: false,
        read_only: false,
        block_num: block.block_num(),
        pending_block_time_us: time_us(block),
        publication_time_us: time_us(block),
        trx,
        context_free_data: &[],
        max_action_return_value_size: 256,
        max_inline_action_size: 524_288,
        max_authority_depth: 6,
        max_transaction_delay_sec: 3_888_000,
        contracts_console: false,
        is_speculative_block: false,
        already_notified: [act.account].into(),
    }
}

#[test]
fn wax_timer_reschedules_then_soft_fails_via_onerror() {
    let Vectors { timer, onerror, .. } = vectors();
    let parent = timer.block(433_160_684);
    let failed = onerror.block(433_167_884);
    let sender = name("chickandland");
    let sender_id = 4_853_904_145_419_708_048;
    let sent = hex::decode(concat!(
        "000000000000000000000000f01b000190a689691a885c4300000000e0aba4cb",
        "0190a689691a885c4300000000a8ed32320001000038",
        "4b009a0ebe3825f281d3d144ff9a97e7ad77bd47633f27bb02fb39a9e5c7e947",
        "90a689691a885c43000000000000000090a689691a885c43",
    ))
    .unwrap();
    let mut child = Transaction::from_fc_bytes(&sent).unwrap();
    assert_eq!(child.header.delay_sec, VarUint32(3568));
    assert_eq!(child.actions[0].name, name("timers"));
    // Same hourly timer. Substitute the previous timer's ID (#433153484) in
    // generation context 0 and verify the reconstructed parent against its block.
    let mut enclosing = child.clone();
    let prior: Checksum256 = "afcf1932067ce9a5ccddc542d84b7ff5e43922a9c64ab437e8219a1475591919"
        .parse()
        .unwrap();
    enclosing.transaction_extensions[0].data[..32].copy_from_slice(prior.as_bytes());
    let [scheduled] = parent.transactions.as_slice() else {
        panic!("one scheduled receipt")
    };
    assert_eq!(
        scheduled.trx,
        TransactionReceiptTrx::Id(enclosing.id().unwrap())
    );
    assert_eq!(scheduled.header.status, TransactionStatus::Executed);
    assert_eq!(scheduled.header.net_usage_words, VarUint32(6));
    timer.check_actions(&parent, &[(sender, &enclosing.actions[0])]);

    // Let the host build the generation context. The public onerror payload
    // provides an independent byte-for-byte check on the stored child.
    child.transaction_extensions.clear();
    let mut state = contract_state(sender);
    let features = wax_features();
    let mut context = params(&features, &parent, &enclosing, &enclosing.actions[0]);
    context.publication_time_us -= 3_600_000_000; // #433153484, one hour earlier
    let mut backend = ApplyHostBackend::new(&mut state, context);
    backend
        .send_deferred(sender_id, sender, &child.to_fc_bytes().unwrap(), false)
        .unwrap();
    let outputs = backend.into_outputs();
    assert_eq!(outputs.deferred_net_usage, 44);
    assert_eq!(
        bytes_to_net_usage_words(outputs.deferred_net_usage),
        scheduled.header.net_usage_words
    );
    assert_eq!(
        state
            .get_resource_usage(sender.as_u64())
            .unwrap()
            .unwrap()
            .ram_usage,
        382
    );
    let row = state
        .get_generated_transaction_by_sender_id(sender.as_u64(), sender_id)
        .unwrap()
        .unwrap();
    assert_eq!(row.packed_trx, sent);
    assert_eq!(row.sender, sender.as_u64());
    assert_eq!(row.payer, sender.as_u64());
    assert_eq!(row.published, time_us(&parent));
    assert_eq!(row.delay_until, row.published + 3_568_000_000);
    assert!(row.delay_until <= time_us(&failed) && time_us(&failed) <= row.expiration);

    let [failure] = failed.transactions.as_slice() else {
        panic!("one failed scheduled receipt")
    };
    assert_eq!(
        failure.trx,
        TransactionReceiptTrx::Id(Checksum256(row.trx_id))
    );
    assert_eq!(failure.header.status, TransactionStatus::SoftFail);
    assert_eq!(failure.header.cpu_usage_us, 1243);
    assert_eq!(failure.header.net_usage_words, VarUint32(0));
    let handler = build_onerror_transaction(
        sender,
        row.sender_id,
        &row.packed_trx,
        features.is_activated(ProtocolFeature::NoDuplicateDeferredId),
        time_us(&failed),
        &failed.signed_header.header.previous,
        failed.block_num(),
    )
    .unwrap();
    assert_eq!(
        handler.id().unwrap().to_string(),
        "9c717f245007f483af79016d806b209085d26bf929decdcb64c4c03ee53f39b4"
    );
    onerror.check_actions(&failed, &[(sender, &handler.actions[0])]);
}

#[test]
fn wax_setrand_is_packed_with_inline_randnotify_and_dapp_notification() {
    let vector = vectors().setrand;
    let block = vector.block(433_356_714);
    let contract = name("orng.wax");
    let dapp = name("rhythmfarmer");
    let [part, result] = block.transactions.as_slice() else {
        panic!("two input receipts")
    };
    let decode = |receipt: &antelope_primitives::TransactionReceipt, action, oracle| {
        let TransactionReceiptTrx::Packed(packed) = &receipt.trx else {
            panic!("expected packed input")
        };
        let trx = packed.unpack_transaction().unwrap();
        assert_eq!(receipt.header.status, TransactionStatus::Executed);
        let net = calculate_initial_net_usage(
            packed,
            &trx,
            &NetBillingConfig::default(),
            block.block_num(),
        )
        .unwrap();
        assert_eq!(
            bytes_to_net_usage_words(net),
            receipt.header.net_usage_words
        );
        let [act] = trx.actions.as_slice() else {
            panic!("one top-level action")
        };
        assert_eq!(act.account, contract);
        assert_eq!(act.name, name(action));
        assert_eq!(
            act.authorization,
            [PermissionLevel {
                actor: name(oracle),
                permission: name("active")
            }]
        );
        let mut data = FcReader::new(&act.data);
        assert_eq!(Name::fc_decode(&mut data).unwrap(), name(oracle));
        assert_eq!(u64::fc_decode(&mut data).unwrap(), 5063);
        assert_eq!(data.read_u8().unwrap(), 3);
        let sig = data.read_string().unwrap();
        assert_eq!(data.remaining(), 0);
        (trx, sig)
    };
    let (submit, _) = decode(part, "submitpart", "rng2.wax");
    let (setrand, sig) = decode(result, "setrand", "rng3.wax");
    assert_eq!(result.header.cpu_usage_us, 310);
    assert_eq!(result.header.net_usage_words, VarUint32(142));
    assert_eq!(
        setrand.id().unwrap().to_string(),
        "1860a5e5dc8c7d526bdec7054eee6e5aaedca0bb4550b43ff337fdbee4a8e7e7"
    );

    // randnotify hashes the signature's ASCII hex representation.
    let mut data = FcWriter::new();
    data.write_u64(0);
    dapp.fc_encode(&mut data).unwrap();
    data.write_u64(13_835_058_055_282_163_801);
    antelope_crypto::sha256(sig.as_bytes())
        .fc_encode(&mut data)
        .unwrap();
    let notify = Action {
        account: contract,
        name: name("randnotify"),
        authorization: vec![PermissionLevel {
            actor: contract,
            permission: name("active"),
        }],
        data: data.into_bytes(),
    };
    let mut state = contract_state(contract);
    let features = wax_features();
    let context = params(&features, &block, &setrand, &setrand.actions[0]);
    let mut backend = ApplyHostBackend::new(&mut state, context);
    backend.send_inline(&notify.to_fc_bytes().unwrap()).unwrap();
    let outputs = backend.into_outputs();
    assert_eq!(outputs.deferred_net_usage, 0);
    let [inline] = outputs.inline_actions.as_slice() else {
        panic!("one inline action")
    };
    let mut context = params(&features, &block, &setrand, inline);
    context.sender = contract;
    let mut backend = ApplyHostBackend::new(&mut state, context);
    backend.require_recipient(dapp).unwrap();
    assert_eq!(backend.into_outputs().new_notified, [dapp]);
    vector.check_actions(
        &block,
        &[
            (contract, &submit.actions[0]),
            (contract, &setrand.actions[0]),
            (contract, inline),
            (dapp, inline),
        ],
    );
}

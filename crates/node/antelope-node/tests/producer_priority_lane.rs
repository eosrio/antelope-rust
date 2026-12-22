//! Writer-level tests of the producer priority lane (`docs/priority-lane.md`) on a real
//! `NodeRuntime`.
//!
//! 1. The rules table is reloaded after any action its contract receives: a top-level action,
//!    an inline action and a `require_recipient` notification each write one rule, and the next
//!    block orders by it.
//! 2. A lifted transaction goes ahead of an earlier FIFO one, and a validator without a lane
//!    accepts every block.
//! 3. With kept pending writes (`read_mode = "speculative"`), a lifted transaction admitted on
//!    top of another account's earlier one it depends on fails in the lane, goes back to FIFO
//!    behind that transaction and is included: the lane never fails or evicts it.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainPermissionRow, EOSIO_ACCOUNT, ExecutionTier,
    PriorityLaneLimits, ProducedBlockOutcome, ProtocolFeature, SavannaChainController,
    put_chain_permission, well_known_name,
};
use antelope_crypto::{
    PrivateKey, bls_public_key_to_str, bls_secret_key_to_str, format_ecdsa_public_key,
};
use antelope_finality::{
    BlsSecretKey, FinalityCore, FinalizerAuthority, FinalizerPolicy, SavannaBlockHeaderState,
    SavannaBootstrapState,
};
use antelope_node::node_runtime::{NodeRuntime, NodeRuntimeConfig, NodeRuntimeHandle};
use antelope_node::p2p::DEFAULT_MAX_FRAME_BYTES;
use antelope_node::priority_lane::{PriorityLaneConfig, PriorityRule};
use antelope_node::producer::{ProducerNodeConfig, current_unix_us};
use antelope_node::read_view::HttpReadMode;
use antelope_node::replay::ReplayBackendKind;
use antelope_primitives::codec::{FcEncode, FcWriter};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FinalityExtension, FinalityLeafNode, ForkExtensions,
    HeaderExtension, IdentitySpec, IncrementalMerkleTree, KeyWeight, Name, NetworkSpec,
    PackedTransaction, PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule,
    ProposerPolicy, QcClaim, SignedTransaction, TimingSpec, Transaction, TransactionHeader,
    VarUint32, WirePublicKey,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ActivatedProtocolFeature, ChainConfig,
    DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow, ProtocolStateRow, Ratio,
    ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{ChainState, ReversibleLimits, SINGLETON_KEY, StateStore, StorageSlot};
use tempfile::TempDir;

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;
const TEST_BLOCK_INTERVAL_MS: u64 = 16;
const TEST_BLOCKS_PER_ROUND: u32 = 30;
/// The rules contract: its `priorules` table holds the lane rules.
const RULES: &str = "prio.rules";
/// Writes rules indirectly: `fwd` sends its data as an inline action, `setrule` notifies
/// [`RULES`].
const RELAY: &str = "relay";
/// The contract the rules lift actions of. Without code its actions are no-ops; with
/// [`dex_contract`] it has `make` and `need`.
const DEX: &str = "dex.contract";

// ---------------------------------------------------------------------------------------------
// Contracts
// ---------------------------------------------------------------------------------------------

/// `setrule` (any sender, also as a notification): stores the 48-byte action data as the
/// `priorules` row of its `id`, replacing an existing one.
fn rules_contract() -> Vec<u8> {
    wat::parse_str(format!(
        r#"(module
  (import "env" "read_action_data" (func $read (param i32 i32) (result i32)))
  (import "env" "db_find_i64" (func $find (param i64 i64 i64 i64) (result i32)))
  (import "env" "db_remove_i64" (func $remove (param i32)))
  (import "env" "db_store_i64" (func $store (param i64 i64 i64 i64 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func (export "apply") (param $receiver i64) (param $code i64) (param $action i64)
    (local $itr i32)
    (if (i64.ne (local.get $action) (i64.const {setrule})) (then (return)))
    (drop (call $read (i32.const 0) (i32.const 48)))
    (local.set $itr (call $find (local.get $receiver) (local.get $receiver)
      (i64.const {table}) (i64.load (i32.const 0))))
    (if (i32.ge_s (local.get $itr) (i32.const 0)) (then (call $remove (local.get $itr))))
    (drop (call $store (local.get $receiver) (i64.const {table}) (local.get $receiver)
      (i64.load (i32.const 0)) (i32.const 0) (i32.const 48)))))"#,
        setrule = n("setrule").as_u64() as i64,
        table = n("priorules").as_u64() as i64,
    ))
    .unwrap()
}

/// `fwd`: sends its data, a packed action, inline. `setrule`: notifies [`RULES`].
fn relay_contract() -> Vec<u8> {
    wat::parse_str(format!(
        r#"(module
  (import "env" "read_action_data" (func $read (param i32 i32) (result i32)))
  (import "env" "action_data_size" (func $size (result i32)))
  (import "env" "send_inline" (func $send_inline (param i32 i32)))
  (import "env" "require_recipient" (func $notify (param i64)))
  (memory (export "memory") 1)
  (func (export "apply") (param $receiver i64) (param $code i64) (param $action i64)
    (local $len i32)
    (if (i64.eq (local.get $action) (i64.const {fwd}))
      (then
        (local.set $len (call $size))
        (drop (call $read (i32.const 0) (local.get $len)))
        (call $send_inline (i32.const 0) (local.get $len))))
    (if (i64.eq (local.get $action) (i64.const {setrule}))
      (then (call $notify (i64.const {rules}))))))"#,
        fwd = n("fwd").as_u64() as i64,
        setrule = n("setrule").as_u64() as i64,
        rules = n(RULES).as_u64() as i64,
    ))
    .unwrap()
}

/// `make` stores the contract's one `flag` row; `need` fails unless that row exists; every
/// other action is a no-op.
fn dex_contract() -> Vec<u8> {
    wat::parse_str(format!(
        r#"(module
  (import "env" "db_find_i64" (func $find (param i64 i64 i64 i64) (result i32)))
  (import "env" "db_store_i64" (func $store (param i64 i64 i64 i64 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func (export "apply") (param $receiver i64) (param $code i64) (param $action i64)
    (if (i64.eq (local.get $action) (i64.const {make}))
      (then (drop (call $store (local.get $receiver) (i64.const {table})
        (local.get $receiver) (i64.const 1) (i32.const 0) (i32.const 1)))))
    (if (i64.eq (local.get $action) (i64.const {need}))
      (then (if (i32.lt_s (call $find (local.get $receiver) (local.get $receiver)
          (i64.const {table}) (i64.const 1)) (i32.const 0))
        (then unreachable))))))"#,
        make = n("make").as_u64() as i64,
        need = n("need").as_u64() as i64,
        table = n("flag").as_u64() as i64,
    ))
    .unwrap()
}

// ---------------------------------------------------------------------------------------------
// Chain fixture
// ---------------------------------------------------------------------------------------------

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid antelope name")
}

fn deterministic_scalar(tag: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag
            .wrapping_mul(31)
            .wrapping_add((i as u8).wrapping_mul(47))
            .wrapping_add(7);
    }
    s[0] &= 0x3F;
    s[31] |= 1;
    s
}

fn format_ecdsa_provider(sk: &PrivateKey) -> String {
    let pub_str = format_ecdsa_public_key(&sk.public_key()).expect("format ECDSA pubkey");
    format!("{pub_str}=KEY:{}", sk.to_pvt_string())
}

fn format_bls_provider(sk: &BlsSecretKey) -> String {
    format!(
        "{}=KEY:{}",
        bls_public_key_to_str(&sk.public_key()),
        bls_secret_key_to_str(sk.as_bytes())
    )
}

fn single_key_auth(key: WirePublicKey) -> Authority {
    Authority {
        threshold: 1,
        keys: vec![KeyWeight { key, weight: 1 }],
        accounts: vec![],
        waits: vec![],
    }
}

fn encode_v8_block_state(
    bootstrap: &SavannaBootstrapState,
    tree: &IncrementalMerkleTree,
    mroots: &[Checksum256],
) -> Vec<u8> {
    let mut w = FcWriter::new();
    false.fc_encode(&mut w).unwrap(); // has legacy_v3
    true.fc_encode(&mut w).unwrap(); // has savanna_v8
    bootstrap.block_id.fc_encode(&mut w).unwrap();
    bootstrap.header.fc_encode(&mut w).unwrap();
    let feats: Vec<Checksum256> = bootstrap
        .activated_protocol_features
        .iter()
        .copied()
        .collect();
    Some(feats).fc_encode(&mut w).unwrap();
    bootstrap.core.fc_encode(&mut w).unwrap();
    Some(bootstrap.active_finalizer_policy.clone())
        .fc_encode(&mut w)
        .unwrap();
    Some(bootstrap.active_proposer_policy.clone())
        .fc_encode(&mut w)
        .unwrap();
    bootstrap
        .latest_proposed_proposer_policy
        .fc_encode(&mut w)
        .unwrap();
    bootstrap
        .latest_pending_proposer_policy
        .fc_encode(&mut w)
        .unwrap();
    let prop_fin: Vec<(u32, Option<FinalizerPolicy>)> = bootstrap
        .proposed_finalizer_policies
        .iter()
        .map(|(bn, p)| (*bn, Some(p.clone())))
        .collect();
    prop_fin.fc_encode(&mut w).unwrap();
    let pend_fin: Option<(u32, Option<FinalizerPolicy>)> = bootstrap
        .pending_finalizer_policy
        .as_ref()
        .map(|(bn, p)| (*bn, Some(p.clone())));
    pend_fin.fc_encode(&mut w).unwrap();
    bootstrap
        .latest_qc_claim_block_active_finalizer_policy
        .fc_encode(&mut w)
        .unwrap();
    bootstrap
        .finalizer_policy_generation
        .fc_encode(&mut w)
        .unwrap();
    bootstrap
        .last_pending_finalizer_policy_digest
        .fc_encode(&mut w)
        .unwrap();
    bootstrap
        .last_pending_finalizer_policy_start_timestamp
        .fc_encode(&mut w)
        .unwrap();
    true.fc_encode(&mut w).unwrap(); // has valid_t
    tree.mask.fc_encode(&mut w).unwrap();
    tree.trees.fc_encode(&mut w).unwrap();
    mroots.to_vec().fc_encode(&mut w).unwrap();
    w.into_bytes()
}

struct Fixture {
    spec: ChainSpec,
    snapshot_path: PathBuf,
    genesis_slot: BlockSlot,
    prod_sk: PrivateKey,
    user_sk: PrivateKey,
    fin_sk: BlsSecretKey,
}

/// Single-producer (`proda`), single-finalizer chain whose genesis block is ~32 s old, on a
/// 16 ms / 30-block timing spec anchored near the current wall clock.
fn build_fixture(tmp_dir: &Path, chain_tag: u8) -> Fixture {
    let now_ms = current_unix_us() / 1_000;
    let epoch_ms = now_ms - 1_000_000;
    let spec = ChainSpec {
        network: NetworkSpec {
            name: "priority-lane-testnet".to_owned(),
            chain_id: Checksum256::from_bytes([chain_tag; 32]),
        },
        timing: TimingSpec {
            block_interval_ms: TEST_BLOCK_INTERVAL_MS,
            epoch_ms,
            blocks_per_round: TEST_BLOCKS_PER_ROUND,
        },
        identity: IdentitySpec {
            system_account: EOSIO_ACCOUNT,
            system_account_prefix: "eosio.".to_owned(),
            default_key_prefix: "EOS".to_owned(),
        },
        extensions: ForkExtensions::default(),
    };
    let wall_slot = u32::try_from((now_ms - epoch_ms) / TEST_BLOCK_INTERVAL_MS as i64).unwrap();
    let genesis_slot = BlockSlot::new(wall_slot - 2_000);
    let genesis_block_num = 100u32;
    let prod_name = n("proda");

    let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(chain_tag)).unwrap();
    let user_sk =
        PrivateKey::from_k1_bytes(deterministic_scalar(chain_tag.wrapping_add(1))).unwrap();
    let fin_sk = BlsSecretKey::from_seed(
        format!("antelope-priority-lane-finalizer-{chain_tag:02x}-seed-padding").as_bytes(),
    )
    .unwrap();
    let fin_policy = FinalizerPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinalizerAuthority {
            description: "fin-00".to_owned(),
            weight: 1,
            public_key: fin_sk.public_key(),
        }],
    };
    let active_proposer_policy = ProposerPolicy {
        proposal_time: genesis_slot,
        proposer_schedule: ProducerAuthoritySchedule {
            version: 1,
            producers: vec![ProducerAuthority {
                producer_name: prod_name,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: prod_sk.public_key(),
                        weight: 1,
                    }],
                }),
            }],
        },
    };

    let mut prev_bytes = [0u8; 32];
    prev_bytes[..4].copy_from_slice(&(genesis_block_num - 1).to_be_bytes());
    prev_bytes[4..].fill(0x5A);
    let fin_ext = HeaderExtension::Finality(FinalityExtension {
        qc_claim: QcClaim {
            block_num: genesis_block_num,
            is_strong_qc: false,
        },
        new_finalizer_policy_diff: None,
        new_proposer_policy_diff: None,
    })
    .to_extension()
    .unwrap();
    let header = BlockHeader {
        timestamp: genesis_slot,
        producer: prod_name,
        confirmed: 0,
        previous: Checksum256::from_bytes(prev_bytes),
        transaction_mroot: Checksum256::ZERO,
        action_mroot: Checksum256::ZERO,
        schedule_version: PROPER_SVNN_SCHEDULE_VERSION,
        new_producers: None,
        header_extensions: vec![fin_ext],
    };
    let genesis_id = header.block_id().unwrap();
    let activated: BTreeSet<Checksum256> = ProtocolFeature::ALL
        .iter()
        .map(|f| f.default_digest())
        .collect();
    let bootstrap = SavannaBootstrapState {
        block_id: genesis_id,
        header,
        activated_protocol_features: activated.clone(),
        core: FinalityCore::create_for_genesis_block(genesis_id, genesis_slot),
        active_finalizer_policy: fin_policy.clone(),
        active_proposer_policy,
        latest_proposed_proposer_policy: None,
        latest_pending_proposer_policy: None,
        proposed_finalizer_policies: vec![],
        pending_finalizer_policy: None,
        latest_qc_claim_block_active_finalizer_policy: None,
        finalizer_policy_generation: fin_policy.generation,
        last_pending_finalizer_policy_digest: fin_policy.digest().unwrap(),
        last_pending_finalizer_policy_start_timestamp: genesis_slot,
    };
    let hs = SavannaBlockHeaderState::from_bootstrap(bootstrap.clone()).unwrap();
    let leaf = FinalityLeafNode {
        major_version: antelope_finality::LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
        minor_version: antelope_finality::LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
        block_num: genesis_block_num,
        timestamp: genesis_slot,
        parent_timestamp: BlockSlot::ZERO,
        finality_digest: hs.strong_digest(),
        action_mroot: Checksum256::ZERO,
    };
    let mut val_tree = IncrementalMerkleTree::default();
    val_tree.append(leaf.digest().unwrap());
    let bs_bytes = encode_v8_block_state(&bootstrap, &val_tree, &[val_tree.root()]);

    let elastic = |target: u64, max: u64| ElasticLimitParameters {
        target,
        max,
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
    };

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let mut blk = state.open_block_session().unwrap();
    blk.put_global_property(&GlobalPropertyRow {
        proposed_schedule_block_num: None,
        configuration: ChainConfig {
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
        },
        chain_id: *spec.network.chain_id.as_bytes(),
        wasm_configuration: StateWasmConfig {
            max_mutable_global_bytes: 1024,
            max_table_elements: 1024,
            max_section_elements: 8192,
            max_linear_memory_init: 65536,
            max_func_local_bytes: 8192,
            max_nested_structures: 1024,
            max_symbol_bytes: 8192,
            max_module_bytes: 20 * 1024 * 1024,
            max_code_bytes: 20 * 1024 * 1024,
            max_pages: 528,
            max_call_depth: 251,
        },
        ..GlobalPropertyRow::default()
    })
    .unwrap();
    blk.put_dynamic_global_property(&DynamicGlobalPropertyRow::default())
        .unwrap();
    blk.put_protocol_state(&ProtocolStateRow {
        activated_protocol_features: activated
            .iter()
            .map(|d| ActivatedProtocolFeature {
                feature_digest: *d.as_bytes(),
                activation_block_num: 1,
            })
            .collect(),
        preactivated_protocol_features: vec![],
        whitelisted_intrinsics: vec![],
        num_supported_key_types: 3,
    })
    .unwrap();
    blk.put_resource_limits_config(&ResourceLimitsConfigRow {
        cpu_limit_parameters: elastic(20_000, 200_000),
        net_limit_parameters: elastic(104_857, 1_048_576),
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
    blk.record_block_summary(genesis_block_num, *genesis_id.as_bytes())
        .unwrap();

    for (acct, pk, flags) in [
        (EOSIO_ACCOUNT, prod_sk.public_key(), ACCOUNT_FLAG_PRIVILEGED),
        (well_known_name("eosio.prods"), prod_sk.public_key(), 0),
        (prod_name, prod_sk.public_key(), 0),
        (n("alice"), user_sk.public_key(), 0),
        (n("bob"), user_sk.public_key(), 0),
        (n(RULES), user_sk.public_key(), 0),
        (n(RELAY), user_sk.public_key(), 0),
        (n(DEX), user_sk.public_key(), 0),
    ] {
        blk.put_account(&AccountRow {
            name: acct.as_u64(),
            creation_date: genesis_slot.as_u32(),
            abi: vec![],
        })
        .unwrap();
        blk.put_account_metadata(&AccountMetadataRow {
            name: acct.as_u64(),
            recv_sequence: 0,
            auth_sequence: 0,
            code_sequence: 0,
            abi_sequence: 0,
            code_hash: [0u8; 32],
            last_code_update: 0,
            flags,
            vm_type: 0,
            vm_version: 0,
        })
        .unwrap();
        blk.put_resource_limits(&ResourceLimitsRow {
            owner: acct.as_u64(),
            net_weight: -1,
            cpu_weight: -1,
            ram_bytes: -1,
        })
        .unwrap();
        blk.put_resource_usage(&ResourceUsageRow {
            owner: acct.as_u64(),
            net_usage: UsageAccumulator::default(),
            cpu_usage: UsageAccumulator::default(),
            ram_usage: 0,
        })
        .unwrap();
        let auth = single_key_auth(pk);
        for (parent, perm) in [(0, "owner"), (well_known_name("owner").as_u64(), "active")] {
            put_chain_permission(
                &mut blk,
                &ChainPermissionRow {
                    parent,
                    owner: acct.as_u64(),
                    name: well_known_name(perm).as_u64(),
                    last_updated: 0,
                    last_used: 0,
                    auth: auth.clone(),
                },
            )
            .unwrap();
        }
    }

    blk.put_slot(StorageSlot::BlockState, SINGLETON_KEY.to_vec(), bs_bytes)
        .unwrap();
    blk.commit_block(genesis_block_num, genesis_id).unwrap();
    state.commit_irreversible(genesis_block_num).unwrap();

    let mut ctrl = SavannaChainController::from_chain_state(spec.clone(), state)
        .expect("init fixture controller");
    let raw_bs = ctrl.encode_v8_block_state_bytes().unwrap();
    ctrl.state_mut().set_block_state_raw(raw_bs).unwrap();
    let snapshot_path = tmp_dir.join(format!("priority-lane-{chain_tag:02x}-v8.bin"));
    ctrl.state()
        .export_to_v8_snapshot_file(&snapshot_path)
        .expect("export fixture snapshot");

    Fixture {
        spec,
        snapshot_path,
        genesis_slot,
        prod_sk,
        user_sk,
        fin_sk,
    }
}

fn runtime_cfg(fx: &Fixture, data_dir: PathBuf, monitor: bool) -> NodeRuntimeConfig {
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    NodeRuntimeConfig {
        spec: fx.spec.clone(),
        chain_id: fx.spec.network.chain_id,
        allow_chain_id_override: false,
        snapshot: Some(fx.snapshot_path.display().to_string()),
        genesis_json: None,
        genesis_finalizer_keys: Vec::new(),
        reset_from_snapshot: false,
        snapshot_sha256: None,
        allow_insecure_http: false,
        backend: ReplayBackendKind::Mem,
        data_dir,
        redb_path: None,
        mdbx_path: None,
        engine: ExecutionTier::Wasmi,
        p2p_listen: None,
        p2p_peers: Vec::new(),
        p2p_suppress_tx_gossip: false,
        p2p_tx_isolated_peers: Vec::new(),
        http_listen: None,
        ship_listen: None,
        ship_dir: None,
        monitor_listen: monitor.then_some(loopback),
        deep_api: None,
        wormdb: None,
        state_commitment_hook: false,
        finality_data_history: false,
        ship_retain_blocks: 64,
        snapshot_dir: None,
        snapshot_interval_blocks: None,
        enable_admin_snapshot_api: false,
        io_timeout: Duration::from_secs(10),
        max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        sync_batch_size: 32,
        contracts_console: false,
        p2p_keepalive_interval: antelope_node::p2p_server::DEFAULT_KEEPALIVE_INTERVAL,
        p2p_max_messages_per_sec_per_peer:
            antelope_node::p2p_server::DEFAULT_MAX_MESSAGES_PER_SEC_PER_PEER,
        p2p_inbound_admission: antelope_node::p2p_admission::InboundAdmissionConfig::default(),
        vote_threads: usize::from(antelope_node::config::DEFAULT_VOTE_THREADS),
    }
}

fn producer_cfg(fx: &Fixture) -> ProducerNodeConfig {
    ProducerNodeConfig {
        producer_names: vec![n("proda")],
        signature_providers: vec![
            format_ecdsa_provider(&fx.prod_sk),
            format_bls_provider(&fx.fin_sk),
        ],
        allow_non_durable_safety_store: true,
        enable_production_loop: false,
        // The fixture's genesis is older than the stale-production window.
        enable_stale_production: true,
        priority_lane: Some(PriorityLaneConfig {
            contract: n(RULES),
            max_rules: 16,
            max_trxs_per_account: 16,
            limits: PriorityLaneLimits::new(25, 25, 30_000).unwrap(),
        }),
        ..ProducerNodeConfig::default()
    }
}

fn sign_trx(spec: &ChainSpec, trx: Transaction, signer: &PrivateKey) -> PackedTransaction {
    let digest = trx.sig_digest(&spec.network.chain_id, &[]).unwrap();
    let sig = signer.sign_digest(&digest).unwrap();
    PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: trx,
            signatures: vec![sig],
            context_free_data: vec![],
        },
        CompressionType::None,
    )
    .unwrap()
}

fn trx_header(
    spec: &ChainSpec,
    ref_block_id: Checksum256,
    ref_slot: BlockSlot,
) -> TransactionHeader {
    let ref_sec =
        u32::try_from(spec.timing.slot_to_timestamp_ms(ref_slot).unwrap() / 1000).unwrap();
    let mut header = TransactionHeader {
        expiration: ref_sec + 300,
        ref_block_num: 0,
        ref_block_prefix: 0,
        max_net_usage_words: VarUint32(0),
        max_cpu_usage_ms: 0,
        delay_sec: VarUint32(0),
    };
    header.set_reference_block(&ref_block_id);
    header
}

fn action(account: &str, name: &str, actor: Option<&str>, data: Vec<u8>) -> Action {
    Action {
        account: n(account),
        name: n(name),
        authorization: actor
            .map(|actor| PermissionLevel {
                actor: n(actor),
                permission: well_known_name("active"),
            })
            .into_iter()
            .collect(),
        data,
    }
}

/// One-action transaction referencing `prev`, signed with the shared user key.
fn user_trx(fx: &Fixture, prev: &ProducedBlockOutcome, act: Action) -> PackedTransaction {
    let trx = Transaction {
        header: trx_header(
            &fx.spec,
            prev.detailed.outcome.block_id,
            prev.detailed.outcome.slot,
        ),
        context_free_actions: vec![],
        actions: vec![act],
        transaction_extensions: vec![],
    };
    sign_trx(&fx.spec, trx, &fx.user_sk)
}

/// `eosio::setcode` deploying `wasm` to `account`.
fn setcode(
    fx: &Fixture,
    prev: &ProducedBlockOutcome,
    account: &str,
    wasm: &[u8],
) -> PackedTransaction {
    let mut data = FcWriter::new();
    n(account).fc_encode(&mut data).unwrap();
    0u8.fc_encode(&mut data).unwrap(); // vmtype
    0u8.fc_encode(&mut data).unwrap(); // vmversion
    wasm.to_vec().fc_encode(&mut data).unwrap();
    let mut act = action("eosio", "setcode", Some(account), data.into_bytes());
    act.account = EOSIO_ACCOUNT;
    user_trx(fx, prev, act)
}

/// A `priorules` row lifting `DEX::<dex_action>` with priority 10.
fn rule_row(id: u64, dex_action: &str) -> Vec<u8> {
    PriorityRule {
        id,
        actor: Name::EMPTY,
        contract: n(DEX),
        action: n(dex_action),
        priority: 10,
        until_block: 0,
        flags: 0,
    }
    .encode()
}

/// `DEX::<dex_action>` by `actor`; `salt` keeps the transaction ids apart.
fn dex_trx(
    fx: &Fixture,
    prev: &ProducedBlockOutcome,
    actor: &str,
    dex_action: &str,
    salt: u64,
) -> PackedTransaction {
    user_trx(
        fx,
        prev,
        action(DEX, dex_action, Some(actor), salt.to_le_bytes().to_vec()),
    )
}

fn trx_ids(block: &ProducedBlockOutcome) -> Vec<Checksum256> {
    block
        .detailed
        .transaction_traces
        .iter()
        .map(|trace| trace.id)
        .collect()
}

struct Chain {
    fx: Fixture,
    producer: NodeRuntimeHandle,
    blocks: Vec<ProducedBlockOutcome>,
    salt: u64,
}

impl Chain {
    fn head(&self) -> &ProducedBlockOutcome {
        self.blocks.last().expect("a produced block")
    }

    /// Pushes `trxs` and produces the next block, which must include all of them.
    async fn produce(&mut self, trxs: Vec<PackedTransaction>) -> &ProducedBlockOutcome {
        let count = u32::try_from(trxs.len()).unwrap();
        for trx in trxs {
            self.producer
                .push_transaction(trx, false)
                .await
                .expect("push transaction");
        }
        let slot = self.head().detailed.outcome.slot.as_u32() + 1;
        let block = self
            .producer
            .produce_block_for_slot(Some(BlockSlot::new(slot)))
            .await
            .expect("produce")
            .expect("block produced");
        assert_eq!(
            block.detailed.outcome.transactions_applied, count,
            "rejected: {:?}",
            block.rejected_transactions
        );
        self.blocks.push(block);
        self.head()
    }

    /// Produces a block with one FIFO transaction of bob, then one `DEX::<dex_action>` of
    /// alice, and returns whether the lane put alice's ahead.
    async fn lifts(&mut self, dex_action: &str) -> bool {
        self.salt += 1;
        let fifo = dex_trx(&self.fx, self.head(), "bob", "transfer", self.salt);
        let probe = dex_trx(&self.fx, self.head(), "alice", dex_action, self.salt);
        let probe_id = probe.id().unwrap();
        let block = self.produce(vec![fifo, probe]).await;
        let lifted = trx_ids(block).first() == Some(&probe_id);
        if lifted {
            let lane = block.priority_lane.as_ref().expect("a lane");
            assert_eq!((lane.candidates, lane.included), (1, 1));
        } else {
            assert!(block.priority_lane.is_none());
        }
        lifted
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rules_reload_after_top_level_inline_and_notified_writes() {
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_fixture(tmp.path(), 0x64);
    let producer = NodeRuntime::start_with_producer(
        runtime_cfg(&fx, tmp.path().join("producer"), false),
        producer_cfg(&fx),
    )
    .await
    .expect("start producer");
    let validator = NodeRuntime::start(runtime_cfg(&fx, tmp.path().join("validator"), false))
        .await
        .expect("start validator");

    let first = producer
        .produce_block_for_slot(Some(BlockSlot::new(fx.genesis_slot.as_u32() + 1)))
        .await
        .expect("produce first block")
        .expect("first block produced");
    let mut chain = Chain {
        fx,
        producer,
        blocks: vec![first],
        salt: 0,
    };
    let deploy = vec![
        setcode(&chain.fx, chain.head(), RULES, &rules_contract()),
        setcode(&chain.fx, chain.head(), RELAY, &relay_contract()),
    ];
    chain.produce(deploy).await;

    // A top-level action of the rules contract.
    assert!(!chain.lifts("cancelorder").await);
    let set = user_trx(
        &chain.fx,
        chain.head(),
        action(RULES, "setrule", Some("alice"), rule_row(1, "cancelorder")),
    );
    chain.produce(vec![set]).await;
    assert!(chain.lifts("cancelorder").await);

    // An inline action sent to it by another contract.
    assert!(!chain.lifts("postonly").await);
    let mut inline = FcWriter::new();
    action(RULES, "setrule", None, rule_row(2, "postonly"))
        .fc_encode(&mut inline)
        .unwrap();
    let fwd = user_trx(
        &chain.fx,
        chain.head(),
        action(RELAY, "fwd", Some("alice"), inline.into_bytes()),
    );
    chain.produce(vec![fwd]).await;
    assert!(chain.lifts("postonly").await);

    // A notification it receives from another contract's action.
    assert!(!chain.lifts("editorder").await);
    let notify = user_trx(
        &chain.fx,
        chain.head(),
        action(RELAY, "setrule", Some("alice"), rule_row(3, "editorder")),
    );
    chain.produce(vec![notify]).await;
    assert!(chain.lifts("editorder").await);
    assert!(chain.lifts("cancelorder").await);

    // Lane order is producer policy only: a node without the lane accepts every block.
    for block in &chain.blocks {
        let applied = validator
            .apply_raw_block(block.raw_signed_block.clone())
            .await
            .expect("validator accepts the block");
        assert_eq!(applied.block_id, block.detailed.outcome.block_id);
    }

    chain.producer.shutdown();
    validator.shutdown();
    chain.producer.wait_stopped().await.expect("producer stops");
    validator.wait_stopped().await.expect("validator stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lifted_trx_that_needs_an_earlier_fifo_one_is_included_behind_it() {
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_fixture(tmp.path(), 0x65);
    // `read_mode = "speculative"` keeps every accepted transaction's writes in the pending
    // block, as kept pending writes do inside a production window.
    let producer = NodeRuntime::start_with_producer(
        runtime_cfg(&fx, tmp.path().join("producer"), false),
        ProducerNodeConfig {
            http_read_mode: HttpReadMode::Speculative,
            ..producer_cfg(&fx)
        },
    )
    .await
    .expect("start producer");
    let validator = NodeRuntime::start(runtime_cfg(&fx, tmp.path().join("validator"), false))
        .await
        .expect("start validator");
    let first = producer
        .produce_block_for_slot(Some(BlockSlot::new(fx.genesis_slot.as_u32() + 1)))
        .await
        .expect("produce first block")
        .expect("first block produced");
    let mut chain = Chain {
        fx,
        producer,
        blocks: vec![first],
        salt: 0,
    };
    let deploy = vec![
        setcode(&chain.fx, chain.head(), RULES, &rules_contract()),
        setcode(&chain.fx, chain.head(), DEX, &dex_contract()),
    ];
    chain.produce(deploy).await;
    let set = user_trx(
        &chain.fx,
        chain.head(),
        action(RULES, "setrule", Some("alice"), rule_row(1, "need")),
    );
    chain.produce(vec![set]).await;

    // bob's `make` arrives first and is not lifted; alice's `need` depends on it. Kept pending
    // writes admit `need` on top of `make`; the lane runs `need` first, where it fails.
    let make = dex_trx(&chain.fx, chain.head(), "bob", "make", 1);
    let need = dex_trx(&chain.fx, chain.head(), "alice", "need", 2);
    let (make_id, need_id) = (make.id().unwrap(), need.id().unwrap());
    let block = chain.produce(vec![make, need]).await;
    assert_eq!(trx_ids(block), vec![make_id, need_id]);
    let lane = block.priority_lane.as_ref().expect("a lane");
    assert_eq!(
        (lane.candidates, lane.included, lane.demoted),
        (1, 0, 1),
        "{lane:?}"
    );
    assert_eq!(lane.stopped_trx_ids, vec![need_id]);

    for block in &chain.blocks {
        let applied = validator
            .apply_raw_block(block.raw_signed_block.clone())
            .await
            .expect("validator accepts the block");
        assert_eq!(applied.block_id, block.detailed.outcome.block_id);
    }

    chain.producer.shutdown();
    validator.shutdown();
    chain.producer.wait_stopped().await.expect("producer stops");
    validator.wait_stopped().await.expect("validator stops");
}

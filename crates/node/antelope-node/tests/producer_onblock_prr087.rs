//! PRR-087 / PRR-043 Step 0: block production with Spring's wall-clock deadline and an
//! unbounded implicit `eosio::onblock`.
//!
//! 1. A tight production window (Spring effort of 1 ms on a 16 ms / 30-block test chain) still
//!    yields a block whose `onblock` ran to completion; only the candidate transaction is
//!    deferred, and a validator accepts the block.
//! 2. A deterministically rejected `onblock` is rolled back, logged at error level and counted in
//!    `antelope_producer_onblock_failures_total`, and production continues (Spring
//!    `controller.cpp` "onblock ... is REJECTING"); a validator accepts the same blocks.
//! 3. SHiP `traces` for a block whose `onblock` was rejected omit the `onblock` trace and keep
//!    the block's other transactions, on both the producer and a validator (Spring
//!    `trace_converter.cpp` `add_transaction` keeps a trace only `if (trace->receipt)`).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainPermissionRow, EOSIO_ACCOUNT, ExecutionTier,
    ProtocolFeature, SavannaChainController, put_chain_permission, well_known_name,
};
use antelope_crypto::{
    PrivateKey, bls_public_key_to_str, bls_secret_key_to_str, format_ecdsa_public_key,
};
use antelope_finality::{
    BlsSecretKey, FinalityCore, FinalizerAuthority, FinalizerPolicy, SavannaBlockHeaderState,
    SavannaBootstrapState,
};
use antelope_node::node_runtime::{NodeRuntime, NodeRuntimeConfig};
use antelope_node::p2p::DEFAULT_MAX_FRAME_BYTES;
use antelope_node::producer::{ProducerNodeConfig, current_unix_us};
use antelope_node::replay::ReplayBackendKind;
use antelope_node::ship_server::ShipArchive;
use antelope_primitives::codec::{FcEncode, FcReader, FcWriter};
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
/// 16 ms slots, 30 per round: Spring effort = 16 ms - 450 ms / 30 = 1 ms per block.
const TEST_BLOCK_INTERVAL_MS: u64 = 16;
const TEST_BLOCKS_PER_ROUND: u32 = 30;
/// Busy-loop iterations in the slow `onblock`: far longer than the 1 ms window.
const SLOW_ONBLOCK_ITERATIONS: i32 = 200_000;

// ---------------------------------------------------------------------------------------------
// Log capture (the chain writer runs on its own thread, so the subscriber is process-global).
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn captured_logs() -> Arc<Mutex<Vec<u8>>> {
    static LOGS: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    Arc::clone(LOGS.get_or_init(|| {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let writer = CaptureWriter(Arc::clone(&buf));
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber).expect("install log capture");
        buf
    }))
}

fn captured_text(buf: &Arc<Mutex<Vec<u8>>>) -> String {
    let bytes = buf
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    String::from_utf8_lossy(&bytes).into_owned()
}

// ---------------------------------------------------------------------------------------------
// WASM builders
// ---------------------------------------------------------------------------------------------

fn push_u32_leb(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let byte = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn push_i64_sleb(out: &mut Vec<u8>, mut v: i64) {
    loop {
        let byte = (v & 0x7F) as u8;
        v >>= 7;
        let done = (v == 0 && byte & 0x40 == 0) || (v == -1 && byte & 0x40 != 0);
        if done {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn push_section(wasm: &mut Vec<u8>, id: u8, body: &[u8]) {
    wasm.push(id);
    push_u32_leb(wasm, body.len() as u32);
    wasm.extend_from_slice(body);
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_u32_leb(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

/// `apply(receiver, code, action)` contract: when `action == onblock`, runs `body_ops`
/// (one extra `i32` local is available as local 3).
fn build_onblock_contract(body_ops: &[u8]) -> Vec<u8> {
    let mut wasm = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
    push_section(&mut wasm, 1, &[1, 0x60, 3, 0x7E, 0x7E, 0x7E, 0]);
    push_section(&mut wasm, 3, &[1, 0]);
    push_section(&mut wasm, 5, &[1, 0x00, 1]);
    let mut exp = vec![2];
    push_str(&mut exp, "apply");
    exp.extend_from_slice(&[0x00, 0]);
    push_str(&mut exp, "memory");
    exp.extend_from_slice(&[0x02, 0]);
    push_section(&mut wasm, 7, &exp);

    // if (action == "onblock") { body_ops }
    let mut ops = vec![0x20, 2, 0x42];
    push_i64_sleb(&mut ops, n("onblock").as_u64() as i64);
    ops.extend_from_slice(&[0x51, 0x04, 0x40]);
    ops.extend_from_slice(body_ops);
    ops.extend_from_slice(&[0x0B, 0x0B]); // end if, end func
    let mut body = vec![1, 1, 0x7F]; // one i32 local
    body.extend_from_slice(&ops);
    let mut code = vec![1];
    push_u32_leb(&mut code, body.len() as u32);
    code.extend_from_slice(&body);
    push_section(&mut wasm, 10, &code);
    wasm
}

/// `onblock` that busy-loops `iterations` times, then succeeds.
fn build_slow_onblock_contract(iterations: i32) -> Vec<u8> {
    let mut ops = vec![0x41];
    push_i64_sleb(&mut ops, i64::from(iterations));
    ops.extend_from_slice(&[0x21, 3]); // local.set 3
    // loop { local3 -= 1; br_if (local3 != 0) }
    ops.extend_from_slice(&[0x03, 0x40, 0x20, 3, 0x41, 1, 0x6B, 0x22, 3, 0x0D, 0, 0x0B]);
    build_onblock_contract(&ops)
}

/// `onblock` that traps deterministically (`unreachable`).
fn build_trapping_onblock_contract() -> Vec<u8> {
    build_onblock_contract(&[0x00])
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
    alice_sk: PrivateKey,
    fin_sk: BlsSecretKey,
}

/// Single-producer (`proda`), single-finalizer chain whose genesis block is ~32 s old, on a
/// 16 ms / 30-block timing spec anchored near the current wall clock.
fn build_fixture(tmp_dir: &Path, chain_tag: u8) -> Fixture {
    let now_ms = current_unix_us() / 1_000;
    let epoch_ms = now_ms - 1_000_000;
    let spec = ChainSpec {
        network: NetworkSpec {
            name: "prr087-onblock-testnet".to_owned(),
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
    let alice_sk =
        PrivateKey::from_k1_bytes(deterministic_scalar(chain_tag.wrapping_add(1))).unwrap();
    let fin_sk = BlsSecretKey::from_seed(
        format!("antelope-prr087-onblock-finalizer-{chain_tag:02x}-seed-padding").as_bytes(),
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
        (n("alice"), alice_sk.public_key(), 0),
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
    let snapshot_path = tmp_dir.join(format!("prr087-{chain_tag:02x}-v8.bin"));
    ctrl.state()
        .export_to_v8_snapshot_file(&snapshot_path)
        .expect("export fixture snapshot");

    Fixture {
        spec,
        snapshot_path,
        genesis_slot,
        prod_sk,
        alice_sk,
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

/// `eosio::setcode` deploying `wasm` to `eosio`, signed with the producer key (eosio@active).
fn build_eosio_setcode_tx(
    fx: &Fixture,
    ref_block_id: Checksum256,
    ref_slot: BlockSlot,
    wasm: &[u8],
) -> PackedTransaction {
    let mut data = FcWriter::new();
    EOSIO_ACCOUNT.fc_encode(&mut data).unwrap();
    0u8.fc_encode(&mut data).unwrap(); // vmtype
    0u8.fc_encode(&mut data).unwrap(); // vmversion
    wasm.to_vec().fc_encode(&mut data).unwrap();
    let trx = Transaction {
        header: trx_header(&fx.spec, ref_block_id, ref_slot),
        context_free_actions: vec![],
        actions: vec![Action {
            account: EOSIO_ACCOUNT,
            name: well_known_name("setcode"),
            authorization: vec![PermissionLevel {
                actor: EOSIO_ACCOUNT,
                permission: well_known_name("active"),
            }],
            data: data.into_bytes(),
        }],
        transaction_extensions: vec![],
    };
    sign_trx(&fx.spec, trx, &fx.prod_sk)
}

/// `alice::noop` (alice has no contract), signed by alice.
fn build_alice_noop_tx(
    fx: &Fixture,
    ref_block_id: Checksum256,
    ref_slot: BlockSlot,
) -> PackedTransaction {
    let trx = Transaction {
        header: trx_header(&fx.spec, ref_block_id, ref_slot),
        context_free_actions: vec![],
        actions: vec![Action {
            account: n("alice"),
            name: n("noop"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: well_known_name("active"),
            }],
            data: vec![],
        }],
        transaction_extensions: vec![],
    };
    sign_trx(&fx.spec, trx, &fx.alice_sk)
}

async fn fetch_metrics(addr: SocketAddr) -> String {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
        .get(format!("http://{addr}/metrics"))
        .send()
        .await
        .expect("GET /metrics")
        .text()
        .await
        .expect("metrics body")
}

fn metric_value(metrics: &str, name: &str) -> Option<u64> {
    metrics.lines().find_map(|line| {
        let rest = line.strip_prefix(name)?.strip_prefix(' ')?;
        rest.trim().parse().ok()
    })
}

// ---------------------------------------------------------------------------------------------
// SHiP `transaction_trace[]` decoding (Spring `state_history/serialization.hpp`)
// ---------------------------------------------------------------------------------------------

/// The parts of a SHiP `transaction_trace_v0` this suite checks.
#[derive(Debug)]
struct ShipTrace {
    id: Checksum256,
    status: u8,
    /// `(receiver, account, name)` of every `action_trace_v1`, in order.
    actions: Vec<(Name, Name, Name)>,
    /// The trace's `partial_transaction_v0`, when present.
    partial: Option<ShipPartial>,
}

/// The parts of a SHiP `partial_transaction_v0` this suite checks.
#[derive(Debug)]
struct ShipPartial {
    expiration: u32,
    ref_block_num: u16,
    ref_block_prefix: u32,
    signatures: usize,
}

fn read_u64_le(r: &mut FcReader<'_>) -> u64 {
    u64::from_le_bytes(r.read_exact_array::<8>().expect("u64"))
}

fn read_name(r: &mut FcReader<'_>) -> Name {
    Name(read_u64_le(r))
}

fn read_absent_optional(r: &mut FcReader<'_>, what: &str) {
    assert!(!r.read_bool().expect(what), "unexpected {what}");
}

/// Decodes an optional `partial_transaction_v0` (Spring `serialization.hpp`). Signatures are
/// K1 or R1 only, which is all this suite signs with.
fn read_partial(r: &mut FcReader<'_>) -> Option<ShipPartial> {
    if !r.read_bool().expect("partial") {
        return None;
    }
    assert_eq!(r.read_varuint32().unwrap(), 0, "partial_transaction_v0 tag");
    let expiration = u32::from_le_bytes(r.read_exact_array::<4>().expect("expiration"));
    let ref_block_num = u16::from_le_bytes(r.read_exact_array::<2>().expect("ref_block_num"));
    let ref_block_prefix = u32::from_le_bytes(r.read_exact_array::<4>().expect("ref_block_prefix"));
    r.read_varuint32().unwrap(); // max_net_usage_words
    r.read_u8().unwrap(); // max_cpu_usage_ms
    r.read_varuint32().unwrap(); // delay_sec
    for _ in 0..r.read_varuint32().unwrap() {
        r.read_exact(2).unwrap(); // extension type
        r.read_bytes().unwrap(); // extension data
    }
    let signatures = r.read_varuint32().unwrap() as usize;
    for _ in 0..signatures {
        let kind = r.read_varuint32().unwrap();
        assert!(kind <= 1, "unexpected signature type {kind}");
        r.read_exact(65).unwrap();
    }
    for _ in 0..r.read_varuint32().unwrap() {
        r.read_bytes().unwrap(); // context_free_data
    }
    Some(ShipPartial {
        expiration,
        ref_block_num,
        ref_block_prefix,
        signatures,
    })
}

/// Decodes a SHiP `traces` stream (`vector<transaction_trace>`) and requires it to be consumed
/// exactly.
fn decode_ship_traces(bytes: &[u8]) -> Vec<ShipTrace> {
    let mut r = FcReader::new(bytes);
    let count = r.read_varuint32().expect("trace count");
    let mut out = Vec::new();
    for _ in 0..count {
        assert_eq!(r.read_varuint32().unwrap(), 0, "transaction_trace_v0 tag");
        let id = Checksum256::from_bytes(r.read_exact_array::<32>().unwrap());
        let status = r.read_u8().unwrap();
        r.read_exact(4).unwrap(); // cpu_usage_us
        r.read_varuint32().unwrap(); // net_usage_words
        read_u64_le(&mut r); // elapsed
        read_u64_le(&mut r); // net_usage
        r.read_bool().unwrap(); // scheduled
        let n_actions = r.read_varuint32().unwrap();
        let mut actions = Vec::new();
        for _ in 0..n_actions {
            assert_eq!(r.read_varuint32().unwrap(), 1, "action_trace_v1 tag");
            r.read_varuint32().unwrap(); // action_ordinal
            r.read_varuint32().unwrap(); // creator_action_ordinal
            if r.read_bool().unwrap() {
                assert_eq!(r.read_varuint32().unwrap(), 0, "action_receipt_v0 tag");
                read_name(&mut r); // receiver
                r.read_exact(32).unwrap(); // act_digest
                read_u64_le(&mut r); // global_sequence
                read_u64_le(&mut r); // recv_sequence
                for _ in 0..r.read_varuint32().unwrap() {
                    r.read_exact(16).unwrap(); // (account, sequence)
                }
                r.read_varuint32().unwrap(); // code_sequence
                r.read_varuint32().unwrap(); // abi_sequence
            }
            let receiver = read_name(&mut r);
            let account = read_name(&mut r);
            let name = read_name(&mut r);
            for _ in 0..r.read_varuint32().unwrap() {
                r.read_exact(16).unwrap(); // permission_level
            }
            r.read_bytes().unwrap(); // data
            r.read_bool().unwrap(); // context_free
            read_u64_le(&mut r); // elapsed
            r.read_string().unwrap(); // console
            for _ in 0..r.read_varuint32().unwrap() {
                r.read_exact(16).unwrap(); // account_delta
            }
            read_absent_optional(&mut r, "action except");
            read_absent_optional(&mut r, "action error_code");
            r.read_bytes().unwrap(); // return_value
            actions.push((receiver, account, name));
        }
        for what in [
            "account_ram_delta",
            "except",
            "error_code",
            "failed_dtrx_trace",
        ] {
            read_absent_optional(&mut r, what);
        }
        let partial = read_partial(&mut r);
        out.push(ShipTrace {
            id,
            status,
            actions,
            partial,
        });
    }
    assert_eq!(r.remaining(), 0, "trailing bytes after SHiP traces");
    out
}

/// Reads block `block_num`'s SHiP traces from `archive` once the SHiP writer has stored them.
async fn ship_traces(archive: &ShipArchive, block_num: u32) -> Vec<ShipTrace> {
    let archive = archive.clone();
    let record = tokio::task::spawn_blocking(move || archive.get_block(block_num))
        .await
        .expect("SHiP read task")
        .unwrap_or_else(|| panic!("SHiP record for #{block_num}"));
    decode_ship_traces(
        record
            .traces
            .as_deref()
            .unwrap_or_else(|| panic!("SHiP traces for #{block_num}")),
    )
}

/// Requires `trace` to carry a `partial_transaction_v0` whose expiration and TaPoS equal
/// `expected` and which holds `signatures` signatures.
fn assert_partial(trace: &ShipTrace, expected: &TransactionHeader, signatures: usize, what: &str) {
    let partial = trace
        .partial
        .as_ref()
        .unwrap_or_else(|| panic!("{what} must carry a partial_transaction_v0: {trace:?}"));
    assert_eq!(partial.expiration, expected.expiration, "{what} expiration");
    assert_eq!(
        partial.ref_block_num, expected.ref_block_num,
        "{what} ref_block_num"
    );
    assert_eq!(
        partial.ref_block_prefix, expected.ref_block_prefix,
        "{what} ref_block_prefix"
    );
    assert_eq!(partial.signatures, signatures, "{what} signatures");
}

fn is_onblock(trace: &ShipTrace) -> bool {
    trace.actions.first().is_some_and(|&(_, account, name)| {
        account == EOSIO_ACCOUNT && name == well_known_name("onblock")
    })
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prr087_tight_production_window_still_runs_onblock_and_defers_candidates() {
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_fixture(tmp.path(), 0x87);
    let producer = NodeRuntime::start_with_producer(
        runtime_cfg(&fx, tmp.path().join("producer"), false),
        producer_cfg(&fx),
    )
    .await
    .expect("start producer");
    let validator = NodeRuntime::start(runtime_cfg(&fx, tmp.path().join("validator"), false))
        .await
        .expect("start validator");

    let mut produced_raw = Vec::new();
    let b101 = producer
        .produce_block_for_slot(Some(BlockSlot::new(fx.genesis_slot.as_u32() + 1)))
        .await
        .expect("produce #101")
        .expect("#101 produced");
    produced_raw.push(b101.raw_signed_block.clone());

    // #102 deploys an `onblock` that runs far longer than the 1 ms Spring window.
    let setcode = build_eosio_setcode_tx(
        &fx,
        b101.detailed.outcome.block_id,
        b101.detailed.outcome.slot,
        &build_slow_onblock_contract(SLOW_ONBLOCK_ITERATIONS),
    );
    producer
        .push_transaction(setcode, false)
        .await
        .expect("push eosio setcode");
    let b102 = producer
        .produce_block_for_slot(Some(BlockSlot::new(fx.genesis_slot.as_u32() + 2)))
        .await
        .expect("produce #102")
        .expect("#102 produced");
    assert_eq!(b102.detailed.outcome.transactions_applied, 1);
    produced_raw.push(b102.raw_signed_block.clone());

    // #103 on the wall-clock path: the deadline passes while `onblock` is still running.
    let noop = build_alice_noop_tx(
        &fx,
        b102.detailed.outcome.block_id,
        b102.detailed.outcome.slot,
    );
    producer
        .push_transaction(noop, false)
        .await
        .expect("push alice noop");
    assert_eq!(producer.mempool_len().await.unwrap(), 1);
    let b103 = producer
        .produce_block_for_slot(None)
        .await
        .expect("produce #103 on the wall-clock path")
        .expect("#103 produced");
    assert_eq!(b103.detailed.outcome.block_num, 103);
    let onblock = b103
        .detailed
        .onblock_trace
        .as_ref()
        .expect("onblock must run to completion inside a tight production window");
    assert!(onblock.receipt.is_some());
    assert!(
        onblock
            .action_traces
            .iter()
            .any(|at| at.receiver == EOSIO_ACCOUNT && at.act.name == n("onblock"))
    );
    assert!(b103.detailed.onblock_error.is_none());
    assert_eq!(
        b103.detailed.outcome.transactions_applied, 0,
        "the candidate transaction must wait for the next block once the deadline has passed"
    );
    assert!(
        b103.rejected_transactions
            .iter()
            .all(|r| !r.permanent && r.reason.contains("deadline"))
    );
    assert_eq!(producer.mempool_len().await.unwrap(), 1);
    produced_raw.push(b103.raw_signed_block.clone());

    // The deferred candidate lands in the next block.
    let b104 = producer
        .produce_block_for_slot(Some(BlockSlot::new(
            b103.detailed.outcome.slot.as_u32() + 1,
        )))
        .await
        .expect("produce #104")
        .expect("#104 produced");
    assert_eq!(b104.detailed.outcome.transactions_applied, 1);
    assert!(b104.detailed.onblock_trace.is_some());
    produced_raw.push(b104.raw_signed_block.clone());

    // A validator (unbounded onblock, as in Spring) reaches the same blocks.
    for (raw, expect) in produced_raw.iter().zip([&b101, &b102, &b103, &b104]) {
        let applied = validator
            .apply_raw_block(raw.clone())
            .await
            .expect("validator accepts produced block");
        assert_eq!(applied.block_id, expect.detailed.outcome.block_id);
    }

    producer.shutdown();
    validator.shutdown();
    producer.wait_stopped().await.expect("producer stops");
    validator.wait_stopped().await.expect("validator stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prr087_rejected_onblock_is_logged_counted_and_production_continues() {
    let logs = captured_logs();
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_fixture(tmp.path(), 0x88);
    let producer = NodeRuntime::start_with_producer(
        runtime_cfg(&fx, tmp.path().join("producer"), true),
        producer_cfg(&fx),
    )
    .await
    .expect("start producer");
    let validator = NodeRuntime::start(runtime_cfg(&fx, tmp.path().join("validator"), false))
        .await
        .expect("start validator");
    let monitor = producer.monitor_local_addr().expect("monitor addr");
    let metric = "antelope_producer_onblock_failures_total";
    assert_eq!(metric_value(&fetch_metrics(monitor).await, metric), Some(0));

    let b101 = producer
        .produce_block_for_slot(Some(BlockSlot::new(fx.genesis_slot.as_u32() + 1)))
        .await
        .expect("produce #101")
        .expect("#101 produced");
    let setcode = build_eosio_setcode_tx(
        &fx,
        b101.detailed.outcome.block_id,
        b101.detailed.outcome.slot,
        &build_trapping_onblock_contract(),
    );
    producer
        .push_transaction(setcode, false)
        .await
        .expect("push eosio setcode");
    let b102 = producer
        .produce_block_for_slot(Some(BlockSlot::new(fx.genesis_slot.as_u32() + 2)))
        .await
        .expect("produce #102")
        .expect("#102 produced");
    assert_eq!(b102.detailed.outcome.transactions_applied, 1);
    assert!(b102.detailed.onblock_error.is_none());

    // #103: onblock traps; core rolls it back and the block is still produced (Spring).
    let b103 = producer
        .produce_block_for_slot(Some(BlockSlot::new(fx.genesis_slot.as_u32() + 3)))
        .await
        .expect("a rejected onblock must not abort production")
        .expect("#103 produced");
    assert!(b103.detailed.onblock_trace.is_none());
    assert!(b103.detailed.onblock_error.is_some());
    assert_eq!(metric_value(&fetch_metrics(monitor).await, metric), Some(1));

    // #104 on the wall-clock path: production continues and the failure is counted again.
    let b104 = producer
        .produce_block_for_slot(None)
        .await
        .expect("wall-clock production continues after a rejected onblock")
        .expect("#104 produced");
    assert_eq!(b104.detailed.outcome.block_num, 104);
    assert!(b104.detailed.onblock_error.is_some());
    assert_eq!(metric_value(&fetch_metrics(monitor).await, metric), Some(2));
    assert_eq!(producer.head_state().await.unwrap().block_num, 104);

    let text = captured_text(&logs);
    for block_num in [103, 104] {
        let needle = format!("onblock is REJECTING for produced block #{block_num}");
        assert!(
            text.lines()
                .any(|l| l.contains("ERROR") && l.contains(&needle)),
            "missing error log {needle:?} in:\n{text}"
        );
    }

    // A validator accepts every block, including the ones whose onblock was rejected.
    for blk in [&b101, &b102, &b103, &b104] {
        let applied = validator
            .apply_raw_block(blk.raw_signed_block.clone())
            .await
            .expect("validator accepts a block whose onblock was rolled back");
        assert_eq!(applied.block_id, blk.detailed.outcome.block_id);
    }
    let text = captured_text(&logs);
    assert!(
        text.contains("onblock is REJECTING in block #103"),
        "validator must log the rejected onblock:\n{text}"
    );

    producer.shutdown();
    validator.shutdown();
    producer.wait_stopped().await.expect("producer stops");
    validator.wait_stopped().await.expect("validator stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prr087_ship_traces_omit_rejected_onblock_like_spring() {
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_fixture(tmp.path(), 0x89);
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut producer_rt = runtime_cfg(&fx, tmp.path().join("producer"), false);
    producer_rt.ship_listen = Some(loopback);
    let mut validator_rt = runtime_cfg(&fx, tmp.path().join("validator"), false);
    validator_rt.ship_listen = Some(loopback);
    let producer = NodeRuntime::start_with_producer(producer_rt, producer_cfg(&fx))
        .await
        .expect("start producer");
    let validator = NodeRuntime::start(validator_rt)
        .await
        .expect("start validator");

    let b101 = producer
        .produce_block_for_slot(Some(BlockSlot::new(fx.genesis_slot.as_u32() + 1)))
        .await
        .expect("produce #101")
        .expect("#101 produced");
    let setcode = build_eosio_setcode_tx(
        &fx,
        b101.detailed.outcome.block_id,
        b101.detailed.outcome.slot,
        &build_trapping_onblock_contract(),
    );
    let setcode_id = setcode.id().unwrap();
    producer
        .push_transaction(setcode, false)
        .await
        .expect("push eosio setcode");
    // #102: onblock runs before the setcode lands, so it succeeds.
    let b102 = producer
        .produce_block_for_slot(Some(BlockSlot::new(fx.genesis_slot.as_u32() + 2)))
        .await
        .expect("produce #102")
        .expect("#102 produced");
    assert!(b102.detailed.onblock_error.is_none());
    assert!(b102.detailed.onblock_trace.is_some());

    // #103: onblock traps and is rolled back; alice's transaction still lands in the block.
    let noop = build_alice_noop_tx(
        &fx,
        b102.detailed.outcome.block_id,
        b102.detailed.outcome.slot,
    );
    let noop_id = noop.id().unwrap();
    producer
        .push_transaction(noop, false)
        .await
        .expect("push alice noop");
    let b103 = producer
        .produce_block_for_slot(Some(BlockSlot::new(fx.genesis_slot.as_u32() + 3)))
        .await
        .expect("a rejected onblock must not abort production")
        .expect("#103 produced");
    assert!(b103.detailed.onblock_error.is_some());
    assert!(b103.detailed.onblock_trace.is_none());
    assert_eq!(b103.detailed.outcome.transactions_applied, 1);

    // Production continues after the rejected onblock.
    let b104 = producer
        .produce_block_for_slot(Some(BlockSlot::new(fx.genesis_slot.as_u32() + 4)))
        .await
        .expect("production continues after a rejected onblock")
        .expect("#104 produced");
    assert!(b104.detailed.onblock_error.is_some());
    assert_eq!(producer.head_state().await.unwrap().block_num, 104);

    for blk in [&b101, &b102, &b103, &b104] {
        let applied = validator
            .apply_raw_block(blk.raw_signed_block.clone())
            .await
            .expect("validator accepts the block");
        assert_eq!(applied.block_id, blk.detailed.outcome.block_id);
    }

    for (role, node) in [("producer", &producer), ("validator", &validator)] {
        let archive = node.ship_archive().expect("SHiP archive enabled");

        // Accepted onblock: Spring emits it first, then the block's transactions.
        let t102 = ship_traces(archive, 102).await;
        assert_eq!(t102.len(), 2, "{role} #102 traces: {t102:?}");
        assert!(is_onblock(&t102[0]), "{role} #102 must lead with onblock");
        assert_eq!(t102[0].status, 0, "{role} #102 onblock status executed");
        assert_eq!(t102[1].id, setcode_id, "{role} #102 setcode trace");
        assert!(!is_onblock(&t102[1]));
        // Spring's trace_converter keeps the packed trx of every trace, onblock included. With
        // NO_DUPLICATE_DEFERRED_ID active, onblock has zero expiration and TaPoS
        // (controller.cpp `set_trx_expiration`) and no signatures.
        let onblock_header = TransactionHeader {
            expiration: 0,
            ref_block_num: 0,
            ref_block_prefix: 0,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        };
        assert_partial(&t102[0], &onblock_header, 0, "#102 onblock");
        let setcode_header = trx_header(
            &fx.spec,
            b101.detailed.outcome.block_id,
            b101.detailed.outcome.slot,
        );
        assert_partial(&t102[1], &setcode_header, 1, "#102 setcode");

        // Rejected onblock: no receipt, so Spring keeps no trace for it; alice's stays.
        let t103 = ship_traces(archive, 103).await;
        assert!(
            !t103.iter().any(is_onblock),
            "{role} #103 must carry no onblock trace: {t103:?}"
        );
        assert_eq!(t103.len(), 1, "{role} #103 traces: {t103:?}");
        assert_eq!(t103[0].id, noop_id, "{role} #103 alice noop trace");
        assert_eq!(t103[0].status, 0, "{role} #103 noop status executed");
        assert_eq!(
            t103[0].actions,
            vec![(n("alice"), n("alice"), n("noop"))],
            "{role} #103 noop actions"
        );
        let noop_header = trx_header(
            &fx.spec,
            b102.detailed.outcome.block_id,
            b102.detailed.outcome.slot,
        );
        assert_partial(&t103[0], &noop_header, 1, "#103 noop");

        // A rejected onblock in an otherwise empty block leaves an empty trace list.
        let t104 = ship_traces(archive, 104).await;
        assert!(t104.is_empty(), "{role} #104 traces: {t104:?}");
    }

    producer.shutdown();
    validator.shutdown();
    producer.wait_stopped().await.expect("producer stops");
    validator.wait_stopped().await.expect("validator stops");
}

//! End-to-end Track P4 Wave 2 integration test (`antelope-node` + `MdbxBackend` +
//! `DeepApiServer` + `WormDbPushWorker` + `RollingSha256CommitmentHook` + Prometheus `/metrics`):
//!
//! 1. Real `NodeRuntime` backed by `ReplayBackendKind::Mdbx` with `[deep_api]` (bearer auth),
//!    `[wormdb]` (loopback mock WormWire v1 `"WW"` TCP server with `AUTH`), `state_commitment_hook`,
//!    and `[monitor]` Prometheus `/metrics`.
//! 2. Real Savanna blocks executing real WASM contract deployment (`setcode` + `setabi`) and
//!    contract table row upsert / modify / delete (`db_store_i64` / `db_update_i64` / `db_remove_i64`).
//! 3. `DeepApiClient` bearer authentication (rejecting bad tokens), `get_status`, paginated
//!    `scan_contract_rows` at pinned MDBX LIB watermark (both raw binary `decode_abi = false` AND
//!    live `rs_abieos` JSON decoding `decode_abi = true`), `scan_prefix` & `ERR_BAD_REQUEST` on
//!    invalid slot.
//! 4. Gapless handoff `subscribe(start_block_num = watermark.lib_block_num + 1)` across a real
//!    Savanna fork rollback (`BlockReverted`) -> winning branch (`BlockApplied`) -> finality
//!    (`LibAdvanced` carrying non-zero `RollingSha256CommitmentHook` digest).
//! 5. Concurrent loopback mock WormWire v1 verification (`"WW"` handshake, `AUTH`, `SET`
//!    watermarks, row mutations, and actions, `DEL` on row removal, rollback handling, and
//!    mid-run server drop, non-blocking block application, and automatic reconnect/resume).
//! 6. Prometheus `/metrics` & zero secret leakage across `/metrics`, `/api/snapshot`, and `Debug`.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainController, ChainPermissionRow, EOSIO_ACCOUNT,
    ExecutionTier, ProduceBlockRequest, ProtocolFeature, SavannaChainController,
    put_chain_permission, well_known_name,
};
use antelope_crypto::{LocalKeyStore, PrivateKey, format_ecdsa_public_key};
use antelope_finality::{
    AggregatingQc, BlsSecretKey, FinalityCore, FinalizerAuthority, FinalizerPolicy,
    SavannaBlockHeaderState, SavannaBootstrapState, VoteIngestOutcome, VoteMessage, bls_sign_vote,
};
use antelope_node::deep_api::{
    DeepApiClient, DeepApiError, DeepStreamEvent, DeepSubscriptionFilter, ERR_BAD_REQUEST,
    ScanSlotPolicy,
};
use antelope_node::node_runtime::{DeepApiRuntimeConfig, NodeRuntime, NodeRuntimeConfig};
use antelope_node::p2p::DEFAULT_MAX_FRAME_BYTES;
use antelope_node::replay::ReplayBackendKind;
use antelope_node::wormwire::{
    CMD_AUTH, CMD_DEL, CMD_GET, CMD_SET, MAX_WORMWIRE_FRAME_BYTES, RESP_ERR, RESP_NULL, RESP_OK,
    RESP_VALUE, WORMWIRE_MAGIC, WormDbHeadWatermark, WormDbLibWatermark, WormDbPushConfig,
    WormDbPushMode,
};
use antelope_primitives::codec::{FcEncode, FcWriter};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FinalityExtension, FinalityLeafNode, ForkExtensions,
    HeaderExtension, IdentitySpec, IncrementalMerkleTree, KeyWeight, Name, NetworkSpec,
    PackedTransaction, PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule,
    ProposerPolicy, Qc, QcClaim, SignedTransaction, TimingSpec, Transaction, TransactionHeader,
    VarUint32, WirePublicKey,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ActivatedProtocolFeature, ChainConfig,
    DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow, ProtocolStateRow, Ratio,
    ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{
    ChainState, MemBackend, ReversibleLimits, SINGLETON_KEY, SnapshotInput, StateStore,
    StorageSlot, encode_primary_row_key, encode_u64_key,
};
use rs_abieos::Abieos;
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;

const CONTRACT_ABI_JSON: &str = r#"{
    "version": "eosio::abi/1.1",
    "types": [],
    "structs": [
        {
            "name": "item",
            "base": "",
            "fields": [
                { "name": "id", "type": "uint64" },
                { "name": "value", "type": "uint64" }
            ]
        },
        {
            "name": "put",
            "base": "",
            "fields": [
                { "name": "id", "type": "uint64" },
                { "name": "value", "type": "uint64" }
            ]
        },
        {
            "name": "erase",
            "base": "",
            "fields": [
                { "name": "id", "type": "uint64" }
            ]
        }
    ],
    "actions": [
        { "name": "put", "type": "put", "ricardian_contract": "" },
        { "name": "erase", "type": "erase", "ricardian_contract": "" }
    ],
    "tables": [
        { "name": "items", "index_type": "i64", "key_names": [], "key_types": [], "type": "item" }
    ],
    "ricardian_clauses": [],
    "error_messages": [],
    "abi_extensions": [],
    "variants": []
}"#;

// ============================================================================
// Clean-Room WASM 1.0 MVP Contract Builder (`put` upsert/modify + `erase` delete)
// ============================================================================

const WASM_HEADER: [u8; 8] = [0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
const SEC_TYPE: u8 = 1;
const SEC_IMPORT: u8 = 2;
const SEC_FUNCTION: u8 = 3;
const SEC_MEMORY: u8 = 5;
const SEC_EXPORT: u8 = 7;
const SEC_CODE: u8 = 10;

const TY_I32: u8 = 0x7F;
const TY_I64: u8 = 0x7E;

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid Antelope name")
}

fn push_leb_u32(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn push_leb_i32(out: &mut Vec<u8>, mut val: i32) {
    loop {
        let byte = (val & 0x7F) as u8;
        val >>= 7;
        let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
        out.push(if done { byte } else { byte | 0x80 });
        if done {
            break;
        }
    }
}

fn push_leb_i64(out: &mut Vec<u8>, mut val: i64) {
    loop {
        let byte = (val & 0x7F) as u8;
        val >>= 7;
        let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
        out.push(if done { byte } else { byte | 0x80 });
        if done {
            break;
        }
    }
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_leb_u32(out, u32::try_from(s.len()).unwrap());
    out.extend_from_slice(s.as_bytes());
}

fn push_section(wasm: &mut Vec<u8>, id: u8, body: &[u8]) {
    wasm.push(id);
    push_leb_u32(wasm, u32::try_from(body.len()).unwrap());
    wasm.extend_from_slice(body);
}

fn push_func_type(sec: &mut Vec<u8>, params: &[u8], results: &[u8]) {
    sec.push(0x60);
    push_leb_u32(sec, u32::try_from(params.len()).unwrap());
    sec.extend_from_slice(params);
    push_leb_u32(sec, u32::try_from(results.len()).unwrap());
    sec.extend_from_slice(results);
}

fn push_import_func(sec: &mut Vec<u8>, module: &str, field: &str, type_idx: u32) {
    push_str(sec, module);
    push_str(sec, field);
    sec.push(0x00);
    push_leb_u32(sec, type_idx);
}

fn push_local_get(code: &mut Vec<u8>, idx: u32) {
    code.push(0x20);
    push_leb_u32(code, idx);
}

fn push_local_set(code: &mut Vec<u8>, idx: u32) {
    code.push(0x21);
    push_leb_u32(code, idx);
}

fn push_i32_const(code: &mut Vec<u8>, v: i32) {
    code.push(0x41);
    push_leb_i32(code, v);
}

fn push_i64_const(code: &mut Vec<u8>, v: i64) {
    code.push(0x42);
    push_leb_i64(code, v);
}

fn push_call(code: &mut Vec<u8>, func_idx: u32) {
    code.push(0x10);
    push_leb_u32(code, func_idx);
}

/// Builds a real Antelope WASM contract supporting:
/// - `put(id: u64, value: u64)` -> inserts or updates row in table `"items"` (scope = receiver)
/// - `erase(id: u64)` -> removes row from table `"items"` (scope = receiver)
fn build_items_crud_wasm() -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();

    // Types:
    //  0: (i64, i64, i64) -> ()                     [apply]
    //  1: (i32, i32) -> i32                         [read_action_data]
    //  2: (i64, i64, i64, i64) -> i32               [db_find_i64]
    //  3: (i64, i64, i64, i64, i32, i32) -> i32     [db_store_i64]
    //  4: (i32, i64, i32, i32) -> ()                [db_update_i64]
    //  5: (i32) -> ()                               [db_remove_i64]
    let mut type_sec = Vec::new();
    push_leb_u32(&mut type_sec, 6);
    push_func_type(&mut type_sec, &[TY_I64, TY_I64, TY_I64], &[]);
    push_func_type(&mut type_sec, &[TY_I32, TY_I32], &[TY_I32]);
    push_func_type(&mut type_sec, &[TY_I64, TY_I64, TY_I64, TY_I64], &[TY_I32]);
    push_func_type(
        &mut type_sec,
        &[TY_I64, TY_I64, TY_I64, TY_I64, TY_I32, TY_I32],
        &[TY_I32],
    );
    push_func_type(&mut type_sec, &[TY_I32, TY_I64, TY_I32, TY_I32], &[]);
    push_func_type(&mut type_sec, &[TY_I32], &[]);
    push_section(&mut wasm, SEC_TYPE, &type_sec);

    // Imports:
    //  0: env.read_action_data
    //  1: env.db_find_i64
    //  2: env.db_store_i64
    //  3: env.db_update_i64
    //  4: env.db_remove_i64
    let mut imp_sec = Vec::new();
    push_leb_u32(&mut imp_sec, 5);
    push_import_func(&mut imp_sec, "env", "read_action_data", 1);
    push_import_func(&mut imp_sec, "env", "db_find_i64", 2);
    push_import_func(&mut imp_sec, "env", "db_store_i64", 3);
    push_import_func(&mut imp_sec, "env", "db_update_i64", 4);
    push_import_func(&mut imp_sec, "env", "db_remove_i64", 5);
    push_section(&mut wasm, SEC_IMPORT, &imp_sec);

    // Function 5 = apply (type 0)
    let mut func_sec = Vec::new();
    push_leb_u32(&mut func_sec, 1);
    push_leb_u32(&mut func_sec, 0);
    push_section(&mut wasm, SEC_FUNCTION, &func_sec);

    // Memory: min=1, max=2
    let mut mem_sec = Vec::new();
    push_leb_u32(&mut mem_sec, 1);
    mem_sec.push(0x01);
    push_leb_u32(&mut mem_sec, 1);
    push_leb_u32(&mut mem_sec, 2);
    push_section(&mut wasm, SEC_MEMORY, &mem_sec);

    // Exports: memory + apply (func 5)
    let mut exp_sec = Vec::new();
    push_leb_u32(&mut exp_sec, 2);
    push_str(&mut exp_sec, "memory");
    exp_sec.push(0x02);
    push_leb_u32(&mut exp_sec, 0);
    push_str(&mut exp_sec, "apply");
    exp_sec.push(0x00);
    push_leb_u32(&mut exp_sec, 5);
    push_section(&mut wasm, SEC_EXPORT, &exp_sec);

    // Body of apply(local 0=receiver, 1=code, 2=action; extra locals: 3=i64 id, 4=i32 itr)
    let table_items = n("items").as_u64() as i64;
    let act_put = n("put").as_u64() as i64;
    let act_erase = n("erase").as_u64() as i64;

    let mut ops = Vec::new();

    // if action == "put"
    push_local_get(&mut ops, 2);
    push_i64_const(&mut ops, act_put);
    ops.push(0x51); // i64.eq
    ops.extend_from_slice(&[0x04, 0x40]); // if void
    // read_action_data(0, 16)
    push_i32_const(&mut ops, 0);
    push_i32_const(&mut ops, 16);
    push_call(&mut ops, 0);
    ops.push(0x1A); // drop
    // local 3 = i64.load(0)
    push_i32_const(&mut ops, 0);
    ops.extend_from_slice(&[0x29, 0x00, 0x00]); // i64.load align=0 offset=0
    push_local_set(&mut ops, 3);
    // local 4 = db_find_i64(receiver, receiver, "items", id)
    push_local_get(&mut ops, 0);
    push_local_get(&mut ops, 0);
    push_i64_const(&mut ops, table_items);
    push_local_get(&mut ops, 3);
    push_call(&mut ops, 1);
    push_local_set(&mut ops, 4);
    // if itr < 0 -> db_store_i64 else db_update_i64
    push_local_get(&mut ops, 4);
    push_i32_const(&mut ops, 0);
    ops.push(0x48); // i32.lt_s
    ops.extend_from_slice(&[0x04, 0x40]); // if void
    push_local_get(&mut ops, 0); // scope
    push_i64_const(&mut ops, table_items); // table
    push_local_get(&mut ops, 0); // payer
    push_local_get(&mut ops, 3); // id
    push_i32_const(&mut ops, 0); // ptr
    push_i32_const(&mut ops, 16); // len
    push_call(&mut ops, 2); // db_store_i64
    ops.push(0x1A); // drop
    ops.push(0x05); // else
    push_local_get(&mut ops, 4); // itr
    push_local_get(&mut ops, 0); // payer
    push_i32_const(&mut ops, 0); // ptr
    push_i32_const(&mut ops, 16); // len
    push_call(&mut ops, 3); // db_update_i64
    ops.push(0x0B); // end if itr < 0
    ops.push(0x0B); // end if action == put

    // if action == "erase"
    push_local_get(&mut ops, 2);
    push_i64_const(&mut ops, act_erase);
    ops.push(0x51); // i64.eq
    ops.extend_from_slice(&[0x04, 0x40]); // if void
    // read_action_data(0, 8)
    push_i32_const(&mut ops, 0);
    push_i32_const(&mut ops, 8);
    push_call(&mut ops, 0);
    ops.push(0x1A); // drop
    // local 3 = i64.load(0)
    push_i32_const(&mut ops, 0);
    ops.extend_from_slice(&[0x29, 0x00, 0x00]);
    push_local_set(&mut ops, 3);
    // local 4 = db_find_i64(receiver, receiver, "items", id)
    push_local_get(&mut ops, 0);
    push_local_get(&mut ops, 0);
    push_i64_const(&mut ops, table_items);
    push_local_get(&mut ops, 3);
    push_call(&mut ops, 1);
    push_local_set(&mut ops, 4);
    // if itr >= 0 -> db_remove_i64(itr)
    push_local_get(&mut ops, 4);
    push_i32_const(&mut ops, 0);
    ops.push(0x4E); // i32.ge_s
    ops.extend_from_slice(&[0x04, 0x40]); // if void
    push_local_get(&mut ops, 4);
    push_call(&mut ops, 4); // db_remove_i64
    ops.push(0x0B); // end if itr >= 0
    ops.push(0x0B); // end if action == erase

    let mut body = Vec::new();
    push_leb_u32(&mut body, 2); // 2 local declaration groups: (1 x i64), (1 x i32)
    push_leb_u32(&mut body, 1);
    body.push(TY_I64);
    push_leb_u32(&mut body, 1);
    body.push(TY_I32);
    body.extend_from_slice(&ops);
    body.push(0x0B); // end function

    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 1);
    push_leb_u32(&mut code_sec, u32::try_from(body.len()).unwrap());
    code_sec.extend_from_slice(&body);
    push_section(&mut wasm, SEC_CODE, &code_sec);

    wasm
}

// ============================================================================
// Synthetic Savanna Testnet Fixture + Block Producer Helpers
// ============================================================================

fn deterministic_scalar(tag: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag
            .wrapping_mul(31)
            .wrapping_add((i as u8).wrapping_mul(41))
            .wrapping_add(17);
    }
    s[0] &= 0x3F;
    s[31] |= 1;
    s
}

fn deterministic_bls(tag: &str) -> BlsSecretKey {
    let seed = format!("antelope-p4-e2e-bls-{tag:0<32}");
    BlsSecretKey::from_seed(seed.as_bytes()).expect("valid BLS key")
}

fn format_ecdsa_provider(sk: &PrivateKey) -> String {
    let pub_str = format_ecdsa_public_key(&sk.public_key()).expect("format pubkey");
    format!("{pub_str}=KEY:{}", sk.to_pvt_string())
}

fn make_spec(chain_tag: u8) -> ChainSpec {
    ChainSpec {
        network: NetworkSpec {
            name: "p4-e2e-testnet".to_owned(),
            chain_id: Checksum256::from_bytes([chain_tag; 32]),
        },
        timing: TimingSpec {
            block_interval_ms: 500,
            epoch_ms: 946_684_800_000,
            blocks_per_round: 12,
        },
        identity: IdentitySpec {
            system_account: EOSIO_ACCOUNT,
            system_account_prefix: "eosio.".to_owned(),
            default_key_prefix: "EOS".to_owned(),
        },
        extensions: ForkExtensions::default(),
    }
}

fn single_key_auth(key: WirePublicKey) -> Authority {
    Authority {
        threshold: 1,
        keys: vec![KeyWeight { key, weight: 1 }],
        accounts: vec![],
        waits: vec![],
    }
}

fn make_producer_auth(name: Name, key: WirePublicKey) -> ProducerAuthority {
    ProducerAuthority {
        producer_name: name,
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight { key, weight: 1 }],
        }),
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

struct E2eFixture {
    spec: ChainSpec,
    snapshot_path: PathBuf,
    prod_sk: PrivateKey,
    contract_sk: PrivateKey,
    fin_sks: Vec<BlsSecretKey>,
    fin_policy: FinalizerPolicy,
}

impl E2eFixture {
    fn create(tmp_dir: &Path, chain_tag: u8) -> Self {
        let spec = make_spec(chain_tag);
        let genesis_block_num = 100u32;
        let genesis_slot = BlockSlot::new(1_000);
        let prod_name = n("proda");
        let contract_name = n("mycontract");

        let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(11)).unwrap();
        let contract_sk = PrivateKey::from_k1_bytes(deterministic_scalar(22)).unwrap();
        let fin_sks: Vec<BlsSecretKey> = (0..3)
            .map(|i| deterministic_bls(&format!("p4-fin-{i}")))
            .collect();
        let fin_policy = FinalizerPolicy {
            generation: 1,
            threshold: 2,
            finalizers: fin_sks
                .iter()
                .enumerate()
                .map(|(i, sk)| FinalizerAuthority {
                    description: format!("fin-{i}"),
                    weight: 1,
                    public_key: sk.public_key(),
                })
                .collect(),
        };

        let active_proposer_policy = ProposerPolicy {
            proposal_time: genesis_slot,
            proposer_schedule: ProducerAuthoritySchedule {
                version: 1,
                producers: vec![make_producer_auth(prod_name, prod_sk.public_key())],
            },
        };

        let mut prev_bytes = [0u8; 32];
        prev_bytes[..4].copy_from_slice(&(genesis_block_num - 1).to_be_bytes());
        prev_bytes[4..].fill(0x42);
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
        let core = FinalityCore::create_for_genesis_block(genesis_id, genesis_slot);
        let bootstrap = SavannaBootstrapState {
            block_id: genesis_id,
            header,
            activated_protocol_features: activated.clone(),
            core,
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
            cpu_limit_parameters: ElasticLimitParameters {
                target: 20_000,
                max: 200_000,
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
            },
            net_limit_parameters: ElasticLimitParameters {
                target: 104_857,
                max: 1_048_576,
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
            },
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

        for (acct, pk, priv_flag) in [
            (EOSIO_ACCOUNT, prod_sk.public_key(), ACCOUNT_FLAG_PRIVILEGED),
            (well_known_name("eosio.prods"), prod_sk.public_key(), 0),
            (prod_name, prod_sk.public_key(), 0),
            (contract_name, contract_sk.public_key(), 0),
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
                flags: priv_flag,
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
            put_chain_permission(
                &mut blk,
                &ChainPermissionRow {
                    parent: 0,
                    owner: acct.as_u64(),
                    name: well_known_name("owner").as_u64(),
                    last_updated: 0,
                    last_used: 0,
                    auth: auth.clone(),
                },
            )
            .unwrap();
            put_chain_permission(
                &mut blk,
                &ChainPermissionRow {
                    parent: well_known_name("owner").as_u64(),
                    owner: acct.as_u64(),
                    name: well_known_name("active").as_u64(),
                    last_updated: 0,
                    last_used: 0,
                    auth,
                },
            )
            .unwrap();
        }

        blk.put_slot(StorageSlot::BlockState, SINGLETON_KEY.to_vec(), bs_bytes)
            .unwrap();
        blk.commit_block(genesis_block_num, genesis_id).unwrap();
        state.commit_irreversible(genesis_block_num).unwrap();

        let mut ctrl = SavannaChainController::from_chain_state(spec.clone(), state)
            .expect("init fixture controller");
        let raw_bs = ctrl.encode_v8_block_state_bytes().unwrap();
        ctrl.state_mut().set_block_state_raw(raw_bs).unwrap();
        let snapshot_path = tmp_dir.join(format!("fixture-p4-{chain_tag:02x}-v8.bin"));
        ctrl.state()
            .export_to_v8_snapshot_file(&snapshot_path)
            .expect("export fixture snapshot");

        Self {
            spec,
            snapshot_path,
            prod_sk,
            contract_sk,
            fin_sks,
            fin_policy,
        }
    }

    fn load_oracle(&self) -> SavannaChainController<MemBackend> {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        state
            .load_from_v8_snapshot(SnapshotInput::Path(&self.snapshot_path))
            .expect("load oracle snapshot");
        SavannaChainController::from_chain_state(self.spec.clone(), state)
            .expect("init oracle controller")
    }

    fn producer_keystore(&self) -> LocalKeyStore {
        let mut ks = LocalKeyStore::new();
        ks.add_signature_provider(&format_ecdsa_provider(&self.prod_sk))
            .expect("add prod key");
        ks
    }

    fn strong_qc_for_head(&self, ctrl: &SavannaChainController<MemBackend>) -> Qc {
        let hs = ctrl.header_state();
        let block_num = hs.block_num();
        let block_id = hs.block_id();
        let strong_digest = hs.strong_digest();
        let mut agg =
            AggregatingQc::new(strong_digest, Arc::new(self.fin_policy.clone()), None).unwrap();
        for sk in &self.fin_sks[0..2] {
            let sig = bls_sign_vote(sk, &strong_digest, true).unwrap();
            let out = agg
                .ingest_vote(&VoteMessage {
                    block_id,
                    strong: true,
                    finalizer_key: sk.public_key(),
                    sig,
                })
                .unwrap();
            assert!(matches!(out, VoteIngestOutcome::Accepted { .. }));
        }
        agg.get_best_qc(block_num)
            .unwrap()
            .expect("strong quorum met")
    }

    fn sign_tx(
        &self,
        ref_block_id: Checksum256,
        ref_slot: BlockSlot,
        actions: Vec<Action>,
        signer: &PrivateKey,
    ) -> PackedTransaction {
        let head_sec =
            u32::try_from(self.spec.timing.slot_to_timestamp_ms(ref_slot).unwrap() / 1000).unwrap();
        let mut header = TransactionHeader {
            expiration: head_sec + 600,
            ref_block_num: 0,
            ref_block_prefix: 0,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        };
        header.set_reference_block(&ref_block_id);
        let trx = Transaction {
            header,
            context_free_actions: vec![],
            actions,
            transaction_extensions: vec![],
        };
        let digest = trx.sig_digest(&self.spec.network.chain_id, &[]).unwrap();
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

    fn produce_block(
        &self,
        ctrl: &mut SavannaChainController<MemBackend>,
        ks: &LocalKeyStore,
        slot: BlockSlot,
        qc: Option<Qc>,
        txs: Vec<PackedTransaction>,
    ) -> (u32, Checksum256, Vec<u8>) {
        let produced = ctrl
            .produce_block(
                ProduceBlockRequest {
                    slot,
                    expected_producer: Some(n("proda")),
                    qc,
                    qc_proof: None,
                    candidate_transactions: txs,
                    additional_protocol_feature_activations: vec![],
                    max_block_cpu_budget_us: Some(200_000),
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                ks,
                None,
            )
            .expect("produce Savanna block");
        assert!(
            produced.rejected_transactions.is_empty(),
            "unexpected rejected txs: {:?}",
            produced.rejected_transactions
        );
        (
            produced.detailed.outcome.block_num,
            produced.detailed.outcome.block_id,
            produced.raw_signed_block,
        )
    }
}

fn mk_setcode_action(account: Name, wasm: &[u8]) -> Action {
    let mut w = FcWriter::new();
    account.fc_encode(&mut w).unwrap();
    w.write_u8(0);
    w.write_u8(0);
    w.write_bytes(wasm).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: well_known_name("setcode"),
        authorization: vec![PermissionLevel {
            actor: account,
            permission: well_known_name("active"),
        }],
        data: w.into_bytes(),
    }
}

fn mk_setabi_action(account: Name, abi: &[u8]) -> Action {
    let mut w = FcWriter::new();
    account.fc_encode(&mut w).unwrap();
    w.write_bytes(abi).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: well_known_name("setabi"),
        authorization: vec![PermissionLevel {
            actor: account,
            permission: well_known_name("active"),
        }],
        data: w.into_bytes(),
    }
}

fn mk_put_action(contract: Name, id: u64, value: u64) -> Action {
    let mut data = Vec::with_capacity(16);
    data.extend_from_slice(&id.to_le_bytes());
    data.extend_from_slice(&value.to_le_bytes());
    Action {
        account: contract,
        name: n("put"),
        authorization: vec![PermissionLevel {
            actor: contract,
            permission: well_known_name("active"),
        }],
        data,
    }
}

fn mk_erase_action(contract: Name, id: u64) -> Action {
    Action {
        account: contract,
        name: n("erase"),
        authorization: vec![PermissionLevel {
            actor: contract,
            permission: well_known_name("active"),
        }],
        data: id.to_le_bytes().to_vec(),
    }
}

// ============================================================================
// Loopback Mock WormWire v1 ("WW") Server with Mid-Run Drop & Restart Support
// ============================================================================

#[derive(Debug, Default)]
struct MockWormState {
    connections_accepted: usize,
    magic_verified_count: usize,
    auth_success_count: usize,
    auth_failure_count: usize,
    kv: HashMap<Vec<u8>, Vec<u8>>,
    set_history: Vec<(Vec<u8>, Vec<u8>, u8)>,
    del_history: Vec<Vec<u8>>,
}

struct MockWormServer {
    addr: SocketAddr,
    state: Arc<Mutex<MockWormState>>,
    shutdown_tx: broadcast::Sender<()>,
    accept_task: JoinHandle<()>,
}

impl MockWormServer {
    async fn start_on(
        bind_addr: SocketAddr,
        required_token: Vec<u8>,
        shared_state: Option<Arc<Mutex<MockWormState>>>,
    ) -> Self {
        let listener = TcpListener::bind(bind_addr)
            .await
            .expect("bind loopback mock WormWire server");
        let addr = listener.local_addr().expect("mock WormWire local_addr");
        let state = shared_state.unwrap_or_else(|| Arc::new(Mutex::new(MockWormState::default())));
        let (shutdown_tx, mut shutdown_rx) = broadcast::channel::<()>(16);

        let task_state = Arc::clone(&state);
        let conn_stop_tx = shutdown_tx.clone();
        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.recv() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        let st = Arc::clone(&task_state);
                        let tok = required_token.clone();
                        let mut conn_stop = conn_stop_tx.subscribe();
                        tokio::spawn(async move {
                            tokio::select! {
                                biased;
                                _ = conn_stop.recv() => {}
                                _ = handle_mock_worm_conn(stream, st, tok) => {}
                            }
                        });
                    }
                }
            }
        });

        Self {
            addr,
            state,
            shutdown_tx,
            accept_task,
        }
    }

    async fn stop(self) {
        let _ = self.shutdown_tx.send(());
        let _ = self.accept_task.await;
    }
}

async fn write_worm_resp(stream: &mut TcpStream, code: u8, payload: &[u8]) -> std::io::Result<()> {
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(code);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    stream.write_all(&frame).await?;
    stream.flush().await
}

fn read_u32_be(buf: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let s = buf.get(*pos..end)?;
    *pos = end;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_lp(buf: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let len = read_u32_be(buf, pos)? as usize;
    let end = pos.checked_add(len)?;
    let s = buf.get(*pos..end)?;
    *pos = end;
    Some(s.to_vec())
}

async fn handle_mock_worm_conn(
    mut stream: TcpStream,
    state: Arc<Mutex<MockWormState>>,
    required_token: Vec<u8>,
) {
    state.lock().unwrap().connections_accepted += 1;

    let mut magic = [0u8; 2];
    if stream.read_exact(&mut magic).await.is_err() {
        return;
    }
    if magic != WORMWIRE_MAGIC {
        let _ = write_worm_resp(&mut stream, RESP_ERR, b"bad magic").await;
        return;
    }
    state.lock().unwrap().magic_verified_count += 1;

    let mut authenticated = false;
    loop {
        let mut hdr = [0u8; 5];
        if stream.read_exact(&mut hdr).await.is_err() {
            break;
        }
        let cmd = hdr[0];
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if len > MAX_WORMWIRE_FRAME_BYTES {
            let _ = write_worm_resp(&mut stream, RESP_ERR, b"frame too large").await;
            break;
        }
        let mut payload = vec![0u8; len];
        if len > 0 && stream.read_exact(&mut payload).await.is_err() {
            break;
        }

        if cmd == CMD_AUTH {
            let mut pos = 0usize;
            let Some(tok) = read_lp(&payload, &mut pos) else {
                let _ = write_worm_resp(&mut stream, RESP_ERR, b"malformed AUTH").await;
                continue;
            };
            if tok == required_token {
                authenticated = true;
                state.lock().unwrap().auth_success_count += 1;
                if write_worm_resp(&mut stream, RESP_OK, b"OK").await.is_err() {
                    break;
                }
            } else {
                state.lock().unwrap().auth_failure_count += 1;
                if write_worm_resp(&mut stream, RESP_ERR, b"unauthorized")
                    .await
                    .is_err()
                {
                    break;
                }
            }
            continue;
        }

        if !authenticated {
            if write_worm_resp(&mut stream, RESP_ERR, b"auth required")
                .await
                .is_err()
            {
                break;
            }
            continue;
        }

        match cmd {
            CMD_GET => {
                let mut pos = 0usize;
                let Some(k) = read_lp(&payload, &mut pos) else {
                    let _ = write_worm_resp(&mut stream, RESP_ERR, b"malformed GET").await;
                    continue;
                };
                let found = state.lock().unwrap().kv.get(&k).cloned();
                let res = match found {
                    Some(v) => write_worm_resp(&mut stream, RESP_VALUE, &v).await,
                    None => write_worm_resp(&mut stream, RESP_NULL, &[]).await,
                };
                if res.is_err() {
                    break;
                }
            }
            CMD_SET => {
                if payload.is_empty() {
                    let _ = write_worm_resp(&mut stream, RESP_ERR, b"malformed SET").await;
                    continue;
                }
                let flags = payload[0];
                let mut pos = 1usize;
                let (Some(k), Some(v)) = (read_lp(&payload, &mut pos), read_lp(&payload, &mut pos))
                else {
                    let _ = write_worm_resp(&mut stream, RESP_ERR, b"malformed SET kv").await;
                    continue;
                };
                {
                    let mut g = state.lock().unwrap();
                    g.set_history.push((k.clone(), v.clone(), flags));
                    g.kv.insert(k, v);
                }
                if write_worm_resp(&mut stream, RESP_OK, &[]).await.is_err() {
                    break;
                }
            }
            CMD_DEL => {
                let mut pos = 0usize;
                let Some(k) = read_lp(&payload, &mut pos) else {
                    let _ = write_worm_resp(&mut stream, RESP_ERR, b"malformed DEL").await;
                    continue;
                };
                let existed = {
                    let mut g = state.lock().unwrap();
                    g.del_history.push(k.clone());
                    g.kv.remove(&k).is_some()
                };
                let code = if existed { RESP_OK } else { RESP_NULL };
                if write_worm_resp(&mut stream, code, &[]).await.is_err() {
                    break;
                }
            }
            _ => {
                if write_worm_resp(&mut stream, RESP_OK, &[]).await.is_err() {
                    break;
                }
            }
        }
    }
}

async fn http_get_raw(addr: SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(addr)
        .await
        .expect("connect monitor HTTP");
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.expect("write HTTP");
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp).await;
    String::from_utf8_lossy(&resp).into_owned()
}

fn parse_prom_metric(metrics_body: &str, name: &str) -> Option<u64> {
    for line in metrics_body.lines() {
        if let Some(rest) = line.strip_prefix(name)
            && let Some(val_str) = rest.strip_prefix(' ')
            && let Ok(v) = val_str.trim().parse::<u64>()
        {
            return Some(v);
        }
    }
    None
}

fn json_u64(v: &Value) -> u64 {
    if let Some(n) = v.as_u64() {
        n
    } else if let Some(s) = v.as_str() {
        s.parse::<u64>().expect("parse u64 JSON string")
    } else {
        panic!("expected u64 or numeric string JSON value, got {v:?}");
    }
}

// ============================================================================
// 1. Full End-to-End MDBX + Deep API + WormDB + Commitment + Prometheus Test
// ============================================================================

#[tokio::test]
async fn p4_full_node_mdbx_deep_api_wormdb_commitment_and_metrics_e2e() {
    const DEEP_SECRET: &str = "p4-deep-api-bearer-secret-never-leak-9981";
    const WORM_SECRET: &str = "p4-wormdb-auth-secret-never-leak-7742";

    let tmp = TempDir::new().expect("tempdir");
    let fixture = E2eFixture::create(tmp.path(), 0xE4);
    let ks = fixture.producer_keystore();
    let contract = n("mycontract");
    let items_table = n("items");

    let abi_bin = Abieos::new()
        .abi_json_to_bin(CONTRACT_ABI_JSON)
        .expect("compile test ABI to binary");
    let wasm = build_items_crud_wasm();

    // Start loopback mock WormWire v1 server requiring `"WW"` + `AUTH`.
    let mock_worm = MockWormServer::start_on(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        WORM_SECRET.as_bytes().to_vec(),
        None,
    )
    .await;
    let worm_addr = mock_worm.addr;
    let worm_state = Arc::clone(&mock_worm.state);

    let mut deep_cfg =
        DeepApiRuntimeConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    deep_cfg.server.auth_token = Some(DEEP_SECRET.to_owned());
    // The raw Account-slot scan below needs the system slot enabled (PRR-066).
    deep_cfg.server.scan_slots = ScanSlotPolicy::with_slots([StorageSlot::Account]);
    deep_cfg.retain_blocks = 256;

    let worm_cfg = WormDbPushConfig {
        endpoint: worm_addr.to_string(),
        auth_token: Some(WORM_SECRET.to_owned()),
        key_prefix: "p4:".to_owned(),
        mode: WormDbPushMode::Kv,
        connect_timeout_ms: 1_000,
        io_timeout_ms: 1_000,
        initial_backoff_ms: 25,
        max_backoff_ms: 100,
        queue_capacity: 256,
        ..WormDbPushConfig::default()
    };

    let runtime_cfg = NodeRuntimeConfig {
        spec: fixture.spec.clone(),
        chain_id: fixture.spec.network.chain_id,
        allow_chain_id_override: false,
        snapshot: Some(fixture.snapshot_path.display().to_string()),
        genesis_json: None,
        genesis_finalizer_keys: Vec::new(),
        reset_from_snapshot: false,
        snapshot_sha256: None,
        allow_insecure_http: false,
        backend: ReplayBackendKind::Mdbx,
        data_dir: tmp.path().join("mdbx-node"),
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
        monitor_listen: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
        deep_api: Some(deep_cfg),
        wormdb: Some(worm_cfg),
        state_commitment_hook: true,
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
    };

    // Secret-redaction check on NodeRuntimeConfig Debug output.
    let cfg_debug = format!("{runtime_cfg:?}");
    assert!(
        !cfg_debug.contains(DEEP_SECRET),
        "NodeRuntimeConfig Debug leaked Deep API secret"
    );
    assert!(
        !cfg_debug.contains(WORM_SECRET),
        "NodeRuntimeConfig Debug leaked WormDB secret"
    );

    let handle = NodeRuntime::start(runtime_cfg)
        .await
        .expect("start real MDBX NodeRuntime with Deep API + WormDB + commitment hook");
    let deep_addr = handle.deep_api_addr().expect("Deep API bound");
    let monitor_addr = handle.monitor_local_addr().expect("monitor bound");

    // Prepare two oracle controllers synchronized through block #129 so we can cleanly
    // construct competing Branch A (#130_A) and winning Branch B (#130_B -> #132_B).
    let mut oracle_a = fixture.load_oracle();
    let mut oracle_b = fixture.load_oracle();

    // Block #101 (slot 1001): deploy WASM (`setcode`) + binary ABI (`setabi`).
    let mut slot = 1_001u32;
    let tx_deploy = fixture.sign_tx(
        oracle_a.head().block_id,
        oracle_a.head().slot,
        vec![
            mk_setcode_action(contract, &wasm),
            mk_setabi_action(contract, &abi_bin),
        ],
        &fixture.contract_sk,
    );
    let (_, _, raw101) = fixture.produce_block(
        &mut oracle_a,
        &ks,
        BlockSlot::new(slot),
        None,
        vec![tx_deploy],
    );
    oracle_b.apply_block(&raw101).unwrap();
    handle.apply_raw_block(raw101).await.expect("apply #101");

    // Block #102 (slot 1002): insert rows id=1(100), id=2(200), id=3(300) + Strong QC on #101.
    slot += 1;
    let qc101 = fixture.strong_qc_for_head(&oracle_a);
    let tx_inserts = fixture.sign_tx(
        oracle_a.head().block_id,
        oracle_a.head().slot,
        vec![
            mk_put_action(contract, 1, 100),
            mk_put_action(contract, 2, 200),
            mk_put_action(contract, 3, 300),
        ],
        &fixture.contract_sk,
    );
    let (_, _, raw102) = fixture.produce_block(
        &mut oracle_a,
        &ks,
        BlockSlot::new(slot),
        Some(qc101),
        vec![tx_inserts],
    );
    oracle_b.apply_block(&raw102).unwrap();
    handle.apply_raw_block(raw102).await.expect("apply #102");

    // Block #103 (slot 1003): modify id=2 -> 222 AND delete id=3 + Strong QC on #102 (LIB -> #101).
    slot += 1;
    let qc102 = fixture.strong_qc_for_head(&oracle_a);
    let tx_mod_del = fixture.sign_tx(
        oracle_a.head().block_id,
        oracle_a.head().slot,
        vec![
            mk_put_action(contract, 2, 222),
            mk_erase_action(contract, 3),
        ],
        &fixture.contract_sk,
    );
    let (_, _, raw103) = fixture.produce_block(
        &mut oracle_a,
        &ks,
        BlockSlot::new(slot),
        Some(qc102),
        vec![tx_mod_del],
    );
    oracle_b.apply_block(&raw103).unwrap();
    handle.apply_raw_block(raw103).await.expect("apply #103");

    // Blocks #104..=#129: advance Savanna Strong QCs so LIB reaches #127 (>= 25 finalized blocks
    // above snapshot #100), triggering the real batched MDBX commit & advancing META_CHECKPOINT_KEY!
    for _ in 104..=129 {
        slot += 1;
        let qc = fixture.strong_qc_for_head(&oracle_a);
        let (_, _, raw) =
            fixture.produce_block(&mut oracle_a, &ks, BlockSlot::new(slot), Some(qc), vec![]);
        oracle_b.apply_block(&raw).unwrap();
        handle
            .apply_raw_block(raw)
            .await
            .expect("apply linear block");
    }

    let head129 = handle.head_state().await.expect("head_state");
    assert_eq!(head129.block_num, 129);
    assert_eq!(head129.last_irreversible_block_num, 127);

    // -------------------------------------------------------------------------
    // 1. Deep API Auth Rejection + Authenticated Status + Pinned MDBX Watermark Scans
    // -------------------------------------------------------------------------
    let bad_auth = DeepApiClient::connect(deep_addr, Some("wrong-token")).await;
    assert!(
        matches!(bad_auth, Err(DeepApiError::Unauthorized(_))),
        "wrong bearer token must be rejected with Unauthorized"
    );

    let mut deep_client = DeepApiClient::connect(deep_addr, Some(DEEP_SECRET))
        .await
        .expect("authenticated DeepApiClient connect");

    let status = deep_client.get_status().await.expect("get_status");
    assert_eq!(status.chain_id, fixture.spec.network.chain_id);
    assert_eq!(status.head_block_num, 129);
    assert_eq!(status.lib_block_num, 127);
    assert!(
        status.latest_state_commitment.is_some(),
        "state_commitment_hook must populate latest_state_commitment in GET_STATUS"
    );
    assert!(
        !status.latest_state_commitment.unwrap().is_zero(),
        "state commitment digest must be non-zero"
    );
    assert_eq!(status.delta_begin_block, 101);
    assert_eq!(status.delta_end_block, 129);

    // Paginated raw scan (`decode_abi = false`, `limit = 1`) at pinned MDBX LIB watermark.
    let raw_p1 = deep_client
        .scan_contract_rows(
            contract.as_u64(),
            Some(contract.as_u64()),
            Some(items_table.as_u64()),
            None,
            1,
            false,
        )
        .await
        .expect("raw scan page 1");
    assert!(
        raw_p1.lib_block_num >= 125,
        "MDBX MVCC watermark must reflect flushed finalized state (got {})",
        raw_p1.lib_block_num
    );
    assert!(!raw_p1.lib_block_id.is_zero());
    assert_eq!(raw_p1.rows.len(), 1);
    assert!(raw_p1.has_more);
    assert!(raw_p1.next_cursor.is_some());
    assert!(raw_p1.rows[0].decoded_json.is_none());

    let raw_p2 = deep_client
        .scan_contract_rows(
            contract.as_u64(),
            Some(contract.as_u64()),
            Some(items_table.as_u64()),
            raw_p1.next_cursor.as_deref(),
            1,
            false,
        )
        .await
        .expect("raw scan page 2");
    assert_eq!(raw_p2.lib_block_num, raw_p1.lib_block_num);
    assert_eq!(raw_p2.rows.len(), 1);
    assert!(!raw_p2.has_more);
    assert!(raw_p2.next_cursor.is_none());
    assert!(raw_p2.rows[0].decoded_json.is_none());

    // Live `rs_abieos` ABI-decoded scan (`decode_abi = true`) directly from MDBX finalized state!
    let decoded_scan = deep_client
        .scan_contract_rows(
            contract.as_u64(),
            Some(contract.as_u64()),
            Some(items_table.as_u64()),
            None,
            10,
            true,
        )
        .await
        .expect("ABI-decoded MDBX scan");
    assert_eq!(decoded_scan.lib_block_num, raw_p1.lib_block_num);
    assert_eq!(
        decoded_scan.rows.len(),
        2,
        "erased row id=3 must be absent; only id=1 and id=2 remain"
    );
    let r1: Value = serde_json::from_str(
        decoded_scan.rows[0]
            .decoded_json
            .as_deref()
            .expect("row 1 must be decoded via rs_abieos"),
    )
    .expect("valid row 1 JSON");
    let r2: Value = serde_json::from_str(
        decoded_scan.rows[1]
            .decoded_json
            .as_deref()
            .expect("row 2 must be decoded via rs_abieos"),
    )
    .expect("valid row 2 JSON");
    assert_eq!(json_u64(&r1["id"]), 1);
    assert_eq!(json_u64(&r1["value"]), 100);
    assert_eq!(json_u64(&r2["id"]), 2);
    assert_eq!(json_u64(&r2["value"]), 222);

    // Raw slot prefix scan + invalid slot error code check (`ERR_BAD_REQUEST`).
    let acct_scan = deep_client
        .scan_prefix(
            StorageSlot::Account as u8,
            &encode_u64_key(contract.as_u64()),
            None,
            5,
            false,
        )
        .await
        .expect("scan_prefix on Account slot");
    assert_eq!(acct_scan.rows.len(), 1);
    let bad_slot = deep_client
        .scan_prefix(255, &[], None, 5, false)
        .await
        .expect_err("invalid slot_id must return ERR_BAD_REQUEST");
    assert!(
        matches!(
            bad_slot,
            DeepApiError::ServerError {
                code: ERR_BAD_REQUEST,
                ..
            }
        ),
        "expected ERR_BAD_REQUEST (400), got {bad_slot:?}"
    );

    // -------------------------------------------------------------------------
    // 2. Gapless Watermark -> Live Subscribe + Fork Rollback + Winning Finality
    // -------------------------------------------------------------------------
    // Hash-chained hand-off: anchored at the scan watermark, the server verifies the watermark
    // block is canonical and the client verifies every delivered block extends it.
    let handoff_start = decoded_scan.lib_block_num + 1;
    deep_client
        .subscribe_anchored(
            &DeepSubscriptionFilter {
                start_block_num: handoff_start,
                initial_credits: 64,
                tables: vec![StorageSlot::KeyValue as u8],
                contract_codes: vec![contract.as_u64()],
                action_filters: Vec::new(),
                include_mutations: true,
                include_actions: true,
                irreversible_only: false,
                decode_abi: true,
                include_restore: true,
            },
            (decoded_scan.lib_block_num, decoded_scan.lib_block_id),
        )
        .await
        .expect("gapless anchored subscribe at watermark + 1");

    // Catch up strictly from `handoff_start..=129` without any missing block.
    let mut expected_catchup = handoff_start;
    while expected_catchup <= 129 {
        let ev = tokio::time::timeout(Duration::from_secs(5), deep_client.next_event())
            .await
            .expect("catchup event timeout")
            .expect("catchup event");
        if let DeepStreamEvent::BlockApplied { block_num, .. } = ev {
            assert_eq!(
                block_num, expected_catchup,
                "gapless handoff must emit contiguous blocks starting at watermark+1"
            );
            expected_catchup += 1;
        }
    }

    // Produce & apply losing Branch A block #130_A (no new QC, mutates id=1 -> 999).
    let tx_branch_a = fixture.sign_tx(
        oracle_a.head().block_id,
        oracle_a.head().slot,
        vec![mk_put_action(contract, 1, 999)],
        &fixture.contract_sk,
    );
    let (bn130a, id130a, raw130a) = fixture.produce_block(
        &mut oracle_a,
        &ks,
        BlockSlot::new(slot + 1),
        None,
        vec![tx_branch_a],
    );
    assert_eq!(bn130a, 130);
    handle.apply_raw_block(raw130a).await.expect("apply #130_A");

    // Subscriber must receive BlockApplied(#130_A) with ABI-decoded mutation & action (value=999).
    // Consume any trailing LibAdvanced(< 130) emitted immediately after BlockApplied(#129) first.
    let ev_130a = loop {
        let ev = tokio::time::timeout(Duration::from_secs(5), deep_client.next_event())
            .await
            .expect("130_A timeout")
            .expect("130_A event");
        if let DeepStreamEvent::LibAdvanced {
            lib_block_num,
            state_commitment,
            ..
        } = &ev
        {
            assert!(
                *lib_block_num < 130,
                "unexpected LibAdvanced >= 130 before #130_A: {ev:?}"
            );
            assert!(
                state_commitment.is_some_and(|d| !d.is_zero()),
                "trailing LibAdvanced must carry a non-zero state commitment"
            );
            continue;
        }
        break ev;
    };
    match ev_130a {
        DeepStreamEvent::BlockApplied {
            block_num,
            block_id,
            mutations,
            actions,
            ..
        } => {
            assert_eq!(block_num, 130);
            assert_eq!(block_id, id130a);
            assert_eq!(mutations.len(), 1);
            let m_json: Value = serde_json::from_str(
                mutations[0]
                    .decoded_json
                    .as_deref()
                    .expect("130_A mutation decoded_json"),
            )
            .unwrap();
            assert_eq!(json_u64(&m_json["value"]), 999);
            assert_eq!(actions.len(), 1);
            let a_json: Value = serde_json::from_str(
                actions[0]
                    .decoded_json
                    .as_deref()
                    .expect("130_A action decoded_json"),
            )
            .unwrap();
            assert_eq!(json_u64(&a_json["value"]), 999);
        }
        other => panic!("expected BlockApplied(#130_A), got {other:?}"),
    }

    // Produce winning Branch B from #129:
    //  - #130_B (slot + 2, mutates id=1 -> 777 & inserts id=4 -> 444)
    //  - #131_B (slot + 3, Strong QC on #130_B -> triggers Savanna fork switch!)
    //  - #132_B (slot + 4, Strong QC on #131_B -> advances LIB to #130_B with state commitment!)
    let tx_branch_b = fixture.sign_tx(
        oracle_b.head().block_id,
        oracle_b.head().slot,
        vec![
            mk_put_action(contract, 1, 777),
            mk_put_action(contract, 4, 444),
        ],
        &fixture.contract_sk,
    );
    let (bn130b, id130b, raw130b) = fixture.produce_block(
        &mut oracle_b,
        &ks,
        BlockSlot::new(slot + 2),
        None,
        vec![tx_branch_b],
    );
    assert_eq!(bn130b, 130);
    assert_ne!(id130b, id130a);

    let qc130b = fixture.strong_qc_for_head(&oracle_b);
    let (bn131b, id131b, raw131b) = fixture.produce_block(
        &mut oracle_b,
        &ks,
        BlockSlot::new(slot + 3),
        Some(qc130b),
        vec![],
    );
    assert_eq!(bn131b, 131);

    let qc131b = fixture.strong_qc_for_head(&oracle_b);
    let (bn132b, id132b, raw132b) = fixture.produce_block(
        &mut oracle_b,
        &ks,
        BlockSlot::new(slot + 4),
        Some(qc131b),
        vec![],
    );
    assert_eq!(bn132b, 132);
    slot += 4;

    handle
        .apply_raw_block(raw130b)
        .await
        .expect("apply #130_B candidate");
    handle
        .apply_raw_block(raw131b)
        .await
        .expect("apply #131_B triggers fork switch");
    handle
        .apply_raw_block(raw132b)
        .await
        .expect("apply #132_B finalizes #130_B");

    let head132 = handle.head_state().await.expect("head after fork switch");
    assert_eq!(head132.block_num, 132);
    assert_eq!(head132.block_id, id132b);
    assert!(head132.last_irreversible_block_num >= 130);

    // Collect exact causal events: BlockReverted(#130_A) -> BlockApplied(#130_B) ->
    // BlockApplied(#131_B) -> BlockApplied(#132_B) -> LibAdvanced(>=130, Some(digest)).
    let mut saw_revert_130a = false;
    let mut saw_apply_130b = false;
    let mut saw_apply_131b = false;
    let mut saw_apply_132b = false;
    let mut finalized_commitment: Option<(u32, Checksum256)> = None;

    for _ in 0..16 {
        let ev = tokio::time::timeout(Duration::from_secs(5), deep_client.next_event())
            .await
            .expect("fork/finality event timeout")
            .expect("fork/finality event");
        match ev {
            DeepStreamEvent::BlockReverted {
                block_num,
                block_id,
                new_head_block_num,
                restore,
                ..
            } => {
                assert!(!saw_apply_130b, "BlockReverted must precede winning #130_B");
                assert_eq!(block_num, 130);
                assert_eq!(block_id, id130a);
                assert_eq!(new_head_block_num, 129);
                // PRR-079: the revert carries the exact pre-image of the row #130_A changed
                // (id=1 back to 100), filtered and ABI-decoded like BlockApplied mutations.
                assert_eq!(restore.len(), 1, "restore list: {restore:?}");
                assert!(!restore[0].is_delete);
                let r_json: Value = serde_json::from_str(
                    restore[0]
                        .decoded_json
                        .as_deref()
                        .expect("restore row decoded_json"),
                )
                .unwrap();
                assert_eq!(json_u64(&r_json["id"]), 1);
                assert_eq!(json_u64(&r_json["value"]), 100);
                saw_revert_130a = true;
            }
            DeepStreamEvent::BlockApplied {
                block_num: 130,
                block_id,
                mutations,
                ..
            } => {
                assert!(saw_revert_130a, "#130_B must follow BlockReverted(#130_A)");
                assert_eq!(block_id, id130b);
                assert_eq!(mutations.len(), 2);
                let vals: Vec<(u64, u64)> = mutations
                    .iter()
                    .map(|m| {
                        let v: Value =
                            serde_json::from_str(m.decoded_json.as_deref().expect("decoded row"))
                                .unwrap();
                        (json_u64(&v["id"]), json_u64(&v["value"]))
                    })
                    .collect();
                assert_eq!(vals, vec![(1, 777), (4, 444)]);
                saw_apply_130b = true;
            }
            DeepStreamEvent::BlockApplied {
                block_num: 131,
                block_id,
                ..
            } => {
                assert!(saw_apply_130b);
                assert_eq!(block_id, id131b);
                saw_apply_131b = true;
            }
            DeepStreamEvent::BlockApplied {
                block_num: 132,
                block_id,
                ..
            } => {
                assert!(saw_apply_131b);
                assert_eq!(block_id, id132b);
                saw_apply_132b = true;
            }
            DeepStreamEvent::LibAdvanced {
                lib_block_num,
                lib_block_id,
                state_commitment,
            } if lib_block_num >= 130 => {
                assert_eq!(lib_block_num, 130);
                assert_eq!(lib_block_id, id130b);
                let digest = state_commitment.expect("state_commitment must be Some");
                assert!(!digest.is_zero(), "commitment digest must be non-zero");
                finalized_commitment = Some((lib_block_num, digest));
                break;
            }
            _ => {}
        }
    }
    assert!(saw_revert_130a, "must observe BlockReverted(#130_A)");
    assert!(saw_apply_130b, "must observe winning BlockApplied(#130_B)");
    assert!(saw_apply_131b, "must observe BlockApplied(#131_B)");
    assert!(saw_apply_132b, "must observe BlockApplied(#132_B)");
    let (commit_bn, commit_digest) =
        finalized_commitment.expect("must observe LibAdvanced(#130_B) with state commitment");
    assert_eq!(
        handle.latest_state_commitment(),
        Some((commit_bn, commit_digest)),
        "NodeRuntimeHandle::latest_state_commitment must match LibAdvanced digest"
    );

    // -------------------------------------------------------------------------
    // 3. Concurrent WormWire v1 Push Verification + Mid-Run Drop & Auto-Reconnect
    // -------------------------------------------------------------------------
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if handle
            .wormdb_stats()
            .is_some_and(|s| s.last_pushed_block >= 132 && s.reverts_pushed >= 1)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let erased_row_key = format!(
        "p4:row:{}:{}",
        StorageSlot::KeyValue as u8,
        hex::encode(encode_primary_row_key(
            contract.as_u64(),
            contract.as_u64(),
            items_table.as_u64(),
            3,
        ))
    );
    {
        let g = worm_state.lock().unwrap();
        assert!(
            g.magic_verified_count >= 1,
            "WormWire \"WW\" handshake required"
        );
        assert!(g.auth_success_count >= 1, "WormWire AUTH must succeed");
        assert_eq!(g.auth_failure_count, 0);

        let head_bytes =
            g.kv.get(b"p4:meta:head".as_slice())
                .expect("p4:meta:head SET");
        let head_meta: WormDbHeadWatermark = serde_json::from_slice(head_bytes).unwrap();
        assert_eq!(head_meta.block_num, 132);
        assert_eq!(head_meta.block_id, id132b);

        let lib_bytes =
            g.kv.get(b"p4:meta:lib".as_slice())
                .expect("p4:meta:lib SET");
        let lib_meta: WormDbLibWatermark = serde_json::from_slice(lib_bytes).unwrap();
        assert_eq!(lib_meta.lib_block_num, 130);
        assert_eq!(lib_meta.lib_block_id, id130b);
        assert_eq!(lib_meta.state_commitment, Some(commit_digest));

        // Verify rollback head update (`reverted_block_num == Some(130)`) was pushed!
        let saw_revert_meta = g.set_history.iter().any(|(k, v, _)| {
            k == b"p4:meta:head"
                && serde_json::from_slice::<WormDbHeadWatermark>(v)
                    .ok()
                    .and_then(|m| m.reverted_block_num)
                    == Some(130)
        });
        assert!(
            saw_revert_meta,
            "WormDB must receive rollback meta:head update for #130_A"
        );

        // PRR-079: the revert wrote row id=1 back to its pre-#130_A value before #130_B
        // overwrote it, and the undo records up to LIB 130 are gone.
        let row1_key = format!(
            "p4:row:{}:{}",
            StorageSlot::KeyValue as u8,
            hex::encode(encode_primary_row_key(
                contract.as_u64(),
                contract.as_u64(),
                items_table.as_u64(),
                1,
            ))
        );
        let row1_history: Vec<&Vec<u8>> = g
            .set_history
            .iter()
            .filter(|(k, _, _)| k.as_slice() == row1_key.as_bytes())
            .map(|(_, v, _)| v)
            .collect();
        assert!(
            row1_history.len() >= 4,
            "row id=1: initial, #130_A, restore, #130_B ({} SETs)",
            row1_history.len()
        );
        let n = row1_history.len();
        assert_eq!(
            row1_history[n - 2],
            row1_history[n - 4],
            "the revert of #130_A must restore row id=1 to its prior value"
        );
        assert_ne!(row1_history[n - 3], row1_history[n - 4]);
        let stale_undo: Vec<u32> =
            g.kv.keys()
                .filter_map(|k| k.strip_prefix(b"p4:undo:".as_slice()))
                .filter_map(|n| std::str::from_utf8(n).ok()?.parse::<u32>().ok())
                .filter(|&n| n <= 130)
                .collect();
        assert!(
            stale_undo.is_empty(),
            "undo records at or below LIB 130 must be deleted: {stale_undo:?}"
        );

        // Verify DEL for erased row id=3 and SETs for contract rows & actions!
        assert!(
            g.del_history.contains(&erased_row_key.into_bytes()),
            "WormDB must receive DEL for deleted contract row id=3"
        );
        assert!(
            g.kv.keys().any(|k| k.starts_with(b"p4:row:12:")),
            "WormDB must hold KeyValue row keys"
        );
        assert!(
            g.kv.keys().any(|k| k.starts_with(b"p4:action:")),
            "WormDB must hold executed action keys"
        );
    }

    // Mid-run WormDB server DROP -> node MUST keep applying blocks #133..=#136 without stalling!
    mock_worm.stop().await;
    tokio::time::sleep(Duration::from_millis(60)).await;

    let apply_t0 = Instant::now();
    for _ in 133..=136 {
        slot += 1;
        let qc = fixture.strong_qc_for_head(&oracle_b);
        let (_, _, raw) =
            fixture.produce_block(&mut oracle_b, &ks, BlockSlot::new(slot), Some(qc), vec![]);
        handle
            .apply_raw_block(raw)
            .await
            .expect("node must keep applying blocks while WormDB is offline");
    }
    assert!(
        apply_t0.elapsed() < Duration::from_secs(2),
        "block application must never stall when WormDB peer drops (took {:?})",
        apply_t0.elapsed()
    );
    assert_eq!(handle.head_state().await.unwrap().block_num, 136);

    // Wait briefly so the worker attempts a push/reconnect against the closed port, then restart
    // the mock WormDB server on the EXACT same loopback port and verify automatic reconnect!
    tokio::time::sleep(Duration::from_millis(80)).await;
    let mock_worm_restarted = MockWormServer::start_on(
        worm_addr,
        WORM_SECRET.as_bytes().to_vec(),
        Some(Arc::clone(&worm_state)),
    )
    .await;

    let reconn_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < reconn_deadline {
        if handle
            .wormdb_stats()
            .is_some_and(|s| s.connected && s.reconnects >= 1 && s.last_pushed_block >= 136)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let w_stats = handle.wormdb_stats().expect("wormdb_stats enabled");
    assert!(
        w_stats.connected,
        "WormDB worker must reconnect automatically"
    );
    assert!(
        w_stats.reconnects >= 1,
        "expected >= 1 reconnect, got {}",
        w_stats.reconnects
    );
    assert!(
        w_stats.last_error_count >= 1,
        "expected transport error counted on drop"
    );
    assert!(
        w_stats.last_pushed_block >= 136,
        "WormDB must resume pushing through #136 (got {})",
        w_stats.last_pushed_block
    );
    // PRR-080: the real node event stream (fork revert of #130_A, outage, reconnect) is
    // contiguous, so the continuity checks never latch a gap and nothing is dropped.
    assert!(
        !w_stats.gap_latched,
        "unexpected WormDB gap: {:?} at #{}",
        w_stats.gap_reason, w_stats.gap_first_missing_block
    );
    assert_eq!(w_stats.events_dropped, 0);
    assert!(
        worm_state.lock().unwrap().auth_success_count >= 2,
        "WormDB worker must re-authenticate after reconnect"
    );

    // -------------------------------------------------------------------------
    // 4. Prometheus `/metrics` & Zero Secret Leakage Audit
    // -------------------------------------------------------------------------
    let prom_raw = http_get_raw(monitor_addr, "/metrics").await;
    assert!(prom_raw.starts_with("HTTP/1.1 200 OK"));
    let (_, prom_body) = prom_raw.split_once("\r\n\r\n").expect("split HTTP headers");

    assert!(
        parse_prom_metric(prom_body, "antelope_deep_api_active_clients").unwrap_or(0) >= 1,
        "active Deep API client must be >= 1"
    );
    assert!(
        parse_prom_metric(prom_body, "antelope_deep_api_scans_total").unwrap_or(0) >= 4,
        "Deep API scan counter must reflect completed scans"
    );
    assert!(
        parse_prom_metric(prom_body, "antelope_deep_api_events_sent_total").unwrap_or(0) >= 5,
        "Deep API events counter must reflect streamed blocks/reverts/LIB"
    );
    assert!(
        parse_prom_metric(prom_body, "antelope_deep_api_auth_failures_total").unwrap_or(0) >= 1,
        "Deep API auth failure counter must reflect rejected bad token"
    );
    assert!(
        parse_prom_metric(prom_body, "antelope_deep_api_lagged_disconnects_total").is_some(),
        "antelope_deep_api_lagged_disconnects_total metric must be exported"
    );

    assert_eq!(
        parse_prom_metric(prom_body, "antelope_wormdb_connected"),
        Some(1)
    );
    assert!(parse_prom_metric(prom_body, "antelope_wormdb_blocks_pushed_total").unwrap_or(0) >= 30);
    assert!(parse_prom_metric(prom_body, "antelope_wormdb_ops_pushed_total").unwrap_or(0) >= 35);
    assert!(parse_prom_metric(prom_body, "antelope_wormdb_events_dropped_total").is_some());
    assert!(parse_prom_metric(prom_body, "antelope_wormdb_reconnects_total").unwrap_or(0) >= 1);
    assert!(parse_prom_metric(prom_body, "antelope_wormdb_errors_total").unwrap_or(0) >= 1);
    assert!(parse_prom_metric(prom_body, "antelope_wormdb_last_pushed_block").unwrap_or(0) >= 136);
    assert!(
        parse_prom_metric(prom_body, "antelope_state_commitment_lib_block").unwrap_or(0) >= 130,
        "state commitment LIB gauge must be >= 130"
    );

    // Zero leaked auth_token strings anywhere in `/metrics` or `/api/snapshot`!
    assert!(
        !prom_raw.contains(DEEP_SECRET),
        "/metrics must NEVER leak Deep API auth_token"
    );
    assert!(
        !prom_raw.contains(WORM_SECRET),
        "/metrics must NEVER leak WormDB auth_token"
    );

    let snap_raw = http_get_raw(monitor_addr, "/api/snapshot").await;
    assert!(snap_raw.starts_with("HTTP/1.1 200 OK"));
    assert!(
        !snap_raw.contains(DEEP_SECRET),
        "/api/snapshot must NEVER leak Deep API auth_token"
    );
    assert!(
        !snap_raw.contains(WORM_SECRET),
        "/api/snapshot must NEVER leak WormDB auth_token"
    );

    // Clean teardown of client, node runtime, and restarted mock WormDB server.
    drop(deep_client);
    handle
        .wait_stopped()
        .await
        .expect("clean NodeRuntime shutdown");
    mock_worm_restarted.stop().await;
}

// ============================================================================
// 2. Zero-Overhead Disabled Mode Smoke Check
// ============================================================================

#[tokio::test]
async fn p4_disabled_features_keep_handles_none_and_metrics_zero() {
    let tmp = TempDir::new().expect("tempdir");
    let fixture = E2eFixture::create(tmp.path(), 0xE5);
    let ks = fixture.producer_keystore();

    let cfg = NodeRuntimeConfig {
        spec: fixture.spec.clone(),
        chain_id: fixture.spec.network.chain_id,
        allow_chain_id_override: false,
        snapshot: Some(fixture.snapshot_path.display().to_string()),
        genesis_json: None,
        genesis_finalizer_keys: Vec::new(),
        reset_from_snapshot: false,
        snapshot_sha256: None,
        allow_insecure_http: false,
        backend: ReplayBackendKind::Mem,
        data_dir: tmp.path().join("disabled-node"),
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
        monitor_listen: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
        deep_api: None,
        wormdb: None,
        state_commitment_hook: false,
        finality_data_history: false,
        ship_retain_blocks: 32,
        snapshot_dir: None,
        snapshot_interval_blocks: None,
        enable_admin_snapshot_api: false,
        io_timeout: Duration::from_secs(5),
        max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        sync_batch_size: 16,
        contracts_console: false,
        p2p_keepalive_interval: antelope_node::p2p_server::DEFAULT_KEEPALIVE_INTERVAL,
        p2p_max_messages_per_sec_per_peer:
            antelope_node::p2p_server::DEFAULT_MAX_MESSAGES_PER_SEC_PER_PEER,
        p2p_inbound_admission: antelope_node::p2p_admission::InboundAdmissionConfig::default(),
        vote_threads: usize::from(antelope_node::config::DEFAULT_VOTE_THREADS),
    };

    let handle = NodeRuntime::start(cfg)
        .await
        .expect("start disabled-mode runtime");
    assert!(handle.deep_api_addr().is_none());
    assert!(handle.deep_api_stats().is_none());
    assert!(handle.wormdb_stats().is_none());
    assert!(handle.latest_state_commitment().is_none());

    let mut oracle = fixture.load_oracle();
    for step in 1..=4u32 {
        let qc = (step > 1).then(|| fixture.strong_qc_for_head(&oracle));
        let (_, _, raw) =
            fixture.produce_block(&mut oracle, &ks, BlockSlot::new(1_000 + step), qc, vec![]);
        handle.apply_raw_block(raw).await.expect("apply block");
    }
    assert!(handle.latest_state_commitment().is_none());

    let monitor_addr = handle.monitor_local_addr().expect("monitor bound");
    let prom_raw = http_get_raw(monitor_addr, "/metrics").await;
    let (_, prom_body) = prom_raw.split_once("\r\n\r\n").expect("headers");
    assert_eq!(
        parse_prom_metric(prom_body, "antelope_deep_api_active_clients"),
        Some(0)
    );
    assert_eq!(
        parse_prom_metric(prom_body, "antelope_deep_api_scans_total"),
        Some(0)
    );
    assert_eq!(
        parse_prom_metric(prom_body, "antelope_wormdb_connected"),
        Some(0)
    );
    assert_eq!(
        parse_prom_metric(prom_body, "antelope_wormdb_blocks_pushed_total"),
        Some(0)
    );
    assert_eq!(
        parse_prom_metric(prom_body, "antelope_state_commitment_lib_block"),
        Some(0)
    );

    handle.wait_stopped().await.expect("clean shutdown");
}

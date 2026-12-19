//! Integration tests for Track P4 Wave 1 Lane 2 (`p4-chain-hooks`):
//! - Rollback-aware [`DeepBlockEvent`] / [`DeepActionEvent`] emission via [`DeepEventSink`]
//! - Post-finality [`StateCommitmentHook`] wiring on [`SavannaChainController`]
//! - Deferred `lib_sync_interval = 25` ascending commitment & `IrreversibleAdvanced` delivery
//! - Savanna fork rollback (`pop_head_block` -> competing branch -> finality) isolation
//! - Zero phantom events on failed block apply / rollback and zero-overhead disabled default.

use std::collections::BTreeSet;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use antelope_chain::authority::EOSIO_ACCOUNT;
use antelope_chain::trx::{
    NetBillingConfig, bytes_to_net_usage_words, calculate_initial_net_usage,
};
use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, ChainController, ChainError, DeepBlockEvent, DeepEventSink,
    DetailedBlockOutcome, ProduceBlockRequest, SavannaChainController, extract_deep_actions,
    well_known_name,
};
use antelope_crypto::{
    LocalKeyStore, PrivateKey, bls_public_key_from_secret, bls_secret_key_from_seed, bls_sign,
    sha256, sign_k1_compact,
};
use antelope_finality::{
    AggregatingQc, BlsSecretKey, FinalityCore, FinalizerAuthority as FinAuthority,
    FinalizerPolicy as FinPolicy, SavannaBootstrapState, VoteMessage, bls_sign_vote,
};
use antelope_primitives::codec::{FcEncode, FcWriter};
use antelope_primitives::{
    Action, BlockExtension, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot,
    ChainSpec, Checksum256, CompressionType, DynamicBitset, FinalityExtension, FinalityLeafNode,
    ForkExtensions, HeaderExtension, IdentitySpec, IncrementalMerkleTree, KeyWeight, Name,
    NetworkSpec, PackedTransaction, PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule,
    Qc, QcClaim, QcSig, QuorumCertificateExtension, SignedBlock, SignedBlockHeader,
    SignedTransaction, TimingSpec, Transaction, TransactionHeader, TransactionReceipt,
    TransactionReceiptHeader, TransactionReceiptTrx, TransactionStatus, VarUint32,
    WireBlsSignature, WirePublicKey, WireSignature,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, Authority as StateAuth, BlockSummaryRow, ChainConfig,
    DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow,
    KeyWeight as StateKeyWeight, PermissionRow, ProtocolStateRow, Ratio, ResourceLimitsConfigRow,
    ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow, UsageAccumulator,
    WasmConfig as StateWasmConfig,
};
use antelope_state::{
    BlockWriteSet, ChainState, ChainbaseTable, DeltaSink, DurabilityMode, FinalizedBackend,
    KeyValuePair, MemBackend, ReversibleLimits, SINGLETON_KEY, SlotVisitor, StateCommitmentHook,
    StateError, StateStore, StorageSlot, StorageWriteOp, TableMutation,
};

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;

// =============================================================================
// Minimal Hand-Encoded MVP WASM Builder (Zero External Dependencies)
// =============================================================================

const WASM_HEADER: [u8; 8] = [0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
const SEC_TYPE: u8 = 1;
const SEC_IMPORT: u8 = 2;
const SEC_FUNCTION: u8 = 3;
const SEC_MEMORY: u8 = 5;
const SEC_EXPORT: u8 = 7;
const SEC_CODE: u8 = 10;
const SEC_DATA: u8 = 11;

const TY_I32: u8 = 0x7F;
const TY_I64: u8 = 0x7E;

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid antelope name")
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

fn push_i32_const(code: &mut Vec<u8>, v: i32) {
    code.push(0x41);
    push_leb_i32(code, v);
}

fn push_i64_const(code: &mut Vec<u8>, v: i64) {
    code.push(0x42);
    push_leb_i64(code, v);
}

fn push_i64_load(code: &mut Vec<u8>, offset: u32) {
    code.push(0x29);
    push_leb_u32(code, 3);
    push_leb_u32(code, offset);
}

fn push_local_get(code: &mut Vec<u8>, idx: u32) {
    code.push(0x20);
    push_leb_u32(code, idx);
}

fn push_call(code: &mut Vec<u8>, func_idx: u32) {
    code.push(0x10);
    push_leb_u32(code, func_idx);
}

fn push_body(code_sec: &mut Vec<u8>, locals: &[(u32, u8)], ops: &[u8]) {
    let mut b = Vec::new();
    push_leb_u32(&mut b, u32::try_from(locals.len()).unwrap());
    for &(cnt, ty) in locals {
        push_leb_u32(&mut b, cnt);
        b.push(ty);
    }
    b.extend_from_slice(ops);
    b.push(0x0B);
    push_leb_u32(code_sec, u32::try_from(b.len()).unwrap());
    code_sec.extend_from_slice(&b);
}

fn push_data_segment(sec: &mut Vec<u8>, mem_offset: u32, payload: &[u8]) {
    sec.push(0x00);
    push_i32_const(sec, mem_offset as i32);
    sec.push(0x0B);
    push_leb_u32(sec, u32::try_from(payload.len()).unwrap());
    sec.extend_from_slice(payload);
}

/// Builds a real MVP WASM contract supporting two actions:
/// - `upsert` (payload `[pk: u64 LE][val: u64 LE]`):
///   1. Reads 16-byte action payload into linear memory `[0..16]`.
///   2. Stores `[8..16]` into `db_store_i64(scope=receiver, table="items", payer=receiver, id=pk)`.
///   3. Calls `require_recipient(notify_account)` to generate a notification action trace.
///   4. Calls `set_action_return_value([8..16])` (8 bytes).
///   5. Calls `prints_l("kv-save")` for console capture.
/// - `trapact`: writes a row to `db_store_i64` and immediately traps with `unreachable`
///   (proving atomic transaction/block rollback emits zero phantom events).
fn build_kv_and_notify_wasm(
    table_name: Name,
    notify_account: Name,
    upsert_action: Name,
    trap_action: Name,
) -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();

    // Types:
    //  0: (i32, i32) -> (i32)                         [read_action_data]
    //  1: (i64, i64, i64, i64, i32, i32) -> (i32)     [db_store_i64]
    //  2: (i64) -> ()                                 [require_recipient]
    //  3: (i32, i32) -> ()                            [set_action_return_value, prints_l]
    //  4: (i64, i64, i64) -> ()                       [apply]
    let mut type_sec = Vec::new();
    push_leb_u32(&mut type_sec, 5);
    push_func_type(&mut type_sec, &[TY_I32, TY_I32], &[TY_I32]);
    push_func_type(
        &mut type_sec,
        &[TY_I64, TY_I64, TY_I64, TY_I64, TY_I32, TY_I32],
        &[TY_I32],
    );
    push_func_type(&mut type_sec, &[TY_I64], &[]);
    push_func_type(&mut type_sec, &[TY_I32, TY_I32], &[]);
    push_func_type(&mut type_sec, &[TY_I64, TY_I64, TY_I64], &[]);
    push_section(&mut wasm, SEC_TYPE, &type_sec);

    // Imports:
    //  0: env.read_action_data (type 0)
    //  1: env.db_store_i64 (type 1)
    //  2: env.require_recipient (type 2)
    //  3: env.set_action_return_value (type 3)
    //  4: env.prints_l (type 3)
    let mut import_sec = Vec::new();
    push_leb_u32(&mut import_sec, 5);
    push_import_func(&mut import_sec, "env", "read_action_data", 0);
    push_import_func(&mut import_sec, "env", "db_store_i64", 1);
    push_import_func(&mut import_sec, "env", "require_recipient", 2);
    push_import_func(&mut import_sec, "env", "set_action_return_value", 3);
    push_import_func(&mut import_sec, "env", "prints_l", 3);
    push_section(&mut wasm, SEC_IMPORT, &import_sec);

    // Function 5: apply (type 4)
    let mut func_sec = Vec::new();
    push_leb_u32(&mut func_sec, 1);
    push_leb_u32(&mut func_sec, 4);
    push_section(&mut wasm, SEC_FUNCTION, &func_sec);

    // Memory: 1 page
    let mut mem_sec = Vec::new();
    push_leb_u32(&mut mem_sec, 1);
    mem_sec.push(0x01);
    push_leb_u32(&mut mem_sec, 1);
    push_leb_u32(&mut mem_sec, 1);
    push_section(&mut wasm, SEC_MEMORY, &mem_sec);

    // Export: apply -> func 5, memory -> mem 0
    let mut export_sec = Vec::new();
    push_leb_u32(&mut export_sec, 2);
    push_str(&mut export_sec, "memory");
    export_sec.push(0x02);
    push_leb_u32(&mut export_sec, 0);
    push_str(&mut export_sec, "apply");
    export_sec.push(0x00);
    push_leb_u32(&mut export_sec, 5);
    push_section(&mut wasm, SEC_EXPORT, &export_sec);

    // Code for apply(receiver: local 0, code: local 1, action: local 2):
    let mut ops = Vec::new();
    // Only run when receiver == code (ignore notifications).
    push_local_get(&mut ops, 0);
    push_local_get(&mut ops, 1);
    ops.push(0x52); // i64.ne
    ops.push(0x04); // if
    ops.push(0x40); // void
    ops.push(0x0F); // return
    ops.push(0x0B); // end if

    // If action == upsert_action:
    push_local_get(&mut ops, 2);
    push_i64_const(&mut ops, upsert_action.as_u64() as i64);
    ops.push(0x51); // i64.eq
    ops.push(0x04); // if
    ops.push(0x40); // void
    // read_action_data(0, 16) -> drop
    push_i32_const(&mut ops, 0);
    push_i32_const(&mut ops, 16);
    push_call(&mut ops, 0);
    ops.push(0x1A); // drop
    // db_store_i64(scope=receiver, table=table_name, payer=receiver, id=load_i64(0), data=8, len=8) -> drop
    push_local_get(&mut ops, 0);
    push_i64_const(&mut ops, table_name.as_u64() as i64);
    push_local_get(&mut ops, 0);
    push_i32_const(&mut ops, 0);
    push_i64_load(&mut ops, 0);
    push_i32_const(&mut ops, 8);
    push_i32_const(&mut ops, 8);
    push_call(&mut ops, 1);
    ops.push(0x1A); // drop
    // require_recipient(notify_account)
    push_i64_const(&mut ops, notify_account.as_u64() as i64);
    push_call(&mut ops, 2);
    // set_action_return_value(8, 8)
    push_i32_const(&mut ops, 8);
    push_i32_const(&mut ops, 8);
    push_call(&mut ops, 3);
    // prints_l(64, 7) -> "kv-save"
    push_i32_const(&mut ops, 64);
    push_i32_const(&mut ops, 7);
    push_call(&mut ops, 4);
    ops.push(0x0F); // return
    ops.push(0x0B); // end if

    // If action == trap_action: mutate state, then trap!
    push_local_get(&mut ops, 2);
    push_i64_const(&mut ops, trap_action.as_u64() as i64);
    ops.push(0x51); // i64.eq
    ops.push(0x04); // if
    ops.push(0x40); // void
    push_local_get(&mut ops, 0);
    push_i64_const(&mut ops, table_name.as_u64() as i64);
    push_local_get(&mut ops, 0);
    push_i64_const(&mut ops, 999_999);
    push_i32_const(&mut ops, 64);
    push_i32_const(&mut ops, 7);
    push_call(&mut ops, 1);
    ops.push(0x1A); // drop
    ops.push(0x00); // unreachable trap!
    ops.push(0x0B); // end if

    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 1);
    push_body(&mut code_sec, &[], &ops);
    push_section(&mut wasm, SEC_CODE, &code_sec);

    let mut data_sec = Vec::new();
    push_leb_u32(&mut data_sec, 1);
    push_data_segment(&mut data_sec, 64, b"kv-save");
    push_section(&mut wasm, SEC_DATA, &data_sec);

    wasm
}

// =============================================================================
// Recording DeepEventSink & Deterministic Rolling StateCommitmentHook
// =============================================================================

#[derive(Default)]
struct SharedEvents(Arc<Mutex<Vec<DeepBlockEvent>>>);

impl SharedEvents {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Vec::new())))
    }

    fn snapshot(&self) -> Vec<DeepBlockEvent> {
        self.0.lock().expect("lock events").clone()
    }

    fn len(&self) -> usize {
        self.0.lock().expect("lock events").len()
    }
}

struct RecordingDeepSink {
    events: Arc<Mutex<Vec<DeepBlockEvent>>>,
}

impl DeepEventSink for RecordingDeepSink {
    fn on_deep_event(&mut self, event: DeepBlockEvent) -> Result<(), ChainError> {
        self.events.lock().expect("lock events").push(event);
        Ok(())
    }
}

#[derive(Default)]
struct CommitmentRecord {
    blocks: Vec<(u32, Checksum256, usize)>,
    write_sets: Vec<BlockWriteSet>,
    latest: Option<(u32, Checksum256)>,
}

struct DeterministicRollingHook {
    rolling: Checksum256,
    fail_on_block: Option<u32>,
    record: Arc<Mutex<CommitmentRecord>>,
}

impl DeterministicRollingHook {
    fn new() -> (Self, Arc<Mutex<CommitmentRecord>>) {
        let record = Arc::new(Mutex::new(CommitmentRecord::default()));
        (
            Self {
                rolling: Checksum256::ZERO,
                fail_on_block: None,
                record: Arc::clone(&record),
            },
            record,
        )
    }

    fn failing_on(block_num: u32) -> (Self, Arc<Mutex<CommitmentRecord>>) {
        let record = Arc::new(Mutex::new(CommitmentRecord::default()));
        (
            Self {
                rolling: Checksum256::ZERO,
                fail_on_block: Some(block_num),
                record: Arc::clone(&record),
            },
            record,
        )
    }
}

impl StateCommitmentHook for DeterministicRollingHook {
    fn on_irreversible_write_set(
        &mut self,
        write_set: &BlockWriteSet,
    ) -> Result<Option<Checksum256>, StateError> {
        if self.fail_on_block == Some(write_set.block_num) {
            return Err(StateError::Backend(format!(
                "simulated commitment hook failure on block {}",
                write_set.block_num
            )));
        }
        let mut buf = Vec::with_capacity(128 + write_set.mutations.len() * 64);
        buf.extend_from_slice(b"ANTELOPE_STATE_COMMIT_V1");
        buf.extend_from_slice(self.rolling.as_bytes());
        buf.extend_from_slice(&write_set.block_num.to_le_bytes());
        buf.extend_from_slice(write_set.block_id.as_bytes());
        buf.extend_from_slice(&(write_set.mutations.len() as u64).to_le_bytes());
        for m in &write_set.mutations {
            match m {
                TableMutation::Upsert { table, key, value } => {
                    buf.push(1);
                    buf.push(*table as u8);
                    buf.extend_from_slice(&(key.len() as u32).to_le_bytes());
                    buf.extend_from_slice(key);
                    buf.extend_from_slice(&(value.len() as u32).to_le_bytes());
                    buf.extend_from_slice(value);
                }
                TableMutation::Delete { table, key } => {
                    buf.push(2);
                    buf.push(*table as u8);
                    buf.extend_from_slice(&(key.len() as u32).to_le_bytes());
                    buf.extend_from_slice(key);
                }
            }
        }
        self.rolling = sha256(&buf);
        let mut guard = self.record.lock().expect("lock commitment record");
        guard.blocks.push((
            write_set.block_num,
            write_set.block_id,
            write_set.mutations.len(),
        ));
        guard.write_sets.push(write_set.clone());
        guard.latest = Some((write_set.block_num, self.rolling));
        Ok(Some(self.rolling))
    }
}

struct FailingDeltaSink;

impl DeltaSink for FailingDeltaSink {
    fn on_block_deltas(&mut self, _write_set: &BlockWriteSet) -> Result<(), StateError> {
        Err(StateError::Backend(
            "simulated external delta sink failure".into(),
        ))
    }
}

/// Thin `FinalizedBackend` wrapper around `MemBackend` that can inject a failure on
/// `apply_batch` (simulating a disk-full failure inside `ChainState::commit_irreversible`).
struct FaultInjectBackend {
    inner: MemBackend,
    fail_apply_batch: Arc<AtomicBool>,
}

impl FaultInjectBackend {
    fn new(fail_apply_batch: Arc<AtomicBool>) -> Self {
        Self {
            inner: MemBackend::new(),
            fail_apply_batch,
        }
    }
}

impl FinalizedBackend for FaultInjectBackend {
    fn get(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.inner.get(slot, key)
    }

    fn lower_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.inner.lower_bound(slot, target)
    }

    fn upper_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.inner.upper_bound(slot, target)
    }

    fn prev_before(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.inner.prev_before(slot, target)
    }

    fn prev_le(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.inner.prev_le(slot, target)
    }

    fn slot_len(&self, slot: StorageSlot) -> Result<u64, StateError> {
        self.inner.slot_len(slot)
    }

    fn for_each_in_slot(&self, slot: StorageSlot, f: SlotVisitor<'_>) -> Result<(), StateError> {
        self.inner.for_each_in_slot(slot, f)
    }

    fn apply_batch(
        &self,
        ops: &[StorageWriteOp],
        durability_override: Option<DurabilityMode>,
    ) -> Result<(), StateError> {
        if self.fail_apply_batch.load(Ordering::SeqCst) {
            return Err(StateError::Backend(
                "simulated disk full during commit_irreversible".into(),
            ));
        }
        self.inner.apply_batch(ops, durability_override)
    }

    fn clear_all(&self) -> Result<(), StateError> {
        self.inner.clear_all()
    }

    fn sync(&self) -> Result<(), StateError> {
        self.inner.sync()
    }

    fn disk_bytes(&self) -> u64 {
        self.inner.disk_bytes()
    }

    fn read_persisted_identity(
        &self,
    ) -> Result<Option<antelope_state::PersistedIdentity>, StateError> {
        self.inner.read_persisted_identity()
    }

    fn write_persisted_identity(
        &self,
        identity: &antelope_state::PersistedIdentity,
    ) -> Result<(), StateError> {
        self.inner.write_persisted_identity(identity)
    }

    fn is_empty_finalized(&self) -> Result<bool, StateError> {
        self.inner.is_empty_finalized()
    }

    fn has_non_empty_reserved_wire_slots(&self) -> Result<bool, StateError> {
        self.inner.has_non_empty_reserved_wire_slots()
    }

    fn read_persisted_slot_map(&self) -> Result<Option<antelope_state::SlotMap>, StateError> {
        self.inner.read_persisted_slot_map()
    }

    fn write_persisted_identity_and_slot_map(
        &self,
        identity: &antelope_state::PersistedIdentity,
        slot_map: &antelope_state::SlotMap,
    ) -> Result<(), StateError> {
        self.inner
            .write_persisted_identity_and_slot_map(identity, slot_map)
    }
}

// =============================================================================
// Synthetic Savanna Chain Test Harness
// =============================================================================

struct ChainHarness<B: FinalizedBackend = MemBackend> {
    spec: ChainSpec,
    chain_id: Checksum256,
    producer_name: Name,
    producer_sk: [u8; 32],
    finalizer_sk: [u8; 32],
    alice_sk: [u8; 32],
    controller: SavannaChainController<B>,
}

fn default_chain_config() -> ChainConfig {
    ChainConfig {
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
    }
}

fn make_k1_keypair(seed_byte: u8) -> ([u8; 32], WirePublicKey) {
    let sk = [seed_byte; 32];
    let pk = PrivateKey::from_k1_bytes(sk)
        .expect("valid k1 key")
        .public_key();
    (sk, pk)
}

fn seed_account<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    name: Name,
    pk: &WirePublicKey,
    privileged: bool,
) {
    state
        .put_account(&AccountRow {
            name: name.as_u64(),
            creation_date: 0,
            abi: Vec::new(),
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
    let state_pk = antelope_chain::wire_pubkey_to_state(pk);
    let auth = StateAuth {
        threshold: 1,
        keys: vec![StateKeyWeight {
            key: state_pk,
            weight: 1,
        }],
        accounts: Vec::new(),
        waits: Vec::new(),
    };
    let owner = well_known_name("owner");
    let active = well_known_name("active");
    state
        .put_permission(&PermissionRow {
            parent: 0,
            owner: name.as_u64(),
            name: owner.as_u64(),
            last_updated: 0,
            last_used: 0,
            auth: auth.clone(),
        })
        .unwrap();
    state
        .put_permission(&PermissionRow {
            parent: owner.as_u64(),
            owner: name.as_u64(),
            name: active.as_u64(),
            last_updated: 0,
            last_used: 0,
            auth,
        })
        .unwrap();
    state
        .put_resource_limits(&ResourceLimitsRow {
            owner: name.as_u64(),
            net_weight: -1,
            cpu_weight: -1,
            ram_bytes: -1,
        })
        .unwrap();
    state
        .put_resource_usage(&ResourceUsageRow {
            owner: name.as_u64(),
            net_usage: UsageAccumulator::default(),
            cpu_usage: UsageAccumulator::default(),
            ram_usage: 0,
        })
        .unwrap();
}

fn build_harness() -> ChainHarness<MemBackend> {
    build_harness_with_backend(MemBackend::new())
}

fn build_harness_with_backend<B: FinalizedBackend>(backend: B) -> ChainHarness<B> {
    let chain_id = Checksum256([0x42; 32]);
    let producer_name = n("proda");
    let (producer_sk, producer_pk) = make_k1_keypair(0x11);
    let (alice_sk, alice_pk) = make_k1_keypair(0x22);
    let (_bob_sk, bob_pk) = make_k1_keypair(0x33);

    let fin_sk = bls_secret_key_from_seed(&[0x55; 32]).unwrap();
    let fin_pk = bls_public_key_from_secret(&fin_sk).unwrap();
    let fin_pol = FinPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinAuthority {
            description: "fin-0".to_owned(),
            weight: 1,
            public_key: fin_pk,
        }],
    };
    let prod_auth = ProducerAuthority {
        producer_name,
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: producer_pk.clone(),
                weight: 1,
            }],
        }),
    };
    let schedule = ProducerAuthoritySchedule {
        version: 1,
        producers: vec![prod_auth],
    };

    let mut prev_id = [0u8; 32];
    prev_id[0..4].copy_from_slice(&99u32.to_be_bytes());
    let gen_fin_ext = FinalityExtension {
        qc_claim: QcClaim {
            block_num: 100,
            is_strong_qc: false,
        },
        new_finalizer_policy_diff: Some(FinPolicy::default().create_diff(&fin_pol).unwrap()),
        new_proposer_policy_diff: None,
    };
    let gen_header = BlockHeader {
        timestamp: BlockSlot(100),
        producer: producer_name,
        confirmed: 0,
        previous: Checksum256(prev_id),
        transaction_mroot: Checksum256::ZERO,
        action_mroot: Checksum256::ZERO,
        schedule_version: 1,
        new_producers: None,
        header_extensions: vec![
            HeaderExtension::Finality(gen_fin_ext)
                .to_extension()
                .unwrap(),
        ],
    };
    let gen_hs = antelope_finality::SavannaBlockHeaderState::from_savanna_genesis(
        gen_header,
        BTreeSet::new(),
        schedule,
    )
    .unwrap();
    let gen_leaf = FinalityLeafNode::new(
        100,
        BlockSlot(100),
        BlockSlot(0),
        gen_hs.strong_digest(),
        Checksum256::ZERO,
    );
    let mut val_tree = IncrementalMerkleTree::default();
    val_tree.append(gen_leaf.digest().unwrap());
    let gen_valid = antelope_primitives::SavannaValidState {
        validation_mroots: vec![val_tree.root()],
        validation_tree: val_tree,
    };

    let spec = ChainSpec {
        network: NetworkSpec {
            name: "p4-deep-hooks".to_owned(),
            chain_id,
        },
        timing: TimingSpec::ANTELOPE_500MS,
        identity: IdentitySpec {
            system_account: EOSIO_ACCOUNT,
            system_account_prefix: "eosio.".to_owned(),
            default_key_prefix: "EOS".to_owned(),
        },
        extensions: ForkExtensions::default(),
    };

    let mut state = ChainState::with_backend(backend, ReversibleLimits::default());
    let mut blk = state.open_block_session().unwrap();
    blk.put_global_property(&GlobalPropertyRow {
        chain_id: *chain_id.as_bytes(),
        configuration: default_chain_config(),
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
        ..GlobalPropertyRow::default()
    })
    .unwrap();
    blk.put_dynamic_global_property(&DynamicGlobalPropertyRow {
        global_action_sequence: 1,
    })
    .unwrap();
    blk.put_protocol_state(&ProtocolStateRow::default())
        .unwrap();
    blk.put_resource_limits_config(&ResourceLimitsConfigRow {
        cpu_limit_parameters: ElasticLimitParameters {
            target: 20_000 * 172_800,
            max: 200_000 * 172_800,
            periods: 172_800,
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
            target: 104_857 * 172_800,
            max: 1_048_576 * 172_800,
            periods: 172_800,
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
    blk.put_resource_limits_state(&ResourceLimitsStateRow {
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
        virtual_net_limit: 1_048_576 * 172_800,
        virtual_cpu_limit: 200_000 * 172_800,
    })
    .unwrap();
    blk.put_block_summary(
        100u16,
        &BlockSummaryRow {
            block_id: *gen_hs.block_id().as_bytes(),
        },
    )
    .unwrap();

    seed_account(&mut blk, EOSIO_ACCOUNT, &producer_pk, true);
    seed_account(
        &mut blk,
        well_known_name("eosio.prods"),
        &producer_pk,
        false,
    );
    seed_account(&mut blk, producer_name, &producer_pk, false);
    seed_account(&mut blk, n("alice"), &alice_pk, false);
    seed_account(&mut blk, n("bob"), &bob_pk, false);

    // Encode v8 block_state section.
    let bs: SavannaBootstrapState = gen_hs.to_bootstrap();
    let mut w = FcWriter::new();
    false.fc_encode(&mut w).unwrap();
    true.fc_encode(&mut w).unwrap();
    bs.block_id.fc_encode(&mut w).unwrap();
    bs.header.fc_encode(&mut w).unwrap();
    let feats: Vec<Checksum256> = bs.activated_protocol_features.into_iter().collect();
    Some(feats).fc_encode(&mut w).unwrap();
    let core: FinalityCore = bs.core;
    core.fc_encode(&mut w).unwrap();
    Some(bs.active_finalizer_policy).fc_encode(&mut w).unwrap();
    Some(bs.active_proposer_policy).fc_encode(&mut w).unwrap();
    bs.latest_proposed_proposer_policy
        .fc_encode(&mut w)
        .unwrap();
    bs.latest_pending_proposer_policy.fc_encode(&mut w).unwrap();
    Vec::<(u32, Option<FinPolicy>)>::new()
        .fc_encode(&mut w)
        .unwrap();
    Option::<(u32, Option<FinPolicy>)>::None
        .fc_encode(&mut w)
        .unwrap();
    Option::<FinPolicy>::None.fc_encode(&mut w).unwrap();
    bs.finalizer_policy_generation.fc_encode(&mut w).unwrap();
    bs.last_pending_finalizer_policy_digest
        .fc_encode(&mut w)
        .unwrap();
    bs.last_pending_finalizer_policy_start_timestamp
        .fc_encode(&mut w)
        .unwrap();
    true.fc_encode(&mut w).unwrap();
    gen_valid.validation_tree.mask.fc_encode(&mut w).unwrap();
    gen_valid.validation_tree.trees.fc_encode(&mut w).unwrap();
    gen_valid.validation_mroots.fc_encode(&mut w).unwrap();
    blk.put_slot(
        StorageSlot::BlockState,
        SINGLETON_KEY.to_vec(),
        w.into_bytes(),
    )
    .unwrap();
    blk.commit_block(100, gen_hs.block_id()).unwrap();
    state.commit_irreversible(100).unwrap();

    let controller =
        SavannaChainController::from_chain_state(spec.clone(), state).expect("init controller");

    ChainHarness {
        spec,
        chain_id,
        producer_name,
        producer_sk,
        finalizer_sk: fin_sk,
        alice_sk,
        controller,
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

fn mk_upsert_action(pk: u64, val: u64) -> Action {
    let mut data = Vec::with_capacity(16);
    data.extend_from_slice(&pk.to_le_bytes());
    data.extend_from_slice(&val.to_le_bytes());
    Action {
        account: n("alice"),
        name: n("upsert"),
        authorization: vec![PermissionLevel {
            actor: n("alice"),
            permission: well_known_name("active"),
        }],
        data,
    }
}

fn mk_trap_action() -> Action {
    Action {
        account: n("alice"),
        name: n("trapact"),
        authorization: vec![PermissionLevel {
            actor: n("alice"),
            permission: well_known_name("active"),
        }],
        data: Vec::new(),
    }
}

impl<B: FinalizedBackend> ChainHarness<B> {
    fn make_trx(&self, actions: Vec<Action>) -> Transaction {
        let head_id = self.controller.header_state().block_id();
        let head_slot = self.controller.header_state().timestamp();
        let head_sec =
            u32::try_from(self.spec.timing.slot_to_timestamp_ms(head_slot).unwrap() / 1000)
                .unwrap();
        let mut header = TransactionHeader {
            expiration: head_sec + 300,
            ref_block_num: 0,
            ref_block_prefix: 0,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        };
        header.set_reference_block(&head_id);
        Transaction {
            header,
            context_free_actions: Vec::new(),
            actions,
            transaction_extensions: Vec::new(),
        }
    }

    fn sign_packed(&self, trx: &Transaction, signer_sk: &[u8; 32]) -> PackedTransaction {
        let digest = trx.sig_digest(&self.chain_id, &[]).unwrap();
        let sig = WireSignature::K1(sign_k1_compact(signer_sk, &digest).unwrap());
        PackedTransaction::from_signed_transaction(
            &SignedTransaction {
                transaction: trx.clone(),
                signatures: vec![sig],
                context_free_data: Vec::new(),
            },
            CompressionType::None,
        )
        .unwrap()
    }

    fn sign_receipt(&self, trx: Transaction, signer_sk: &[u8; 32]) -> TransactionReceipt {
        let packed = self.sign_packed(&trx, signer_sk);
        let cfg = default_chain_config();
        let net_cfg = NetBillingConfig {
            base_per_transaction_net_usage: cfg.base_per_transaction_net_usage,
            context_free_discount_net_usage_num: cfg.context_free_discount_net_usage_num,
            context_free_discount_net_usage_den: cfg.context_free_discount_net_usage_den,
        };
        let next_bn = self.controller.head().block_num + 1;
        let net_bytes = calculate_initial_net_usage(&packed, &trx, &net_cfg, next_bn).unwrap();
        TransactionReceipt {
            header: TransactionReceiptHeader {
                status: TransactionStatus::Executed,
                cpu_usage_us: 100,
                net_usage_words: bytes_to_net_usage_words(net_bytes),
            },
            trx: TransactionReceiptTrx::Packed(Box::new(packed)),
        }
    }

    fn build_raw_block(
        &self,
        slot_delta: u32,
        receipts: Vec<TransactionReceipt>,
        attach_qc: bool,
    ) -> Vec<u8> {
        let prev = self.controller.header_state();
        let next_slot = BlockSlot::new(prev.timestamp().as_u32() + slot_delta);
        let prev_num = prev.block_num();

        let (qc_claim, block_extensions) = if attach_qc {
            let bls_sig = bls_sign(&self.finalizer_sk, prev.strong_digest().as_bytes()).unwrap();
            let mut bits = DynamicBitset::new(1);
            bits.set(0, true);
            let qc = Qc {
                block_num: prev_num,
                active_policy_sig: QcSig {
                    strong_votes: Some(bits),
                    weak_votes: None,
                    sig: WireBlsSignature(*bls_sig.as_bytes()),
                },
                pending_policy_sig: None,
            };
            (
                QcClaim {
                    block_num: prev_num,
                    is_strong_qc: true,
                },
                vec![
                    BlockExtension::QuorumCertificate(Box::new(QuorumCertificateExtension { qc }))
                        .to_extension()
                        .unwrap(),
                ],
            )
        } else {
            (
                QcClaim {
                    block_num: prev.latest_qc_claim().block_num,
                    is_strong_qc: prev.latest_qc_claim().is_strong,
                },
                Vec::new(),
            )
        };

        let next_meta = prev
            .core()
            .next_metadata(antelope_finality::QcClaim {
                block_num: qc_claim.block_num,
                is_strong: qc_claim.is_strong_qc,
            })
            .unwrap();
        let action_mroot = if prev
            .core()
            .is_genesis_block_num(next_meta.latest_qc_claim_block_num)
        {
            Checksum256::ZERO
        } else {
            self.controller
                .valid_state()
                .get_validation_mroot(
                    prev.last_final_block_num(),
                    next_meta.latest_qc_claim_block_num,
                )
                .unwrap_or(Checksum256::ZERO)
        };

        let mut blk = SignedBlock {
            signed_header: SignedBlockHeader {
                header: BlockHeader {
                    timestamp: next_slot,
                    producer: self.producer_name,
                    confirmed: 0,
                    previous: prev.block_id(),
                    transaction_mroot: Checksum256::ZERO,
                    action_mroot,
                    schedule_version: PROPER_SVNN_SCHEDULE_VERSION,
                    new_producers: None,
                    header_extensions: vec![
                        HeaderExtension::Finality(FinalityExtension {
                            qc_claim,
                            new_finalizer_policy_diff: None,
                            new_proposer_policy_diff: None,
                        })
                        .to_extension()
                        .unwrap(),
                    ],
                },
                producer_signature: WireSignature::K1([0u8; 65]),
            },
            transactions: receipts,
            block_extensions,
        };
        blk.signed_header.header.transaction_mroot = blk.compute_transaction_mroot().unwrap();
        let blk_id = blk.block_id().unwrap();
        blk.signed_header.producer_signature =
            WireSignature::K1(sign_k1_compact(&self.producer_sk, &blk_id).unwrap());
        blk.to_fc_bytes().unwrap()
    }

    fn apply_raw(&mut self, raw: &[u8]) -> Result<DetailedBlockOutcome, ChainError> {
        self.controller.apply_block_detailed(raw)
    }
}

// =============================================================================
// Tests
// =============================================================================

#[test]
fn multi_block_wasm_mutations_actions_deferred_lib_sync_25_and_deterministic_commitment() {
    let wasm = build_kv_and_notify_wasm(n("items"), n("bob"), n("upsert"), n("trapact"));

    // Controller A: lib_sync_interval = 1 (immediate backend LIB commit), both hooks installed.
    let mut a = build_harness();
    a.controller.set_contracts_console(true);
    a.controller.set_lib_sync_interval(1);
    let events_a = SharedEvents::new();
    a.controller
        .set_deep_event_sink(Some(Box::new(RecordingDeepSink {
            events: Arc::clone(&events_a.0),
        })));
    let (hook_a, rec_a) = DeterministicRollingHook::new();
    a.controller.set_commitment_hook(Some(Box::new(hook_a)));

    // Controller B: lib_sync_interval = 25 (deferred batched backend LIB flush!), both hooks installed.
    let mut b = build_harness();
    b.controller.set_contracts_console(true);
    b.controller.set_lib_sync_interval(25);
    let events_b = SharedEvents::new();
    b.controller
        .set_deep_event_sink(Some(Box::new(RecordingDeepSink {
            events: Arc::clone(&events_b.0),
        })));
    let (hook_b, rec_b) = DeterministicRollingHook::new();
    b.controller.set_commitment_hook(Some(Box::new(hook_b)));

    // Controller C: default zero-overhead path (NO hooks installed).
    let mut c = build_harness();
    c.controller.set_contracts_console(true);
    assert_eq!(c.controller.reversible_write_sets_len(), 0);
    assert_eq!(c.controller.latest_state_commitment(), None);

    // Block 101: deploy real WASM contract to `alice`.
    let deploy_trx = a.make_trx(vec![mk_setcode_action(n("alice"), &wasm)]);
    let deploy_receipt = a.sign_receipt(deploy_trx, &a.alice_sk);
    let raw_101 = a.build_raw_block(1, vec![deploy_receipt], false);
    let out_101_a = a.apply_raw(&raw_101).expect("apply 101 on A");
    let out_101_b = b.apply_raw(&raw_101).expect("apply 101 on B");
    let out_101_c = c.apply_raw(&raw_101).expect("apply 101 on C");
    assert_eq!(out_101_a.outcome.block_id, out_101_b.outcome.block_id);
    assert_eq!(out_101_a.outcome.block_id, out_101_c.outcome.block_id);
    assert_eq!(c.controller.reversible_write_sets_len(), 0);

    let mut applied_block_ids = vec![(101u32, out_101_a.outcome.block_id)];

    // Apply blocks 102..=131 (30 WASM-mutating blocks with Strong QCs, crossing lib_sync_interval=25!).
    for idx in 0u32..30 {
        let pk = u64::from(idx) + 1;
        let val = 0x1000_0000_0000_0000u64 + u64::from(idx);
        let trx = a.make_trx(vec![mk_upsert_action(pk, val)]);
        let expected_trx_id = trx.id().unwrap();
        let receipt = a.sign_receipt(trx, &a.alice_sk);
        let raw = a.build_raw_block(1, vec![receipt], true);

        let out_a = a.apply_raw(&raw).expect("apply on A");
        let out_b = b.apply_raw(&raw).expect("apply on B");
        let out_c = c.apply_raw(&raw).expect("apply on C");

        assert_eq!(out_a.outcome.block_id, out_b.outcome.block_id);
        assert_eq!(out_a.outcome.block_id, out_c.outcome.block_id);
        assert_eq!(out_a.write_set, out_c.write_set);
        assert_eq!(c.controller.reversible_write_sets_len(), 0);
        assert_eq!(c.controller.latest_state_commitment(), None);

        let bn = out_a.outcome.block_num;
        applied_block_ids.push((bn, out_a.outcome.block_id));

        // Verify midway (block 110 -> consensus LIB = 108) that B's backend LIB commit is genuinely
        // deferred by lib_sync_interval = 25, YET B has ALREADY delivered 101..=108 to
        // commitment_hook and IrreversibleAdvanced in exact ascending order matching A!
        if bn == 110 {
            assert_eq!(out_b.outcome.last_irreversible_block_num, 108);
            assert_eq!(b.controller.state().committed_lib_block_num(), 100);
            assert_eq!(
                b.controller.latest_state_commitment(),
                a.controller.latest_state_commitment()
            );
            assert_eq!(
                rec_b
                    .lock()
                    .unwrap()
                    .blocks
                    .iter()
                    .map(|(n, _, _)| *n)
                    .collect::<Vec<_>>(),
                (101..=108).collect::<Vec<_>>()
            );
        }

        // Verify the latest BlockApplied event on A captures exact write_set and DeepActionEvents.
        let snap_a = events_a.snapshot();
        let block_applied = snap_a
            .iter()
            .rev()
            .find_map(|ev| match ev {
                DeepBlockEvent::BlockApplied {
                    block_num,
                    block_id,
                    write_set,
                    actions,
                    ..
                } if *block_num == bn => Some((*block_id, write_set.clone(), actions.clone())),
                _ => None,
            })
            .expect("BlockApplied emitted");
        assert_eq!(block_applied.0, out_a.outcome.block_id);
        assert_eq!(block_applied.1, out_a.write_set);
        assert!(
            block_applied.1.mutations.iter().any(|m| matches!(
                m,
                TableMutation::Upsert {
                    table: ChainbaseTable::KeyValue,
                    ..
                }
            )),
            "expected real WASM KeyValue mutation in BlockApplied.write_set at block {bn}"
        );

        // Actions must include `eosio::onblock` followed by `alice::upsert` (primary + `bob` notify).
        let tx_actions = extract_deep_actions(&out_a.transaction_traces);
        assert_eq!(tx_actions.len(), 2, "primary + require_recipient(bob)");
        assert_eq!(block_applied.2.len(), 3, "onblock + primary + notify");
        assert_eq!(&block_applied.2[1..], tx_actions.as_slice());

        // Strictly ascending global_sequence across all actions in block.
        assert!(block_applied.2[0].global_sequence < block_applied.2[1].global_sequence);
        assert!(block_applied.2[1].global_sequence < block_applied.2[2].global_sequence);

        // Primary action fields.
        let primary = &tx_actions[0];
        assert_eq!(primary.account, n("alice").as_u64());
        assert_eq!(primary.receiver, n("alice").as_u64());
        assert_eq!(primary.name, n("upsert").as_u64());
        assert_eq!(
            primary.authorization,
            vec![(n("alice").as_u64(), well_known_name("active").as_u64())]
        );
        assert_eq!(primary.return_value, val.to_le_bytes());
        assert_eq!(primary.console, "kv-save");
        assert_eq!(primary.trx_id, expected_trx_id);

        // Notification action fields (`require_recipient(bob)`).
        let notify = &tx_actions[1];
        assert_eq!(notify.account, n("alice").as_u64());
        assert_eq!(notify.receiver, n("bob").as_u64());
        assert_eq!(notify.name, n("upsert").as_u64());
        assert_eq!(notify.trx_id, expected_trx_id);
    }

    // After block 131 (LIB = 129): B crossed lib_sync_interval = 25 at block 127 (flushing 101..=125),
    // leaving 126..=129 deferred until flush_irreversible().
    assert_eq!(a.controller.head().last_irreversible_block_num, 129);
    assert_eq!(b.controller.head().last_irreversible_block_num, 129);
    assert!(b.controller.state().committed_lib_block_num() >= 125);

    // Event streams on A (interval=1) and B (interval=25) MUST be 100% identical!
    let ev_a = events_a.snapshot();
    let ev_b = events_b.snapshot();
    assert_eq!(ev_a, ev_b);

    // Verify IrreversibleAdvanced fired in strict ascending order 101..=129 with exact block_ids
    // and non-None commitments.
    let lib_events: Vec<(u32, Checksum256, Option<Checksum256>)> = ev_b
        .iter()
        .filter_map(|ev| match ev {
            DeepBlockEvent::IrreversibleAdvanced {
                lib_block_num,
                lib_block_id,
                state_commitment,
            } => Some((*lib_block_num, *lib_block_id, *state_commitment)),
            _ => None,
        })
        .collect();
    assert_eq!(lib_events.len(), 29);
    for (i, (lib_bn, lib_id, commit_opt)) in lib_events.iter().enumerate() {
        let expected_bn = 101 + i as u32;
        assert_eq!(*lib_bn, expected_bn);
        assert_eq!(*lib_id, applied_block_ids[i].1);
        assert!(commit_opt.is_some());
    }

    // Commitment hooks on A and B received exact ascending 101..=129 and produced identical digest!
    let ra = rec_a.lock().unwrap();
    let rb = rec_b.lock().unwrap();
    assert_eq!(ra.blocks, rb.blocks);
    assert_eq!(
        ra.blocks.iter().map(|(bn, _, _)| *bn).collect::<Vec<_>>(),
        (101..=129).collect::<Vec<_>>()
    );
    assert_eq!(ra.latest, rb.latest);
    assert_eq!(a.controller.latest_state_commitment(), ra.latest);
    assert_eq!(b.controller.latest_state_commitment(), rb.latest);
    assert_eq!(a.controller.latest_state_commitment().unwrap().0, 129);
    assert_eq!(
        lib_events.last().unwrap().2,
        Some(a.controller.latest_state_commitment().unwrap().1)
    );
    drop(ra);
    drop(rb);

    // Reversible write-set ring trimmed cleanly to only the 2 remaining reversible blocks (130, 131).
    assert_eq!(a.controller.reversible_write_sets_len(), 2);
    assert_eq!(b.controller.reversible_write_sets_len(), 2);

    // Flushing deferred LIB on B must NOT duplicate commitment_hook or IrreversibleAdvanced calls.
    let count_before_flush = events_b.len();
    b.controller
        .flush_irreversible()
        .expect("flush_irreversible");
    assert_eq!(b.controller.state().committed_lib_block_num(), 129);
    assert_eq!(events_b.len(), count_before_flush);
    assert_eq!(rec_b.lock().unwrap().blocks.len(), 29);

    // Verify serde round-trip on real controller-emitted DeepBlockEvents.
    let json = serde_json::to_string(&ev_a).expect("serialize real events");
    let decoded: Vec<DeepBlockEvent> = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(decoded, ev_a);

    // Detach hooks cleanly via `take_*` and verify zero buffered write sets remain.
    assert!(b.controller.take_deep_event_sink().is_some());
    assert!(b.controller.take_deep_event_sink().is_none());
    assert!(b.controller.take_commitment_hook().is_some());
    assert!(b.controller.take_commitment_hook().is_none());
    assert_eq!(b.controller.reversible_write_sets_len(), 0);
}

#[test]
fn produce_block_and_peer_apply_emit_identical_deep_events_and_commitments() {
    let wasm = build_kv_and_notify_wasm(n("items"), n("bob"), n("upsert"), n("trapact"));

    let mut producer = build_harness();
    producer.controller.set_contracts_console(true);
    producer.controller.set_lib_sync_interval(25);
    let prod_events = SharedEvents::new();
    producer
        .controller
        .set_deep_event_sink(Some(Box::new(RecordingDeepSink {
            events: Arc::clone(&prod_events.0),
        })));
    let (prod_hook, prod_rec) = DeterministicRollingHook::new();
    producer
        .controller
        .set_commitment_hook(Some(Box::new(prod_hook)));

    let mut peer = build_harness();
    peer.controller.set_contracts_console(true);
    peer.controller.set_lib_sync_interval(1);
    let peer_events = SharedEvents::new();
    peer.controller
        .set_deep_event_sink(Some(Box::new(RecordingDeepSink {
            events: Arc::clone(&peer_events.0),
        })));
    let (peer_hook, peer_rec) = DeterministicRollingHook::new();
    peer.controller
        .set_commitment_hook(Some(Box::new(peer_hook)));

    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(PrivateKey::from_k1_bytes(producer.producer_sk).unwrap());

    let fin_sk = BlsSecretKey::from_seed(&[0x55; 32]).unwrap();
    let fin_pol = Arc::new(FinPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinAuthority {
            description: "fin-0".to_owned(),
            weight: 1,
            public_key: fin_sk.public_key(),
        }],
    });

    let mut last_qc: Option<Qc> = None;
    for step in 0u32..6 {
        let slot = BlockSlot(producer.controller.header_state().timestamp().as_u32() + 1);
        let trx = if step == 0 {
            producer.make_trx(vec![mk_setcode_action(n("alice"), &wasm)])
        } else {
            producer.make_trx(vec![mk_upsert_action(
                u64::from(step),
                0xABCD_0000 + u64::from(step),
            )])
        };
        let packed = producer.sign_packed(&trx, &producer.alice_sk);
        let produced = producer
            .controller
            .produce_block(
                ProduceBlockRequest {
                    slot,
                    expected_producer: Some(producer.producer_name),
                    qc: last_qc.take(),
                    qc_proof: None,
                    candidate_transactions: vec![packed],
                    additional_protocol_feature_activations: Vec::new(),
                    max_block_cpu_budget_us: None,
                    // Step 0 deploys a contract and later steps run it; use the chain's own
                    // `max_transaction_cpu_usage` instead of the 30 ms speculative default so a
                    // cold compile on a busy runner does not reject the transaction.
                    max_transaction_time_us: Some(150_000),
                    production_deadline: None,
                },
                &signer,
                None,
            )
            .expect("produce block");
        assert_eq!(
            produced.included_trx_ids.len(),
            1,
            "step {step} rejected: {:?}",
            produced.rejected_transactions
        );
        assert!(produced.rejected_transactions.is_empty());

        let applied = peer
            .apply_raw(&produced.raw_signed_block)
            .expect("peer apply produced block");
        assert_eq!(applied.outcome.block_id, produced.detailed.outcome.block_id);

        let mut agg =
            AggregatingQc::new(produced.detailed.strong_digest, Arc::clone(&fin_pol), None)
                .unwrap();
        let sig = bls_sign_vote(&fin_sk, &produced.detailed.strong_digest, true).unwrap();
        agg.ingest_vote(&VoteMessage {
            block_id: produced.detailed.outcome.block_id,
            strong: true,
            finalizer_key: fin_sk.public_key(),
            sig,
        })
        .unwrap();
        last_qc = agg
            .get_best_qc(produced.detailed.outcome.block_num)
            .unwrap();
    }

    // Even though `produce_block` deferred backend LIB sync (`lib_sync_interval = 25`),
    // producer and peer emitted 100% identical DeepBlockEvents and StateCommitmentHook digests!
    assert_eq!(producer.controller.head().last_irreversible_block_num, 104);
    assert_eq!(producer.controller.state().committed_lib_block_num(), 100);
    assert_eq!(prod_events.snapshot(), peer_events.snapshot());
    assert_eq!(
        producer.controller.latest_state_commitment(),
        peer.controller.latest_state_commitment()
    );
    assert_eq!(
        prod_rec
            .lock()
            .unwrap()
            .blocks
            .iter()
            .map(|(bn, _, _)| *bn)
            .collect::<Vec<_>>(),
        vec![101, 102, 103, 104]
    );
    assert_eq!(
        prod_rec.lock().unwrap().blocks,
        peer_rec.lock().unwrap().blocks
    );
}

#[test]
fn savanna_fork_rollback_emits_block_reverted_and_never_leaks_to_commitment_hook() {
    let wasm = build_kv_and_notify_wasm(n("items"), n("bob"), n("upsert"), n("trapact"));

    // Main controller that experiences a 3-block fork switch.
    let mut main = build_harness();
    let main_events = SharedEvents::new();
    main.controller
        .set_deep_event_sink(Some(Box::new(RecordingDeepSink {
            events: Arc::clone(&main_events.0),
        })));
    let (main_hook, main_rec) = DeterministicRollingHook::new();
    main.controller
        .set_commitment_hook(Some(Box::new(main_hook)));

    // Clean reference controller that ONLY applies the winning branch (never sees losing fork).
    let mut reference = build_harness();
    let ref_events = SharedEvents::new();
    reference
        .controller
        .set_deep_event_sink(Some(Box::new(RecordingDeepSink {
            events: Arc::clone(&ref_events.0),
        })));
    let (ref_hook, ref_rec) = DeterministicRollingHook::new();
    reference
        .controller
        .set_commitment_hook(Some(Box::new(ref_hook)));

    // Common prefix: blocks 101 (setcode), 102 (QC 101), 103 (QC 102 -> LIB = 101).
    let deploy_trx = main.make_trx(vec![mk_setcode_action(n("alice"), &wasm)]);
    let raw_101 = main.build_raw_block(
        1,
        vec![main.sign_receipt(deploy_trx, &main.alice_sk)],
        false,
    );
    let out_101 = main.apply_raw(&raw_101).unwrap();
    reference.apply_raw(&raw_101).unwrap();

    let trx_102 = main.make_trx(vec![mk_upsert_action(10, 0x1010)]);
    let raw_102 = main.build_raw_block(1, vec![main.sign_receipt(trx_102, &main.alice_sk)], true);
    let out_102 = main.apply_raw(&raw_102).unwrap();
    reference.apply_raw(&raw_102).unwrap();

    let trx_103 = main.make_trx(vec![mk_upsert_action(20, 0x2020)]);
    let raw_103 = main.build_raw_block(1, vec![main.sign_receipt(trx_103, &main.alice_sk)], true);
    let out_103 = main.apply_raw(&raw_103).unwrap();
    reference.apply_raw(&raw_103).unwrap();

    assert_eq!(main.controller.head().last_irreversible_block_num, 101);
    assert_eq!(main.controller.reversible_write_sets_len(), 2); // 102, 103

    // Build Losing Branch A (104A, 105A, 106A) without advancing LIB.
    let trx_104a = main.make_trx(vec![mk_upsert_action(9001, 0xAAAA)]);
    let raw_104a =
        main.build_raw_block(1, vec![main.sign_receipt(trx_104a, &main.alice_sk)], false);
    let out_104a = main.apply_raw(&raw_104a).unwrap();

    let trx_105a = main.make_trx(vec![mk_upsert_action(9002, 0xBBBB)]);
    let raw_105a =
        main.build_raw_block(1, vec![main.sign_receipt(trx_105a, &main.alice_sk)], false);
    let out_105a = main.apply_raw(&raw_105a).unwrap();

    let trx_106a = main.make_trx(vec![mk_upsert_action(9003, 0xCCCC)]);
    let raw_106a =
        main.build_raw_block(1, vec![main.sign_receipt(trx_106a, &main.alice_sk)], false);
    let out_106a = main.apply_raw(&raw_106a).unwrap();

    assert_eq!(main.controller.reversible_write_sets_len(), 5); // 102, 103, 104A, 105A, 106A

    // Fork rollback: pop 106A -> 105A -> 104A cleanly back to common ancestor 103.
    let p106 = main.controller.pop_head_block().unwrap().unwrap();
    let p105 = main.controller.pop_head_block().unwrap().unwrap();
    let p104 = main.controller.pop_head_block().unwrap().unwrap();
    assert_eq!(p106, (106, out_106a.outcome.block_id));
    assert_eq!(p105, (105, out_105a.outcome.block_id));
    assert_eq!(p104, (104, out_104a.outcome.block_id));
    assert_eq!(main.controller.head().block_num, 103);
    assert_eq!(main.controller.head().block_id, out_103.outcome.block_id);
    assert_eq!(main.controller.reversible_write_sets_len(), 2); // 102, 103 only!

    // Verify exact reverse-order BlockReverted events with exact (block_num, block_id, new_head)
    // and non-empty `restore` pre-images (`PRR-079`).
    let reverts: Vec<(u32, Checksum256, u32, Checksum256, usize)> = main_events
        .snapshot()
        .into_iter()
        .filter_map(|ev| match ev {
            DeepBlockEvent::BlockReverted {
                block_num,
                block_id,
                new_head_block_num,
                new_head_block_id,
                restore,
            } => Some((
                block_num,
                block_id,
                new_head_block_num,
                new_head_block_id,
                restore.len(),
            )),
            _ => None,
        })
        .collect();
    assert_eq!(reverts.len(), 3);
    assert!(
        reverts.iter().all(|(_, _, _, _, rlen)| *rlen > 0),
        "PRR-079: every BlockReverted event must carry non-empty pre-image restore mutations"
    );
    let reverts_meta: Vec<(u32, Checksum256, u32, Checksum256)> = reverts
        .into_iter()
        .map(|(bn, id, nh, nhid, _)| (bn, id, nh, nhid))
        .collect();
    assert_eq!(
        reverts_meta,
        vec![
            (
                106,
                out_106a.outcome.block_id,
                105,
                out_105a.outcome.block_id
            ),
            (
                105,
                out_105a.outcome.block_id,
                104,
                out_104a.outcome.block_id
            ),
            (
                104,
                out_104a.outcome.block_id,
                103,
                out_103.outcome.block_id
            ),
        ]
    );

    // Build Winning Branch B from 103 (different slots + mutations; skip QC on 104B/105B so
    // 107B triggers a multi-block LIB jump 101 -> 105 in ONE step!).
    let trx_104b = main.make_trx(vec![mk_upsert_action(7001, 0x1111)]);
    let raw_104b =
        main.build_raw_block(2, vec![main.sign_receipt(trx_104b, &main.alice_sk)], false);
    let out_104b = main.apply_raw(&raw_104b).unwrap();
    reference.apply_raw(&raw_104b).unwrap();
    assert_ne!(out_104b.outcome.block_id, out_104a.outcome.block_id);

    let trx_105b = main.make_trx(vec![mk_upsert_action(7002, 0x2222)]);
    let raw_105b =
        main.build_raw_block(1, vec![main.sign_receipt(trx_105b, &main.alice_sk)], false);
    let out_105b = main.apply_raw(&raw_105b).unwrap();
    reference.apply_raw(&raw_105b).unwrap();
    assert_ne!(out_105b.outcome.block_id, out_105a.outcome.block_id);

    let trx_106b = main.make_trx(vec![mk_upsert_action(7003, 0x3333)]);
    let raw_106b = main.build_raw_block(1, vec![main.sign_receipt(trx_106b, &main.alice_sk)], true);
    let out_106b = main.apply_raw(&raw_106b).unwrap();
    reference.apply_raw(&raw_106b).unwrap();
    // 106B's Strong QC on 105B extends 103's Strong QC on 102 -> LIB advances 101 -> 102.
    assert_eq!(out_106b.outcome.last_irreversible_block_num, 102);

    let trx_107b = main.make_trx(vec![mk_upsert_action(7004, 0x4444)]);
    let raw_107b = main.build_raw_block(1, vec![main.sign_receipt(trx_107b, &main.alice_sk)], true);
    let out_107b = main.apply_raw(&raw_107b).unwrap();
    reference.apply_raw(&raw_107b).unwrap();

    // Multi-block LIB jump 102 -> 105 (finalizes 103, 104B, 105B in strict ascending order)!
    assert_eq!(out_107b.outcome.last_irreversible_block_num, 105);
    assert_eq!(main.controller.reversible_write_sets_len(), 2); // only 106B, 107B remain

    // Commitment hook received ONLY winning branch blocks [101, 102, 103, 104B, 105B] in exact order
    // and NEVER saw reverted fork blocks 104A, 105A, 106A!
    let expected_committed = vec![
        (101, out_101.outcome.block_id),
        (102, out_102.outcome.block_id),
        (103, out_103.outcome.block_id),
        (104, out_104b.outcome.block_id),
        (105, out_105b.outcome.block_id),
    ];
    let main_committed: Vec<(u32, Checksum256)> = main_rec
        .lock()
        .unwrap()
        .blocks
        .iter()
        .map(|(bn, id, _)| (*bn, *id))
        .collect();
    assert_eq!(main_committed, expected_committed);
    for reverted_id in [
        out_104a.outcome.block_id,
        out_105a.outcome.block_id,
        out_106a.outcome.block_id,
    ] {
        assert!(!main_committed.iter().any(|(_, id)| *id == reverted_id));
    }

    // Bit-exact commitment parity with clean reference controller that NEVER saw Branch A!
    assert_eq!(
        main.controller.latest_state_commitment(),
        reference.controller.latest_state_commitment()
    );
    assert_eq!(
        main_rec.lock().unwrap().latest,
        ref_rec.lock().unwrap().latest
    );

    // PRR-079: Replaying every DeepBlockEvent (BlockApplied + BlockReverted.restore) onto a
    // shadow mirror must yield 100% bit-identical chainbase state to the clean reference mirror!
    let replay_mirror = |evs: &[DeepBlockEvent]| {
        let mut m: std::collections::BTreeMap<(ChainbaseTable, Vec<u8>), Vec<u8>> =
            std::collections::BTreeMap::new();
        for ev in evs {
            let muts = match ev {
                DeepBlockEvent::BlockApplied { write_set, .. } => write_set.mutations.as_slice(),
                DeepBlockEvent::BlockReverted { restore, .. } => restore.as_slice(),
                _ => continue,
            };
            for mu in muts {
                match mu {
                    TableMutation::Upsert { table, key, value } => {
                        m.insert((*table, key.clone()), value.clone());
                    }
                    TableMutation::Delete { table, key } => {
                        m.remove(&(*table, key.clone()));
                    }
                }
            }
        }
        m
    };
    let main_mirror = replay_mirror(&main_events.snapshot());
    let ref_mirror = replay_mirror(&ref_events.snapshot());
    assert_eq!(
        main_mirror, ref_mirror,
        "PRR-079: shadow mirror replaying BlockApplied + BlockReverted.restore must match clean reference bit-for-bit across all tables"
    );

    // Pop remaining reversible blocks down to LIB floor (105): popping AT LIB returns Ok(None)
    // and emits ZERO extra BlockReverted events!
    assert_eq!(
        main.controller.pop_head_block().unwrap(),
        Some((107, out_107b.outcome.block_id))
    );
    assert_eq!(
        main.controller.pop_head_block().unwrap(),
        Some((106, out_106b.outcome.block_id))
    );
    let count_at_lib = main_events.len();
    assert_eq!(main.controller.pop_head_block().unwrap(), None);
    assert_eq!(main_events.len(), count_at_lib);
    assert_eq!(main.controller.reversible_write_sets_len(), 0);
}

#[test]
fn failed_block_apply_and_rollback_emit_zero_phantom_events() {
    let wasm = build_kv_and_notify_wasm(n("items"), n("bob"), n("upsert"), n("trapact"));

    let mut h = build_harness();
    let events = SharedEvents::new();
    h.controller
        .set_deep_event_sink(Some(Box::new(RecordingDeepSink {
            events: Arc::clone(&events.0),
        })));
    let (hook, rec) = DeterministicRollingHook::new();
    h.controller.set_commitment_hook(Some(Box::new(hook)));

    // Apply block 101 (deploy WASM) and block 102 (QC 101) as clean baseline.
    let deploy_trx = h.make_trx(vec![mk_setcode_action(n("alice"), &wasm)]);
    let raw_101 = h.build_raw_block(1, vec![h.sign_receipt(deploy_trx, &h.alice_sk)], false);
    h.apply_raw(&raw_101).unwrap();
    let trx_102 = h.make_trx(vec![mk_upsert_action(1, 0x11)]);
    let raw_102 = h.build_raw_block(1, vec![h.sign_receipt(trx_102, &h.alice_sk)], true);
    h.apply_raw(&raw_102).unwrap();

    let baseline_events = events.len();
    let baseline_hook_calls = rec.lock().unwrap().blocks.len();
    let baseline_ring = h.controller.reversible_write_sets_len();
    let baseline_head = h.controller.head();
    assert_eq!(baseline_ring, 2);

    // 1. Corrupt wire bytes -> Err, zero phantom events.
    assert!(h.apply_raw(&[0xFF, 0x00, 0xAB]).is_err());

    // 2. Invalid transaction signature (wrong key) -> Err, zero phantom events.
    let bad_sig_trx = h.make_trx(vec![mk_upsert_action(2, 0x22)]);
    let wrong_sk = [0x99u8; 32];
    let raw_bad_sig = h.build_raw_block(1, vec![h.sign_receipt(bad_sig_trx, &wrong_sk)], true);
    assert!(h.apply_raw(&raw_bad_sig).is_err());

    // 3. WASM-trapping transaction that mutates state before `unreachable` -> Err, zero phantom events.
    let trap_trx = h.make_trx(vec![mk_trap_action()]);
    let raw_trap = h.build_raw_block(1, vec![h.sign_receipt(trap_trx, &h.alice_sk)], true);
    assert!(h.apply_raw(&raw_trap).is_err());

    // 4. Valid block rolled back inside `commit_block_with_sink` by a failing external `DeltaSink`
    //    (would have advanced LIB to 101!) -> Err, zero phantom BlockApplied / IrreversibleAdvanced / hook calls!
    let good_trx = h.make_trx(vec![mk_upsert_action(3, 0x33)]);
    let raw_good_103 = h.build_raw_block(1, vec![h.sign_receipt(good_trx, &h.alice_sk)], true);
    let mut failing_sink = FailingDeltaSink;
    assert!(
        h.controller
            .apply_block_with_sink(&raw_good_103, Some(&mut failing_sink))
            .is_err()
    );

    // 5. Speculative transactions (read-only & mutating-then-rolled-back) -> zero deep events / hook calls.
    let spec_trx = h.make_trx(vec![mk_upsert_action(4, 0x44)]);
    let spec_packed = h.sign_packed(&spec_trx, &h.alice_sk);
    h.controller
        .push_transaction_speculative(&spec_packed, false)
        .expect("speculative tx ok");
    let ro_trx = h.make_trx(vec![Action {
        account: n("bob"),
        name: n("ping"),
        authorization: Vec::new(),
        data: b"ro".to_vec(),
    }]);
    let ro_packed = PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: ro_trx,
            signatures: Vec::new(),
            context_free_data: Vec::new(),
        },
        CompressionType::None,
    )
    .unwrap();
    h.controller
        .push_transaction_speculative(&ro_packed, true)
        .expect("read-only speculative tx ok");

    // Verify ZERO phantom events, ZERO hook invocations, and unchanged head / buffer ring!
    assert_eq!(events.len(), baseline_events);
    assert_eq!(rec.lock().unwrap().blocks.len(), baseline_hook_calls);
    assert_eq!(h.controller.reversible_write_sets_len(), baseline_ring);
    assert_eq!(h.controller.head(), baseline_head);

    // Re-applying the valid block 103 without the failing external sink now succeeds cleanly
    // and emits exactly 1 BlockApplied + 1 IrreversibleAdvanced + 1 commitment_hook call!
    let out_103 = h.apply_raw(&raw_good_103).expect("apply 103 cleanly");
    assert_eq!(out_103.outcome.block_num, 103);
    assert_eq!(out_103.outcome.last_irreversible_block_num, 101);
    assert_eq!(events.len(), baseline_events + 2); // BlockApplied(103) + IrreversibleAdvanced(101)
    assert_eq!(rec.lock().unwrap().blocks.len(), baseline_hook_calls + 1);
    assert_eq!(h.controller.latest_state_commitment().unwrap().0, 101);

    // 6. Commitment hook failure on block 102 preserves the entry in `reversible_write_sets`
    //    and emits no phantom IrreversibleAdvanced.
    let (failing_hook, _fail_rec) = DeterministicRollingHook::failing_on(102);
    h.controller
        .set_commitment_hook(Some(Box::new(failing_hook)));
    // Re-apply baseline 104 (with QC on 103 -> LIB advances 101 -> 102). Note 102 & 103 are
    // still in reversible_write_sets!
    let trx_104 = h.make_trx(vec![mk_upsert_action(5, 0x55)]);
    let raw_104 = h.build_raw_block(1, vec![h.sign_receipt(trx_104, &h.alice_sk)], true);
    let err = h
        .apply_raw(&raw_104)
        .expect_err("failing commitment hook must propagate error");
    assert!(matches!(err, ChainError::State(StateError::Backend(_))));
    // Last emitted event was BlockApplied(104), NOT IrreversibleAdvanced(102).
    assert!(matches!(
        events.snapshot().last(),
        Some(DeepBlockEvent::BlockApplied { block_num: 104, .. })
    ));
    // Block 102 was re-inserted on error (102, 103, 104 still buffered, none lost!).
    assert_eq!(h.controller.reversible_write_sets_len(), 3);
}

#[test]
fn failed_commit_irreversible_rolls_back_with_zero_phantom_events() {
    let wasm = build_kv_and_notify_wasm(n("items"), n("bob"), n("upsert"), n("trapact"));
    let fail_batch = Arc::new(AtomicBool::new(false));
    let mut h = build_harness_with_backend(FaultInjectBackend::new(Arc::clone(&fail_batch)));
    h.controller.set_lib_sync_interval(1);

    let events = SharedEvents::new();
    h.controller
        .set_deep_event_sink(Some(Box::new(RecordingDeepSink {
            events: Arc::clone(&events.0),
        })));
    let (hook, rec) = DeterministicRollingHook::new();
    h.controller.set_commitment_hook(Some(Box::new(hook)));

    // Blocks 101 (deploy WASM) and 102 (QC 101) succeed without advancing LIB (LIB = 100).
    let deploy_trx = h.make_trx(vec![mk_setcode_action(n("alice"), &wasm)]);
    let raw_101 = h.build_raw_block(1, vec![h.sign_receipt(deploy_trx, &h.alice_sk)], false);
    h.apply_raw(&raw_101).unwrap();
    let trx_102 = h.make_trx(vec![mk_upsert_action(1, 0x11)]);
    let raw_102 = h.build_raw_block(1, vec![h.sign_receipt(trx_102, &h.alice_sk)], true);
    h.apply_raw(&raw_102).unwrap();

    let baseline_events = events.len();
    let baseline_head = h.controller.head();
    assert_eq!(rec.lock().unwrap().blocks.len(), 0);
    assert_eq!(h.controller.reversible_write_sets_len(), 2);

    // Block 103 carries QC on 102 -> would advance LIB from 100 -> 101 and call `commit_irreversible(101)`.
    // Inject a backend failure on `apply_batch`: `apply_block` MUST roll back `commit_block`,
    // emit ZERO phantom `BlockApplied` or `IrreversibleAdvanced`, and NEVER invoke `commitment_hook`!
    let trx_103 = h.make_trx(vec![mk_upsert_action(2, 0x22)]);
    let raw_103 = h.build_raw_block(1, vec![h.sign_receipt(trx_103, &h.alice_sk)], true);
    fail_batch.store(true, Ordering::SeqCst);
    let err = h
        .apply_raw(&raw_103)
        .expect_err("disk-full commit_irreversible must fail");
    assert!(matches!(err, ChainError::State(StateError::Backend(_))));

    assert_eq!(events.len(), baseline_events);
    assert_eq!(rec.lock().unwrap().blocks.len(), 0);
    assert_eq!(h.controller.latest_state_commitment(), None);
    assert_eq!(h.controller.reversible_write_sets_len(), 2);
    assert_eq!(h.controller.head(), baseline_head);

    // Clear disk fault and re-apply exact same block 103 -> succeeds cleanly once!
    fail_batch.store(false, Ordering::SeqCst);
    let out_103 = h.apply_raw(&raw_103).expect("re-apply 103 after recovery");
    assert_eq!(out_103.outcome.block_num, 103);
    assert_eq!(out_103.outcome.last_irreversible_block_num, 101);
    assert_eq!(events.len(), baseline_events + 2);
    assert_eq!(rec.lock().unwrap().blocks.len(), 1);
    assert_eq!(rec.lock().unwrap().blocks[0].0, 101);
    assert_eq!(h.controller.latest_state_commitment().unwrap().0, 101);
    assert_eq!(h.controller.reversible_write_sets_len(), 2); // 102, 103
}

#[test]
fn controller_and_hooks_are_send() {
    fn assert_send<T: Send>() {}
    assert_send::<SavannaChainController<MemBackend>>();
    assert_send::<Box<dyn DeepEventSink>>();
    assert_send::<Box<dyn StateCommitmentHook>>();
    assert_send::<DeepBlockEvent>();
}

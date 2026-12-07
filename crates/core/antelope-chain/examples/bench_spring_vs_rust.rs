//! Reproducible Head-to-Head `antelope-rust` vs. `AntelopeIO/spring` Performance Benchmark Suite.
//!
//! Closes the isolated-VM caveat of `docs/research/phase3-compiled-tiers-bench.md` by executing
//! every workload end-to-end through a real [`SavannaChainController`] (Level-1/Level-2 RAII undo
//! sessions, transaction unpacking, expiration/TaPoS/dedup checks, ECDSA signature recovery,
//! authority verification, WASM VM execution via `PreparedCache`, action/receipt SHA-256 digests,
//! RAM/CPU/NET billing, `SavannaValidState` Merkle tree advancement, SHiP 19-table deltas, and
//! state commit) across:
//!
//! 1. All 3 Rust WASM tiers (`ExecutionTier::Wasmi`, `ExecutionTier::Winch`,
//!    `ExecutionTier::Cranelift`) on `MemBackend` (RAM-resident, matching Spring chainbase scope)
//!    and `MdbxBackend` (`DurabilityMode::NoMetaSync`, persistent mmap B+tree).
//! 2. Exact overhead decomposition on the same machine:
//!    - Isolated VM (`WasmEngine::execute` + `HostRuntime<InMemoryHostBackend>`),
//!    - Inline main-thread K1 ECDSA transaction signature recovery
//!      (`recover_transaction_keys_for_spec`),
//!    - Full `SavannaChainController::apply_block_detailed` per-transaction time (both including
//!      inline K1 sig recovery and excluding K1 sig recovery to match Spring's off-thread
//!      signature recovery `controller::log_applied` scope),
//!    - Speculative single-tx RPC push (`push_transaction_speculative` signed vs. read-only).
//! 3. Full block-apply & block-production throughput (`blocks/sec` & `tx/sec`) on `MemBackend` vs.
//!    `MdbxBackend`, plus a 21-finalizer (15-of-21 quorum) Savanna BLS12-381 QC crypto breakdown.
//!
//! Build the out-of-process Cranelift compiler worker first, then run in release mode:
//! ```text
//! cargo build --release -p antelope-wasm-wasmtime --bin antelope-cranelift-compiler
//! cargo run --release -p antelope-chain --example bench_spring_vs_rust
//! ```

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainController, ChainPermissionRow, EOSIO_ACCOUNT,
    ExecutionTier, PreRecoveryPool, ProduceBlockRequest, ProtocolFeature, SavannaChainController,
    put_chain_permission, recover_transaction_keys_for_spec, well_known_name,
};
use antelope_crypto::{LocalKeyStore, PrivateKey, sha256, sign_k1_compact};
use antelope_finality::{
    AggregatingQc, BlsSecretKey, FinalityCore, FinalizerAuthority, FinalizerPolicy,
    SavannaBootstrapState, VerifiedQcProof, VoteIngestOutcome, VoteMessage, bls_sign_vote,
    verify_qc, verify_qc_returning_proof,
};
use antelope_host::{DbSecondaryKey, HostBackend, HostRuntime, InMemoryHostBackend};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FcEncode, FcWriter, FinalityExtension, FinalityLeafNode,
    ForkExtensions, HeaderExtension, IdentitySpec, IncrementalMerkleTree, KeyWeight, Name,
    NetworkSpec, PackedTransaction, PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule,
    ProposerPolicy, Qc, QcClaim, SignedTransaction, TimingSpec, Transaction, TransactionHeader,
    VarUint32, WireBlsPublicKey, WirePublicKey, WireSignature,
};
use antelope_state::backend::{DurabilityMode, FinalizedBackend};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
    DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow, ProtocolStateRow, Ratio,
    ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{
    ChainState, MdbxBackend, MemBackend, ReversibleLimits, SINGLETON_KEY, StorageSlot,
};
use antelope_wasm_engine::{ApplyInvocation, ExecutionOutcome, WasmEngine};
use antelope_wasm_frontend::{
    FEAT_ALL, ValidationMode, WasmConfig, WasmFrontend, whitelisted_intrinsics_for_mask,
};
use antelope_wasm_wasmi::{WasmiEngine, WasmiEngineConfig};
use antelope_wasm_wasmtime::{WasmtimeEngine, WasmtimeEngineConfig, WasmtimeTier};

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;
const FINALIZER_COUNT: usize = 21;
const FINALIZER_THRESHOLD: u64 = 15;

// =============================================================================
// Minimal Hand-Encoded WebAssembly 1.0 MVP Binary Builder (Zero External Deps)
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
const TY_F64: u8 = 0x7C;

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
    push_leb_u32(out, u32::try_from(s.len()).expect("str len"));
    out.extend_from_slice(s.as_bytes());
}

fn push_section(wasm: &mut Vec<u8>, id: u8, body: &[u8]) {
    wasm.push(id);
    push_leb_u32(wasm, u32::try_from(body.len()).expect("section len"));
    wasm.extend_from_slice(body);
}

fn push_func_type(sec: &mut Vec<u8>, params: &[u8], results: &[u8]) {
    sec.push(0x60);
    push_leb_u32(sec, u32::try_from(params.len()).expect("params len"));
    sec.extend_from_slice(params);
    push_leb_u32(sec, u32::try_from(results.len()).expect("results len"));
    sec.extend_from_slice(results);
}

fn push_import_func(sec: &mut Vec<u8>, module: &str, field: &str, type_idx: u32) {
    push_str(sec, module);
    push_str(sec, field);
    sec.push(0x00);
    push_leb_u32(sec, type_idx);
}

fn push_memory_sec(wasm: &mut Vec<u8>, min_pages: u32, max_pages: u32) {
    let mut sec = Vec::new();
    push_leb_u32(&mut sec, 1);
    sec.push(0x01); // has max
    push_leb_u32(&mut sec, min_pages);
    push_leb_u32(&mut sec, max_pages);
    push_section(wasm, SEC_MEMORY, &sec);
}

fn push_standard_exports(wasm: &mut Vec<u8>, apply_func_idx: u32) {
    let mut sec = Vec::new();
    push_leb_u32(&mut sec, 2);
    push_str(&mut sec, "memory");
    sec.push(0x02);
    push_leb_u32(&mut sec, 0);
    push_str(&mut sec, "apply");
    sec.push(0x00);
    push_leb_u32(&mut sec, apply_func_idx);
    push_section(wasm, SEC_EXPORT, &sec);
}

fn push_i32_const(ops: &mut Vec<u8>, v: i32) {
    ops.push(0x41);
    push_leb_i32(ops, v);
}

fn push_i64_const(ops: &mut Vec<u8>, v: i64) {
    ops.push(0x42);
    push_leb_i64(ops, v);
}

fn push_f64_const(ops: &mut Vec<u8>, v: f64) {
    ops.push(0x44);
    ops.extend_from_slice(&v.to_bits().to_le_bytes());
}

fn push_local_get(ops: &mut Vec<u8>, idx: u32) {
    ops.push(0x20);
    push_leb_u32(ops, idx);
}

fn push_local_set(ops: &mut Vec<u8>, idx: u32) {
    ops.push(0x21);
    push_leb_u32(ops, idx);
}

fn push_local_tee(ops: &mut Vec<u8>, idx: u32) {
    ops.push(0x22);
    push_leb_u32(ops, idx);
}

fn push_call(ops: &mut Vec<u8>, func_idx: u32) {
    ops.push(0x10);
    push_leb_u32(ops, func_idx);
}

fn push_br_if(ops: &mut Vec<u8>, depth: u32) {
    ops.push(0x0D);
    push_leb_u32(ops, depth);
}

fn push_mem_op(ops: &mut Vec<u8>, opcode: u8, align: u32, offset: u32) {
    ops.push(opcode);
    push_leb_u32(ops, align);
    push_leb_u32(ops, offset);
}

fn push_single_body(wasm: &mut Vec<u8>, locals: &[(u32, u8)], ops: &[u8]) {
    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 1);
    let mut b = Vec::new();
    push_leb_u32(&mut b, u32::try_from(locals.len()).expect("locals len"));
    for &(cnt, ty) in locals {
        push_leb_u32(&mut b, cnt);
        b.push(ty);
    }
    b.extend_from_slice(ops);
    b.push(0x0B); // end function
    push_leb_u32(&mut code_sec, u32::try_from(b.len()).expect("body len"));
    code_sec.extend_from_slice(&b);
    push_section(wasm, SEC_CODE, &code_sec);
}

fn push_data_segment(sec: &mut Vec<u8>, mem_offset: u32, payload: &[u8]) {
    sec.push(0x00); // memory 0
    push_i32_const(sec, mem_offset as i32);
    sec.push(0x0B);
    push_leb_u32(sec, u32::try_from(payload.len()).expect("data len"));
    sec.extend_from_slice(payload);
}

// =============================================================================
// 10 Benchmark Contract Builders (Exact Parity with Phase 0/3 CPU Profiles)
// =============================================================================

fn build_noop_wasm() -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();
    let mut types = Vec::new();
    push_leb_u32(&mut types, 1);
    push_func_type(&mut types, &[TY_I64, TY_I64, TY_I64], &[]);
    push_section(&mut wasm, SEC_TYPE, &types);

    let mut funcs = Vec::new();
    push_leb_u32(&mut funcs, 1);
    push_leb_u32(&mut funcs, 0);
    push_section(&mut wasm, SEC_FUNCTION, &funcs);

    push_memory_sec(&mut wasm, 1, 1);
    push_standard_exports(&mut wasm, 0);
    push_single_body(&mut wasm, &[], &[]);
    wasm
}

fn build_noop_50_imports_wasm() -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();
    let mut types = Vec::new();
    push_leb_u32(&mut types, 13);
    push_func_type(&mut types, &[], &[TY_I64]); // 0
    push_func_type(&mut types, &[], &[TY_I32]); // 1
    push_func_type(&mut types, &[TY_I32, TY_I32], &[TY_I32]); // 2
    push_func_type(&mut types, &[TY_I32, TY_I32], &[]); // 3
    push_func_type(&mut types, &[TY_I64, TY_I64, TY_I64], &[]); // 4: apply
    push_func_type(&mut types, &[TY_I64], &[]); // 5
    push_func_type(&mut types, &[TY_I32], &[]); // 6
    push_func_type(&mut types, &[TY_I32, TY_I32, TY_I32], &[]); // 7
    push_func_type(&mut types, &[TY_I32, TY_I32, TY_I32], &[TY_I32]); // 8
    push_func_type(&mut types, &[TY_I64, TY_I64, TY_I64, TY_I64], &[TY_I32]); // 9
    push_func_type(
        &mut types,
        &[TY_I64, TY_I64, TY_I64, TY_I64, TY_I32, TY_I32],
        &[TY_I32],
    ); // 10
    push_func_type(&mut types, &[TY_I32, TY_I64, TY_I32, TY_I32], &[]); // 11
    push_func_type(&mut types, &[TY_I64], &[TY_I32]); // 12
    push_section(&mut wasm, SEC_TYPE, &types);

    let env_list: [(&str, u32); 50] = [
        ("current_time", 0),
        ("publication_time", 0),
        ("current_receiver", 0),
        ("action_data_size", 1),
        ("tapos_block_num", 1),
        ("tapos_block_prefix", 1),
        ("expiration", 1),
        ("transaction_size", 1),
        ("get_block_num", 1),
        ("read_action_data", 2),
        ("read_transaction", 2),
        ("get_active_producers", 2),
        ("prints_l", 3),
        ("eosio_assert", 3),
        ("send_inline", 3),
        ("send_context_free_inline", 3),
        ("set_action_return_value", 3),
        ("require_auth", 5),
        ("require_recipient", 5),
        ("printn", 5),
        ("printi", 5),
        ("printui", 5),
        ("eosio_exit", 6),
        ("prints", 6),
        ("db_remove_i64", 6),
        ("db_idx64_remove", 6),
        ("db_idx128_remove", 6),
        ("db_idx256_remove", 6),
        ("db_idx_double_remove", 6),
        ("db_idx_long_double_remove", 6),
        ("sha256", 7),
        ("assert_sha256", 7),
        ("sha1", 7),
        ("assert_sha1", 7),
        ("sha512", 7),
        ("assert_sha512", 7),
        ("ripemd160", 7),
        ("assert_ripemd160", 7),
        ("db_get_i64", 8),
        ("memcpy", 8),
        ("memmove", 8),
        ("memset", 8),
        ("memcmp", 8),
        ("db_find_i64", 9),
        ("db_lowerbound_i64", 9),
        ("db_upperbound_i64", 9),
        ("db_store_i64", 10),
        ("db_update_i64", 11),
        ("is_account", 12),
        ("has_auth", 12),
    ];

    let mut imports = Vec::new();
    push_leb_u32(&mut imports, env_list.len() as u32);
    for (name, ty) in env_list {
        push_import_func(&mut imports, "env", name, ty);
    }
    push_section(&mut wasm, SEC_IMPORT, &imports);

    let mut funcs = Vec::new();
    push_leb_u32(&mut funcs, 1);
    push_leb_u32(&mut funcs, 4);
    push_section(&mut wasm, SEC_FUNCTION, &funcs);

    push_memory_sec(&mut wasm, 2, 4);
    push_standard_exports(&mut wasm, 50);
    push_single_body(&mut wasm, &[], &[]);

    let active_data = vec![0x3Cu8; 16_384];
    let mut data = Vec::new();
    push_leb_u32(&mut data, 1);
    push_data_segment(&mut data, 1024, &active_data);
    push_section(&mut wasm, SEC_DATA, &data);
    wasm
}

/// Inserts 20 primary-key rows (100-byte payload each) into `(scope=receiver, table=1)`.
/// If `action_data_size() >= 8`, reads an 8-byte little-endian `u64` base primary key from
/// action data so multi-tx blocks insert non-overlapping keys (`base..base+20`).
fn build_db_ins_wasm() -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();
    let mut types = Vec::new();
    push_leb_u32(&mut types, 4);
    push_func_type(
        &mut types,
        &[TY_I64, TY_I64, TY_I64, TY_I64, TY_I32, TY_I32],
        &[TY_I32],
    ); // 0: db_store_i64
    push_func_type(&mut types, &[], &[TY_I32]); // 1: action_data_size
    push_func_type(&mut types, &[TY_I32, TY_I32], &[TY_I32]); // 2: read_action_data
    push_func_type(&mut types, &[TY_I64, TY_I64, TY_I64], &[]); // 3: apply
    push_section(&mut wasm, SEC_TYPE, &types);

    let mut imports = Vec::new();
    push_leb_u32(&mut imports, 3);
    push_import_func(&mut imports, "env", "db_store_i64", 0);
    push_import_func(&mut imports, "env", "action_data_size", 1);
    push_import_func(&mut imports, "env", "read_action_data", 2);
    push_section(&mut wasm, SEC_IMPORT, &imports);

    let mut funcs = Vec::new();
    push_leb_u32(&mut funcs, 1);
    push_leb_u32(&mut funcs, 3);
    push_section(&mut wasm, SEC_FUNCTION, &funcs);

    push_memory_sec(&mut wasm, 1, 1);
    push_standard_exports(&mut wasm, 3);

    // Locals: 3 = i (i64), 4 = base (i64)
    let mut ops = Vec::new();
    push_i64_const(&mut ops, 0);
    push_local_set(&mut ops, 4);
    // if action_data_size() >= 8 { read_action_data(0, 8); base = i64.load(0); }
    push_call(&mut ops, 1);
    push_i32_const(&mut ops, 8);
    ops.push(0x4F); // i32.ge_u
    ops.push(0x04); // if
    ops.push(0x40);
    push_i32_const(&mut ops, 0);
    push_i32_const(&mut ops, 8);
    push_call(&mut ops, 2);
    ops.push(0x1A); // drop
    push_i32_const(&mut ops, 0);
    push_mem_op(&mut ops, 0x29, 3, 0); // i64.load
    push_local_set(&mut ops, 4);
    ops.push(0x0B); // end if

    push_i64_const(&mut ops, 0);
    push_local_set(&mut ops, 3);
    ops.push(0x03); // loop
    ops.push(0x40);
    push_local_get(&mut ops, 0); // scope = receiver
    push_i64_const(&mut ops, 1); // table = 1
    push_local_get(&mut ops, 0); // payer = receiver
    push_local_get(&mut ops, 4); // base
    push_local_get(&mut ops, 3); // i
    ops.push(0x7C); // i64.add
    push_i32_const(&mut ops, 256); // ptr
    push_i32_const(&mut ops, 100); // len
    push_call(&mut ops, 0);
    ops.push(0x1A); // drop
    push_local_get(&mut ops, 3);
    push_i64_const(&mut ops, 1);
    ops.push(0x7C); // i64.add
    push_local_tee(&mut ops, 3);
    push_i64_const(&mut ops, 20);
    ops.push(0x54); // i64.lt_u
    push_br_if(&mut ops, 0);
    ops.push(0x0B); // end loop

    push_single_body(&mut wasm, &[(2, TY_I64)], &ops);

    let payload = vec![0x5Au8; 100];
    let mut data = Vec::new();
    push_leb_u32(&mut data, 1);
    push_data_segment(&mut data, 256, &payload);
    push_section(&mut wasm, SEC_DATA, &data);
    wasm
}

/// Supports two actions:
/// - `seed`: inserts 200 primary rows (`id = 0..200`, 100 B each) into `(scope=receiver, table=1)`.
/// - any other action (`bench`): performs 50 primary lookups (`db_find_i64` + `db_get_i64`, 100
///   host calls), trapping via `unreachable` if any lookup misses (`itr < 0`).
fn build_db_get_wasm() -> Vec<u8> {
    let seed_act = n("seed").as_u64() as i64;
    let mut wasm = WASM_HEADER.to_vec();
    let mut types = Vec::new();
    push_leb_u32(&mut types, 4);
    push_func_type(&mut types, &[TY_I64, TY_I64, TY_I64, TY_I64], &[TY_I32]); // 0: db_find_i64
    push_func_type(&mut types, &[TY_I32, TY_I32, TY_I32], &[TY_I32]); // 1: db_get_i64
    push_func_type(
        &mut types,
        &[TY_I64, TY_I64, TY_I64, TY_I64, TY_I32, TY_I32],
        &[TY_I32],
    ); // 2: db_store_i64
    push_func_type(&mut types, &[TY_I64, TY_I64, TY_I64], &[]); // 3: apply
    push_section(&mut wasm, SEC_TYPE, &types);

    let mut imports = Vec::new();
    push_leb_u32(&mut imports, 3);
    push_import_func(&mut imports, "env", "db_find_i64", 0);
    push_import_func(&mut imports, "env", "db_get_i64", 1);
    push_import_func(&mut imports, "env", "db_store_i64", 2);
    push_section(&mut wasm, SEC_IMPORT, &imports);

    let mut funcs = Vec::new();
    push_leb_u32(&mut funcs, 1);
    push_leb_u32(&mut funcs, 3);
    push_section(&mut wasm, SEC_FUNCTION, &funcs);

    push_memory_sec(&mut wasm, 1, 1);
    push_standard_exports(&mut wasm, 3);

    // Locals: 3 = i (i64), 4 = itr (i32), 5 = acc (i32)
    let mut ops = Vec::new();
    push_local_get(&mut ops, 2); // action
    push_i64_const(&mut ops, seed_act);
    ops.push(0x51); // i64.eq
    ops.push(0x04); // if seed
    ops.push(0x40);
    push_i64_const(&mut ops, 0);
    push_local_set(&mut ops, 3);
    ops.push(0x03); // loop 0..200
    ops.push(0x40);
    push_local_get(&mut ops, 0);
    push_i64_const(&mut ops, 1);
    push_local_get(&mut ops, 0);
    push_local_get(&mut ops, 3);
    push_i32_const(&mut ops, 512);
    push_i32_const(&mut ops, 100);
    push_call(&mut ops, 2);
    ops.push(0x1A); // drop
    push_local_get(&mut ops, 3);
    push_i64_const(&mut ops, 1);
    ops.push(0x7C); // i64.add
    push_local_tee(&mut ops, 3);
    push_i64_const(&mut ops, 200);
    ops.push(0x54); // i64.lt_u
    push_br_if(&mut ops, 0);
    ops.push(0x0B); // end seed loop

    ops.push(0x05); // else bench
    push_i64_const(&mut ops, 0);
    push_local_set(&mut ops, 3);
    push_i32_const(&mut ops, 0);
    push_local_set(&mut ops, 5);
    ops.push(0x03); // loop 0..50
    ops.push(0x40);
    push_local_get(&mut ops, 0);
    push_local_get(&mut ops, 0);
    push_i64_const(&mut ops, 1);
    push_local_get(&mut ops, 3);
    push_i64_const(&mut ops, 3);
    ops.push(0x7E); // i64.mul
    push_i64_const(&mut ops, 200);
    ops.push(0x82); // i64.rem_u
    push_call(&mut ops, 0); // db_find_i64
    push_local_tee(&mut ops, 4);
    push_i32_const(&mut ops, 0);
    ops.push(0x48); // i32.lt_s
    ops.push(0x04); // if itr < 0 -> unreachable
    ops.push(0x40);
    ops.push(0x00);
    ops.push(0x0B);
    push_local_get(&mut ops, 4);
    push_i32_const(&mut ops, 256);
    push_i32_const(&mut ops, 100);
    push_call(&mut ops, 1); // db_get_i64
    push_local_get(&mut ops, 5);
    ops.push(0x6A); // i32.add
    push_local_set(&mut ops, 5);
    push_local_get(&mut ops, 3);
    push_i64_const(&mut ops, 1);
    ops.push(0x7C); // i64.add
    push_local_tee(&mut ops, 3);
    push_i64_const(&mut ops, 50);
    ops.push(0x54); // i64.lt_u
    push_br_if(&mut ops, 0);
    ops.push(0x0B); // end bench loop
    push_i32_const(&mut ops, 0);
    push_local_get(&mut ops, 5);
    push_mem_op(&mut ops, 0x36, 2, 0); // i32.store
    ops.push(0x0B); // end if

    push_single_body(&mut wasm, &[(1, TY_I64), (2, TY_I32)], &ops);

    let payload = vec![0x42u8; 100];
    let mut data = Vec::new();
    push_leb_u32(&mut data, 1);
    push_data_segment(&mut data, 512, &payload);
    push_section(&mut wasm, SEC_DATA, &data);
    wasm
}

/// Supports two actions:
/// - `seed`: inserts 200 primary + `idx64` rows (`sec = id * 5`).
/// - any other action (`bench`): performs 20 × (`db_idx64_lowerbound` + 3 × `db_idx64_next`) =
///   80 secondary-index lookups, trapping via `unreachable` if any lookup fails.
fn build_db_iget_wasm() -> Vec<u8> {
    let seed_act = n("seed").as_u64() as i64;
    let mut wasm = WASM_HEADER.to_vec();
    let mut types = Vec::new();
    push_leb_u32(&mut types, 5);
    push_func_type(
        &mut types,
        &[TY_I64, TY_I64, TY_I64, TY_I32, TY_I32],
        &[TY_I32],
    ); // 0: db_idx64_lowerbound
    push_func_type(&mut types, &[TY_I32, TY_I32], &[TY_I32]); // 1: db_idx64_next
    push_func_type(
        &mut types,
        &[TY_I64, TY_I64, TY_I64, TY_I64, TY_I32, TY_I32],
        &[TY_I32],
    ); // 2: db_store_i64
    push_func_type(
        &mut types,
        &[TY_I64, TY_I64, TY_I64, TY_I64, TY_I32],
        &[TY_I32],
    ); // 3: db_idx64_store
    push_func_type(&mut types, &[TY_I64, TY_I64, TY_I64], &[]); // 4: apply
    push_section(&mut wasm, SEC_TYPE, &types);

    let mut imports = Vec::new();
    push_leb_u32(&mut imports, 4);
    push_import_func(&mut imports, "env", "db_idx64_lowerbound", 0);
    push_import_func(&mut imports, "env", "db_idx64_next", 1);
    push_import_func(&mut imports, "env", "db_store_i64", 2);
    push_import_func(&mut imports, "env", "db_idx64_store", 3);
    push_section(&mut wasm, SEC_IMPORT, &imports);

    let mut funcs = Vec::new();
    push_leb_u32(&mut funcs, 1);
    push_leb_u32(&mut funcs, 4);
    push_section(&mut wasm, SEC_FUNCTION, &funcs);

    push_memory_sec(&mut wasm, 1, 1);
    push_standard_exports(&mut wasm, 4);

    // Locals: 3 = i (i64), 4 = itr (i32)
    let mut ops = Vec::new();
    push_local_get(&mut ops, 2);
    push_i64_const(&mut ops, seed_act);
    ops.push(0x51); // i64.eq
    ops.push(0x04); // if seed
    ops.push(0x40);
    push_i64_const(&mut ops, 0);
    push_local_set(&mut ops, 3);
    ops.push(0x03); // loop 0..200
    ops.push(0x40);
    push_local_get(&mut ops, 0);
    push_i64_const(&mut ops, 1);
    push_local_get(&mut ops, 0);
    push_local_get(&mut ops, 3);
    push_i32_const(&mut ops, 512);
    push_i32_const(&mut ops, 100);
    push_call(&mut ops, 2);
    ops.push(0x1A); // drop
    push_i32_const(&mut ops, 64);
    push_local_get(&mut ops, 3);
    push_i64_const(&mut ops, 5);
    ops.push(0x7E); // i64.mul
    push_mem_op(&mut ops, 0x37, 3, 0); // i64.store
    push_local_get(&mut ops, 0);
    push_i64_const(&mut ops, 1);
    push_local_get(&mut ops, 0);
    push_local_get(&mut ops, 3);
    push_i32_const(&mut ops, 64);
    push_call(&mut ops, 3); // db_idx64_store
    ops.push(0x1A); // drop
    push_local_get(&mut ops, 3);
    push_i64_const(&mut ops, 1);
    ops.push(0x7C); // i64.add
    push_local_tee(&mut ops, 3);
    push_i64_const(&mut ops, 200);
    ops.push(0x54); // i64.lt_u
    push_br_if(&mut ops, 0);
    ops.push(0x0B); // end seed loop

    ops.push(0x05); // else bench
    push_i64_const(&mut ops, 0);
    push_local_set(&mut ops, 3);
    ops.push(0x03); // loop 0..20
    ops.push(0x40);
    push_i32_const(&mut ops, 64);
    push_local_get(&mut ops, 3);
    push_i64_const(&mut ops, 50);
    ops.push(0x7E); // i64.mul
    push_mem_op(&mut ops, 0x37, 3, 0); // i64.store
    push_local_get(&mut ops, 0);
    push_local_get(&mut ops, 0);
    push_i64_const(&mut ops, 1);
    push_i32_const(&mut ops, 64);
    push_i32_const(&mut ops, 80);
    push_call(&mut ops, 0); // db_idx64_lowerbound
    push_local_tee(&mut ops, 4);
    push_i32_const(&mut ops, 0);
    ops.push(0x48); // i32.lt_s
    ops.push(0x04);
    ops.push(0x40);
    ops.push(0x00); // unreachable on miss
    ops.push(0x0B);
    for _ in 0..3 {
        push_local_get(&mut ops, 4);
        push_i32_const(&mut ops, 80);
        push_call(&mut ops, 1); // db_idx64_next
        push_local_tee(&mut ops, 4);
        push_i32_const(&mut ops, 0);
        ops.push(0x48); // i32.lt_s
        ops.push(0x04);
        ops.push(0x40);
        ops.push(0x00); // unreachable on premature end
        ops.push(0x0B);
    }
    push_local_get(&mut ops, 3);
    push_i64_const(&mut ops, 1);
    ops.push(0x7C); // i64.add
    push_local_tee(&mut ops, 3);
    push_i64_const(&mut ops, 20);
    ops.push(0x54); // i64.lt_u
    push_br_if(&mut ops, 0);
    ops.push(0x0B); // end bench loop
    ops.push(0x0B); // end if

    push_single_body(&mut wasm, &[(1, TY_I64), (1, TY_I32)], &ops);

    let payload = vec![0x42u8; 100];
    let mut data = Vec::new();
    push_leb_u32(&mut data, 1);
    push_data_segment(&mut data, 512, &payload);
    push_section(&mut wasm, SEC_DATA, &data);
    wasm
}

fn build_sha256_wasm() -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();
    let mut types = Vec::new();
    push_leb_u32(&mut types, 2);
    push_func_type(&mut types, &[TY_I32, TY_I32, TY_I32], &[]); // 0: sha256
    push_func_type(&mut types, &[TY_I64, TY_I64, TY_I64], &[]); // 1: apply
    push_section(&mut wasm, SEC_TYPE, &types);

    let mut imports = Vec::new();
    push_leb_u32(&mut imports, 1);
    push_import_func(&mut imports, "env", "sha256", 0);
    push_section(&mut wasm, SEC_IMPORT, &imports);

    let mut funcs = Vec::new();
    push_leb_u32(&mut funcs, 1);
    push_leb_u32(&mut funcs, 1);
    push_section(&mut wasm, SEC_FUNCTION, &funcs);

    push_memory_sec(&mut wasm, 2, 2);
    push_standard_exports(&mut wasm, 1);

    let mut ops = Vec::new();
    for chunk in 0..4i32 {
        push_i32_const(&mut ops, 4096 + chunk * 16_384);
        push_i32_const(&mut ops, 16_384);
        push_i32_const(&mut ops, 64 + chunk * 32);
        push_call(&mut ops, 0);
    }
    push_single_body(&mut wasm, &[], &ops);
    wasm
}

fn build_recover_wasm() -> Vec<u8> {
    let priv_key = [0x11u8; 32];
    let digest = sha256(b"antelope-rust-bench-recover");
    let compact_sig = sign_k1_compact(&priv_key, &digest).expect("sign K1");
    let mut w = FcWriter::new();
    WireSignature::K1(compact_sig)
        .fc_encode(&mut w)
        .expect("encode K1 wire signature");
    let packed_sig = w.into_bytes();
    let sig_len = i32::try_from(packed_sig.len()).expect("sig len");

    let mut wasm = WASM_HEADER.to_vec();
    let mut types = Vec::new();
    push_leb_u32(&mut types, 2);
    push_func_type(
        &mut types,
        &[TY_I32, TY_I32, TY_I32, TY_I32, TY_I32],
        &[TY_I32],
    ); // 0: recover_key
    push_func_type(&mut types, &[TY_I64, TY_I64, TY_I64], &[]); // 1: apply
    push_section(&mut wasm, SEC_TYPE, &types);

    let mut imports = Vec::new();
    push_leb_u32(&mut imports, 1);
    push_import_func(&mut imports, "env", "recover_key", 0);
    push_section(&mut wasm, SEC_IMPORT, &imports);

    let mut funcs = Vec::new();
    push_leb_u32(&mut funcs, 1);
    push_leb_u32(&mut funcs, 1);
    push_section(&mut wasm, SEC_FUNCTION, &funcs);

    push_memory_sec(&mut wasm, 1, 1);
    push_standard_exports(&mut wasm, 1);

    let mut ops = Vec::new();
    for _ in 0..5 {
        push_i32_const(&mut ops, 64);
        push_i32_const(&mut ops, 128);
        push_i32_const(&mut ops, sig_len);
        push_i32_const(&mut ops, 256);
        push_i32_const(&mut ops, 64);
        push_call(&mut ops, 0);
        push_i32_const(&mut ops, 34); // K1 wire pubkey length
        ops.push(0x47); // i32.ne
        ops.push(0x04);
        ops.push(0x40);
        ops.push(0x00); // unreachable on unexpected key size
        ops.push(0x0B);
    }
    push_single_body(&mut wasm, &[], &ops);

    let mut data = Vec::new();
    push_leb_u32(&mut data, 2);
    push_data_segment(&mut data, 64, digest.as_bytes());
    push_data_segment(&mut data, 128, &packed_sig);
    push_section(&mut wasm, SEC_DATA, &data);
    wasm
}

fn build_cpu_wasm() -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();
    let mut types = Vec::new();
    push_leb_u32(&mut types, 1);
    push_func_type(&mut types, &[TY_I64, TY_I64, TY_I64], &[]);
    push_section(&mut wasm, SEC_TYPE, &types);

    let mut funcs = Vec::new();
    push_leb_u32(&mut funcs, 1);
    push_leb_u32(&mut funcs, 0);
    push_section(&mut wasm, SEC_FUNCTION, &funcs);

    push_memory_sec(&mut wasm, 1, 1);
    push_standard_exports(&mut wasm, 0);

    // Locals: 3 = state (i64), 4 = acc (i64), 5 = rem (i32)
    let mut ops = Vec::new();
    push_i64_const(&mut ops, 0x9E37_79B9_7F4A_7C15u64 as i64);
    push_local_set(&mut ops, 3);
    push_i64_const(&mut ops, 0);
    push_local_set(&mut ops, 4);
    push_i32_const(&mut ops, 200_000);
    push_local_set(&mut ops, 5);
    ops.push(0x03); // loop
    ops.push(0x40);
    push_local_get(&mut ops, 3);
    push_local_get(&mut ops, 3);
    push_i64_const(&mut ops, 13);
    ops.push(0x86); // i64.shl
    ops.push(0x85); // i64.xor
    push_local_tee(&mut ops, 3);
    push_local_get(&mut ops, 3);
    push_i64_const(&mut ops, 7);
    ops.push(0x88); // i64.shr_u
    ops.push(0x85); // i64.xor
    push_local_tee(&mut ops, 3);
    push_local_get(&mut ops, 3);
    push_i64_const(&mut ops, 17);
    ops.push(0x86); // i64.shl
    ops.push(0x85); // i64.xor
    push_local_tee(&mut ops, 3);
    push_local_get(&mut ops, 4);
    ops.push(0x7C); // i64.add
    push_local_set(&mut ops, 4);
    push_local_get(&mut ops, 5);
    push_i32_const(&mut ops, 1);
    ops.push(0x6B); // i32.sub
    push_local_tee(&mut ops, 5);
    push_br_if(&mut ops, 0);
    ops.push(0x0B); // end loop
    push_i32_const(&mut ops, 0);
    push_local_get(&mut ops, 4);
    push_mem_op(&mut ops, 0x37, 3, 0); // i64.store

    push_single_body(&mut wasm, &[(2, TY_I64), (1, TY_I32)], &ops);
    wasm
}

fn build_mem_wasm_loop() -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();
    let mut types = Vec::new();
    push_leb_u32(&mut types, 1);
    push_func_type(&mut types, &[TY_I64, TY_I64, TY_I64], &[]);
    push_section(&mut wasm, SEC_TYPE, &types);

    let mut funcs = Vec::new();
    push_leb_u32(&mut funcs, 1);
    push_leb_u32(&mut funcs, 0);
    push_section(&mut wasm, SEC_FUNCTION, &funcs);

    push_memory_sec(&mut wasm, 2, 2);
    push_standard_exports(&mut wasm, 0);

    // Locals: 3 = round (i32), 4 = off (i32)
    let mut ops = Vec::new();
    push_i32_const(&mut ops, 0);
    push_local_set(&mut ops, 3);
    ops.push(0x03); // outer loop (8 rounds)
    ops.push(0x40);
    push_i32_const(&mut ops, 0);
    push_local_set(&mut ops, 4);
    ops.push(0x03); // fill 64 KiB
    ops.push(0x40);
    push_local_get(&mut ops, 4);
    push_i64_const(&mut ops, 0xA5A5_A5A5_A5A5_A5A5u64 as i64);
    push_mem_op(&mut ops, 0x37, 3, 0); // i64.store
    push_local_get(&mut ops, 4);
    push_i32_const(&mut ops, 8);
    ops.push(0x6A); // i32.add
    push_local_tee(&mut ops, 4);
    push_i32_const(&mut ops, 65_536);
    ops.push(0x49); // i32.lt_u
    push_br_if(&mut ops, 0);
    ops.push(0x0B); // end fill

    push_i32_const(&mut ops, 0);
    push_local_set(&mut ops, 4);
    ops.push(0x03); // copy 64 KiB
    ops.push(0x40);
    push_local_get(&mut ops, 4);
    push_i32_const(&mut ops, 65_536);
    ops.push(0x6A); // i32.add
    push_local_get(&mut ops, 4);
    push_mem_op(&mut ops, 0x29, 3, 0); // i64.load
    push_mem_op(&mut ops, 0x37, 3, 0); // i64.store
    push_local_get(&mut ops, 4);
    push_i32_const(&mut ops, 8);
    ops.push(0x6A); // i32.add
    push_local_tee(&mut ops, 4);
    push_i32_const(&mut ops, 65_536);
    ops.push(0x49); // i32.lt_u
    push_br_if(&mut ops, 0);
    ops.push(0x0B); // end copy

    push_local_get(&mut ops, 3);
    push_i32_const(&mut ops, 1);
    ops.push(0x6A); // i32.add
    push_local_tee(&mut ops, 3);
    push_i32_const(&mut ops, 8);
    ops.push(0x49); // i32.lt_u
    push_br_if(&mut ops, 0);
    ops.push(0x0B); // end outer loop

    push_single_body(&mut wasm, &[(2, TY_I32)], &ops);
    wasm
}

fn build_fpu_wasm() -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();
    let mut types = Vec::new();
    push_leb_u32(&mut types, 1);
    push_func_type(&mut types, &[TY_I64, TY_I64, TY_I64], &[]);
    push_section(&mut wasm, SEC_TYPE, &types);

    let mut funcs = Vec::new();
    push_leb_u32(&mut funcs, 1);
    push_leb_u32(&mut funcs, 0);
    push_section(&mut wasm, SEC_FUNCTION, &funcs);

    push_memory_sec(&mut wasm, 1, 1);
    push_standard_exports(&mut wasm, 0);

    // Locals: 3 = x (f64), 4 = acc (f64), 5 = rem (i32)
    let mut ops = Vec::new();
    push_f64_const(&mut ops, 1.234_567_89_f64);
    push_local_set(&mut ops, 3);
    push_f64_const(&mut ops, 0.0_f64);
    push_local_set(&mut ops, 4);
    push_i32_const(&mut ops, 20_000);
    push_local_set(&mut ops, 5);
    ops.push(0x03); // loop
    ops.push(0x40);
    push_local_get(&mut ops, 3);
    push_f64_const(&mut ops, 1.000_001_f64);
    ops.push(0xA2); // f64.mul
    push_f64_const(&mut ops, 0.123_456_f64);
    ops.push(0xA0); // f64.add
    push_f64_const(&mut ops, 1.000_000_5_f64);
    ops.push(0xA3); // f64.div
    push_local_tee(&mut ops, 3);
    push_local_get(&mut ops, 4);
    ops.push(0xA1); // f64.sub
    push_local_set(&mut ops, 4);
    push_local_get(&mut ops, 5);
    push_i32_const(&mut ops, 1);
    ops.push(0x6B); // i32.sub
    push_local_tee(&mut ops, 5);
    push_br_if(&mut ops, 0);
    ops.push(0x0B); // end loop
    push_i32_const(&mut ops, 0);
    push_local_get(&mut ops, 4);
    push_mem_op(&mut ops, 0x39, 3, 0); // f64.store

    push_single_body(&mut wasm, &[(2, TY_F64), (1, TY_I32)], &ops);
    wasm
}

// =============================================================================
// Clean-Room 200 ms Savanna Chain Harness (MemBackend & MdbxBackend)
// =============================================================================

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "antelope_bench_spring_{label}_{}_{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp mdbx dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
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

fn bench_chain_spec() -> ChainSpec {
    ChainSpec {
        network: NetworkSpec {
            name: "savanna-200ms-bench".to_string(),
            chain_id: Checksum256::from_bytes([0x42; 32]),
        },
        timing: TimingSpec {
            block_interval_ms: 200,
            epoch_ms: 946_684_800_000,
            blocks_per_round: 30,
        },
        identity: IdentitySpec {
            system_account: EOSIO_ACCOUNT,
            system_account_prefix: "eosio.".to_string(),
            default_key_prefix: "EOS".to_string(),
        },
        extensions: ForkExtensions::default(),
    }
}

fn bench_chain_config() -> ChainConfig {
    ChainConfig {
        max_block_net_usage: 4 * 1024 * 1024,
        target_block_net_usage_pct: 1000,
        max_transaction_net_usage: 1024 * 1024,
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

fn seed_account<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    name: Name,
    pk: &WirePublicKey,
    privileged: bool,
) {
    state
        .put_account(&AccountRow {
            name: name.as_u64(),
            creation_date: 1000,
            abi: vec![],
        })
        .expect("put account");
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
        .expect("put account metadata");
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
    .expect("put owner permission");
    state
        .put_permission_usage(name.as_u64(), well_known_name("owner").as_u64(), 0)
        .expect("put owner usage");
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
    .expect("put active permission");
    state
        .put_permission_usage(name.as_u64(), well_known_name("active").as_u64(), 0)
        .expect("put active usage");
    state
        .put_resource_limits(&ResourceLimitsRow {
            owner: name.as_u64(),
            net_weight: -1,
            cpu_weight: -1,
            ram_bytes: -1,
        })
        .expect("put resource limits");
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
            ram_usage: 0,
        })
        .expect("put resource usage");
}

fn encode_v8_savanna_state_bytes(
    bootstrap: &SavannaBootstrapState,
    genesis_block_num: u32,
) -> Vec<u8> {
    let mut bs = FcWriter::new();
    bs.write_u8(0); // bs_l: None
    bs.write_u8(1); // bs: Some
    bootstrap.block_id.fc_encode(&mut bs).expect("encode");
    bootstrap.header.fc_encode(&mut bs).expect("encode");
    bs.write_u8(1); // activated_protocol_features
    bs.write_varuint32(bootstrap.activated_protocol_features.len() as u32);
    for d in &bootstrap.activated_protocol_features {
        d.fc_encode(&mut bs).expect("encode");
    }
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
        r.block_id.fc_encode(&mut bs).expect("encode");
        r.timestamp.fc_encode(&mut bs).expect("encode");
        r.finality_digest.fc_encode(&mut bs).expect("encode");
        bs.write_raw(&r.active_policy_generation.to_le_bytes());
        bs.write_raw(&r.pending_policy_generation.to_le_bytes());
    }
    bootstrap
        .core
        .genesis_timestamp()
        .fc_encode(&mut bs)
        .expect("encode");

    bs.write_u8(1); // active_finalizer_policy
    bs.write_raw(&bootstrap.active_finalizer_policy.generation.to_le_bytes());
    bs.write_raw(&bootstrap.active_finalizer_policy.threshold.to_le_bytes());
    bs.write_varuint32(bootstrap.active_finalizer_policy.finalizers.len() as u32);
    for f in &bootstrap.active_finalizer_policy.finalizers {
        bs.write_str(&f.description).expect("encode");
        bs.write_raw(&f.weight.to_le_bytes());
        WireBlsPublicKey(*f.public_key.as_bytes())
            .fc_encode(&mut bs)
            .expect("encode");
    }
    bs.write_u8(1); // active_proposer_policy
    bootstrap
        .active_proposer_policy
        .fc_encode(&mut bs)
        .expect("encode");
    bs.write_u8(0); // latest_proposed_proposer_policy
    bs.write_u8(0); // latest_pending_proposer_policy
    bs.write_varuint32(0); // proposed_finalizer_policies
    bs.write_u8(0); // pending_finalizer_policy
    bs.write_u8(0); // latest_qc_claim_block_active_finalizer_policy
    bs.write_raw(&bootstrap.finalizer_policy_generation.to_le_bytes());
    bootstrap
        .last_pending_finalizer_policy_digest
        .fc_encode(&mut bs)
        .expect("encode");
    bootstrap
        .last_pending_finalizer_policy_start_timestamp
        .fc_encode(&mut bs)
        .expect("encode");

    let mut tree = IncrementalMerkleTree::default();
    let genesis_leaf = FinalityLeafNode::new(
        genesis_block_num,
        bootstrap.header.timestamp,
        BlockSlot::new(0),
        Checksum256::ZERO,
        Checksum256::ZERO,
    );
    tree.append(genesis_leaf.digest().expect("leaf digest"));
    let root = tree.root();
    bs.write_u8(1); // valid: Some
    tree.fc_encode(&mut bs).expect("encode");
    bs.write_varuint32(1);
    root.fc_encode(&mut bs).expect("encode");
    bs.into_bytes()
}

struct BenchKeys {
    prod_sk: PrivateKey,
    user_sk: PrivateKey,
    user_pk: WirePublicKey,
    finalizer_keys: Vec<BlsSecretKey>,
    finalizer_policy: FinalizerPolicy,
    producers: Vec<ProducerAuthority>,
}

impl BenchKeys {
    fn new() -> Self {
        let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x11)).expect("prod key");
        let prod_pk = prod_sk.public_key();
        let user_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x22)).expect("user key");
        let user_pk = user_sk.public_key();

        let mut finalizer_keys = Vec::with_capacity(FINALIZER_COUNT);
        let mut finalizers = Vec::with_capacity(FINALIZER_COUNT);
        for i in 0..FINALIZER_COUNT {
            let seed = format!("antelope-rust-bench-fin-seed-{i:04}-pad-0000000000000000");
            let sk = BlsSecretKey::from_seed(seed.as_bytes()).expect("bls key");
            finalizers.push(FinalizerAuthority {
                description: format!("fin-{i:02}"),
                weight: 1,
                public_key: sk.public_key(),
            });
            finalizer_keys.push(sk);
        }
        let finalizer_policy = FinalizerPolicy {
            generation: 1,
            threshold: FINALIZER_THRESHOLD,
            finalizers,
        };
        let producers = vec![ProducerAuthority {
            producer_name: n("prod.a"),
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: prod_pk,
                    weight: 1,
                }],
            }),
        }];

        Self {
            prod_sk,
            user_sk,
            user_pk,
            finalizer_keys,
            finalizer_policy,
            producers,
        }
    }

    fn block_signer(&self) -> LocalKeyStore {
        let mut ks = LocalKeyStore::new();
        ks.insert_block_key(self.prod_sk.clone());
        ks
    }
}

fn init_chain_state<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    spec: &ChainSpec,
    keys: &BenchKeys,
    contract_accounts: &[Name],
) {
    let genesis_block_num = 100u32;
    let genesis_slot = BlockSlot::new(10_000);
    let chain_id = spec.network.chain_id;
    let fin_policy_digest = keys.finalizer_policy.digest().expect("policy digest");
    let active_proposer_policy = ProposerPolicy {
        proposal_time: genesis_slot,
        proposer_schedule: ProducerAuthoritySchedule {
            version: 1,
            producers: keys.producers.clone(),
        },
    };
    let mut prev_99 = [0u8; 32];
    prev_99[0..4].copy_from_slice(&99u32.to_be_bytes());
    let genesis_header = BlockHeader {
        timestamp: genesis_slot,
        producer: keys.producers[0].producer_name,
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
            .expect("finality ext"),
        ],
    };
    let genesis_id = genesis_header.block_id().expect("genesis id");
    let core = FinalityCore::create_for_genesis_block(genesis_id, genesis_slot);
    let activated_features = [
        ProtocolFeature::PreactivateFeature,
        ProtocolFeature::OnlyBillFirstAuthorizer,
        ProtocolFeature::ForwardSetcode,
        ProtocolFeature::WtmsigBlockSignatures,
        ProtocolFeature::ActionReturnValue,
        ProtocolFeature::ConfigurableWasmLimits,
        ProtocolFeature::Savanna,
    ];
    let activated_set: BTreeSet<Checksum256> = activated_features
        .iter()
        .map(|f| f.default_digest())
        .collect();
    let bootstrap = SavannaBootstrapState {
        block_id: genesis_id,
        header: genesis_header,
        activated_protocol_features: activated_set,
        core,
        active_finalizer_policy: keys.finalizer_policy.clone(),
        active_proposer_policy,
        latest_proposed_proposer_policy: None,
        latest_pending_proposer_policy: None,
        proposed_finalizer_policies: vec![],
        pending_finalizer_policy: None,
        latest_qc_claim_block_active_finalizer_policy: None,
        finalizer_policy_generation: keys.finalizer_policy.generation,
        last_pending_finalizer_policy_digest: fin_policy_digest,
        last_pending_finalizer_policy_start_timestamp: genesis_slot,
    };

    let raw_bs = encode_v8_savanna_state_bytes(&bootstrap, genesis_block_num);
    state
        .put_slot(StorageSlot::BlockState, SINGLETON_KEY.to_vec(), raw_bs)
        .expect("put block_state");
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: antelope_state::types::ProducerAuthoritySchedule {
                version: 1,
                producers: vec![],
            },
            configuration: bench_chain_config(),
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
        .expect("put gp");
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: activated_features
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
        .expect("put ps");
    state
        .put_dynamic_global_property(&DynamicGlobalPropertyRow {
            global_action_sequence: 1,
        })
        .expect("put dgp");
    state
        .put_resource_limits_config(&ResourceLimitsConfigRow {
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
                max: 4_194_304 * 172_800,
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
        .expect("put rl cfg");
    state
        .put_resource_limits_state(&ResourceLimitsStateRow {
            average_block_net_usage: UsageAccumulator {
                last_ordinal: genesis_block_num,
                value_ex: 0,
                consumed: 0,
            },
            average_block_cpu_usage: UsageAccumulator {
                last_ordinal: genesis_block_num,
                value_ex: 0,
                consumed: 0,
            },
            pending_net_usage: 0,
            pending_cpu_usage: 0,
            total_net_weight: 1_000_000,
            total_cpu_weight: 1_000_000,
            total_ram_bytes: 64 * 1024 * 1024,
            virtual_net_limit: 4_194_304 * 172_800,
            virtual_cpu_limit: 200_000 * 172_800,
        })
        .expect("put rl state");
    state
        .put_block_summary(
            genesis_block_num as u16,
            &BlockSummaryRow {
                block_id: *genesis_id.as_bytes(),
            },
        )
        .expect("put block_summary");

    seed_account(state, EOSIO_ACCOUNT, &keys.user_pk, true);
    seed_account(state, n("prod.a"), &keys.user_pk, false);
    seed_account(state, n("benchuser"), &keys.user_pk, false);
    for &acct in contract_accounts {
        seed_account(state, acct, &keys.user_pk, false);
    }
}

fn build_mem_controller(
    spec: &ChainSpec,
    keys: &BenchKeys,
    contract_accounts: &[Name],
    tier: ExecutionTier,
) -> SavannaChainController<MemBackend> {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    init_chain_state(&mut state, spec, keys, contract_accounts);
    SavannaChainController::from_chain_state_with_tier(spec.clone(), state, tier)
        .expect("init MemBackend controller")
}

fn build_mdbx_controller(
    dir: &Path,
    spec: &ChainSpec,
    keys: &BenchKeys,
    contract_accounts: &[Name],
    tier: ExecutionTier,
) -> SavannaChainController<MdbxBackend> {
    let mut state =
        ChainState::open_mdbx(dir, DurabilityMode::NoMetaSync, ReversibleLimits::default())
            .expect("open MdbxBackend");
    init_chain_state(&mut state, spec, keys, contract_accounts);
    SavannaChainController::from_chain_state_with_tier(spec.clone(), state, tier)
        .expect("init MdbxBackend controller")
}

fn mk_setcode_action(account: Name, wasm: &[u8]) -> Action {
    let mut w = FcWriter::new();
    account.fc_encode(&mut w).expect("encode");
    w.write_u8(0);
    w.write_u8(0);
    w.write_bytes(wasm).expect("encode");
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

fn build_packed_tx<B: FinalizedBackend>(
    ctrl: &SavannaChainController<B>,
    spec: &ChainSpec,
    actions: Vec<Action>,
    signer: Option<&PrivateKey>,
) -> PackedTransaction {
    let head_id = ctrl.header_state().block_id();
    let head_slot = ctrl.header_state().timestamp();
    let head_sec = spec.timing.slot_to_timestamp_ms(head_slot).expect("ms") / 1000;
    let exp = u32::try_from((head_sec + 600).max(0)).expect("exp");
    let mut header = TransactionHeader {
        expiration: exp,
        ref_block_num: 0,
        ref_block_prefix: 0,
        max_net_usage_words: VarUint32(0),
        max_cpu_usage_ms: 0,
        delay_sec: VarUint32(0),
    };
    header.set_reference_block(&head_id);
    let trx = Transaction {
        header,
        context_free_actions: vec![],
        actions,
        transaction_extensions: vec![],
    };
    let signatures = match signer {
        Some(sk) => {
            let digest = trx
                .sig_digest(&spec.network.chain_id, &[])
                .expect("sig digest");
            vec![sk.sign_digest(&digest).expect("sign tx")]
        }
        None => vec![],
    };
    PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: trx,
            signatures,
            context_free_data: vec![],
        },
        CompressionType::None,
    )
    .expect("pack tx")
}

fn build_strong_qc_for_head_with_proof<B: FinalizedBackend>(
    ctrl: &SavannaChainController<B>,
    keys: &BenchKeys,
) -> (Qc, VerifiedQcProof) {
    let hs = ctrl.header_state();
    let block_num = hs.block_num();
    let block_id = hs.block_id();
    let policies = hs
        .get_finalizer_policies(block_num)
        .expect("finalizer policies");
    let mut agg = AggregatingQc::new(
        policies.finality_digest,
        Arc::clone(&policies.active_policy),
        policies.pending_policy.clone(),
    )
    .expect("AggregatingQc");
    for sk in keys
        .finalizer_keys
        .iter()
        .take(FINALIZER_THRESHOLD as usize)
    {
        let sig = bls_sign_vote(sk, &policies.finality_digest, true).expect("sign BLS vote");
        let vm = VoteMessage {
            block_id,
            strong: true,
            finalizer_key: sk.public_key(),
            sig,
        };
        let out = agg.ingest_vote(&vm).expect("ingest vote");
        assert!(matches!(out, VoteIngestOutcome::Accepted { .. }));
    }
    let qc = agg
        .get_best_qc(block_num)
        .expect("get_best_qc")
        .expect("quorum met");
    let proof = verify_qc_returning_proof(&qc, &policies).expect("verify assembled QC");
    (qc, proof)
}

fn build_strong_qc_for_head<B: FinalizedBackend>(
    ctrl: &SavannaChainController<B>,
    keys: &BenchKeys,
) -> Qc {
    build_strong_qc_for_head_with_proof(ctrl, keys).0
}

// =============================================================================
// Benchmark Specification & Measurement Helpers
// =============================================================================

struct WorkloadDef {
    name: &'static str,
    account: Name,
    wasm: Vec<u8>,
    needs_seed: bool,
    pass_seq_data: bool,
    txs_per_block: usize,
    block_samples: usize,
    iso_warmup: usize,
    iso_samples: usize,
    iso_inner: usize,
    fresh_iso_backend: bool,
    spring_oc_us: f64,
    spring_jit_us: f64,
    spring_interp_us: f64,
}

struct FullBenchResult {
    name: &'static str,
    txs_per_block: usize,
    // Isolated VM (WasmEngine + HostRuntime<InMemoryHostBackend>)
    iso_wasmi_us: f64,
    iso_winch_us: f64,
    iso_cl_us: f64,
    // Full SavannaChainController::apply_block_detailed `trx_exec_us / N` (incl. inline K1 sig recovery)
    ctrl_wasmi_us: f64,
    ctrl_winch_us: f64,
    ctrl_cl_us: f64,
    // Subset of `trx_exec_us / N` spent inside `WasmEngine::execute` (incl. `ApplyHostBackend` -> `ChainState`)
    ctrl_vm_cl_us: f64,
    // Full SavannaChainController::apply_block_detailed `total_us / N` (incl. header/sig/SHiP/commit)
    total_cl_us: f64,
    // MdbxBackend (`NoMetaSync`) `trx_exec_us / N` on Winch & Cranelift
    mdbx_winch_us: f64,
    mdbx_cl_us: f64,
    // Full SavannaChainController::apply_block_detailed_with_hints (off-thread PreRecoveryPool)
    hints_cl_trx_us: f64,
    hints_cl_total_us: f64,
    prerecover_pool_us_per_tx: f64,
    // Bare-metal Spring v1.2.2 reference baselines (`phase0-cpu-profile-targets.md`)
    spring_oc_us: f64,
    spring_jit_us: f64,
    spring_interp_us: f64,
}

fn median(vals: &mut [f64]) -> f64 {
    vals.sort_by(|a, b| a.total_cmp(b));
    vals[vals.len() / 2]
}

fn bench_median_us<F>(warmup: usize, samples: usize, inner_iters: usize, mut run: F) -> f64
where
    F: FnMut(),
{
    for _ in 0..warmup {
        run();
    }
    let mut timings = Vec::with_capacity(samples);
    for _ in 0..samples {
        let t0 = Instant::now();
        for _ in 0..inner_iters {
            run();
        }
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        timings.push(elapsed_us / (inner_iters as f64));
    }
    median(&mut timings)
}

fn measure_isolated_vm(
    wl: &WorkloadDef,
    wasmi: &WasmiEngine,
    winch: &WasmtimeEngine,
    cranelift: &WasmtimeEngine,
) -> (f64, f64, f64) {
    let whitelisted = whitelisted_intrinsics_for_mask(FEAT_ALL);
    let rw_wasmi = WasmFrontend::for_wasmi()
        .validate_and_rewrite(
            sha256(&wl.wasm),
            &wl.wasm,
            ValidationMode::Apply,
            &WasmConfig::SPRING_DEFAULT,
            &whitelisted,
        )
        .expect("rewrite wasmi");
    let rw_compiled = WasmFrontend::for_in_module_softfloat()
        .validate_and_rewrite(
            sha256(&wl.wasm),
            &wl.wasm,
            ValidationMode::Apply,
            &WasmConfig::SPRING_DEFAULT,
            &whitelisted,
        )
        .expect("rewrite compiled");

    let prep_wasmi = wasmi.prepare(&rw_wasmi).expect("prepare wasmi");
    let prep_winch = winch.prepare(&rw_compiled).expect("prepare winch");
    let prep_cl = cranelift.prepare(&rw_compiled).expect("prepare cranelift");
    assert_eq!(prep_winch.compiled_tier(), WasmtimeTier::WinchBaseline);
    assert_eq!(
        prep_cl.compiled_tier(),
        WasmtimeTier::CraneliftOptimizing,
        "Workload `{}` Cranelift fell back to Winch ({:?}) — build `antelope-cranelift-compiler` in --release first!",
        wl.name,
        prep_cl.fallback_reason()
    );

    let inv = ApplyInvocation {
        receiver: wl.account,
        code: wl.account,
        action: n("bench"),
        max_pages: WasmConfig::SPRING_DEFAULT.max_pages,
        max_call_depth: WasmConfig::SPRING_DEFAULT.max_call_depth,
        deadline_us: 30_000_000,
    };

    let make_backend = || -> InMemoryHostBackend {
        let mut b = InMemoryHostBackend::new(wl.account);
        if wl.needs_seed {
            let table = Name::from_raw(1);
            let payload = [0x42u8; 100];
            for id in 0..200u64 {
                b.db_store_i64(wl.account, table, wl.account, id, &payload)
                    .expect("seed primary");
                if wl.name == "db-iget" {
                    b.db_sec_store(
                        wl.account,
                        table,
                        wl.account,
                        id,
                        DbSecondaryKey::Idx64(id * 5),
                    )
                    .expect("seed secondary");
                }
            }
        }
        b
    };

    let run_tier = |exec: &mut dyn FnMut(&mut HostRuntime<InMemoryHostBackend>)| -> f64 {
        if wl.fresh_iso_backend {
            bench_median_us(wl.iso_warmup, wl.iso_samples, wl.iso_inner, || {
                let mut rt = HostRuntime::new(make_backend());
                exec(&mut rt);
            })
        } else {
            let mut rt = HostRuntime::new(make_backend());
            bench_median_us(wl.iso_warmup, wl.iso_samples, wl.iso_inner, || {
                exec(&mut rt);
            })
        }
    };

    let wasmi_us = run_tier(&mut |rt| {
        let out = wasmi.execute(&prep_wasmi, &inv, rt).expect("wasmi exec");
        assert_eq!(out, ExecutionOutcome::Completed, "{} (iso wasmi)", wl.name);
    });
    let winch_us = run_tier(&mut |rt| {
        let out = winch.execute(&prep_winch, &inv, rt).expect("winch exec");
        assert_eq!(out, ExecutionOutcome::Completed, "{} (iso winch)", wl.name);
    });
    let cl_us = run_tier(&mut |rt| {
        let out = cranelift.execute(&prep_cl, &inv, rt).expect("cl exec");
        assert_eq!(out, ExecutionOutcome::Completed, "{} (iso cl)", wl.name);
    });
    (wasmi_us, winch_us, cl_us)
}

fn build_workloads() -> Vec<WorkloadDef> {
    vec![
        WorkloadDef {
            name: "noop",
            account: n("b.noop"),
            wasm: build_noop_wasm(),
            needs_seed: false,
            pass_seq_data: false,
            txs_per_block: 25,
            block_samples: 11,
            iso_warmup: 30,
            iso_samples: 11,
            iso_inner: 300,
            fresh_iso_backend: false,
            spring_oc_us: 38.3,
            spring_jit_us: 34.4,
            spring_interp_us: 57.4,
        },
        WorkloadDef {
            name: "noop50",
            account: n("b.noopimp"),
            wasm: build_noop_50_imports_wasm(),
            needs_seed: false,
            pass_seq_data: false,
            txs_per_block: 25,
            block_samples: 11,
            iso_warmup: 30,
            iso_samples: 11,
            iso_inner: 200,
            fresh_iso_backend: false,
            spring_oc_us: 38.3,
            spring_jit_us: 34.4,
            spring_interp_us: 57.4,
        },
        WorkloadDef {
            name: "db-ins",
            account: n("b.dbins"),
            wasm: build_db_ins_wasm(),
            needs_seed: false,
            pass_seq_data: true,
            txs_per_block: 20,
            block_samples: 11,
            iso_warmup: 15,
            iso_samples: 11,
            iso_inner: 50,
            fresh_iso_backend: true,
            spring_oc_us: 46.0,
            spring_jit_us: 68.2,
            spring_interp_us: 277.6,
        },
        WorkloadDef {
            name: "db-get",
            account: n("b.dbget"),
            wasm: build_db_get_wasm(),
            needs_seed: true,
            pass_seq_data: false,
            txs_per_block: 20,
            block_samples: 11,
            iso_warmup: 15,
            iso_samples: 11,
            iso_inner: 50,
            fresh_iso_backend: false,
            spring_oc_us: 36.6,
            spring_jit_us: 95.7,
            spring_interp_us: 623.9,
        },
        WorkloadDef {
            name: "db-iget",
            account: n("b.dbiget"),
            wasm: build_db_iget_wasm(),
            needs_seed: true,
            pass_seq_data: false,
            txs_per_block: 20,
            block_samples: 11,
            iso_warmup: 15,
            iso_samples: 11,
            iso_inner: 50,
            fresh_iso_backend: false,
            spring_oc_us: 51.8,
            spring_jit_us: 113.8,
            spring_interp_us: 552.4,
        },
        WorkloadDef {
            name: "sha256",
            account: n("b.shahash"),
            wasm: build_sha256_wasm(),
            needs_seed: false,
            pass_seq_data: false,
            txs_per_block: 20,
            block_samples: 11,
            iso_warmup: 15,
            iso_samples: 11,
            iso_inner: 50,
            fresh_iso_backend: false,
            spring_oc_us: 158.8,
            spring_jit_us: 236.4,
            spring_interp_us: 1_183.5,
        },
        WorkloadDef {
            name: "recover",
            account: n("b.recov"),
            wasm: build_recover_wasm(),
            needs_seed: false,
            pass_seq_data: false,
            txs_per_block: 8,
            block_samples: 9,
            iso_warmup: 5,
            iso_samples: 11,
            iso_inner: 10,
            fresh_iso_backend: false,
            spring_oc_us: 183.3,
            spring_jit_us: 223.3,
            spring_interp_us: 324.4,
        },
        WorkloadDef {
            name: "cpu",
            account: n("b.cpu"),
            wasm: build_cpu_wasm(),
            needs_seed: false,
            pass_seq_data: false,
            txs_per_block: 8,
            block_samples: 9,
            iso_warmup: 5,
            iso_samples: 11,
            iso_inner: 10,
            fresh_iso_backend: false,
            spring_oc_us: 298.0,
            spring_jit_us: 2_192.5,
            spring_interp_us: 12_491.4,
        },
        WorkloadDef {
            name: "mem (wasm)",
            account: n("b.mem"),
            wasm: build_mem_wasm_loop(),
            needs_seed: false,
            pass_seq_data: false,
            txs_per_block: 10,
            block_samples: 9,
            iso_warmup: 5,
            iso_samples: 11,
            iso_inner: 10,
            fresh_iso_backend: false,
            spring_oc_us: 185.6,
            spring_jit_us: 779.0,
            spring_interp_us: 8_355.9,
        },
        WorkloadDef {
            name: "fpu",
            account: n("b.fpu"),
            wasm: build_fpu_wasm(),
            needs_seed: false,
            pass_seq_data: false,
            txs_per_block: 5,
            block_samples: 9,
            iso_warmup: 3,
            iso_samples: 9,
            iso_inner: 3,
            fresh_iso_backend: false,
            spring_oc_us: 3_740.4,
            spring_jit_us: 14_425.9,
            spring_interp_us: 121_704.6,
        },
    ]
}

fn produce_setup_blocks(
    producer: &mut SavannaChainController<MemBackend>,
    spec: &ChainSpec,
    keys: &BenchKeys,
    workloads: &[WorkloadDef],
) -> Vec<Vec<u8>> {
    let signer = keys.block_signer();
    let mut raw_blocks = Vec::new();
    let mut next_slot = producer.header_state().timestamp().as_u32() + 1;

    // Block 1: deploy all 10 benchmark contracts via real signed `eosio::setcode` transactions.
    let setcode_txs: Vec<PackedTransaction> = workloads
        .iter()
        .map(|wl| {
            build_packed_tx(
                producer,
                spec,
                vec![mk_setcode_action(wl.account, &wl.wasm)],
                Some(&keys.user_sk),
            )
        })
        .collect();
    let b1 = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(next_slot),
                expected_producer: Some(n("prod.a")),
                candidate_transactions: setcode_txs,
                qc: None,
                qc_proof: None,
                additional_protocol_feature_activations: vec![],
                production_deadline: None,
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
            },
            &signer,
            None,
        )
        .expect("produce setcode block");
    assert_eq!(
        b1.detailed.outcome.transactions_applied as usize,
        workloads.len()
    );
    raw_blocks.push(b1.raw_signed_block);
    next_slot += 1;

    // Block 2: seed 200 rows into `b.dbget` and `b.dbiget` via real signed `seed` actions + strong QC.
    let qc1 = build_strong_qc_for_head(producer, keys);
    let seed_txs: Vec<PackedTransaction> = workloads
        .iter()
        .filter(|wl| wl.needs_seed)
        .map(|wl| {
            build_packed_tx(
                producer,
                spec,
                vec![Action {
                    account: wl.account,
                    name: n("seed"),
                    authorization: vec![PermissionLevel {
                        actor: n("benchuser"),
                        permission: well_known_name("active"),
                    }],
                    data: vec![],
                }],
                Some(&keys.user_sk),
            )
        })
        .collect();
    let b2 = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(next_slot),
                expected_producer: Some(n("prod.a")),
                candidate_transactions: seed_txs,
                qc: Some(qc1),
                qc_proof: None,
                additional_protocol_feature_activations: vec![],
                production_deadline: None,
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
            },
            &signer,
            None,
        )
        .expect("produce seed block");
    assert_eq!(b2.detailed.outcome.transactions_applied, 2);
    raw_blocks.push(b2.raw_signed_block);
    next_slot += 1;

    // Blocks 3 & 4: two empty Savanna blocks with strong QCs to advance 2-chain LIB past block 2,
    // flushing all deployed WASM bytecodes and 200 seeded DB rows irreversibly into persistent MDBX!
    for _ in 0..2 {
        let qc = build_strong_qc_for_head(producer, keys);
        let b = producer
            .produce_block(
                ProduceBlockRequest {
                    slot: BlockSlot::new(next_slot),
                    expected_producer: Some(n("prod.a")),
                    candidate_transactions: vec![],
                    qc: Some(qc),
                    qc_proof: None,
                    additional_protocol_feature_activations: vec![],
                    production_deadline: None,
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                },
                &signer,
                None,
            )
            .expect("produce finality advance block");
        raw_blocks.push(b.raw_signed_block);
        next_slot += 1;
    }

    assert!(
        producer.head().last_irreversible_block_num >= 102,
        "setup blocks must be finalized (LIB={})",
        producer.head().last_irreversible_block_num
    );
    raw_blocks
}

struct ProducedWorkloadBatch {
    raw_blocks: Vec<Vec<u8>>,
    expected_mroots: Vec<Checksum256>,
    qc_proofs: Vec<Option<VerifiedQcProof>>,
    produce_ms: Vec<f64>,
}

fn produce_workload_blocks_with_proofs(
    producer: &mut SavannaChainController<MemBackend>,
    spec: &ChainSpec,
    keys: &BenchKeys,
    wl: &WorkloadDef,
    seq_counter: &mut u64,
    include_qc: bool,
) -> ProducedWorkloadBatch {
    let signer = keys.block_signer();
    // 1 warmup block + `wl.block_samples` timed blocks
    let total_blocks = 1 + wl.block_samples;
    let mut raw_blocks = Vec::with_capacity(total_blocks);
    let mut expected_action_mroots = Vec::with_capacity(total_blocks);
    let mut qc_proofs = Vec::with_capacity(total_blocks);
    let mut produce_ms = Vec::with_capacity(wl.block_samples);

    for blk_idx in 0..total_blocks {
        let next_slot = BlockSlot::new(producer.header_state().timestamp().as_u32() + 1);
        let (qc, qc_proof) = if include_qc {
            let (q, p) = build_strong_qc_for_head_with_proof(producer, keys);
            (Some(q), Some(p))
        } else {
            (None, None)
        };
        let mut txs = Vec::with_capacity(wl.txs_per_block);
        for _ in 0..wl.txs_per_block {
            let seq = *seq_counter;
            *seq_counter += 1;
            let data = if wl.pass_seq_data {
                (seq * 20).to_le_bytes().to_vec()
            } else {
                seq.to_le_bytes().to_vec()
            };
            let act = Action {
                account: wl.account,
                name: n("bench"),
                authorization: vec![PermissionLevel {
                    actor: n("benchuser"),
                    permission: well_known_name("active"),
                }],
                data,
            };
            txs.push(build_packed_tx(
                producer,
                spec,
                vec![act],
                Some(&keys.user_sk),
            ));
        }
        let t0 = Instant::now();
        let produced = producer
            .produce_block(
                ProduceBlockRequest {
                    slot: next_slot,
                    expected_producer: Some(n("prod.a")),
                    candidate_transactions: txs,
                    qc,
                    qc_proof: None,
                    additional_protocol_feature_activations: vec![],
                    production_deadline: None,
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                },
                &signer,
                None,
            )
            .unwrap_or_else(|e| panic!("produce block for `{}` failed: {e:?}", wl.name));
        let dt_ms = t0.elapsed().as_secs_f64() * 1_000.0;
        assert_eq!(
            produced.detailed.outcome.transactions_applied as usize, wl.txs_per_block,
            "`{}`: all candidate txs must be included (rejected={:?})",
            wl.name, produced.rejected_transactions
        );
        if blk_idx > 0 {
            produce_ms.push(dt_ms);
        }
        expected_action_mroots.push(produced.detailed.outcome.action_mroot);
        qc_proofs.push(qc_proof);
        raw_blocks.push(produced.raw_signed_block);
    }

    ProducedWorkloadBatch {
        raw_blocks,
        expected_mroots: expected_action_mroots,
        qc_proofs,
        produce_ms,
    }
}

fn produce_workload_blocks(
    producer: &mut SavannaChainController<MemBackend>,
    spec: &ChainSpec,
    keys: &BenchKeys,
    wl: &WorkloadDef,
    seq_counter: &mut u64,
    include_qc: bool,
) -> (Vec<Vec<u8>>, Vec<Checksum256>, Vec<f64>) {
    let batch =
        produce_workload_blocks_with_proofs(producer, spec, keys, wl, seq_counter, include_qc);
    (batch.raw_blocks, batch.expected_mroots, batch.produce_ms)
}

struct ReplayTimings {
    trx_exec_us_per_tx: f64,
    wasm_exec_us_per_tx: f64,
    total_us_per_tx: f64,
    block_total_ms: f64,
}

fn replay_workload_blocks<B: FinalizedBackend + Send>(
    ctrl: &mut SavannaChainController<B>,
    raw_blocks: &[Vec<u8>],
    expected_mroots: &[Checksum256],
    txs_per_block: usize,
    label: &str,
) -> ReplayTimings {
    let mut trx_samples = Vec::with_capacity(raw_blocks.len().saturating_sub(1));
    let mut wasm_samples = Vec::with_capacity(raw_blocks.len().saturating_sub(1));
    let mut total_samples = Vec::with_capacity(raw_blocks.len().saturating_sub(1));
    let mut blk_ms_samples = Vec::with_capacity(raw_blocks.len().saturating_sub(1));

    for (idx, (raw, expected_mroot)) in raw_blocks.iter().zip(expected_mroots.iter()).enumerate() {
        let t0 = Instant::now();
        let res = ctrl
            .apply_block_detailed(raw)
            .unwrap_or_else(|e| panic!("{label}: apply_block_detailed failed at blk {idx}: {e:?}"));
        let wall_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        assert_eq!(
            res.outcome.transactions_applied as usize, txs_per_block,
            "{label}: tx count mismatch"
        );
        assert_eq!(
            res.outcome.action_mroot, *expected_mroot,
            "{label}: cross-tier action_mroot divergence at block {idx}!"
        );
        // Block 0 warms `PreparedCache` (cold WASM validate/rewrite/prepare); record blocks 1..N.
        if idx > 0 {
            assert_eq!(
                res.profile.wasm_cache_misses, 0,
                "{label}: expected 100% WASM cache hit on warm block {idx}"
            );
            trx_samples.push(res.profile.trx_exec_us as f64 / (txs_per_block as f64));
            wasm_samples.push(res.profile.wasm_exec_us as f64 / (txs_per_block as f64));
            total_samples.push(wall_us / (txs_per_block as f64));
            blk_ms_samples.push(wall_us / 1_000.0);
        }
    }

    ReplayTimings {
        trx_exec_us_per_tx: median(&mut trx_samples),
        wasm_exec_us_per_tx: median(&mut wasm_samples),
        total_us_per_tx: median(&mut total_samples),
        block_total_ms: median(&mut blk_ms_samples),
    }
}

struct HintsReplayTimings {
    trx_exec_us_per_tx: f64,
    total_us_per_tx: f64,
    block_total_ms: f64,
    prerecover_block_ms: f64,
    prerecover_us_per_tx: f64,
}

#[allow(clippy::too_many_arguments)]
fn replay_workload_blocks_with_hints<B: FinalizedBackend + Send>(
    ctrl: &mut SavannaChainController<B>,
    pool: &PreRecoveryPool,
    spec: &ChainSpec,
    raw_blocks: &[Vec<u8>],
    expected_mroots: &[Checksum256],
    qc_proofs: Option<&[Option<VerifiedQcProof>]>,
    txs_per_block: usize,
    label: &str,
) -> HintsReplayTimings {
    let chain_id = ctrl.chain_id();
    let mut trx_samples = Vec::with_capacity(raw_blocks.len().saturating_sub(1));
    let mut total_samples = Vec::with_capacity(raw_blocks.len().saturating_sub(1));
    let mut blk_ms_samples = Vec::with_capacity(raw_blocks.len().saturating_sub(1));
    let mut prerecover_ms_samples = Vec::with_capacity(raw_blocks.len().saturating_sub(1));
    let mut prerecover_us_samples = Vec::with_capacity(raw_blocks.len().saturating_sub(1));

    for (idx, (raw, expected_mroot)) in raw_blocks.iter().zip(expected_mroots.iter()).enumerate() {
        let p_t0 = Instant::now();
        let pre_block = pool
            .pre_recover_block_raw(chain_id, spec, raw)
            .unwrap_or_else(|e| {
                panic!("{label}: pre_recover_block_raw failed at blk {idx}: {e:?}")
            });
        let pre_us = p_t0.elapsed().as_secs_f64() * 1_000_000.0;
        assert_eq!(
            pre_block.recovered_count(),
            txs_per_block,
            "{label}: expected 100% pre-recovery hit rate at blk {idx}"
        );
        let qc_proof = qc_proofs.and_then(|ps| ps[idx].as_ref());

        let t0 = Instant::now();
        let res = ctrl
            .apply_block_detailed_with_hints(raw, qc_proof, Some(&pre_block))
            .unwrap_or_else(|e| {
                panic!("{label}: apply_block_detailed_with_hints failed at blk {idx}: {e:?}")
            });
        let wall_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        assert_eq!(
            res.outcome.transactions_applied as usize, txs_per_block,
            "{label}: tx count mismatch"
        );
        assert_eq!(
            res.outcome.action_mroot, *expected_mroot,
            "{label}: PreRecoveredBlock action_mroot divergence vs sync at block {idx}!"
        );
        if idx > 0 {
            assert_eq!(
                res.profile.wasm_cache_misses, 0,
                "{label}: expected 100% WASM cache hit on warm block {idx}"
            );
            trx_samples.push(res.profile.trx_exec_us as f64 / (txs_per_block as f64));
            total_samples.push(wall_us / (txs_per_block as f64));
            blk_ms_samples.push(wall_us / 1_000.0);
            prerecover_ms_samples.push(pre_us / 1_000.0);
            prerecover_us_samples.push(pre_us / (txs_per_block as f64));
        }
    }

    HintsReplayTimings {
        trx_exec_us_per_tx: median(&mut trx_samples),
        total_us_per_tx: median(&mut total_samples),
        block_total_ms: median(&mut blk_ms_samples),
        prerecover_block_ms: median(&mut prerecover_ms_samples),
        prerecover_us_per_tx: median(&mut prerecover_us_samples),
    }
}

fn main() {
    let skip_mdbx = std::env::args().any(|a| a == "--skip-mdbx");
    let spec = bench_chain_spec();
    let keys = BenchKeys::new();
    let workloads = build_workloads();
    let contract_accounts: Vec<Name> = workloads.iter().map(|w| w.account).collect();

    println!(
        "=============================================================================================================="
    );
    println!(
        "  antelope-rust vs. AntelopeIO/spring (v1.2.2) — Full SavannaChainController End-to-End Performance Suite"
    );
    println!(
        "=============================================================================================================="
    );
    println!(
        "Config: 200 ms Savanna chain, {}-finalizer ({}-of-{}) BLS12-381 policy, release build, 0 unsafe in chain crate.",
        FINALIZER_COUNT, FINALIZER_THRESHOLD, FINALIZER_COUNT
    );
    println!();

    // -------------------------------------------------------------------------
    // 1. Isolated VM Engines (exact baseline reference for overhead decomposition)
    // -------------------------------------------------------------------------
    let wasm_cfg = WasmConfig::SPRING_DEFAULT;
    let wasmi_eng = WasmiEngine::new(WasmiEngineConfig::default(), &wasm_cfg).expect("wasmi");
    let winch_eng = WasmtimeEngine::winch(&wasm_cfg).expect("winch");
    let mut cl_cfg = WasmtimeEngineConfig::cranelift_for(&wasm_cfg);
    cl_cfg.cranelift.compile_timeout_ms = 10_000;
    let cl_eng = WasmtimeEngine::new(cl_cfg, &wasm_cfg).expect("cranelift");

    // -------------------------------------------------------------------------
    // 2. Construct Producer + Validating Controllers across All Tiers & Backends
    // -------------------------------------------------------------------------
    let mut producer = build_mem_controller(&spec, &keys, &contract_accounts, ExecutionTier::Winch);
    let mut val_wasmi =
        build_mem_controller(&spec, &keys, &contract_accounts, ExecutionTier::Wasmi);
    let mut val_winch =
        build_mem_controller(&spec, &keys, &contract_accounts, ExecutionTier::Winch);
    let mut val_cl =
        build_mem_controller(&spec, &keys, &contract_accounts, ExecutionTier::Cranelift);
    let mut val_cl_hints =
        build_mem_controller(&spec, &keys, &contract_accounts, ExecutionTier::Cranelift);
    let pre_pool = PreRecoveryPool::with_default_workers();

    let mdbx_winch_dir = TempDirGuard::new("winch");
    let mdbx_cl_dir = TempDirGuard::new("cranelift");
    let mut val_mdbx_winch = (!skip_mdbx).then(|| {
        build_mdbx_controller(
            mdbx_winch_dir.path(),
            &spec,
            &keys,
            &contract_accounts,
            ExecutionTier::Winch,
        )
    });
    let mut val_mdbx_cl = (!skip_mdbx).then(|| {
        build_mdbx_controller(
            mdbx_cl_dir.path(),
            &spec,
            &keys,
            &contract_accounts,
            ExecutionTier::Cranelift,
        )
    });

    // Deploy all 10 contracts + seed 200 rows into `b.dbget`/`b.dbiget` + finalize LIB to MDBX.
    let setup_blocks = produce_setup_blocks(&mut producer, &spec, &keys, &workloads);
    for raw in &setup_blocks {
        let r_wasmi = val_wasmi.apply_block_detailed(raw).expect("setup wasmi");
        let r_winch = val_winch.apply_block_detailed(raw).expect("setup winch");
        let r_cl = val_cl.apply_block_detailed(raw).expect("setup cranelift");
        let pre_setup = pre_pool
            .pre_recover_block_raw(val_cl_hints.chain_id(), &spec, raw)
            .expect("setup pre_recover");
        let r_cl_hints = val_cl_hints
            .apply_block_detailed_with_hints(raw, None, Some(&pre_setup))
            .expect("setup cranelift hints");
        assert_eq!(r_wasmi.outcome.action_mroot, r_winch.outcome.action_mroot);
        assert_eq!(r_wasmi.outcome.action_mroot, r_cl.outcome.action_mroot);
        assert_eq!(
            r_wasmi.outcome.action_mroot,
            r_cl_hints.outcome.action_mroot
        );
        if let Some(c) = val_mdbx_winch.as_mut() {
            let r = c.apply_block_detailed(raw).expect("setup mdbx winch");
            assert_eq!(r.outcome.action_mroot, r_wasmi.outcome.action_mroot);
        }
        if let Some(c) = val_mdbx_cl.as_mut() {
            let r = c.apply_block_detailed(raw).expect("setup mdbx cl");
            assert_eq!(r.outcome.action_mroot, r_wasmi.outcome.action_mroot);
        }
    }

    // -------------------------------------------------------------------------
    // 3. Measure Baseline Pure-Rust K1 Sig Recovery, SHA-256 (64 KiB), & 15/21 BLS QC
    // -------------------------------------------------------------------------
    let sample_signed_tx = build_packed_tx(
        &val_winch,
        &spec,
        vec![Action {
            account: n("b.noop"),
            name: n("bench"),
            authorization: vec![PermissionLevel {
                actor: n("benchuser"),
                permission: well_known_name("active"),
            }],
            data: 1u64.to_le_bytes().to_vec(),
        }],
        Some(&keys.user_sk),
    );
    let sample_trx = sample_signed_tx.unpack_transaction().expect("unpack");
    let k1_sig_recovery_us = bench_median_us(10, 15, 25, || {
        let rec = recover_transaction_keys_for_spec(
            &sample_trx,
            &sample_signed_tx.signatures,
            &spec.network.chain_id,
            &[],
            false,
            &spec,
            val_winch.head().block_num + 1,
        )
        .expect("recover K1");
        assert_eq!(rec.len(), 1);
    });

    let sha_buf = vec![0xA5u8; 65_536];
    let sha256_64k_us = bench_median_us(20, 15, 100, || {
        let h = sha256(&sha_buf);
        std::hint::black_box(h);
    });

    let sample_qc = build_strong_qc_for_head(&val_winch, &keys);
    let sample_policies = val_winch
        .header_state()
        .get_finalizer_policies(sample_qc.block_num)
        .expect("policies");
    let bls_qc_verify_us = bench_median_us(3, 11, 3, || {
        verify_qc(&sample_qc, &sample_policies).expect("verify 15/21 BLS QC");
    });

    // -------------------------------------------------------------------------
    // 4. Execute All 10 Workloads End-to-End Across All Tiers & Backends
    // -------------------------------------------------------------------------
    let mut results = Vec::with_capacity(workloads.len());
    let mut seq_counter = 1u64;

    for wl in &workloads {
        let (iso_wasmi_us, iso_winch_us, iso_cl_us) =
            measure_isolated_vm(wl, &wasmi_eng, &winch_eng, &cl_eng);

        let (raw_blocks, expected_mroots, _prod_ms) =
            produce_workload_blocks(&mut producer, &spec, &keys, wl, &mut seq_counter, false);

        let r_wasmi = replay_workload_blocks(
            &mut val_wasmi,
            &raw_blocks,
            &expected_mroots,
            wl.txs_per_block,
            &format!("Mem+Wasmi/{}", wl.name),
        );
        let r_winch = replay_workload_blocks(
            &mut val_winch,
            &raw_blocks,
            &expected_mroots,
            wl.txs_per_block,
            &format!("Mem+Winch/{}", wl.name),
        );
        let r_cl = replay_workload_blocks(
            &mut val_cl,
            &raw_blocks,
            &expected_mroots,
            wl.txs_per_block,
            &format!("Mem+Cranelift/{}", wl.name),
        );
        let r_cl_hints = replay_workload_blocks_with_hints(
            &mut val_cl_hints,
            &pre_pool,
            &spec,
            &raw_blocks,
            &expected_mroots,
            None,
            wl.txs_per_block,
            &format!("Mem+Cranelift+PreRecover/{}", wl.name),
        );
        let mdbx_winch_us = match val_mdbx_winch.as_mut() {
            Some(c) => {
                replay_workload_blocks(
                    c,
                    &raw_blocks,
                    &expected_mroots,
                    wl.txs_per_block,
                    &format!("Mdbx+Winch/{}", wl.name),
                )
                .trx_exec_us_per_tx
            }
            None => f64::NAN,
        };
        let mdbx_cl_us = match val_mdbx_cl.as_mut() {
            Some(c) => {
                replay_workload_blocks(
                    c,
                    &raw_blocks,
                    &expected_mroots,
                    wl.txs_per_block,
                    &format!("Mdbx+Cranelift/{}", wl.name),
                )
                .trx_exec_us_per_tx
            }
            None => f64::NAN,
        };

        results.push(FullBenchResult {
            name: wl.name,
            txs_per_block: wl.txs_per_block,
            iso_wasmi_us,
            iso_winch_us,
            iso_cl_us,
            ctrl_wasmi_us: r_wasmi.trx_exec_us_per_tx,
            ctrl_winch_us: r_winch.trx_exec_us_per_tx,
            ctrl_cl_us: r_cl.trx_exec_us_per_tx,
            ctrl_vm_cl_us: r_cl.wasm_exec_us_per_tx,
            total_cl_us: r_cl.total_us_per_tx,
            mdbx_winch_us,
            mdbx_cl_us,
            hints_cl_trx_us: r_cl_hints.trx_exec_us_per_tx,
            hints_cl_total_us: r_cl_hints.total_us_per_tx,
            prerecover_pool_us_per_tx: r_cl_hints.prerecover_us_per_tx,
            spring_oc_us: wl.spring_oc_us,
            spring_jit_us: wl.spring_jit_us,
            spring_interp_us: wl.spring_interp_us,
        });
    }

    // Verify MDBX genuinely reused pooled RO transactions during real DB workloads!
    let mdbx_pool_summary = val_mdbx_winch.as_ref().map(|c| {
        let s = c.state().backend().ro_pool_stats();
        assert!(
            s.txns_renewed > 0,
            "MdbxBackend must reuse parked RO transactions during benchmark: {s:?}"
        );
        s
    });

    // =========================================================================
    // PRINT TABLE 1: Full End-to-End Controller Latency vs. Spring v1.2.2
    // =========================================================================
    println!(
        "TABLE 1 — Full End-to-End SavannaChainController::apply_block_detailed (`trx_exec_us / tx`, median us)"
    );
    println!(
        "  * Full Rust columns include INLINE K1 ECDSA tx signature recovery ({k1_sig_recovery_us:.1} us/tx)."
    );
    println!(
        "  * `CL ex-K1` subtracts inline K1 sig recovery to match Spring's off-thread sig-recovery `controller::log_applied` scope."
    );
    println!(
        "  * All 10 workloads verified bit-exact `action_mroot` across Wasmi == Winch == Cranelift == MDBX."
    );
    println!();
    println!(
        "{:<11} | {:>4} | {:>10} | {:>10} | {:>10} | {:>10} | {:>10} | {:>10} | {:>10} | {:>10} | {:>8}",
        "Workload",
        "Tx/B",
        "Wasmi(us)",
        "Winch(us)",
        "CL(us)",
        "CL ex-K1",
        "MDBX-CL",
        "Spring OC",
        "Spring JIT",
        "Spring Int",
        "exK1/OC"
    );
    println!("{}", "-".repeat(126));
    for r in &results {
        let cl_ex_k1 = (r.ctrl_cl_us - k1_sig_recovery_us).max(0.0);
        let ratio = cl_ex_k1 / r.spring_oc_us;
        let mdbx_str = if r.mdbx_cl_us.is_nan() {
            "skipped".to_string()
        } else {
            format!("{:.1}", r.mdbx_cl_us)
        };
        println!(
            "{:<11} | {:>4} | {:>10.1} | {:>10.1} | {:>10.1} | {:>10.1} | {:>10} | {:>10.1} | {:>10.1} | {:>10.1} | {:>7.2}x",
            r.name,
            r.txs_per_block,
            r.ctrl_wasmi_us,
            r.ctrl_winch_us,
            r.ctrl_cl_us,
            cl_ex_k1,
            mdbx_str,
            r.spring_oc_us,
            r.spring_jit_us,
            r.spring_interp_us,
            ratio
        );
    }

    // =========================================================================
    // PRINT TABLE 2: Exact Overhead Decomposition (Isolated VM vs Controller)
    // =========================================================================
    println!();
    println!(
        "TABLE 2 — Exact Overhead Decomposition (Isolated VM vs. Full Controller, Cranelift, median us/tx)"
    );
    println!(
        "  Ctrl VM     = `profile.wasm_exec_us / N` (Wasmtime CL + `ApplyHostBackend` over `ChainState`)."
    );
    println!(
        "  Ctrl Bookkp = `(Controller trx_exec_us/N - K1 sig recovery) - Ctrl VM` (undo + TaPoS/dedup + auth + billing + digests)."
    );
    println!();
    println!(
        "{:<11} | {:>9} | {:>9} | {:>9} | {:>9} | {:>9} | {:>11} | {:>10} | {:>10}",
        "Workload",
        "Iso Wasmi",
        "Iso Winch",
        "Iso CL",
        "Ctrl VM",
        "CL ex-K1",
        "Ctrl Bookkp",
        "BlkTot CL",
        "MDBX-Winch"
    );
    println!("{}", "-".repeat(110));
    for r in &results {
        let cl_ex_k1 = (r.ctrl_cl_us - k1_sig_recovery_us).max(0.0);
        let ctrl_bookkeep = cl_ex_k1 - r.ctrl_vm_cl_us;
        let mdbx_w_str = if r.mdbx_winch_us.is_nan() {
            "skipped".to_string()
        } else {
            format!("{:.1}", r.mdbx_winch_us)
        };
        println!(
            "{:<11} | {:>9.1} | {:>9.1} | {:>9.1} | {:>9.1} | {:>9.1} | {:>+11.1} | {:>10.1} | {:>10}",
            r.name,
            r.iso_wasmi_us,
            r.iso_winch_us,
            r.iso_cl_us,
            r.ctrl_vm_cl_us,
            cl_ex_k1,
            ctrl_bookkeep,
            r.total_cl_us,
            mdbx_w_str
        );
    }

    // =========================================================================
    // 5. Speculative Single-Tx Push (`push_transaction_speculative`)
    // =========================================================================
    println!();
    println!(
        "TABLE 3 — Single-Tx Speculative RPC Push (`SavannaChainController::push_transaction_speculative`, MemBackend, median us/tx)"
    );
    println!(
        "  Signed (`read_only=false`): Level-1/2 undo + TaPoS + dedup + K1 sig recovery + auth + VM + RAM/CPU/NET + rollback."
    );
    println!(
        "  Read-Only (`read_only=true`): Level-1/2 undo + unpack + ActionReceipt SHA-256 + VM + rollback (no K1 sig recovery)."
    );
    println!();
    println!(
        "{:<11} | {:>13} | {:>13} | {:>13} | {:>13} | {:>13}",
        "Workload", "Signed Winch", "Signed CL", "RO Wasmi", "RO Winch", "RO CL"
    );
    println!("{}", "-".repeat(88));
    for &(wl_name, acct_name, supports_ro, iters) in &[
        ("noop", "b.noop", true, 30usize),
        ("noop50", "b.noopimp", true, 30),
        ("db-ins", "b.dbins", false, 20),
        ("db-get", "b.dbget", true, 20),
        ("db-iget", "b.dbiget", true, 20),
        ("sha256", "b.shahash", true, 20),
        ("fpu", "b.fpu", true, 3),
    ] {
        let acct = n(acct_name);
        let signed_tx = build_packed_tx(
            &val_winch,
            &spec,
            vec![Action {
                account: acct,
                name: n("bench"),
                authorization: vec![PermissionLevel {
                    actor: n("benchuser"),
                    permission: well_known_name("active"),
                }],
                data: vec![],
            }],
            Some(&keys.user_sk),
        );
        let signed_winch_us = bench_median_us(3, 9, iters, || {
            let tr = val_winch
                .push_transaction_speculative(&signed_tx, false)
                .expect("spec signed winch");
            assert_eq!(tr.action_traces.len(), 1);
        });
        let signed_cl_us = bench_median_us(3, 9, iters, || {
            let tr = val_cl
                .push_transaction_speculative(&signed_tx, false)
                .expect("spec signed cl");
            assert_eq!(tr.action_traces.len(), 1);
        });
        if supports_ro {
            let ro_tx = build_packed_tx(
                &val_winch,
                &spec,
                vec![Action {
                    account: acct,
                    name: n("bench"),
                    authorization: vec![],
                    data: vec![],
                }],
                None,
            );
            let ro_wasmi_us = bench_median_us(3, 9, iters, || {
                let tr = val_wasmi
                    .push_transaction_speculative(&ro_tx, true)
                    .expect("spec ro wasmi");
                assert_eq!(tr.action_traces.len(), 1);
            });
            let ro_winch_us = bench_median_us(3, 9, iters, || {
                let tr = val_winch
                    .push_transaction_speculative(&ro_tx, true)
                    .expect("spec ro winch");
                assert_eq!(tr.action_traces.len(), 1);
            });
            let ro_cl_us = bench_median_us(3, 9, iters, || {
                let tr = val_cl
                    .push_transaction_speculative(&ro_tx, true)
                    .expect("spec ro cl");
                assert_eq!(tr.action_traces.len(), 1);
            });
            println!(
                "{:<11} | {:>13.1} | {:>13.1} | {:>13.1} | {:>13.1} | {:>13.1}",
                wl_name, signed_winch_us, signed_cl_us, ro_wasmi_us, ro_winch_us, ro_cl_us
            );
        } else {
            println!(
                "{:<11} | {:>13.1} | {:>13.1} | {:>13} | {:>13} | {:>13}",
                wl_name, signed_winch_us, signed_cl_us, "n/a (write)", "n/a (write)", "n/a (write)"
            );
        }
    }

    // =========================================================================
    // 6. Full Block-Apply & Block-Production Throughput (MemBackend vs MdbxBackend)
    // =========================================================================
    println!();
    println!(
        "TABLE 4 — Full Savanna Block Throughput (`produce_block` & `apply_block_detailed`, 50 signed txs/blk or 20/blk)"
    );
    println!(
        "  Includes full block decode, transaction_mroot, producer ECDSA sig, optional 15/21 BLS12-381 QC,"
    );
    println!(
        "  onblock, all signed txs, action_mroot, SavannaValidState, SHiP 19-table deltas, & commit_block."
    );
    println!();
    println!(
        "{:<22} | {:>4} | {:>9} | {:>9} | {:>9} | {:>9} | {:>9} | {:>9} | {:>9}",
        "Scenario",
        "Tx/B",
        "Prod(ms)",
        "Mem(ms)",
        "Mem blk/s",
        "Mem tx/s",
        "MDBX(ms)",
        "MDBX b/s",
        "MDBX tx/s"
    );
    println!("{}", "-".repeat(113));

    let tp_scenarios: [(&str, usize, usize, bool); 5] = [
        ("noop (50 tx, no QC)", 0, 50, false),
        ("noop (50 tx, 15/21 QC)", 0, 50, true),
        ("db-ins (20 tx, no QC)", 2, 20, false),
        ("db-get (50 tx, no QC)", 3, 50, false),
        ("fpu (10 tx, no QC)", 9, 10, false),
    ];

    struct HintsThroughputRow {
        label: String,
        txs_per_blk: usize,
        sync_ms: f64,
        sync_tx_s: f64,
        hints_ms: f64,
        hints_blk_s: f64,
        hints_tx_s: f64,
        prerecover_ms: f64,
    }
    let mut hints_tp_rows = Vec::with_capacity(tp_scenarios.len());

    for (label, wl_idx, txs_per_blk, with_qc) in tp_scenarios {
        let base_wl = &workloads[wl_idx];
        let custom_wl = WorkloadDef {
            name: base_wl.name,
            account: base_wl.account,
            wasm: vec![],
            needs_seed: base_wl.needs_seed,
            pass_seq_data: base_wl.pass_seq_data,
            txs_per_block: txs_per_blk,
            block_samples: 7,
            iso_warmup: 0,
            iso_samples: 0,
            iso_inner: 0,
            fresh_iso_backend: false,
            spring_oc_us: base_wl.spring_oc_us,
            spring_jit_us: base_wl.spring_jit_us,
            spring_interp_us: base_wl.spring_interp_us,
        };
        let ProducedWorkloadBatch {
            raw_blocks,
            expected_mroots,
            qc_proofs,
            produce_ms: mut prod_ms_list,
        } = produce_workload_blocks_with_proofs(
            &mut producer,
            &spec,
            &keys,
            &custom_wl,
            &mut seq_counter,
            with_qc,
        );
        let prod_med_ms = median(&mut prod_ms_list);

        // Keep all validators in lockstep height across every scenario!
        let _ = replay_workload_blocks(
            &mut val_wasmi,
            &raw_blocks,
            &expected_mroots,
            txs_per_blk,
            &format!("TP-Wasmi/{label}"),
        );
        let _ = replay_workload_blocks(
            &mut val_winch,
            &raw_blocks,
            &expected_mroots,
            txs_per_blk,
            &format!("TP-Winch/{label}"),
        );
        let mem_cl = replay_workload_blocks(
            &mut val_cl,
            &raw_blocks,
            &expected_mroots,
            txs_per_blk,
            &format!("TP-MemCL/{label}"),
        );
        let mem_blk_s = 1_000.0 / mem_cl.block_total_ms;
        let mem_tx_s = mem_blk_s * (txs_per_blk as f64);

        let hints_cl = replay_workload_blocks_with_hints(
            &mut val_cl_hints,
            &pre_pool,
            &spec,
            &raw_blocks,
            &expected_mroots,
            if with_qc { Some(&qc_proofs) } else { None },
            txs_per_blk,
            &format!("TP-MemCL-Hints/{label}"),
        );
        let hints_blk_s = 1_000.0 / hints_cl.block_total_ms;
        let hints_tx_s = hints_blk_s * (txs_per_blk as f64);
        let hints_label = if with_qc {
            format!("{label} + QcProof")
        } else {
            label.to_string()
        };
        hints_tp_rows.push(HintsThroughputRow {
            label: hints_label,
            txs_per_blk,
            sync_ms: mem_cl.block_total_ms,
            sync_tx_s: mem_tx_s,
            hints_ms: hints_cl.block_total_ms,
            hints_blk_s,
            hints_tx_s,
            prerecover_ms: hints_cl.prerecover_block_ms,
        });

        if let Some(c) = val_mdbx_winch.as_mut() {
            let _ = replay_workload_blocks(
                c,
                &raw_blocks,
                &expected_mroots,
                txs_per_blk,
                &format!("TP-MdbxWinch/{label}"),
            );
        }
        let mdbx_cl = val_mdbx_cl.as_mut().map(|c| {
            replay_workload_blocks(
                c,
                &raw_blocks,
                &expected_mroots,
                txs_per_blk,
                &format!("TP-MdbxCL/{label}"),
            )
        });
        match mdbx_cl {
            Some(m) => {
                let m_blk_s = 1_000.0 / m.block_total_ms;
                let m_tx_s = m_blk_s * (txs_per_blk as f64);
                println!(
                    "{:<22} | {:>4} | {:>9.2} | {:>9.2} | {:>9.1} | {:>9.0} | {:>9.2} | {:>9.1} | {:>9.0}",
                    label,
                    txs_per_blk,
                    prod_med_ms,
                    mem_cl.block_total_ms,
                    mem_blk_s,
                    mem_tx_s,
                    m.block_total_ms,
                    m_blk_s,
                    m_tx_s
                );
            }
            None => {
                println!(
                    "{:<22} | {:>4} | {:>9.2} | {:>9.2} | {:>9.1} | {:>9.0} | {:>9} | {:>9} | {:>9}",
                    label,
                    txs_per_blk,
                    prod_med_ms,
                    mem_cl.block_total_ms,
                    mem_blk_s,
                    mem_tx_s,
                    "skipped",
                    "-",
                    "-"
                );
            }
        }
    }

    // =========================================================================
    // 7. Off-Thread `PreRecoveryPool` + `apply_block_detailed_with_hints` Fast Path
    // =========================================================================
    println!();
    println!(
        "TABLE 6A — Off-Thread PreRecoveryPool ({} workers) + `apply_block_detailed_with_hints` Latency (Cranelift, MemBackend, median us/tx)",
        pre_pool.worker_count()
    );
    println!(
        "  Matches Spring's off-thread `transaction_metadata::recover_keys` scope directly (bit-exact `action_mroot` asserted vs. sync)."
    );
    println!();
    println!(
        "{:<11} | {:>4} | {:>10} | {:>10} | {:>10} | {:>9} | {:>10} | {:>10} | {:>8}",
        "Workload",
        "Tx/B",
        "Sync(us)",
        "Hints(us)",
        "BlkTot(us)",
        "Speedup",
        "PreRec/tx",
        "Spring OC",
        "Hints/OC"
    );
    println!("{}", "-".repeat(106));
    let focus_workloads = ["noop", "noop50", "db-ins", "db-get", "db-iget", "fpu"];
    for r in &results {
        if !focus_workloads.contains(&r.name) {
            continue;
        }
        let speedup = r.ctrl_cl_us / r.hints_cl_trx_us.max(0.001);
        let ratio_oc = r.hints_cl_trx_us / r.spring_oc_us;
        println!(
            "{:<11} | {:>4} | {:>10.1} | {:>10.1} | {:>10.1} | {:>8.2}x | {:>10.1} | {:>10.1} | {:>7.2}x",
            r.name,
            r.txs_per_block,
            r.ctrl_cl_us,
            r.hints_cl_trx_us,
            r.hints_cl_total_us,
            speedup,
            r.prerecover_pool_us_per_tx,
            r.spring_oc_us,
            ratio_oc
        );
    }

    println!();
    println!(
        "TABLE 6B — Off-Thread PreRecoveryPool ({} workers) Block-Apply Throughput (`apply_block_detailed` vs. `apply_block_detailed_with_hints`)",
        pre_pool.worker_count()
    );
    println!();
    println!(
        "{:<32} | {:>4} | {:>8} | {:>9} | {:>9} | {:>9} | {:>9} | {:>8} | {:>9}",
        "Scenario",
        "Tx/B",
        "Sync(ms)",
        "Sync tx/s",
        "Hints(ms)",
        "Hnt blk/s",
        "Hnt tx/s",
        "Speedup",
        "PreRec ms"
    );
    println!("{}", "-".repeat(119));
    for row in &hints_tp_rows {
        let speedup = row.hints_tx_s / row.sync_tx_s.max(0.001);
        println!(
            "{:<32} | {:>4} | {:>8.2} | {:>9.0} | {:>9.2} | {:>9.1} | {:>9.0} | {:>7.2}x | {:>9.2}",
            row.label,
            row.txs_per_blk,
            row.sync_ms,
            row.sync_tx_s,
            row.hints_ms,
            row.hints_blk_s,
            row.hints_tx_s,
            speedup,
            row.prerecover_ms
        );
    }

    // =========================================================================
    // 8. Crypto Micro-Breakdown & Cache/Pool Telemetry Summary
    // =========================================================================
    println!();
    println!("TABLE 5 — Pure-Rust Crypto Primitives on Benchmark Host (median us/op)");
    println!(
        "  1x K1 ECDSA tx signature recovery (`k256` pure Rust): {:>8.1} us",
        k1_sig_recovery_us
    );
    println!(
        "  1x SHA-256 of 64 KiB (`sha2` hardware SHA-NI):        {:>8.1} us ({:.2} GiB/s)",
        sha256_64k_us,
        (65_536.0 / (sha256_64k_us * 1e-6)) / (1024.0 * 1024.0 * 1024.0)
    );
    println!(
        "  1x Savanna 15-of-21 BLS12-381 QC verify (`bls12_381`):{:>8.1} us ({:.2} ms)",
        bls_qc_verify_us,
        bls_qc_verify_us / 1_000.0
    );

    let cl_stats = val_cl.wasm_cache_stats();
    println!();
    println!(
        "WASM Cache Stats (Mem+Cranelift): cached_modules={}, hits={}, misses={}, compile_ms_total={:.2}, exec_calls={}",
        cl_stats.cached_modules,
        cl_stats.hits,
        cl_stats.misses,
        cl_stats.compile_us_total as f64 / 1_000.0,
        cl_stats.exec_calls
    );
    if let Some(s) = mdbx_pool_summary {
        println!(
            "MDBX Parked RO Pool Stats (Winch): txns_created={}, txns_renewed={}, txns_reset={}",
            s.txns_created, s.txns_renewed, s.txns_reset
        );
    }
}

//! Cross-client consensus parity test suite for `env.mldsa_verify` (FIPS 204 ML-DSA-44/65/87 with
//! context string) and Alcor Testnet genesis `env.ed25519_verify`, matching `boni1000/alcor-chain`
//! (`9dd6d9740c`, Spring C++) bit-for-bit:
//!
//! 1. All 60 `@noble/post-quantum 0.7.1` oracle vectors (`mldsa_oracle_corpus.json`: ML-DSA-44,
//!    ML-DSA-65, ML-DSA-87, QRL `"ZOND"` ctx, 255-byte ctx, hedged sigs, `64 KiB` vs `64 KiB + 1`,
//!    norm bounds, hint anomalies, tampered msg/ctx/sig/pk) executed through real WebAssembly
//!    contracts across ALL THREE execution tiers (`Wasmi`, `Winch`, `Cranelift`).
//! 2. All consensus edge cases across all 3 tiers: `ctx_len == 0` with `ptr == 0` and
//!    `ptr == mem_byte_len` (pass `0`), `ctx_len == 0` with `ptr == mem_byte_len + 1` (trap),
//!    no-memory-section trap, `core_precondition` non-empty aliasing trap, `ctx_len == 256` (`-1`,
//!    no trap), cross-level / `key_hint`-prefixed sizes (`-1`, no trap).
//! 3. Full Alcor Testnet (`specs/alcor-testnet.toml`) lifecycle under Legacy Profile `(0, 0)`:
//!    - Genesis `env.ed25519_verify` (`0`/`-1`, `msg > 64 KiB -> -1` no trap, aliasing trap).
//!    - Pre-activation `setcode` rejection for `env.mldsa_verify`, `schnorr_bip340_verify`, `p256_verify`.
//!    - Mandatory `preactivate_feature(322e3f07...)` -> block header activation -> `"mldsa_verify"`
//!      whitelisted in `protocol_state_object` -> `(0, 0)` deployment & producer/peer replay.
//!    - Strict Vaulta (`specs/vaulta.toml`) isolation rejecting both intrinsics and the digest.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainPermissionRow, EOSIO_ACCOUNT, ExecutionTier,
    ProduceBlockRequest, ProtocolFeature, SavannaChainController,
    alcor_mldsa_verify_feature_digest, put_chain_permission, well_known_name,
};
use antelope_crypto::{
    CanonicalCheckMode, LocalKeyStore, PrivateKey, bls_public_key_from_secret,
    bls_secret_key_from_seed, recover_k1, sha256, sign_k1_compact,
};
use antelope_finality::{FinalityCore, FinalizerAuthority, FinalizerPolicy, SavannaBootstrapState};
use antelope_primitives::codec::{FcEncode, FcWriter};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FinalityExtension, FinalityLeafNode, HeaderExtension,
    IncrementalMerkleTree, KeyWeight, Name, PackedTransaction, PermissionLevel, ProducerAuthority,
    ProducerAuthoritySchedule, ProposerPolicy, QcClaim, SignedTransaction, Transaction,
    TransactionHeader, VarUint32, WireBlsPublicKey, WirePublicKey, WireSignature,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
    DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow, ProtocolStateRow, Ratio,
    ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{ChainState, MemBackend, ReversibleLimits, SINGLETON_KEY, StorageSlot};
use antelope_wasm_frontend::{FEAT_ALL, whitelisted_intrinsics_for_mask};

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;
const ALCOR_TOML: &str = include_str!("../../../../specs/alcor-testnet.toml");
const VAULTA_TOML: &str = include_str!("../../../../specs/vaulta.toml");
const CORPUS_JSON: &str =
    include_str!("../../../foundations/antelope-crypto/tests/fixtures/mldsa_oracle_corpus.json");

const WASM_HEADER: [u8; 8] = [0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];
const TY_I32: u8 = 0x7F;
const TY_I64: u8 = 0x7E;

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid antelope name")
}

fn push_leb_u32(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut b = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        out.push(b);
        if val == 0 {
            break;
        }
    }
}

fn push_leb_i32(out: &mut Vec<u8>, mut val: i32) {
    loop {
        let b = (val & 0x7F) as u8;
        val >>= 7;
        let done = (val == 0 && (b & 0x40) == 0) || (val == -1 && (b & 0x40) != 0);
        out.push(if done { b } else { b | 0x80 });
        if done {
            break;
        }
    }
}

fn push_leb_i64(out: &mut Vec<u8>, mut val: i64) {
    loop {
        let b = (val & 0x7F) as u8;
        val >>= 7;
        let done = (val == 0 && (b & 0x40) == 0) || (val == -1 && (b & 0x40) != 0);
        out.push(if done { b } else { b | 0x80 });
        if done {
            break;
        }
    }
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_leb_u32(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

fn push_section(wasm: &mut Vec<u8>, id: u8, body: &[u8]) {
    wasm.push(id);
    push_leb_u32(wasm, body.len() as u32);
    wasm.extend_from_slice(body);
}

fn push_func_type(out: &mut Vec<u8>, params: &[u8], results: &[u8]) {
    out.push(0x60);
    push_leb_u32(out, params.len() as u32);
    out.extend_from_slice(params);
    push_leb_u32(out, results.len() as u32);
    out.extend_from_slice(results);
}

fn push_import_func(out: &mut Vec<u8>, module: &str, name: &str, ty_idx: u32) {
    push_str(out, module);
    push_str(out, name);
    out.push(0x00);
    push_leb_u32(out, ty_idx);
}

/// Builds a pure-MVP WASM contract importing `env.mldsa_verify(i32*8)->i32` with 3 memory pages
/// (`196_608` bytes), mirroring `boni1000/alcor-chain`'s `mldsa_verify_wast` test contract.
///
/// Action `verify`:
///   `[expected: i32][ctx_len: u32][sig_len: u32][pub_len: u32][ctx][sig][pub][msg...]`
/// Action `rawcall`:
///   `[expected: i32][msg_ptr: u32][msg_len: u32][ctx_ptr: u32][ctx_len: u32][sig_ptr: u32][sig_len: u32][pub_ptr: u32][pub_len: u32][payload...]`
///   Calls `env.mldsa_verify` with the exact caller-supplied linear-memory pointers (for testing
///   `ctx_ptr == mem_byte_len`, `ctx_ptr == mem_byte_len + 1`, and overlapping spans!).
fn build_mldsa_parity_wasm() -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();

    // Types:
    //   0: (i32 * 8) -> (i32)    [mldsa_verify]
    //   1: () -> (i32)           [action_data_size]
    //   2: (i32, i32) -> (i32)   [read_action_data]
    //   3: (i32, i32) -> ()      [eosio_assert]
    //   4: (i64, i64, i64) -> () [apply]
    let mut type_sec = Vec::new();
    push_leb_u32(&mut type_sec, 5);
    push_func_type(&mut type_sec, &[TY_I32; 8], &[TY_I32]);
    push_func_type(&mut type_sec, &[], &[TY_I32]);
    push_func_type(&mut type_sec, &[TY_I32, TY_I32], &[TY_I32]);
    push_func_type(&mut type_sec, &[TY_I32, TY_I32], &[]);
    push_func_type(&mut type_sec, &[TY_I64, TY_I64, TY_I64], &[]);
    push_section(&mut wasm, 1, &type_sec);

    // Imports:
    //   func 0: env.mldsa_verify
    //   func 1: env.action_data_size
    //   func 2: env.read_action_data
    //   func 3: env.eosio_assert
    let mut import_sec = Vec::new();
    push_leb_u32(&mut import_sec, 4);
    push_import_func(&mut import_sec, "env", "mldsa_verify", 0);
    push_import_func(&mut import_sec, "env", "action_data_size", 1);
    push_import_func(&mut import_sec, "env", "read_action_data", 2);
    push_import_func(&mut import_sec, "env", "eosio_assert", 3);
    push_section(&mut wasm, 2, &import_sec);

    let mut func_sec = Vec::new();
    push_leb_u32(&mut func_sec, 1);
    push_leb_u32(&mut func_sec, 4);
    push_section(&mut wasm, 3, &func_sec);

    // Memory: 3 pages = 196_608 bytes (fixed).
    let mut mem_sec = Vec::new();
    push_leb_u32(&mut mem_sec, 1);
    mem_sec.push(0x01);
    push_leb_u32(&mut mem_sec, 3);
    push_leb_u32(&mut mem_sec, 3);
    push_section(&mut wasm, 5, &mem_sec);

    let mut export_sec = Vec::new();
    push_leb_u32(&mut export_sec, 2);
    push_str(&mut export_sec, "memory");
    export_sec.push(0x02);
    push_leb_u32(&mut export_sec, 0);
    push_str(&mut export_sec, "apply");
    export_sec.push(0x00);
    push_leb_u32(&mut export_sec, 4);
    push_section(&mut wasm, 7, &export_sec);

    // Locals:
    //   3: size, 4: ctx_ptr, 5: sig_ptr, 6: pub_ptr, 7: msg_ptr, 8: rc
    let mut ops = Vec::new();
    let i32_const = |ops: &mut Vec<u8>, v: i32| {
        ops.push(0x41);
        push_leb_i32(ops, v);
    };
    let i64_const = |ops: &mut Vec<u8>, v: i64| {
        ops.push(0x42);
        push_leb_i64(ops, v);
    };
    let local_get = |ops: &mut Vec<u8>, idx: u32| {
        ops.push(0x20);
        push_leb_u32(ops, idx);
    };
    let local_set = |ops: &mut Vec<u8>, idx: u32| {
        ops.push(0x21);
        push_leb_u32(ops, idx);
    };
    let call = |ops: &mut Vec<u8>, fn_idx: u32| {
        ops.push(0x10);
        push_leb_u32(ops, fn_idx);
    };
    let load_i32 = |ops: &mut Vec<u8>, addr: i32| {
        i32_const(ops, addr);
        ops.push(0x28);
        push_leb_u32(ops, 2);
        push_leb_u32(ops, 0);
    };

    // size = action_data_size(); read_action_data(64, size);
    call(&mut ops, 1);
    local_set(&mut ops, 3);
    i32_const(&mut ops, 64);
    local_get(&mut ops, 3);
    call(&mut ops, 2);
    ops.push(0x1A); // drop

    // Action `verify`: packed layout at offset 64:
    //   64: expected (i32), 68: ctx_len, 72: sig_len, 76: pub_len, 80..: ctx || sig || pub || msg
    local_get(&mut ops, 2);
    i64_const(&mut ops, n("verify").as_u64() as i64);
    ops.push(0x51); // i64.eq
    ops.push(0x04); // if
    ops.push(0x40);
    {
        i32_const(&mut ops, 80);
        local_set(&mut ops, 4); // ctx_ptr = 80
        local_get(&mut ops, 4);
        load_i32(&mut ops, 68);
        ops.push(0x6A);
        local_set(&mut ops, 5); // sig_ptr = ctx_ptr + ctx_len
        local_get(&mut ops, 5);
        load_i32(&mut ops, 72);
        ops.push(0x6A);
        local_set(&mut ops, 6); // pub_ptr = sig_ptr + sig_len
        local_get(&mut ops, 6);
        load_i32(&mut ops, 76);
        ops.push(0x6A);
        local_set(&mut ops, 7); // msg_ptr = pub_ptr + pub_len

        // mldsa_verify(msg_ptr, (64 + size) - msg_ptr, ctx_ptr, ctx_len, sig_ptr, sig_len, pub_ptr, pub_len)
        local_get(&mut ops, 7);
        i32_const(&mut ops, 64);
        local_get(&mut ops, 3);
        ops.push(0x6A);
        local_get(&mut ops, 7);
        ops.push(0x6B); // i32.sub
        local_get(&mut ops, 4);
        load_i32(&mut ops, 68);
        local_get(&mut ops, 5);
        load_i32(&mut ops, 72);
        local_get(&mut ops, 6);
        load_i32(&mut ops, 76);
        call(&mut ops, 0);
        local_set(&mut ops, 8);

        local_get(&mut ops, 8);
        load_i32(&mut ops, 64);
        ops.push(0x46); // i32.eq
        i32_const(&mut ops, 0);
        call(&mut ops, 3);
    }
    ops.push(0x0B); // end if

    // Action `rawcall`: explicit pointer/length header at offset 64..100 (9 x i32):
    //   64: expected, 68: msg_ptr, 72: msg_len, 76: ctx_ptr, 80: ctx_len,
    //   84: sig_ptr, 88: sig_len, 92: pub_ptr, 96: pub_len, 100..: payload bytes
    local_get(&mut ops, 2);
    i64_const(&mut ops, n("rawcall").as_u64() as i64);
    ops.push(0x51);
    ops.push(0x04);
    ops.push(0x40);
    {
        for off in [68, 72, 76, 80, 84, 88, 92, 96] {
            load_i32(&mut ops, off);
        }
        call(&mut ops, 0);
        local_set(&mut ops, 8);
        local_get(&mut ops, 8);
        load_i32(&mut ops, 64);
        ops.push(0x46);
        i32_const(&mut ops, 0);
        call(&mut ops, 3);
    }
    ops.push(0x0B);

    let mut body = Vec::new();
    push_leb_u32(&mut body, 1);
    push_leb_u32(&mut body, 6); // 6 i32 locals (3..=8)
    body.push(TY_I32);
    body.extend_from_slice(&ops);
    body.push(0x0B);

    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 1);
    push_leb_u32(&mut code_sec, body.len() as u32);
    code_sec.extend_from_slice(&body);
    push_section(&mut wasm, 10, &code_sec);

    // Error message at address 0..48.
    let mut data_sec = Vec::new();
    push_leb_u32(&mut data_sec, 1);
    data_sec.push(0x00);
    data_sec.push(0x41);
    push_leb_i32(&mut data_sec, 0);
    data_sec.push(0x0B);
    let err_msg = b"mldsa_verify returned an unexpected result\0";
    push_leb_u32(&mut data_sec, err_msg.len() as u32);
    data_sec.extend_from_slice(err_msg);
    push_section(&mut wasm, 11, &data_sec);

    wasm
}

/// Builds a WASM contract with NO memory section calling `env.mldsa_verify(0,0,0,0,0,0,0,0)`.
fn build_mldsa_no_memory_wasm() -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();

    let mut type_sec = Vec::new();
    push_leb_u32(&mut type_sec, 2);
    push_func_type(&mut type_sec, &[TY_I32; 8], &[TY_I32]);
    push_func_type(&mut type_sec, &[TY_I64, TY_I64, TY_I64], &[]);
    push_section(&mut wasm, 1, &type_sec);

    let mut import_sec = Vec::new();
    push_leb_u32(&mut import_sec, 1);
    push_import_func(&mut import_sec, "env", "mldsa_verify", 0);
    push_section(&mut wasm, 2, &import_sec);

    let mut func_sec = Vec::new();
    push_leb_u32(&mut func_sec, 1);
    push_leb_u32(&mut func_sec, 1);
    push_section(&mut wasm, 3, &func_sec);

    let mut export_sec = Vec::new();
    push_leb_u32(&mut export_sec, 1);
    push_str(&mut export_sec, "apply");
    export_sec.push(0x00);
    push_leb_u32(&mut export_sec, 1);
    push_section(&mut wasm, 7, &export_sec);

    let mut body = vec![0x00]; // 0 locals
    for _ in 0..8 {
        body.push(0x41);
        body.push(0x00);
    }
    body.push(0x10);
    body.push(0x00); // call 0 (mldsa_verify)
    body.push(0x1A); // drop
    body.push(0x0B); // end

    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 1);
    push_leb_u32(&mut code_sec, body.len() as u32);
    code_sec.extend_from_slice(&body);
    push_section(&mut wasm, 10, &code_sec);

    wasm
}

/// Builds a pure-MVP WASM contract importing `env.ed25519_verify(i32*6)->i32` with 3 pages.
///
/// Action `verify`: `[expected: i32][sig_len: u32][pub_len: u32][sig][pub][msg...]`
/// Action `alias`: calls `ed25519_verify(64, 8, 64, 64, 200, 32)` (overlapping non-empty spans).
fn build_ed25519_parity_wasm() -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();

    let mut type_sec = Vec::new();
    push_leb_u32(&mut type_sec, 5);
    push_func_type(&mut type_sec, &[TY_I32; 6], &[TY_I32]);
    push_func_type(&mut type_sec, &[], &[TY_I32]);
    push_func_type(&mut type_sec, &[TY_I32, TY_I32], &[TY_I32]);
    push_func_type(&mut type_sec, &[TY_I32, TY_I32], &[]);
    push_func_type(&mut type_sec, &[TY_I64, TY_I64, TY_I64], &[]);
    push_section(&mut wasm, 1, &type_sec);

    let mut import_sec = Vec::new();
    push_leb_u32(&mut import_sec, 4);
    push_import_func(&mut import_sec, "env", "ed25519_verify", 0);
    push_import_func(&mut import_sec, "env", "action_data_size", 1);
    push_import_func(&mut import_sec, "env", "read_action_data", 2);
    push_import_func(&mut import_sec, "env", "eosio_assert", 3);
    push_section(&mut wasm, 2, &import_sec);

    let mut func_sec = Vec::new();
    push_leb_u32(&mut func_sec, 1);
    push_leb_u32(&mut func_sec, 4);
    push_section(&mut wasm, 3, &func_sec);

    let mut mem_sec = Vec::new();
    push_leb_u32(&mut mem_sec, 1);
    mem_sec.push(0x01);
    push_leb_u32(&mut mem_sec, 3);
    push_leb_u32(&mut mem_sec, 3);
    push_section(&mut wasm, 5, &mem_sec);

    let mut export_sec = Vec::new();
    push_leb_u32(&mut export_sec, 2);
    push_str(&mut export_sec, "memory");
    export_sec.push(0x02);
    push_leb_u32(&mut export_sec, 0);
    push_str(&mut export_sec, "apply");
    export_sec.push(0x00);
    push_leb_u32(&mut export_sec, 4);
    push_section(&mut wasm, 7, &export_sec);

    // Locals: 3: size, 4: sig_ptr, 5: pub_ptr, 6: msg_ptr, 7: rc
    let mut ops = Vec::new();
    let i32_const = |ops: &mut Vec<u8>, v: i32| {
        ops.push(0x41);
        push_leb_i32(ops, v);
    };
    let i64_const = |ops: &mut Vec<u8>, v: i64| {
        ops.push(0x42);
        push_leb_i64(ops, v);
    };
    let local_get = |ops: &mut Vec<u8>, idx: u32| {
        ops.push(0x20);
        push_leb_u32(ops, idx);
    };
    let local_set = |ops: &mut Vec<u8>, idx: u32| {
        ops.push(0x21);
        push_leb_u32(ops, idx);
    };
    let call = |ops: &mut Vec<u8>, fn_idx: u32| {
        ops.push(0x10);
        push_leb_u32(ops, fn_idx);
    };
    let load_i32 = |ops: &mut Vec<u8>, addr: i32| {
        i32_const(ops, addr);
        ops.push(0x28);
        push_leb_u32(ops, 2);
        push_leb_u32(ops, 0);
    };

    call(&mut ops, 1);
    local_set(&mut ops, 3);
    i32_const(&mut ops, 64);
    local_get(&mut ops, 3);
    call(&mut ops, 2);
    ops.push(0x1A);

    local_get(&mut ops, 2);
    i64_const(&mut ops, n("verify").as_u64() as i64);
    ops.push(0x51);
    ops.push(0x04);
    ops.push(0x40);
    {
        i32_const(&mut ops, 76);
        local_set(&mut ops, 4); // sig_ptr = 76
        local_get(&mut ops, 4);
        load_i32(&mut ops, 68);
        ops.push(0x6A);
        local_set(&mut ops, 5); // pub_ptr = sig_ptr + sig_len
        local_get(&mut ops, 5);
        load_i32(&mut ops, 72);
        ops.push(0x6A);
        local_set(&mut ops, 6); // msg_ptr = pub_ptr + pub_len

        local_get(&mut ops, 6);
        i32_const(&mut ops, 64);
        local_get(&mut ops, 3);
        ops.push(0x6A);
        local_get(&mut ops, 6);
        ops.push(0x6B);
        local_get(&mut ops, 4);
        load_i32(&mut ops, 68);
        local_get(&mut ops, 5);
        load_i32(&mut ops, 72);
        call(&mut ops, 0);
        local_set(&mut ops, 7);

        local_get(&mut ops, 7);
        load_i32(&mut ops, 64);
        ops.push(0x46);
        i32_const(&mut ops, 0);
        call(&mut ops, 3);
    }
    ops.push(0x0B);

    local_get(&mut ops, 2);
    i64_const(&mut ops, n("alias").as_u64() as i64);
    ops.push(0x51);
    ops.push(0x04);
    ops.push(0x40);
    {
        for v in [64, 8, 64, 64, 200, 32] {
            i32_const(&mut ops, v);
        }
        call(&mut ops, 0);
        ops.push(0x1A);
    }
    ops.push(0x0B);

    let mut body = Vec::new();
    push_leb_u32(&mut body, 1);
    push_leb_u32(&mut body, 5); // 5 i32 locals (3..=7)
    body.push(TY_I32);
    body.extend_from_slice(&ops);
    body.push(0x0B);

    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 1);
    push_leb_u32(&mut code_sec, body.len() as u32);
    code_sec.extend_from_slice(&body);
    push_section(&mut wasm, 10, &code_sec);

    let mut data_sec = Vec::new();
    push_leb_u32(&mut data_sec, 1);
    data_sec.push(0x00);
    data_sec.push(0x41);
    push_leb_i32(&mut data_sec, 0);
    data_sec.push(0x0B);
    let err_msg = b"ed25519_verify returned an unexpected result\0";
    push_leb_u32(&mut data_sec, err_msg.len() as u32);
    data_sec.extend_from_slice(err_msg);
    push_section(&mut wasm, 11, &data_sec);

    wasm
}

/// Builds a privileged `eosio` contract calling `env.preactivate_feature(digest_ptr)` on action
/// `preact` and asserting `env.is_feature_activated(digest_ptr) == expected` on action `chkfeat`.
fn build_preactivate_contract_wasm() -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();

    // Types:
    //   0: (i32) -> ()           [preactivate_feature]
    //   1: (i32) -> (i32)        [is_feature_activated]
    //   2: (i32, i32) -> (i32)   [read_action_data]
    //   3: (i32, i32) -> ()      [eosio_assert]
    //   4: (i64, i64, i64) -> () [apply]
    let mut type_sec = Vec::new();
    push_leb_u32(&mut type_sec, 5);
    push_func_type(&mut type_sec, &[TY_I32], &[]);
    push_func_type(&mut type_sec, &[TY_I32], &[TY_I32]);
    push_func_type(&mut type_sec, &[TY_I32, TY_I32], &[TY_I32]);
    push_func_type(&mut type_sec, &[TY_I32, TY_I32], &[]);
    push_func_type(&mut type_sec, &[TY_I64, TY_I64, TY_I64], &[]);
    push_section(&mut wasm, 1, &type_sec);

    let mut import_sec = Vec::new();
    push_leb_u32(&mut import_sec, 4);
    push_import_func(&mut import_sec, "env", "preactivate_feature", 0);
    push_import_func(&mut import_sec, "env", "is_feature_activated", 1);
    push_import_func(&mut import_sec, "env", "read_action_data", 2);
    push_import_func(&mut import_sec, "env", "eosio_assert", 3);
    push_section(&mut wasm, 2, &import_sec);

    let mut func_sec = Vec::new();
    push_leb_u32(&mut func_sec, 1);
    push_leb_u32(&mut func_sec, 4);
    push_section(&mut wasm, 3, &func_sec);

    let mut mem_sec = Vec::new();
    push_leb_u32(&mut mem_sec, 1);
    mem_sec.push(0x01);
    push_leb_u32(&mut mem_sec, 1);
    push_leb_u32(&mut mem_sec, 1);
    push_section(&mut wasm, 5, &mem_sec);

    let mut export_sec = Vec::new();
    push_leb_u32(&mut export_sec, 2);
    push_str(&mut export_sec, "memory");
    export_sec.push(0x02);
    push_leb_u32(&mut export_sec, 0);
    push_str(&mut export_sec, "apply");
    export_sec.push(0x00);
    push_leb_u32(&mut export_sec, 4);
    push_section(&mut wasm, 7, &export_sec);

    let mut ops = Vec::new();
    let i32_const = |ops: &mut Vec<u8>, v: i32| {
        ops.push(0x41);
        push_leb_i32(ops, v);
    };
    let i64_const = |ops: &mut Vec<u8>, v: i64| {
        ops.push(0x42);
        push_leb_i64(ops, v);
    };
    let local_get = |ops: &mut Vec<u8>, idx: u32| {
        ops.push(0x20);
        push_leb_u32(ops, idx);
    };
    let call = |ops: &mut Vec<u8>, fn_idx: u32| {
        ops.push(0x10);
        push_leb_u32(ops, fn_idx);
    };

    // Action `preact`: data = 32-byte digest at offset 64
    local_get(&mut ops, 2);
    i64_const(&mut ops, n("preact").as_u64() as i64);
    ops.push(0x51);
    ops.push(0x04);
    ops.push(0x40);
    {
        i32_const(&mut ops, 64);
        i32_const(&mut ops, 32);
        call(&mut ops, 2);
        ops.push(0x1A);
        i32_const(&mut ops, 64);
        call(&mut ops, 0);
    }
    ops.push(0x0B);

    // Action `chkfeat`: data = [expected: i32 (4B)][digest (32B)] at offset 64..100
    local_get(&mut ops, 2);
    i64_const(&mut ops, n("chkfeat").as_u64() as i64);
    ops.push(0x51);
    ops.push(0x04);
    ops.push(0x40);
    {
        i32_const(&mut ops, 64);
        i32_const(&mut ops, 36);
        call(&mut ops, 2);
        ops.push(0x1A);
        i32_const(&mut ops, 68);
        call(&mut ops, 1);
        i32_const(&mut ops, 64);
        ops.push(0x28);
        push_leb_u32(&mut ops, 2);
        push_leb_u32(&mut ops, 0);
        ops.push(0x46);
        i32_const(&mut ops, 0);
        call(&mut ops, 3);
    }
    ops.push(0x0B);

    let mut body = vec![0x00]; // 0 locals
    body.extend_from_slice(&ops);
    body.push(0x0B);

    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 1);
    push_leb_u32(&mut code_sec, body.len() as u32);
    code_sec.extend_from_slice(&body);
    push_section(&mut wasm, 10, &code_sec);

    let mut data_sec = Vec::new();
    push_leb_u32(&mut data_sec, 1);
    data_sec.push(0x00);
    data_sec.push(0x41);
    push_leb_i32(&mut data_sec, 0);
    data_sec.push(0x0B);
    let err_msg = b"feature activation mismatch\0";
    push_leb_u32(&mut data_sec, err_msg.len() as u32);
    data_sec.extend_from_slice(err_msg);
    push_section(&mut wasm, 11, &data_sec);

    wasm
}

/// Builds a minimal dummy contract importing a single `(i32 * arity) -> i32` function from `env`.
fn build_import_probe_wasm(import_name: &str, arity: usize) -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();

    let mut type_sec = Vec::new();
    push_leb_u32(&mut type_sec, 2);
    push_func_type(&mut type_sec, &vec![TY_I32; arity], &[TY_I32]);
    push_func_type(&mut type_sec, &[TY_I64, TY_I64, TY_I64], &[]);
    push_section(&mut wasm, 1, &type_sec);

    let mut import_sec = Vec::new();
    push_leb_u32(&mut import_sec, 1);
    push_import_func(&mut import_sec, "env", import_name, 0);
    push_section(&mut wasm, 2, &import_sec);

    let mut func_sec = Vec::new();
    push_leb_u32(&mut func_sec, 1);
    push_leb_u32(&mut func_sec, 1);
    push_section(&mut wasm, 3, &func_sec);

    let mut export_sec = Vec::new();
    push_leb_u32(&mut export_sec, 1);
    push_str(&mut export_sec, "apply");
    export_sec.push(0x00);
    push_leb_u32(&mut export_sec, 1);
    push_section(&mut wasm, 7, &export_sec);

    let body = [0x00u8, 0x0B];
    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 1);
    push_leb_u32(&mut code_sec, body.len() as u32);
    code_sec.extend_from_slice(&body);
    push_section(&mut wasm, 10, &code_sec);

    wasm
}

fn pack_mldsa_verify_data(
    expected: i32,
    ctx: &[u8],
    sig: &[u8],
    pub_key: &[u8],
    msg: &[u8],
) -> Vec<u8> {
    let mut data = Vec::with_capacity(16 + ctx.len() + sig.len() + pub_key.len() + msg.len());
    data.extend_from_slice(&expected.to_le_bytes());
    data.extend_from_slice(&(ctx.len() as u32).to_le_bytes());
    data.extend_from_slice(&(sig.len() as u32).to_le_bytes());
    data.extend_from_slice(&(pub_key.len() as u32).to_le_bytes());
    data.extend_from_slice(ctx);
    data.extend_from_slice(sig);
    data.extend_from_slice(pub_key);
    data.extend_from_slice(msg);
    data
}

#[allow(clippy::too_many_arguments)]
fn pack_mldsa_rawcall_data(
    expected: i32,
    msg_ptr: u32,
    msg_len: u32,
    ctx_ptr: u32,
    ctx_len: u32,
    sig_ptr: u32,
    sig_len: u32,
    pub_ptr: u32,
    pub_len: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut data = Vec::with_capacity(36 + payload.len());
    data.extend_from_slice(&expected.to_le_bytes());
    for v in [
        msg_ptr, msg_len, ctx_ptr, ctx_len, sig_ptr, sig_len, pub_ptr, pub_len,
    ] {
        data.extend_from_slice(&v.to_le_bytes());
    }
    data.extend_from_slice(payload);
    data
}

fn pack_ed25519_verify_data(expected: i32, sig: &[u8], pub_key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(12 + sig.len() + pub_key.len() + msg.len());
    data.extend_from_slice(&expected.to_le_bytes());
    data.extend_from_slice(&(sig.len() as u32).to_le_bytes());
    data.extend_from_slice(&(pub_key.len() as u32).to_le_bytes());
    data.extend_from_slice(sig);
    data.extend_from_slice(pub_key);
    data.extend_from_slice(msg);
    data
}

fn deterministic_k1(tag: u8) -> ([u8; 32], WirePublicKey) {
    let mut sk = sha256(&[b"ALCOR_PARITY_K1".as_slice(), &[tag]].concat()).0;
    sk[0] &= 0x3F;
    sk[31] |= 1;
    let probe = Checksum256([0x33u8; 32]);
    let sig = sign_k1_compact(&sk, &probe).expect("sign probe");
    let pk = recover_k1(&probe, &sig, CanonicalCheckMode::EnforceCanonical).expect("recover");
    (sk, WirePublicKey::K1(pk))
}

fn sorted_authority(threshold: u32, mut keys: Vec<KeyWeight>) -> Authority {
    keys.sort_by(|a, b| a.key.cmp(&b.key));
    Authority {
        threshold,
        keys,
        accounts: Vec::new(),
        waits: Vec::new(),
    }
}

fn default_chain_config() -> ChainConfig {
    ChainConfig {
        max_block_net_usage: 1_048_576,
        target_block_net_usage_pct: 1000,
        max_transaction_net_usage: 524_288,
        base_per_transaction_net_usage: 12,
        net_usage_leeway: 500,
        context_free_discount_net_usage_num: 20,
        context_free_discount_net_usage_den: 100,
        max_block_cpu_usage: 5_000_000,
        target_block_cpu_usage_pct: 1000,
        max_transaction_cpu_usage: 2_000_000,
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

fn seed_account(state: &mut ChainState<MemBackend>, name: Name, auth: Authority, privileged: bool) {
    state
        .put_account(&AccountRow {
            name: name.as_u64(),
            creation_date: 1000,
            abi: vec![],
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
    for (perm, parent) in [
        ("owner", 0u64),
        ("active", well_known_name("owner").as_u64()),
    ] {
        put_chain_permission(
            state,
            &ChainPermissionRow {
                owner: name.as_u64(),
                name: well_known_name(perm).as_u64(),
                parent,
                last_updated: 0,
                last_used: 0,
                auth: auth.clone(),
            },
        )
        .unwrap();
        state
            .put_permission_usage(name.as_u64(), well_known_name(perm).as_u64(), 0)
            .unwrap();
    }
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
        .unwrap();
}

fn encode_v8_savanna_state_bytes(
    bootstrap: &SavannaBootstrapState,
    genesis_block_num: u32,
) -> Vec<u8> {
    let mut bs = FcWriter::new();
    bs.write_u8(0);
    bs.write_u8(1);
    bootstrap.block_id.fc_encode(&mut bs).unwrap();
    bootstrap.header.fc_encode(&mut bs).unwrap();
    bs.write_u8(1);
    bs.write_varuint32(u32::try_from(bootstrap.activated_protocol_features.len()).unwrap());
    for d in &bootstrap.activated_protocol_features {
        d.fc_encode(&mut bs).unwrap();
    }
    let links = bootstrap.core.links().to_vec();
    bs.write_varuint32(u32::try_from(links.len()).unwrap());
    for l in &links {
        bs.write_raw(&l.source_block_num.to_le_bytes());
        bs.write_raw(&l.target_block_num.to_le_bytes());
        bs.write_u8(u8::from(l.is_strong));
    }
    let refs = bootstrap.core.refs().to_vec();
    bs.write_varuint32(u32::try_from(refs.len()).unwrap());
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
    bs.write_varuint32(u32::try_from(bootstrap.active_finalizer_policy.finalizers.len()).unwrap());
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

    let mut tree = IncrementalMerkleTree::default();
    let genesis_leaf = FinalityLeafNode::new(
        genesis_block_num,
        bootstrap.header.timestamp,
        BlockSlot::new(0),
        Checksum256::ZERO,
        Checksum256::ZERO,
    );
    tree.append(genesis_leaf.digest().unwrap());
    let root = tree.root();
    bs.write_u8(1);
    tree.fc_encode(&mut bs).unwrap();
    bs.write_varuint32(1);
    root.fc_encode(&mut bs).unwrap();
    bs.into_bytes()
}

fn build_controller_with_tier(
    spec: ChainSpec,
    tier: ExecutionTier,
    preactivate_alcor_mldsa: bool,
    k1_pk: WirePublicKey,
    accounts: &[(Name, bool)],
) -> (SavannaChainController<MemBackend>, Checksum256, BlockSlot) {
    let genesis_block_num = 100u32;
    let genesis_slot = BlockSlot::new(10_000);
    let chain_id = spec.network.chain_id;

    let prod = ProducerAuthority {
        producer_name: EOSIO_ACCOUNT,
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: k1_pk.clone(),
                weight: 1,
            }],
        }),
    };
    let auth = sorted_authority(
        1,
        vec![KeyWeight {
            key: k1_pk,
            weight: 1,
        }],
    );

    let bls_sk = bls_secret_key_from_seed(&sha256(b"ALCOR_PARITY_BLS").0).unwrap();
    let bls_pk = bls_public_key_from_secret(&bls_sk).unwrap();
    let active_finalizer_policy = FinalizerPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinalizerAuthority {
            description: "fin0".into(),
            weight: 1,
            public_key: bls_pk,
        }],
    };
    let fin_policy_digest = active_finalizer_policy.digest().unwrap();
    let active_proposer_policy = ProposerPolicy {
        proposal_time: genesis_slot,
        proposer_schedule: ProducerAuthoritySchedule {
            version: 1,
            producers: vec![prod],
        },
    };
    let mut prev_99 = [0u8; 32];
    prev_99[0..4].copy_from_slice(&99u32.to_be_bytes());
    let genesis_header = BlockHeader {
        timestamp: genesis_slot,
        producer: EOSIO_ACCOUNT,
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
            .unwrap(),
        ],
    };
    let genesis_id = genesis_header.block_id().unwrap();
    let core = FinalityCore::create_for_genesis_block(genesis_id, genesis_slot);

    let mut activated_digests: Vec<Checksum256> = ProtocolFeature::ALL
        .iter()
        .map(|f| f.default_digest())
        .collect();
    let mut whitelisted: Vec<String> = whitelisted_intrinsics_for_mask(FEAT_ALL)
        .into_iter()
        .map(str::to_owned)
        .collect();
    if preactivate_alcor_mldsa {
        activated_digests.push(alcor_mldsa_verify_feature_digest());
        whitelisted.push("mldsa_verify".to_owned());
    }
    let activated_set: BTreeSet<Checksum256> = activated_digests.iter().copied().collect();

    let bootstrap = SavannaBootstrapState {
        block_id: genesis_id,
        header: genesis_header,
        activated_protocol_features: activated_set,
        core,
        active_finalizer_policy,
        active_proposer_policy,
        latest_proposed_proposer_policy: None,
        latest_pending_proposer_policy: None,
        proposed_finalizer_policies: vec![],
        pending_finalizer_policy: None,
        latest_qc_claim_block_active_finalizer_policy: None,
        finalizer_policy_generation: 1,
        last_pending_finalizer_policy_digest: fin_policy_digest,
        last_pending_finalizer_policy_start_timestamp: genesis_slot,
    };

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let raw_bs = encode_v8_savanna_state_bytes(&bootstrap, genesis_block_num);
    state
        .put_slot(StorageSlot::BlockState, SINGLETON_KEY.to_vec(), raw_bs)
        .unwrap();
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: antelope_state::types::ProducerAuthoritySchedule {
                version: 1,
                producers: vec![],
            },
            configuration: default_chain_config(),
            chain_id: *chain_id.as_bytes(),
            wasm_configuration: StateWasmConfig {
                max_mutable_global_bytes: 1024,
                max_table_elements: 1024,
                max_section_elements: 8192,
                max_linear_memory_init: 262_144,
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
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: activated_digests
                .iter()
                .map(|d| ActivatedProtocolFeature {
                    feature_digest: *d.as_bytes(),
                    activation_block_num: genesis_block_num,
                })
                .collect(),
            preactivated_protocol_features: vec![],
            whitelisted_intrinsics: whitelisted,
            num_supported_key_types: 3,
        })
        .unwrap();
    state
        .put_dynamic_global_property(&DynamicGlobalPropertyRow {
            global_action_sequence: 0,
        })
        .unwrap();
    state
        .put_resource_limits_config(&ResourceLimitsConfigRow {
            cpu_limit_parameters: ElasticLimitParameters {
                target: 200_000,
                max: 5_000_000,
                periods: 60,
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
                periods: 60,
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
            account_cpu_usage_average_window: 86_400_000,
            account_net_usage_average_window: 86_400_000,
        })
        .unwrap();
    state
        .put_resource_limits_state(&ResourceLimitsStateRow {
            average_block_net_usage: UsageAccumulator {
                last_ordinal: 0,
                value_ex: 0,
                consumed: 0,
            },
            average_block_cpu_usage: UsageAccumulator {
                last_ordinal: 0,
                value_ex: 0,
                consumed: 0,
            },
            pending_net_usage: 0,
            pending_cpu_usage: 0,
            total_net_weight: 0,
            total_cpu_weight: 0,
            total_ram_bytes: 0,
            virtual_net_limit: 1_048_576,
            virtual_cpu_limit: 5_000_000,
        })
        .unwrap();
    state
        .put_block_summary(
            (genesis_block_num & 0xFFFF) as u16,
            &BlockSummaryRow {
                block_id: *genesis_id.as_bytes(),
            },
        )
        .unwrap();
    for &(acct, priv_flag) in accounts {
        seed_account(&mut state, acct, auth.clone(), priv_flag);
    }

    let mut ctrl = SavannaChainController::from_chain_state_with_tier(spec, state, tier)
        .expect("open controller");
    ctrl.set_max_transaction_time_us(200_000);
    (ctrl, genesis_id, genesis_slot)
}

fn encode_setcode_action(account: Name, vmtype: u8, vmversion: u8, code: &[u8]) -> Action {
    let mut w = FcWriter::new();
    account.fc_encode(&mut w).unwrap();
    vmtype.fc_encode(&mut w).unwrap();
    vmversion.fc_encode(&mut w).unwrap();
    code.to_vec().fc_encode(&mut w).unwrap();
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

fn make_signed_tx(
    spec: &ChainSpec,
    slot: BlockSlot,
    ref_block_num: u32,
    ref_block_id: Checksum256,
    actions: Vec<Action>,
    k1_sk: &[u8; 32],
) -> PackedTransaction {
    let exp_sec = ((spec.timing.slot_to_timestamp_ms(slot).unwrap() / 1000) + 600) as u32;
    let ref_prefix = u32::from_le_bytes(ref_block_id.as_bytes()[8..12].try_into().unwrap());
    let trx = Transaction {
        header: TransactionHeader {
            expiration: exp_sec,
            ref_block_num: (ref_block_num & 0xFFFF) as u16,
            ref_block_prefix: ref_prefix,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        },
        context_free_actions: vec![],
        actions,
        transaction_extensions: vec![],
    };
    let digest = trx.sig_digest(&spec.network.chain_id, &[]).unwrap();
    let sig = WireSignature::K1(sign_k1_compact(k1_sk, &digest).unwrap());
    let signed = SignedTransaction {
        transaction: trx,
        signatures: vec![sig],
        context_free_data: vec![],
    };
    let mut w = FcWriter::new();
    signed.transaction.fc_encode(&mut w).unwrap();
    PackedTransaction {
        signatures: signed.signatures,
        compression: CompressionType::None,
        packed_context_free_data: vec![],
        packed_trx: w.into_bytes(),
    }
}

struct OracleCase {
    level: u32,
    name: String,
    expect: i32,
    ctx: Vec<u8>,
    sig: Vec<u8>,
    pub_key: Vec<u8>,
    msg: Vec<u8>,
}

fn load_oracle_corpus() -> Vec<OracleCase> {
    let raw: serde_json::Value =
        serde_json::from_str(CORPUS_JSON).expect("parse mldsa_oracle_corpus.json");
    let mut keys: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    for (k, v) in raw["keys"].as_object().expect("keys") {
        keys.insert(
            k.parse().expect("level"),
            hex::decode(v.as_str().expect("key hex")).expect("hex"),
        );
    }
    raw["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .map(|c| {
            let level = c["level"].as_u64().expect("level") as u32;
            let name = c["case"].as_str().expect("case").to_owned();
            let expect = c["expect"].as_i64().expect("expect") as i32;
            let ctx = hex::decode(c["ctx"].as_str().expect("ctx")).expect("ctx hex");
            let sig = hex::decode(c["sig"].as_str().expect("sig")).expect("sig hex");
            let pub_key = match c.get("pub").and_then(|v| v.as_str()) {
                Some(h) => hex::decode(h).expect("pub hex"),
                None => keys[&level].clone(),
            };
            let msg = if let Some(rep) = c.get("msg_repeat").and_then(|v| v.as_array()) {
                let b = hex::decode(rep[0].as_str().expect("rep")).expect("rep byte")[0];
                let count = rep[1].as_u64().expect("count") as usize;
                vec![b; count]
            } else {
                hex::decode(c["msg"].as_str().expect("msg")).expect("msg hex")
            };
            OracleCase {
                level,
                name,
                expect,
                ctx,
                sig,
                pub_key,
                msg,
            }
        })
        .collect()
}

#[test]
fn mldsa_verify_60_case_noble_oracle_corpus_lockstep_wasmi_winch_cranelift() {
    let cases = load_oracle_corpus();
    assert_eq!(cases.len(), 60);

    let spec = ChainSpec::from_toml_str(ALCOR_TOML).expect("parse alcor-testnet.toml");
    let wasm = build_mldsa_parity_wasm();
    let (k1_sk, k1_pk) = deterministic_k1(11);
    let mut ks = LocalKeyStore::new();
    ks.insert_block_key(PrivateKey::K1(k1_sk));

    for tier in [
        ExecutionTier::Wasmi,
        ExecutionTier::Winch,
        ExecutionTier::Cranelift,
    ] {
        let (mut ctrl, genesis_id, genesis_slot) = build_controller_with_tier(
            spec.clone(),
            tier,
            true,
            k1_pk.clone(),
            &[(EOSIO_ACCOUNT, true), (n("mldsa"), false)],
        );

        // Deploy contract under Legacy Profile (0, 0).
        let slot1 = BlockSlot::new(genesis_slot.as_u32() + 1);
        let sc_tx = make_signed_tx(
            &spec,
            slot1,
            100,
            genesis_id,
            vec![encode_setcode_action(n("mldsa"), 0, 0, &wasm)],
            &k1_sk,
        );
        let b1 = ctrl
            .produce_block(
                ProduceBlockRequest {
                    slot: slot1,
                    expected_producer: Some(EOSIO_ACCOUNT),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![sc_tx],
                    additional_protocol_feature_activations: vec![],
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: Some(200_000),
                    production_deadline: None,
                },
                &ks,
                None,
            )
            .unwrap_or_else(|e| panic!("deploy failed on {tier:?}: {e}"));
        assert!(b1.rejected_transactions.is_empty());

        let ref_id = b1.detailed.outcome.block_id;
        let call_slot = BlockSlot::new(slot1.as_u32() + 1);

        // Execute EVERY SINGLE ONE of all 60 @noble/post-quantum corpus cases on this tier!
        for (idx, c) in cases.iter().enumerate() {
            let data = pack_mldsa_verify_data(c.expect, &c.ctx, &c.sig, &c.pub_key, &c.msg);
            let tx = make_signed_tx(
                &spec,
                call_slot,
                101,
                ref_id,
                vec![Action {
                    account: n("mldsa"),
                    name: n("verify"),
                    authorization: vec![PermissionLevel {
                        actor: n("mldsa"),
                        permission: n("active"),
                    }],
                    data,
                }],
                &k1_sk,
            );
            ctrl.push_transaction_speculative(&tx, false)
                .unwrap_or_else(|e| {
                    panic!(
                        "tier={tier:?} case #{idx} (ML-DSA-{} / {} expected={}) failed: {e}",
                        c.level, c.name, c.expect
                    )
                });
        }
    }
}

#[test]
fn mldsa_verify_edge_cases_zero_len_oob_no_memory_aliasing_sizes_lockstep_all_tiers() {
    let cases = load_oracle_corpus();
    let c44 = cases
        .iter()
        .find(|c| c.level == 44 && c.name == "short message")
        .expect("ML-DSA-44 short message");
    let c65 = cases
        .iter()
        .find(|c| c.level == 65 && c.name == "short message")
        .expect("ML-DSA-65 short message");
    let c87 = cases
        .iter()
        .find(|c| c.level == 87 && c.name == "short message")
        .expect("ML-DSA-87 short message");

    let spec = ChainSpec::from_toml_str(ALCOR_TOML).expect("parse alcor-testnet.toml");
    let wasm = build_mldsa_parity_wasm();
    let no_mem_wasm = build_mldsa_no_memory_wasm();
    let (k1_sk, k1_pk) = deterministic_k1(22);
    let mut ks = LocalKeyStore::new();
    ks.insert_block_key(PrivateKey::K1(k1_sk));

    // Layout inside rawcall payload starting at offset 100:
    //   msg at 100 (len = c44.msg.len())
    //   sig at 256 (len = c44.sig.len() = 2420)
    //   pub at 4096 (len = c44.pub_key.len() = 1312)
    let mut raw_payload = vec![0u8; 4096 - 100 + c44.pub_key.len()];
    raw_payload[0..c44.msg.len()].copy_from_slice(&c44.msg);
    raw_payload[(256 - 100)..(256 - 100 + c44.sig.len())].copy_from_slice(&c44.sig);
    raw_payload[(4096 - 100)..(4096 - 100 + c44.pub_key.len())].copy_from_slice(&c44.pub_key);
    let mem_byte_len: u32 = 3 * 65_536; // 196_608

    for tier in [
        ExecutionTier::Wasmi,
        ExecutionTier::Winch,
        ExecutionTier::Cranelift,
    ] {
        let (mut ctrl, genesis_id, genesis_slot) = build_controller_with_tier(
            spec.clone(),
            tier,
            true,
            k1_pk.clone(),
            &[
                (EOSIO_ACCOUNT, true),
                (n("mldsa"), false),
                (n("nomem"), false),
            ],
        );

        let slot1 = BlockSlot::new(genesis_slot.as_u32() + 1);
        let sc1 = make_signed_tx(
            &spec,
            slot1,
            100,
            genesis_id,
            vec![
                encode_setcode_action(n("mldsa"), 0, 0, &wasm),
                encode_setcode_action(n("nomem"), 0, 0, &no_mem_wasm),
            ],
            &k1_sk,
        );
        let b1 = ctrl
            .produce_block(
                ProduceBlockRequest {
                    slot: slot1,
                    expected_producer: Some(EOSIO_ACCOUNT),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![sc1],
                    additional_protocol_feature_activations: vec![],
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: Some(200_000),
                    production_deadline: None,
                },
                &ks,
                None,
            )
            .expect("deploy mldsa & nomem");
        let ref_id = b1.detailed.outcome.block_id;
        let call_slot = BlockSlot::new(slot1.as_u32() + 1);

        let run_action = |ctrl: &mut SavannaChainController<MemBackend>,
                          acct: Name,
                          act_name: &str,
                          data: Vec<u8>| {
            let tx = make_signed_tx(
                &spec,
                call_slot,
                101,
                ref_id,
                vec![Action {
                    account: acct,
                    name: n(act_name),
                    authorization: vec![PermissionLevel {
                        actor: acct,
                        permission: n("active"),
                    }],
                    data,
                }],
                &k1_sk,
            );
            ctrl.push_transaction_speculative(&tx, false)
        };

        // 1. 0-length context at ptr == 0 -> valid (0).
        run_action(
            &mut ctrl,
            n("mldsa"),
            "rawcall",
            pack_mldsa_rawcall_data(
                0,
                100,
                c44.msg.len() as u32,
                0,
                0,
                256,
                c44.sig.len() as u32,
                4096,
                c44.pub_key.len() as u32,
                &raw_payload,
            ),
        )
        .unwrap_or_else(|e| panic!("{tier:?}: ctx_ptr=0, ctx_len=0 must succeed: {e}"));

        // 2. 0-length context at exact end-of-memory boundary (ptr == mem_byte_len) -> valid (0)!
        run_action(
            &mut ctrl,
            n("mldsa"),
            "rawcall",
            pack_mldsa_rawcall_data(
                0,
                100,
                c44.msg.len() as u32,
                mem_byte_len,
                0,
                256,
                c44.sig.len() as u32,
                4096,
                c44.pub_key.len() as u32,
                &raw_payload,
            ),
        )
        .unwrap_or_else(|e| panic!("{tier:?}: ctx_ptr=mem_byte_len, ctx_len=0 must succeed: {e}"));

        // 3. 0-length context 1 byte past end-of-memory (ptr == mem_byte_len + 1) -> TRAPS!
        let oob_err = run_action(
            &mut ctrl,
            n("mldsa"),
            "rawcall",
            pack_mldsa_rawcall_data(
                -1,
                100,
                c44.msg.len() as u32,
                mem_byte_len + 1,
                0,
                256,
                c44.sig.len() as u32,
                4096,
                c44.pub_key.len() as u32,
                &raw_payload,
            ),
        )
        .expect_err("ctx_ptr=mem_byte_len+1 with ctx_len=0 MUST trap");
        assert!(
            oob_err.to_string().contains("out of bounds")
                || oob_err.to_string().contains("MemoryOutOfBounds")
                || oob_err.to_string().contains("trapped"),
            "{tier:?}: unexpected OOB error: {oob_err}"
        );

        // 4. Contract with NO memory section calling mldsa_verify(0,0,0,0,0,0,0,0) -> TRAPS!
        assert!(
            run_action(&mut ctrl, n("nomem"), "ping", vec![]).is_err(),
            "{tier:?}: no-memory contract calling mldsa_verify MUST trap"
        );

        // 5. Non-empty overlapping spans (`msg` overlapping `ctx`) -> TRAPS (`core_precondition`)!
        let alias_err = run_action(
            &mut ctrl,
            n("mldsa"),
            "rawcall",
            pack_mldsa_rawcall_data(
                -1,
                100,
                c44.msg.len() as u32,
                100,
                2,
                256,
                c44.sig.len() as u32,
                4096,
                c44.pub_key.len() as u32,
                &raw_payload,
            ),
        )
        .expect_err("overlapping non-empty spans MUST trap per Spring core_precondition");
        assert!(
            alias_err.to_string().contains("alias") || alias_err.to_string().contains("trapped"),
            "{tier:?}: unexpected aliasing error: {alias_err}"
        );

        // 6. ctx_len == 256, cross-level sizes, key_hint-prefixed wire sigs, and empty inputs -> -1 (no trap)!
        let ctx256 = vec![0x5Au8; 256];
        let mut hinted65 = vec![0u8; 32];
        hinted65.extend_from_slice(&c65.sig);
        let mut hinted87 = vec![0u8; 32];
        hinted87.extend_from_slice(&c87.sig);
        for (label, data) in [
            (
                "ctx_256",
                pack_mldsa_verify_data(-1, &ctx256, &c44.sig, &c44.pub_key, &c44.msg),
            ),
            (
                "44_pk_with_87_sig",
                pack_mldsa_verify_data(-1, &c44.ctx, &c87.sig, &c44.pub_key, &c44.msg),
            ),
            (
                "87_pk_with_44_sig",
                pack_mldsa_verify_data(-1, &c87.ctx, &c44.sig, &c87.pub_key, &c87.msg),
            ),
            (
                "65_pk_with_hinted_sig",
                pack_mldsa_verify_data(-1, &c65.ctx, &hinted65, &c65.pub_key, &c65.msg),
            ),
            (
                "87_pk_with_hinted_sig",
                pack_mldsa_verify_data(-1, &c87.ctx, &hinted87, &c87.pub_key, &c87.msg),
            ),
            ("all_empty", pack_mldsa_verify_data(-1, &[], &[], &[], &[])),
        ] {
            run_action(&mut ctrl, n("mldsa"), "verify", data)
                .unwrap_or_else(|e| panic!("{tier:?} edge case `{label}` failed: {e}"));
        }
    }
}

#[test]
fn alcor_testnet_mldsa_verify_protocol_feature_lifecycle_and_genesis_ed25519_verify() {
    let alcor_spec = ChainSpec::from_toml_str(ALCOR_TOML).expect("parse alcor-testnet.toml");
    let vaulta_spec = ChainSpec::from_toml_str(VAULTA_TOML).expect("parse vaulta.toml");
    let mldsa_digest = alcor_mldsa_verify_feature_digest();
    assert_eq!(
        mldsa_digest.to_string(),
        "322e3f07e8951a5508ced293aa585632bee482a423c26c2ac00cf8d846e896be"
    );

    let (k1_sk, k1_pk) = deterministic_k1(33);
    let mut ks = LocalKeyStore::new();
    ks.insert_block_key(PrivateKey::K1(k1_sk));

    let accounts = &[
        (EOSIO_ACCOUNT, true),
        (n("edtest"), false),
        (n("pqtest"), false),
    ];
    // Start Alcor producer & peer BEFORE `MLDSA_VERIFY` is activated!
    let (mut ctrl, genesis_id, genesis_slot) = build_controller_with_tier(
        alcor_spec.clone(),
        ExecutionTier::Winch,
        false,
        k1_pk.clone(),
        accounts,
    );
    let (mut peer, _, _) = build_controller_with_tier(
        alcor_spec.clone(),
        ExecutionTier::Wasmi,
        false,
        k1_pk.clone(),
        accounts,
    );

    let mldsa_wasm = build_mldsa_parity_wasm();
    let ed_wasm = build_ed25519_parity_wasm();
    let eosio_wasm = build_preactivate_contract_wasm();
    let old_6arg_mldsa_wasm = build_import_probe_wasm("mldsa_verify", 6);
    let bip340_wasm = build_import_probe_wasm("schnorr_bip340_verify", 6);
    let p256_wasm = build_import_probe_wasm("p256_verify", 6);

    let slot1 = BlockSlot::new(genesis_slot.as_u32() + 1);

    // 1. Before `MLDSA_VERIFY` activation on Alcor Testnet:
    //    - `env.mldsa_verify` under (0, 0) MUST be REJECTED.
    //    - Modern Profile (0, 1) MUST be REJECTED.
    //    - `schnorr_bip340_verify` / `p256_verify` MUST be REJECTED.
    for (label, vm_ver, code) in [
        ("mldsa_pre_activation", 0u8, mldsa_wasm.as_slice()),
        ("mldsa_old_6arg", 0, old_6arg_mldsa_wasm.as_slice()),
        ("modern_profile_on_alcor", 1, ed_wasm.as_slice()),
        ("bip340_on_alcor", 0, bip340_wasm.as_slice()),
        ("p256_on_alcor", 0, p256_wasm.as_slice()),
    ] {
        let tx = make_signed_tx(
            &alcor_spec,
            slot1,
            100,
            genesis_id,
            vec![encode_setcode_action(n("pqtest"), 0, vm_ver, code)],
            &k1_sk,
        );
        assert!(
            ctrl.push_transaction_speculative(&tx, false).is_err(),
            "Alcor pre-activation MUST reject {label}"
        );
    }

    // 2. Attempting header activation of `MLDSA_VERIFY` without prior `preactivate_feature` MUST fail!
    assert!(
        ctrl.produce_block(
            ProduceBlockRequest {
                slot: slot1,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![mldsa_digest],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: Some(200_000),
                production_deadline: None,
            },
            &ks,
            None,
        )
        .is_err(),
        "activating MLDSA_VERIFY without prior preactivate_feature MUST fail"
    );

    // 3. Block 101: Deploy genesis `env.ed25519_verify` contract under (0, 0) + privileged `eosio`
    //    contract, verify RFC 8032 Ed25519 (0 / -1 / >64KiB -> -1 no trap), and preactivate `MLDSA_VERIFY`!
    let deploy_and_preact = make_signed_tx(
        &alcor_spec,
        slot1,
        100,
        genesis_id,
        vec![
            encode_setcode_action(EOSIO_ACCOUNT, 0, 0, &eosio_wasm),
            encode_setcode_action(n("edtest"), 0, 0, &ed_wasm),
            Action {
                account: EOSIO_ACCOUNT,
                name: n("preact"),
                authorization: vec![PermissionLevel {
                    actor: EOSIO_ACCOUNT,
                    permission: n("active"),
                }],
                data: mldsa_digest.as_bytes().to_vec(),
            },
        ],
        &k1_sk,
    );
    let b1 = ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: slot1,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![deploy_and_preact],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: Some(200_000),
                production_deadline: None,
            },
            &ks,
            None,
        )
        .expect("block 101: deploy edtest + preactivate MLDSA_VERIFY");
    assert!(b1.rejected_transactions.is_empty());
    peer.apply_block_detailed(&b1.raw_signed_block)
        .expect("peer applies block 101");

    // Verify `env.ed25519_verify` semantics on Alcor Testnet (RFC 8032 TEST 2 + >64KiB -> -1 + alias trap):
    let ed_pub =
        hex::decode("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c").unwrap();
    let ed_sig = hex::decode(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    )
    .unwrap();
    let mut bad_ed_sig = ed_sig.clone();
    bad_ed_sig[0] ^= 0x01;
    let mut small_order_pk = [0u8; 32];
    small_order_pk[0] = 0x01;
    let oversized_msg = vec![0x41u8; 65_537];

    let slot2 = BlockSlot::new(slot1.as_u32() + 1);
    let b1_id = b1.detailed.outcome.block_id;
    let ed_alias_tx = make_signed_tx(
        &alcor_spec,
        slot2,
        101,
        b1_id,
        vec![Action {
            account: n("edtest"),
            name: n("alias"),
            authorization: vec![PermissionLevel {
                actor: n("edtest"),
                permission: n("active"),
            }],
            data: vec![],
        }],
        &k1_sk,
    );
    assert!(
        ctrl.push_transaction_speculative(&ed_alias_tx, false)
            .is_err(),
        "overlapping spans in ed25519_verify MUST trap"
    );

    // 4. Block 102: Activate `MLDSA_VERIFY` in the block header, verify `is_feature_activated == 1`,
    //    run `ed25519_verify` cases, deploy `mldsa_verify` under (0, 0), and verify QRL "ZOND" ML-DSA-87!
    let cases = load_oracle_corpus();
    let zond87 = cases
        .iter()
        .find(|c| c.level == 87 && c.name.contains("ZOND"))
        .expect("ML-DSA-87 ZOND vector");
    let zond44 = cases
        .iter()
        .find(|c| c.level == 44 && c.name.contains("ZOND"))
        .expect("ML-DSA-44 ZOND vector");
    let over64k = cases
        .iter()
        .find(|c| c.level == 65 && c.name.contains("64 KiB + 1"))
        .expect("ML-DSA-65 64KiB+1 vector");

    let mut chk_active_data = Vec::with_capacity(36);
    chk_active_data.extend_from_slice(&1i32.to_le_bytes());
    chk_active_data.extend_from_slice(mldsa_digest.as_bytes());

    let activation_tx = make_signed_tx(
        &alcor_spec,
        slot2,
        101,
        b1_id,
        vec![
            Action {
                account: EOSIO_ACCOUNT,
                name: n("chkfeat"),
                authorization: vec![PermissionLevel {
                    actor: EOSIO_ACCOUNT,
                    permission: n("active"),
                }],
                data: chk_active_data,
            },
            Action {
                account: n("edtest"),
                name: n("verify"),
                authorization: vec![PermissionLevel {
                    actor: n("edtest"),
                    permission: n("active"),
                }],
                data: pack_ed25519_verify_data(0, &ed_sig, &ed_pub, &[0x72]),
            },
            Action {
                account: n("edtest"),
                name: n("verify"),
                authorization: vec![PermissionLevel {
                    actor: n("edtest"),
                    permission: n("active"),
                }],
                data: pack_ed25519_verify_data(-1, &bad_ed_sig, &ed_pub, &[0x72]),
            },
            Action {
                account: n("edtest"),
                name: n("verify"),
                authorization: vec![PermissionLevel {
                    actor: n("edtest"),
                    permission: n("active"),
                }],
                data: pack_ed25519_verify_data(-1, &ed_sig, &small_order_pk, &[0x72]),
            },
            Action {
                account: n("edtest"),
                name: n("verify"),
                authorization: vec![PermissionLevel {
                    actor: n("edtest"),
                    permission: n("active"),
                }],
                data: pack_ed25519_verify_data(-1, &ed_sig, &ed_pub, &oversized_msg),
            },
            encode_setcode_action(n("pqtest"), 0, 0, &mldsa_wasm),
            Action {
                account: n("pqtest"),
                name: n("verify"),
                authorization: vec![PermissionLevel {
                    actor: n("pqtest"),
                    permission: n("active"),
                }],
                data: pack_mldsa_verify_data(
                    0,
                    &zond87.ctx,
                    &zond87.sig,
                    &zond87.pub_key,
                    &zond87.msg,
                ),
            },
            Action {
                account: n("pqtest"),
                name: n("verify"),
                authorization: vec![PermissionLevel {
                    actor: n("pqtest"),
                    permission: n("active"),
                }],
                data: pack_mldsa_verify_data(
                    0,
                    &zond44.ctx,
                    &zond44.sig,
                    &zond44.pub_key,
                    &zond44.msg,
                ),
            },
            Action {
                account: n("pqtest"),
                name: n("verify"),
                authorization: vec![PermissionLevel {
                    actor: n("pqtest"),
                    permission: n("active"),
                }],
                data: pack_mldsa_verify_data(
                    -1,
                    &over64k.ctx,
                    &over64k.sig,
                    &over64k.pub_key,
                    &over64k.msg,
                ),
            },
        ],
        &k1_sk,
    );

    let b2 = ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: slot2,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![activation_tx],
                additional_protocol_feature_activations: vec![mldsa_digest],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: Some(200_000),
                production_deadline: None,
            },
            &ks,
            None,
        )
        .expect("block 102: activate MLDSA_VERIFY, deploy & verify ZOND ML-DSA-87/44 + ed25519");
    assert!(
        b2.rejected_transactions.is_empty(),
        "rejected: {:?}",
        b2.rejected_transactions
    );
    peer.apply_block_detailed(&b2.raw_signed_block)
        .expect("Wasmi peer replays Winch producer activation & verification block bit-exact");

    // Verify `protocol_state.whitelisted_intrinsics` recorded `"mldsa_verify"` on both nodes!
    for (label, node) in [("producer", &ctrl), ("peer", &peer)] {
        let ps = node
            .state()
            .get_protocol_state()
            .expect("read protocol_state")
            .expect("protocol_state exists");
        assert!(
            ps.whitelisted_intrinsics
                .iter()
                .any(|s| s == "mldsa_verify"),
            "{label}: protocol_state.whitelisted_intrinsics must contain mldsa_verify after activation"
        );
    }

    // 5. Vaulta isolation: MUST NOT recognize `MLDSA_VERIFY` and MUST reject both intrinsics!
    let (mut vaulta, v_id, v_slot) = build_controller_with_tier(
        vaulta_spec.clone(),
        ExecutionTier::Wasmi,
        false,
        k1_pk,
        accounts,
    );
    let v_slot1 = BlockSlot::new(v_slot.as_u32() + 1);
    let v_deploy_eosio = make_signed_tx(
        &vaulta_spec,
        v_slot1,
        100,
        v_id,
        vec![encode_setcode_action(EOSIO_ACCOUNT, 0, 0, &eosio_wasm)],
        &k1_sk,
    );
    let vb1 = vaulta
        .produce_block(
            ProduceBlockRequest {
                slot: v_slot1,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![v_deploy_eosio],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: Some(200_000),
                production_deadline: None,
            },
            &ks,
            None,
        )
        .expect("vaulta deploy eosio");
    let v_slot2 = BlockSlot::new(v_slot1.as_u32() + 1);
    let vb1_id = vb1.detailed.outcome.block_id;
    let v_preact = make_signed_tx(
        &vaulta_spec,
        v_slot2,
        101,
        vb1_id,
        vec![Action {
            account: EOSIO_ACCOUNT,
            name: n("preact"),
            authorization: vec![PermissionLevel {
                actor: EOSIO_ACCOUNT,
                permission: n("active"),
            }],
            data: mldsa_digest.as_bytes().to_vec(),
        }],
        &k1_sk,
    );
    assert!(
        vaulta
            .push_transaction_speculative(&v_preact, false)
            .is_err(),
        "Vaulta MUST reject Alcor's MLDSA_VERIFY feature digest as unrecognized"
    );
    for (label, code) in [("ed25519_verify", &ed_wasm), ("mldsa_verify", &mldsa_wasm)] {
        let tx = make_signed_tx(
            &vaulta_spec,
            v_slot2,
            101,
            vb1_id,
            vec![encode_setcode_action(n("edtest"), 0, 0, code)],
            &k1_sk,
        );
        assert!(
            vaulta.push_transaction_speculative(&tx, false).is_err(),
            "Vaulta MUST strictly reject env.{label}"
        );
    }
}

/// A single contract imports all seven functions. Each call must return zero,
/// and the point operations consume bytes written by earlier calls.
fn modern_crypto_v2_contract() -> Vec<u8> {
    use antelope_host::{ActivationGate, MODERN_CRYPTO_V2_HOST_INTRINSICS};
    use antelope_wasm_frontend::MODERN_CRYPTO_V2_HOST_SIGNATURES;

    // Memory layout: zero scalar, Ed output, Ed identity, two Ed outputs,
    // BE scalar 1, two copies of G, two secp outputs, one empty message length.
    let mut data = vec![0; 328];
    data[64] = 1;
    data[191] = 1;
    let g =
        hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap();
    data[192..225].copy_from_slice(&g);
    data[225..258].copy_from_slice(&g);
    // RFC 8032 test 1 (empty message) and BIP-340 vector 0 (32 zero bytes).
    data.extend(
        hex::decode(concat!(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
            "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215",
            "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
        ))
        .unwrap(),
    );
    let calls: &[(&str, &[i32])] = &[
        ("ed25519_scalar_mult_base", &[0, 32, 32, 32]),
        ("ed25519_point_add", &[32, 32, 64, 32, 96, 32]),
        ("ed25519_weighted_sum", &[0, 32, 96, 32, 128, 32]),
        ("secp256k1_point_add", &[192, 33, 225, 33, 258, 33]),
        ("secp256k1_weighted_sum", &[160, 32, 258, 33, 291, 33]),
        ("ed25519_verify_batch", &[0, 0, 324, 4, 360, 64, 328, 32]),
        ("bip340_verify", &[0, 32, 456, 64, 424, 32]),
    ];
    assert_eq!(calls.len(), MODERN_CRYPTO_V2_HOST_INTRINSICS.len());
    assert_eq!(calls.len(), MODERN_CRYPTO_V2_HOST_SIGNATURES.len());
    let mut wasm = WASM_HEADER.to_vec();
    let mut types = vec![4];
    for arity in [4, 6, 8] {
        push_func_type(&mut types, &vec![TY_I32; arity], &[TY_I32]);
    }
    push_func_type(&mut types, &[TY_I64; 3], &[]);
    push_section(&mut wasm, 1, &types);

    let mut imports = vec![calls.len() as u8];
    let mut body = vec![0]; // no locals
    for (idx, &(name, args)) in calls.iter().enumerate() {
        assert!(
            MODERN_CRYPTO_V2_HOST_INTRINSICS
                .iter()
                .any(|m| m.name == name && m.gate == ActivationGate::ModernCryptoV2)
        );
        assert!(
            MODERN_CRYPTO_V2_HOST_SIGNATURES
                .iter()
                .any(|s| s.name == name && s.params.len() == args.len())
        );
        push_import_func(&mut imports, "env", name, ((args.len() - 4) / 2) as u32);
        for &arg in args {
            body.push(0x41); // i32.const
            push_leb_i32(&mut body, arg);
        }
        body.extend([0x10, idx as u8, 0x04, 0x40, 0x00, 0x0b]); // call, if nonzero, unreachable, end
    }
    body.push(0x0b);
    push_section(&mut wasm, 2, &imports);
    finish_crypto_contract(wasm, 3, calls.len() as u8, body, data)
}

// One apply function immediately after the imports, with a single page of memory.
fn finish_crypto_contract(
    mut wasm: Vec<u8>,
    apply_type: u8,
    apply_index: u8,
    body: Vec<u8>,
    data: Vec<u8>,
) -> Vec<u8> {
    push_section(&mut wasm, 3, &[1, apply_type]);
    push_section(&mut wasm, 5, &[1, 1, 1, 1]); // one page
    let mut exports = vec![2];
    push_str(&mut exports, "memory");
    exports.extend([2, 0]);
    push_str(&mut exports, "apply");
    exports.extend([0, apply_index]);
    push_section(&mut wasm, 7, &exports);
    let mut code = vec![1];
    push_leb_u32(&mut code, body.len() as u32);
    code.extend(body);
    push_section(&mut wasm, 10, &code);
    let mut segment = vec![1, 0, 0x41, 0, 0x0b];
    push_leb_u32(&mut segment, data.len() as u32);
    segment.extend(data);
    push_section(&mut wasm, 11, &segment);
    wasm
}

#[test]
fn modern_crypto_v2_requires_activation_and_replays_all_seven_imports() {
    let mut spec = ChainSpec::from_toml_str(ALCOR_TOML).unwrap();
    let digest = ProtocolFeature::ModernCryptoV2.default_digest();
    let contract = modern_crypto_v2_contract();
    let (sk, pk) = deterministic_k1(33);
    let mut keys = LocalKeyStore::new();
    keys.insert_block_key(PrivateKey::K1(sk));
    let account = n("edtest");
    let accounts = &[(EOSIO_ACCOUNT, true), (account, false)];
    let preactivate = vec![
        encode_setcode_action(EOSIO_ACCOUNT, 0, 0, &build_preactivate_contract_wasm()),
        Action {
            account: EOSIO_ACCOUNT,
            name: n("preact"),
            authorization: vec![PermissionLevel {
                actor: EOSIO_ACCOUNT,
                permission: n("active"),
            }],
            data: digest.as_bytes().to_vec(),
        },
    ];
    let (mut unconfigured, id, slot) = build_controller_with_tier(
        spec.clone(),
        ExecutionTier::Wasmi,
        false,
        pk.clone(),
        accounts,
    );
    let slot1 = BlockSlot::new(slot.as_u32() + 1);
    let tx = make_signed_tx(&spec, slot1, 100, id, preactivate.clone(), &sk);
    assert!(
        unconfigured
            .push_transaction_speculative(&tx, false)
            .is_err()
    );

    // Recognizing the feature is distinct from activating it.
    spec.extensions
        .custom_features
        .push("modern_crypto_v2".to_owned());
    let (mut producer, id, _) = build_controller_with_tier(
        spec.clone(),
        ExecutionTier::Winch,
        false,
        pk.clone(),
        accounts,
    );
    let (mut peer, _, _) =
        build_controller_with_tier(spec.clone(), ExecutionTier::Wasmi, false, pk, accounts);
    let deploy = encode_setcode_action(account, 0, 0, &contract);
    let early = make_signed_tx(&spec, slot1, 100, id, vec![deploy.clone()], &sk);
    assert!(
        producer
            .push_transaction_speculative(&early, false)
            .is_err()
    );

    let request = |slot, tx, activations| ProduceBlockRequest {
        slot,
        expected_producer: Some(EOSIO_ACCOUNT),
        qc: None,
        qc_proof: None,
        candidate_transactions: vec![tx],
        additional_protocol_feature_activations: activations,
        max_block_cpu_budget_us: None,
        max_transaction_time_us: Some(200_000),
        production_deadline: None,
    };
    let tx = make_signed_tx(&spec, slot1, 100, id, preactivate, &sk);
    let first = producer
        .produce_block(request(slot1, tx, vec![]), &keys, None)
        .unwrap();
    assert!(
        first.rejected_transactions.is_empty(),
        "{:?}",
        first.rejected_transactions
    );
    peer.apply_block_detailed(&first.raw_signed_block).unwrap();

    let slot2 = BlockSlot::new(slot1.as_u32() + 1);
    let invoke = Action {
        account,
        name: n("verify"),
        authorization: vec![PermissionLevel {
            actor: account,
            permission: n("active"),
        }],
        data: vec![],
    };
    let tx = make_signed_tx(
        &spec,
        slot2,
        101,
        first.detailed.outcome.block_id,
        vec![deploy, invoke],
        &sk,
    );
    let second = producer
        .produce_block(request(slot2, tx, vec![digest]), &keys, None)
        .unwrap();
    assert!(
        second.rejected_transactions.is_empty(),
        "{:?}",
        second.rejected_transactions
    );
    peer.apply_block_detailed(&second.raw_signed_block).unwrap();
    for node in [&producer, &peer] {
        let ps = node.state().get_protocol_state().unwrap().unwrap();
        for sig in antelope_wasm_frontend::MODERN_CRYPTO_V2_HOST_SIGNATURES {
            assert_eq!(
                ps.whitelisted_intrinsics
                    .iter()
                    .filter(|s| s.as_str() == sig.name)
                    .count(),
                1
            );
        }
    }
}

const RSA_INTRINSIC: &str = "verify_rsa_sha256_sig";

/// Mirror the return-value cases in eosrio/spring v1.2.3-alpha1-wax1-experimental.2
/// unittests/wax_rsa_tests.cpp. Check results inside Wasm on both production and replay.
fn rsa_sha256_contract() -> Vec<u8> {
    // Public-only 1024-bit PKCS#1 v1.5 SHA-256 vectors with the same messages
    // and exponent 3 as the reference tests. Generated independently with OpenSSL.
    const MODULUS: &str = concat!(
        "bb363fe69c83fc9e68b2d16e8f5cf80741ccb86a31226d9a9ffad5c24b15c1f6957842b0f1e0133ea2678942e9ddfa07",
        "466f738b731f56cc77106b18a39a01ebd5bf594c94c0e822fde70f3a3d7dac10de635e625d314be67d5cfdd5444b6d81",
        "e1a6e94eea6087b76ac33c36d6961609e53b3bea732f9b0c4efe760fa8452c33",
    );
    const SIGNATURE: &str = concat!(
        "5199eb890a929031ceff4b1094b2aa1dc6efb84a29f89837b6355f08bbe5eaca3777e08ebcf3b5408277090ee927024b",
        "234030f81cfc392fca22482ea4bfa19633f4af89dd39769226d4c17c3272366ab00c476eed0d86cf201924db3713cac9",
        "623961cca64a01b66a69def5103bd651ec2e53897d2cdce0cac526b17a10f497",
    );
    const MINIMAL_SIGNATURE: &str = concat!(
        "9463ce303b9e3b1c25261e49df4f49deb92085f889a4f752e45af85b4a836a87dd2bdf6ba0ebbf24b4aa4941dad5feda",
        "d9ce3c723bdd1d7192ed0fab60b3634b78e007259dbbb7d37ede12fe01f262680d761161047d38dd20236f9b07effa69",
        "014437e9640c0500f9023b9f581a23adf8061b61121041300aa20f5eaea15d53",
    );

    // The exact WAX Testnet ORNG invocation in block 419439156. The message is
    // binary, whereas the signature, exponent and modulus are ASCII hex.
    const ORNG_MESSAGE_HEX: &str =
        "89130c5c32819b35f1710fbc0b3362fe153b9c6ad90aaf7bae1c02cb32d71c03";
    const ORNG_SIGNATURE: &str = concat!(
        "a3f08ea5d86e65b6db72eed2a69a3c2dab241a7a88fb392ee85327b3644c2e2ff0c4e75a03613790336f420f30e60609",
        "374270567f85bb17d119061b885ac153fc339c02fe148bf61d93503bb7bbdd44749658cbd39e5a4a6188678b5095c438",
        "be892676b3617d431787ced290d4985b118a4014a644d9fe89fe41bb6d8e4fedef940105a8082fa7e2de211382cd0f68",
        "5d34b85d19a92d5e361e4b1a8ad790b7be7c11a06377dd81746be7238b2afde139afc3c36aac26550af97b2f92bfb435",
        "0a9ab4bd69e5e9f52aef9d7b330d1c700d67d52e60dff617264451cc0b2ba2aee443db61e4dddcf0d19a2bd4a83c2cc2",
        "cbe64df46d826491315297bd246b9c5e1a3b9b07b50de54f37608722631f3e5693c218767201d02ef4e40e982d8cec89",
        "8b4d6951f68cacb50b791c9a49aedd20e7f10b3701e14d4f885a0f9b6332e50c9b6451c314352664088e83d191210c2a",
        "c53989c1ed09f6b9f10b31d1a473042744e665ddef4f58b60703d991d3590a2ce93425a53c38d4d20bfd0dcbb60cebf8",
        "5a7a079db91ef31b52ee97bfef6f9364bd0ad0afe1152e60224160ab59e8f47146f73aca5675c733e79cb5fa37e0187f",
        "4393b1ab416245993a6dfed0f8d2ecc60d15b4c858f375762b6bd099824ca2b2513f3a168784f3365e7155a5086e252f",
        "ef04a7e6fce5a489e90e1746150fd0bb76926343e0defd094d87ecf6176c706c",
    );
    const ORNG_MODULUS: &str = concat!(
        "ae8f5e266dccc5f8809e9c68a0271e7e2199db8159389aa8016dcb47495e5919d348d31dca6acc0238480d8a600286ba",
        "09028161bf519061a95e0f26ccadb4fab8ecf4fbf8ac7c64b34729dcc217a280184981dd59c0040c47db82b232a4516a",
        "fbdcb3cc360893e4a8ce03c21282eff12fbc9b34906975041bd984815b17d8dfb0aef5170bf62f16ac2412423af95e55",
        "7ed598164b65636ec15389be32b348851bdd8810e12c7ec9cc517ef515ddc22d5dceaf026402a6b632f24b392a6e0b04",
        "7675ca3d2a844deaf7bd8a2a1c7233e5d7d20582e1c3afe8744cbbd32b7db8121a44c4345d1e457446c1662984d018ca",
        "6c2b0112ab7cfe0356edcc8bb88014ec7cc3e747b90d7ffd44b3e9f8ae9214f62335dd09542f9eefbb6a0e2543f72384",
        "4733ac1d38690947e4ca808b4e9612b569a1119d0e0aec409baacf2a6636cc1e6ae976c15d5f826eb8ce1d1dfa18e55c",
        "5bc9942cbc50c45412cd12bf1050707d3580413bdce902063a2fb3ca04500820b22a37c0237853d566efda5c24ffc9eb",
        "b8e5b1e9e54f42a92fd51785f35c8fee7dfadbe770d36c74b32806f32868b4abe85feeed0e8fcfc662b432e760e1bfc8",
        "991fd1d54afa8018bbeb5ceed2c22cc765a9b1ba209178168d74aa7c214e6eeb79186a94828409731dff8af4a61a69ff",
        "0eee2a9044e375afa278858dff38bd55ff32badc3e6b944c6d91b3a8949e943d",
    );

    // WAX Testnet block 419806003, setrand request 3642.
    // Transaction 4c0b3d4d987e5e696f9f9efaf035886216264e61a8fad5b25c4b5df679871207.
    const SETRAND_MESSAGE_HEX: &str =
        "fc3764d48ba66aac4ac605233453bb9f1dece70d116ef3161fa668168e116abf";
    const SETRAND_SIGNATURE: &str = concat!(
        "a0f084a843bf0b7ce20c97b1f968d115661290fc20bbef39d518db680b0861f128da4c86b9f96775d4c22a8d6e309301",
        "eb21405ff21f515d61493a77467bee5c31869b91b7a8a9c95359390701dfda7f93594ac95453402226b1638cb445aed0",
        "f86d9dc020c50bb710d009bbbec653f7fc3242ec4711157874979eced603fa1a355af730c14bf32fc52f858cb09045dd",
        "4f9922f5746bd2c0ec1a26e782a597680dd36070e10a96dae1fedb1e63888df07e2103905ecd02d509b5a70f4bce6d43",
        "8d02d8a52d53349607e935d960dfcd8dee5a57ef65a884feaef3267b5b4fe3201a2d2ddf8920e51132f8bea65bcc0d20",
        "8021978ff813a46c3b57d1eec9254090d3a2ac0ab71dfd925bc6d7446e5099a88c9f8b387fecaa802193917a0b843285",
        "bb0c2d5a6a5e216f76f9d963e68826d77736df7ce2a55e721f903c126ab4bf1e219b4a7308853d8136d5d440bbd638fa",
        "f42e38050a3ae299a250d978dddc2716a9901e6b9b90c5bddd12f8a1bf44ed03606e615c14b84edc6f2b79e0ab2d93bf",
        "5d1a84055e049fedc1f651ed252feab7a9fcb9a60b994f132b0a4ca96d2ae888d0949a3cf53e002407255eb046d2994d",
        "6debcf0d7afff91082cd64a9a732d1d4ff2b7481071c6dde6302542b71dc0c20ebe63d5e74dcbd69faf6826a49e29585",
        "ba341c4f0bf691ec4dcc7197bae2344fd3972901d72431587596de5cde78988c",
    );

    let mut wasm = WASM_HEADER.to_vec();
    let mut types = vec![2];
    push_func_type(&mut types, &[TY_I32; 8], &[TY_I32]);
    push_func_type(&mut types, &[TY_I64; 3], &[]);
    push_section(&mut wasm, 1, &types);
    let mut imports = vec![1];
    push_import_func(&mut imports, "env", RSA_INTRINSIC, 0);
    push_section(&mut wasm, 2, &imports);

    let mut body = vec![0]; // no locals
    let mut data = vec![0; 64];
    let mut check =
        |message: &[u8], signature: &str, exponent: &str, modulus: &str, expected: bool| {
            let mut put = |field: &[u8]| {
                let ptr = data.len();
                data.extend_from_slice(field);
                (ptr, field.len())
            };
            let msg = put(message);
            let sig = put(signature.as_bytes());
            let key = put(modulus.as_bytes());
            // For one positive case reuse a single byte inside the modulus
            // as the exponent. The four legacy spans are read-only.
            let exp = if signature == MINIMAL_SIGNATURE {
                let offset = modulus.find(exponent).unwrap();
                (key.0 + offset, exponent.len())
            } else {
                put(exponent.as_bytes())
            };
            for (ptr, len) in [msg, sig, exp, key] {
                for arg in [ptr, len] {
                    body.push(0x41); // i32.const
                    push_leb_i32(&mut body, arg as i32);
                }
            }
            // call 0; i32.const expected; i32.ne; if mismatch then unreachable.
            body.extend([
                0x10,
                0,
                0x41,
                u8::from(expected),
                0x47,
                0x04,
                0x40,
                0x00,
                0x0b,
            ]);
        };

    check(b"", "abcd", "abcd", "abcd", false);
    check(b"abcd", "", "abcd", "abcd", false);
    check(b"abcd", "abcd", "", "abcd", false);
    check(b"abcd", "abcd", "abcd", "", false);
    check(b"foo", "XXXX", "abcd", "abcd", false);
    check(b"foo", "abcd", "XXXX", "abcd", false);
    check(b"foo", "abcd", "abcd", "XXXX", false);
    check(b"message to sign", SIGNATURE, "3", MODULUS, true);
    check(b"1", MINIMAL_SIGNATURE, "3", MODULUS, true);
    // Only the three integers go through Boost's NUL-terminated parser.
    check(b"message to sign", SIGNATURE, "3\0X", MODULUS, true);
    check(b"message to sign\0X", SIGNATURE, "3", MODULUS, false);
    check(b"message to sign", SIGNATURE, "0", MODULUS, false);
    check(
        b"message to sign",
        SIGNATURE,
        "3",
        &format!("{:0>256}", "1"),
        false,
    );
    for (message, signature) in [
        (ORNG_MESSAGE_HEX, ORNG_SIGNATURE),
        (SETRAND_MESSAGE_HEX, SETRAND_SIGNATURE),
    ] {
        let mut bytes = hex::decode(message).unwrap();
        check(&bytes, signature, "10001", ORNG_MODULUS, true);
        bytes[0] ^= 1;
        check(&bytes, signature, "10001", ORNG_MODULUS, false);
    }
    check(b"message to sign", "A", "A", "B", false);
    let mut corrupt = SIGNATURE.to_owned();
    let last = corrupt.pop().unwrap();
    corrupt.push(if last == '0' { '1' } else { '0' });
    check(b"message to sign", &corrupt, "3", MODULUS, false);

    // Reach the hex parser with an otherwise valid encoding length as well.
    check(b"message to sign", SIGNATURE, "X", MODULUS, false);
    check(
        b"message to sign",
        &"X".repeat(SIGNATURE.len()),
        "3",
        MODULUS,
        false,
    );
    check(
        b"message to sign",
        SIGNATURE,
        "3",
        &"X".repeat(MODULUS.len()),
        false,
    );
    body.push(0x0b);
    finish_crypto_contract(wasm, 1, 1, body, data)
}

#[test]
fn rsa_sha256_requires_exact_opt_in_and_replays_spring_and_orng_cases() {
    let account = n("wax.rsa");
    let accounts = &[(EOSIO_ACCOUNT, true), (account, false)];
    let (sk, pk) = deterministic_k1(34);
    let mut keys = LocalKeyStore::new();
    keys.insert_block_key(PrivateKey::K1(sk));
    let deploy = encode_setcode_action(account, 0, 0, &rsa_sha256_contract());
    // Deploying the same contract must fail without the symbol,
    // even on a chain that has other custom imports (Alcor).
    for toml in [
        VAULTA_TOML,
        ALCOR_TOML,
        include_str!("../../../../specs/telos.toml"),
        include_str!("../../../../specs/telos-testnet.toml"),
        include_str!("../../../../specs/jungle4.toml"),
        include_str!("../../../../specs/pq-devnet.toml"),
    ] {
        let spec = ChainSpec::from_toml_str(toml).unwrap();
        let (mut chain, id, slot) = build_controller_with_tier(
            spec.clone(),
            ExecutionTier::Wasmi,
            false,
            pk.clone(),
            accounts,
        );
        let slot = BlockSlot::new(slot.as_u32() + 1);
        let tx = make_signed_tx(&spec, slot, 100, id, vec![deploy.clone()], &sk);
        let err = chain.push_transaction_speculative(&tx, false).unwrap_err();
        assert!(
            err.to_string().contains(RSA_INTRINSIC),
            "unexpected rejection: {err}"
        );
    }

    // Add only the import to an otherwise unchanged local chain. Activation
    // must not depend on the network name, chain ID, or a build flag.
    let mut spec = ChainSpec::from_toml_str(VAULTA_TOML).unwrap();
    spec.extensions.custom_intrinsics = vec![RSA_INTRINSIC.to_owned()];
    for spec in [
        spec,
        ChainSpec::from_toml_str(include_str!("../../../../specs/wax.toml")).unwrap(),
        ChainSpec::from_toml_str(include_str!("../../../../specs/wax-testnet.toml")).unwrap(),
    ] {
        assert_eq!(spec.extensions.custom_intrinsics, [RSA_INTRINSIC]);
        let (mut producer, id, slot) = build_controller_with_tier(
            spec.clone(),
            ExecutionTier::Winch,
            false,
            pk.clone(),
            accounts,
        );
        let (mut peer, _, _) = build_controller_with_tier(
            spec.clone(),
            ExecutionTier::Wasmi,
            false,
            pk.clone(),
            accounts,
        );
        let invoke = Action {
            account,
            name: n("run"),
            authorization: vec![PermissionLevel {
                actor: account,
                permission: n("active"),
            }],
            data: vec![],
        };
        let slot = BlockSlot::new(slot.as_u32() + 1);
        let tx = make_signed_tx(&spec, slot, 100, id, vec![deploy.clone(), invoke], &sk);
        let request = ProduceBlockRequest {
            slot,
            expected_producer: Some(EOSIO_ACCOUNT),
            qc: None,
            qc_proof: None,
            candidate_transactions: vec![tx],
            additional_protocol_feature_activations: vec![],
            max_block_cpu_budget_us: None,
            max_transaction_time_us: Some(200_000),
            production_deadline: None,
        };
        let block = producer.produce_block(request, &keys, None).unwrap();
        assert!(
            block.rejected_transactions.is_empty(),
            "{:?}",
            block.rejected_transactions
        );
        assert_eq!(block.included_trx_ids.len(), 1);
        let replay = peer.apply_block_detailed(&block.raw_signed_block).unwrap();
        assert_eq!(replay.outcome.block_id, block.detailed.outcome.block_id);
    }
}

const P256_INTRINSIC: &str = "p256_verify";

/// RFC 6979 A.2.5 (P-256, SHA-256) cases, checked inside Wasm on production and replay:
/// `0` on a valid signature, high `s` included, and `-1` on everything else.
fn p256_verify_contract() -> Vec<u8> {
    const KEY_UNCOMPRESSED: &str = concat!(
        "04",
        "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
        "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
    );
    const KEY_COMPRESSED: &str =
        "0360fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6";
    // sha256("test") has a low-s signature, sha256("sample") a high-s one.
    const SIG_TEST: &str = concat!(
        "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367",
        "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083",
    );
    const SIG_SAMPLE_HIGH_S: &str = concat!(
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
        "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
    );
    // The same signature with s replaced by n - s.
    const SIG_SAMPLE_LOW_S: &str = concat!(
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
        "0834e36ad29a83bf2bc9385e491d6099c8fdf9d1ed67aa7ea5f51f93782857a9",
    );
    const N: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";

    let mut wasm = WASM_HEADER.to_vec();
    let mut types = vec![2];
    push_func_type(&mut types, &[TY_I32; 6], &[TY_I32]);
    push_func_type(&mut types, &[TY_I64; 3], &[]);
    push_section(&mut wasm, 1, &types);
    let mut imports = vec![1];
    push_import_func(&mut imports, "env", P256_INTRINSIC, 0);
    push_section(&mut wasm, 2, &imports);

    let mut body = vec![0]; // no locals
    let mut data = vec![0; 64];
    let mut check = |digest: &[u8], sig: &[u8], key: &[u8], expected: i32| {
        for field in [digest, sig, key] {
            let ptr = data.len();
            data.extend_from_slice(field);
            for arg in [ptr, field.len()] {
                body.push(0x41); // i32.const
                push_leb_i32(&mut body, arg as i32);
            }
        }
        // call 0; i32.const expected; i32.ne; if mismatch then unreachable.
        body.extend([0x10, 0, 0x41]);
        push_leb_i32(&mut body, expected);
        body.extend([0x47, 0x04, 0x40, 0x00, 0x0b]);
    };

    let test = sha256(b"test");
    let sample = sha256(b"sample");
    let hex = |s: &str| hex::decode(s).unwrap();
    let (comp, uncomp) = (hex(KEY_COMPRESSED), hex(KEY_UNCOMPRESSED));
    for key in [&comp, &uncomp] {
        check(test.as_bytes(), &hex(SIG_TEST), key, 0);
        check(sample.as_bytes(), &hex(SIG_SAMPLE_HIGH_S), key, 0);
        check(sample.as_bytes(), &hex(SIG_SAMPLE_LOW_S), key, 0);
        check(sample.as_bytes(), &hex(SIG_TEST), key, -1);
    }
    let mut tampered = hex(SIG_SAMPLE_HIGH_S);
    tampered[63] ^= 1;
    check(sample.as_bytes(), &tampered, &comp, -1);
    let mut s_is_n = hex(SIG_TEST);
    s_is_n[32..].copy_from_slice(&hex(N));
    check(test.as_bytes(), &s_is_n, &comp, -1);
    let mut off_curve = uncomp.clone();
    off_curve[64] ^= 1;
    check(test.as_bytes(), &hex(SIG_TEST), &off_curve, -1);
    check(&test.as_bytes()[..31], &hex(SIG_TEST), &comp, -1);
    check(test.as_bytes(), &hex(SIG_TEST)[..63], &comp, -1);
    check(test.as_bytes(), &hex(SIG_TEST), &uncomp[1..], -1);
    body.push(0x0b);
    finish_crypto_contract(wasm, 1, 1, body, data)
}

#[test]
fn p256_verify_requires_exact_opt_in_and_replays_rfc6979_cases() {
    let account = n("passkey");
    let accounts = &[(EOSIO_ACCOUNT, true), (account, false)];
    let (sk, pk) = deterministic_k1(35);
    let mut keys = LocalKeyStore::new();
    keys.insert_block_key(PrivateKey::K1(sk));
    let deploy = encode_setcode_action(account, 0, 0, &p256_verify_contract());
    // No shipped spec names the import, so every one of them refuses the contract, and so
    // does a spec that names only `ed25519_verify`.
    let mut ed25519_only = ChainSpec::from_toml_str(VAULTA_TOML).unwrap();
    ed25519_only.extensions.custom_intrinsics = vec!["ed25519_verify".to_owned()];
    let shipped = [
        VAULTA_TOML,
        include_str!("../../../../specs/wax.toml"),
        include_str!("../../../../specs/telos.toml"),
        include_str!("../../../../specs/jungle4.toml"),
        include_str!("../../../../specs/pq-devnet.toml"),
    ]
    .map(|toml| ChainSpec::from_toml_str(toml).unwrap());
    for spec in shipped.into_iter().chain([ed25519_only.clone()]) {
        let (mut chain, id, slot) = build_controller_with_tier(
            spec.clone(),
            ExecutionTier::Wasmi,
            false,
            pk.clone(),
            accounts,
        );
        let slot = BlockSlot::new(slot.as_u32() + 1);
        let tx = make_signed_tx(&spec, slot, 100, id, vec![deploy.clone()], &sk);
        let err = chain.push_transaction_speculative(&tx, false).unwrap_err();
        assert!(
            err.to_string().contains(P256_INTRINSIC),
            "unexpected rejection: {err}"
        );
    }

    // Naming the import in `custom_intrinsics` is the whole opt-in.
    let mut vaulta = ChainSpec::from_toml_str(VAULTA_TOML).unwrap();
    vaulta.extensions.custom_intrinsics = vec![P256_INTRINSIC.to_owned()];
    let mut both = ed25519_only;
    both.extensions
        .custom_intrinsics
        .push(P256_INTRINSIC.to_owned());
    for spec in [vaulta, both] {
        let (mut producer, id, slot) = build_controller_with_tier(
            spec.clone(),
            ExecutionTier::Winch,
            false,
            pk.clone(),
            accounts,
        );
        let (mut peer, _, _) = build_controller_with_tier(
            spec.clone(),
            ExecutionTier::Wasmi,
            false,
            pk.clone(),
            accounts,
        );
        let invoke = Action {
            account,
            name: n("run"),
            authorization: vec![PermissionLevel {
                actor: account,
                permission: n("active"),
            }],
            data: vec![],
        };
        let slot = BlockSlot::new(slot.as_u32() + 1);
        let tx = make_signed_tx(&spec, slot, 100, id, vec![deploy.clone(), invoke], &sk);
        let request = ProduceBlockRequest {
            slot,
            expected_producer: Some(EOSIO_ACCOUNT),
            qc: None,
            qc_proof: None,
            candidate_transactions: vec![tx],
            additional_protocol_feature_activations: vec![],
            max_block_cpu_budget_us: None,
            max_transaction_time_us: Some(200_000),
            production_deadline: None,
        };
        let block = producer.produce_block(request, &keys, None).unwrap();
        assert!(
            block.rejected_transactions.is_empty(),
            "{:?}",
            block.rejected_transactions
        );
        assert_eq!(block.included_trx_ids.len(), 1);
        let replay = peer.apply_block_detailed(&block.raw_signed_block).unwrap();
        assert_eq!(replay.outcome.block_id, block.detailed.outcome.block_id);
    }
}

//! End-to-end Savanna execution tests for the `#![no_std]` Rust `mpc.signer` smart contract
//! (`contracts/mpc-signer/src/lib.rs`) compiled and executed inside `antelope-playground`.
//!
//! Covers:
//! - Zero-CDT `#![no_std]` Rust -> strict Spring `(0, 0)` MVP WASM compilation + ABI 1.2 synthesis
//! - Real native `env.sha3` (`CRYPTO_PRIMITIVES`), dual `env.k1_recover` (additive secp256k1 key
//!   derivation `root_pk + tweak * G` + ECDSA signature recovery with low-S enforcement),
//!   `env.get_block_num`, and `env.send_inline`
//! - Full lifecycle: `init` -> `adddomain` (Secp256k1, Ed25519, Bls12381Ckd, ForeignTx) ->
//!   `setmember` (epoch bumps) -> `sign` (Mode 1 callback + Mode 2 off-chain) -> `respond` ->
//!   inline callback delivery into a deployed receiver contract (`get_sender() == mpc.signer`)
//! - Lockstep (`wasmi == winch`) determinism verification on `sign` and `respond`
//! - Adversarial rejection suite: unauthorized callers/responders, paused state, tampered
//!   signatures, wrong derived pubkey, cross-chain `chain_id` tweak mismatch, duplicate `respond`,
//!   spoofed direct callback, premature `cancelreq`, and clean RAM reclamation on timeout cancel
//! - Exact compiled WASM size and warm `sign` / `respond` execution latency (µs)

use antelope_crypto::{
    CanonicalCheckMode, PrivateKey, bls_public_key_from_secret, bls_secret_key_from_seed,
    ed25519_public_key_from_seed, recover_k1, sha256, sign_k1_compact,
};
use antelope_playground::abi_gen::abi_bin_to_json_def;
use antelope_playground::compiler::compile_contract;
use antelope_playground::fuzzer::extract_field_i128;
use antelope_playground::sandbox::{
    ActionAuthorization, ActionRequest, DEFAULT_ACCOUNT_RAM_BYTES, DiffKind, ExecutionReport,
    ExecutionStatus, PlaygroundSandbox, SandboxConfig,
};
use antelope_playground::types::{CompileRequest, CompiledContract, CompilerFrontend};
use antelope_primitives::{Checksum256, WirePublicKey};
use antelope_wasm_frontend::{
    FEAT_ALL, ValidationMode, WasmConfig, WasmFrontend, whitelisted_intrinsics_for_mask,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::sync::OnceLock;

const MPC_SIGNER_SOURCE: &str = include_str!("../../../../contracts/mpc-signer/src/lib.rs");

/// Minimal `#![no_std]` Rust callback receiver contract deployed onto `"receiver"` to prove
/// Mode 1 inline callback delivery (`send_inline` + `get_sender() == mpc.signer`).
const CALLBACK_RECEIVER_SOURCE: &str = r#"#![no_std]
#![no_main]

//@abi table receipts i64 { request_id:uint64, caller:name, payload_hash:checksum256, derived_pubkey:bytes, signature:bytes, sender:name }
//@abi action onsig(request_id:uint64, caller:name, payload_hash:checksum256, derived_pubkey:bytes, signature:bytes)

use antelope_sdk::*;

const ACT_ONSIG: u64 = name("onsig");
const TBL_RECEIPTS: u64 = name("receipts");
const MPC_SIGNER: u64 = name("mpc.signer");

#[no_mangle]
pub extern "C" fn apply(receiver: u64, code: u64, action: u64) {
    if code != receiver {
        return;
    }
    check(action == ACT_ONSIG, "unknown receiver action");

    let sender = get_sender();
    check(sender == MPC_SIGNER, "callback sender must be mpc.signer");

    let mut abuf = [0u8; 256];
    let n = read_action_data(&mut abuf);
    let mut r = Reader::new(&abuf[..n]);
    let request_id = match r.read_u64() {
        Some(v) => v,
        None => assert_fail("missing request_id"),
    };
    let caller = match r.read_name() {
        Some(v) => v,
        None => assert_fail("missing caller"),
    };
    let payload_hash = match r.read_fixed(32) {
        Some(v) => v,
        None => assert_fail("missing payload_hash"),
    };
    let derived_pubkey = match r.read_bytes() {
        Some(v) => v,
        None => assert_fail("missing derived_pubkey"),
    };
    let signature = match r.read_bytes() {
        Some(v) => v,
        None => assert_fail("missing signature"),
    };

    let tbl = TableI64::new(receiver, receiver, TBL_RECEIPTS);
    check(tbl.find(request_id) < 0, "duplicate callback receipt");

    let mut row = [0u8; 256];
    let mut w = Writer::new(&mut row);
    let ok = w.write_u64(request_id)
        && w.write_name(caller)
        && w.write_fixed(payload_hash)
        && w.write_bytes(derived_pubkey)
        && w.write_bytes(signature)
        && w.write_name(sender);
    check(ok, "encode callback receipt failed");
    tbl.store(receiver, request_id, w.as_bytes());

    print_str("callback received req=");
    print_u64(request_id);
    print_str("\n");
}
"#;

// ============================================================================
// Pure-Rust Reference Crypto Helpers (Zero New Deps, Zero `unsafe`)
// ============================================================================

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const KECCAK_RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// Independent NIST FIPS-202 SHA3-256 reference implementation used to cross-check
/// `mpc.signer`'s native `env.sha3` tweak computation.
fn ref_sha3_256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut st = [0u64; 25];

    let absorb = |st: &mut [u64; 25], block: &[u8; RATE]| {
        for (i, chunk) in block.as_chunks::<8>().0.iter().enumerate() {
            st[i] ^= u64::from_le_bytes(*chunk);
        }
        for &rc in &KECCAK_RC {
            let mut bc = [0u64; 5];
            for i in 0..5 {
                bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
            }
            for i in 0..5 {
                let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
                for j in (0..25).step_by(5) {
                    st[j + i] ^= t;
                }
            }
            let mut t = st[1];
            for i in 0..24 {
                let j = KECCAK_PI[i];
                let tmp = st[j];
                st[j] = t.rotate_left(KECCAK_RHO[i]);
                t = tmp;
            }
            for j in (0..25).step_by(5) {
                let (b0, b1, b2, b3, b4) = (st[j], st[j + 1], st[j + 2], st[j + 3], st[j + 4]);
                st[j] = b0 ^ ((!b1) & b2);
                st[j + 1] = b1 ^ ((!b2) & b3);
                st[j + 2] = b2 ^ ((!b3) & b4);
                st[j + 3] = b3 ^ ((!b4) & b0);
                st[j + 4] = b4 ^ ((!b0) & b1);
            }
            st[0] ^= rc;
        }
    };

    let (blocks, rem) = data.as_chunks::<RATE>();
    for blk in blocks {
        absorb(&mut st, blk);
    }
    let mut padded = [0u8; RATE];
    padded[..rem.len()].copy_from_slice(rem);
    padded[rem.len()] = 0x06; // NIST SHA3-256 domain separation byte
    padded[RATE - 1] |= 0x80;
    absorb(&mut st, &padded);

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&st[i].to_le_bytes());
    }
    out
}

/// Computes the exact Antelope MPC `chain_id`-bound epsilon tweak:
/// `SHA3-256("antelope-mpc v0.1.0 epsilon derivation:" || chain_id_hex || ":" || caller || ":" || path)`.
fn derive_epsilon_tweak(chain_id_hex: &str, caller: &str, path: &str) -> [u8; 32] {
    let preimage = format!(
        "antelope-mpc v0.1.0 epsilon derivation:{}:{caller}:{path}",
        chain_id_hex.to_ascii_lowercase()
    );
    ref_sha3_256(preimage.as_bytes())
}

/// Computes the exact Antelope MPC `chain_id`-bound CKD `app_id`:
/// `SHA3-256("antelope-mpc v0.1.0 app_id derivation:" || chain_id_hex || ":" || caller || ":" || path)`.
fn derive_ckd_app_id(chain_id_hex: &str, caller: &str, path: &str) -> [u8; 32] {
    let preimage = format!(
        "antelope-mpc v0.1.0 app_id derivation:{}:{caller}:{path}",
        chain_id_hex.to_ascii_lowercase()
    );
    ref_sha3_256(preimage.as_bytes())
}

/// secp256k1 group order `n` in little-endian `u64` limbs.
const SECP256K1_N: [u64; 4] = [
    0xBFD2_5E8C_D036_4141,
    0xBAAE_DCE6_AF48_A03B,
    0xFFFF_FFFF_FFFF_FFFE,
    0xFFFF_FFFF_FFFF_FFFF,
];

fn be32_to_limbs(b: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_be_bytes(b[24..32].try_into().expect("limb 0")),
        u64::from_be_bytes(b[16..24].try_into().expect("limb 1")),
        u64::from_be_bytes(b[8..16].try_into().expect("limb 2")),
        u64::from_be_bytes(b[0..8].try_into().expect("limb 3")),
    ]
}

fn limbs_to_be32(limbs: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&limbs[3].to_be_bytes());
    out[8..16].copy_from_slice(&limbs[2].to_be_bytes());
    out[16..24].copy_from_slice(&limbs[1].to_be_bytes());
    out[24..32].copy_from_slice(&limbs[0].to_be_bytes());
    out
}

fn limbs_geq(a: &[u64; 4], b: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn limbs_sub(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut borrow = false;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(u64::from(borrow));
        out[i] = d2;
        borrow = b1 | b2;
    }
    out
}

/// Computes `(root_sk + tweak_be) mod n` on secp256k1.
fn derive_child_k1_secret(root_sk: &[u8; 32], tweak: &[u8; 32]) -> [u8; 32] {
    let a = be32_to_limbs(root_sk);
    let mut b = be32_to_limbs(tweak);
    if limbs_geq(&b, &SECP256K1_N) {
        b = limbs_sub(&b, &SECP256K1_N);
    }
    let mut sum = [0u64; 4];
    let mut carry = false;
    for i in 0..4 {
        let (s1, c1) = a[i].overflowing_add(b[i]);
        let (s2, c2) = s1.overflowing_add(u64::from(carry));
        sum[i] = s2;
        carry = c1 | c2;
    }
    if carry || limbs_geq(&sum, &SECP256K1_N) {
        sum = limbs_sub(&sum, &SECP256K1_N);
    }
    limbs_to_be32(&sum)
}

fn k1_pubkey_bytes(sk: &[u8; 32]) -> [u8; 33] {
    let pk = PrivateKey::from_k1_bytes(*sk)
        .expect("valid K1 secret scalar")
        .public_key();
    match pk {
        WirePublicKey::K1(bytes) => bytes,
        other => panic!("expected WirePublicKey::K1, got {other:?}"),
    }
}

/// Derives the child secp256k1 keypair `(child_pk_33, compact_sig_65)` for `(root_sk, tweak)`
/// and signs `payload_hash`, cross-checking recovery with `antelope_crypto::recover_k1`.
fn sign_derived_k1(
    root_sk: &[u8; 32],
    tweak: &[u8; 32],
    payload_hash: &Checksum256,
) -> ([u8; 33], [u8; 65]) {
    let child_sk = derive_child_k1_secret(root_sk, tweak);
    let child_pk = k1_pubkey_bytes(&child_sk);
    let sig = sign_k1_compact(&child_sk, payload_hash).expect("sign_k1_compact");
    let recovered =
        recover_k1(payload_hash, &sig, CanonicalCheckMode::EnforceCanonical).expect("recover_k1");
    assert_eq!(recovered, child_pk, "off-chain K1 recovery sanity check");
    (child_pk, sig)
}

// ============================================================================
// Shared Sandbox Setup Helper
// ============================================================================

struct DeployedFixture {
    sb: PlaygroundSandbox,
    chain_id_hex: String,
    mpc_compiled: CompiledContract,
    root_k1_sk: [u8; 32],
    root_k1_pk: [u8; 33],
    root_ed_pk: [u8; 32],
    root_bls_pk: [u8; 96],
}

static MPC_SIGNER_COMPILED: OnceLock<CompiledContract> = OnceLock::new();
static CALLBACK_RECEIVER_COMPILED: OnceLock<CompiledContract> = OnceLock::new();

fn compile_mpc_signer() -> CompiledContract {
    MPC_SIGNER_COMPILED
        .get_or_init(|| {
            let compiled = compile_contract(&CompileRequest {
                name: "mpc.signer".to_owned(),
                frontend: CompilerFrontend::Rust,
                source: MPC_SIGNER_SOURCE.to_owned(),
                abi_json: None,
            })
            .expect("contracts/mpc-signer/src/lib.rs must compile cleanly");
            assert!(
                compiled.mvp_valid,
                "mpc.signer must pass strict Spring (0, 0) MVP validation; diagnostics={:?}",
                compiled.diagnostics
            );
            compiled
        })
        .clone()
}

fn compile_callback_receiver() -> CompiledContract {
    CALLBACK_RECEIVER_COMPILED
        .get_or_init(|| {
            let compiled = compile_contract(&CompileRequest {
                name: "receiver".to_owned(),
                frontend: CompilerFrontend::Rust,
                source: CALLBACK_RECEIVER_SOURCE.to_owned(),
                abi_json: None,
            })
            .expect("callback receiver contract must compile cleanly");
            assert!(
                compiled.mvp_valid,
                "receiver must pass strict Spring (0, 0) MVP validation; diagnostics={:?}",
                compiled.diagnostics
            );
            compiled
        })
        .clone()
}

fn boot_and_deploy(min_timeout_blocks: u32) -> DeployedFixture {
    let mpc_compiled = compile_mpc_signer();
    let recv_compiled = compile_callback_receiver();

    let mut sb = PlaygroundSandbox::new(SandboxConfig::default()).expect("boot PlaygroundSandbox");
    for acct in ["mpc.signer", "receiver", "mpcnode1", "mpcnode2"] {
        sb.create_account(acct, DEFAULT_ACCOUNT_RAM_BYTES)
            .unwrap_or_else(|e| panic!("create account {acct}: {e}"));
    }

    let dep_mpc = sb
        .deploy_contract(
            "mpc.signer",
            &mpc_compiled.wasm_bytes,
            mpc_compiled.abi_json.as_deref(),
            &mpc_compiled.abi_binary,
        )
        .expect("deploy mpc.signer");
    assert!(
        dep_mpc.success,
        "deploy mpc.signer failed: {:?}",
        dep_mpc.diagnostics
    );

    let dep_recv = sb
        .deploy_contract(
            "receiver",
            &recv_compiled.wasm_bytes,
            recv_compiled.abi_json.as_deref(),
            &recv_compiled.abi_binary,
        )
        .expect("deploy receiver");
    assert!(
        dep_recv.success,
        "deploy receiver failed: {:?}",
        dep_recv.diagnostics
    );

    let chain_id_hex = sb.status().expect("sandbox status").chain_id;
    assert_eq!(chain_id_hex.len(), 64);

    // Warm the sandbox's Winch JIT module cache for both `mpc.signer` and `receiver` before
    // billing actions against the 150 ms sandbox CPU limit so debug-mode CI runners never
    // flake on cold WASM compilation during the first `init` or inline `onsig` callback.
    let _ = sb.simulate_action(ActionRequest::json(
        "mpc.signer",
        "init",
        "mpc.signer",
        json!({
            "admin": "dev",
            "chain_id": chain_id_hex,
            "min_timeout_blocks": min_timeout_blocks,
        }),
    ));
    let _ = sb.simulate_action(ActionRequest::json(
        "receiver",
        "onsig",
        "receiver",
        json!({
            "request_id": 0,
            "caller": "alice",
            "payload_hash": "00".repeat(32),
            "derived_pubkey": "",
            "signature": "",
        }),
    ));

    // Initialize `mpc.signer` (requires `mpc.signer@active` auth).
    let init_rep = sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "init",
            "mpc.signer",
            json!({
                "admin": "dev",
                "chain_id": chain_id_hex,
                "min_timeout_blocks": min_timeout_blocks,
            }),
        ))
        .expect("execute init");
    assert_executed(&init_rep, "init");

    // Deterministic root keys for all 3 curves.
    let root_k1_sk = sha256(b"antelope-mpc-test:domain0:secp256k1-root").0;
    let root_k1_pk = k1_pubkey_bytes(&root_k1_sk);
    let root_ed_seed = sha256(b"antelope-mpc-test:domain1:ed25519-root").0;
    let root_ed_pk = ed25519_public_key_from_seed(&root_ed_seed);
    let root_bls_sk = bls_secret_key_from_seed(&sha256(b"antelope-mpc-test:domain2:bls-root").0)
        .expect("derive BLS secret key");
    let root_bls_pk = bls_public_key_from_secret(&root_bls_sk)
        .expect("derive BLS public key")
        .0;

    // Register Sign, CKD and ForeignTx domains; the Taproot test registers Domain 3 separately.
    for (domain_id, curve, purpose, root_pk) in [
        (0u64, 0u8, 0u8, root_k1_pk.as_slice()),
        (1u64, 1u8, 0u8, root_ed_pk.as_slice()),
        (2u64, 2u8, 1u8, root_bls_pk.as_slice()),
        (4u64, 0u8, 2u8, root_k1_pk.as_slice()),
    ] {
        let rep = sb
            .execute_action(ActionRequest::json(
                "mpc.signer",
                "adddomain",
                "dev",
                json!({
                    "domain_id": domain_id,
                    "curve": curve,
                    "purpose": purpose,
                    "threshold": 2,
                    "root_pubkey": hex::encode(root_pk),
                }),
            ))
            .expect("execute adddomain");
        assert_executed(&rep, &format!("adddomain({domain_id})"));
    }

    // Register active TEE committee member `mpcnode1` (epoch 0 -> 1) and inactive `mpcnode2` (1 -> 2 -> 3).
    let meas1 = hex::encode(sha256(b"intel-tdx-rtmr3:mpcnode1:v0.1.0").0);
    let meas2 = hex::encode(sha256(b"intel-tdx-rtmr3:mpcnode2:v0.1.0").0);
    let m1 = sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "setmember",
            "dev",
            json!({
                "account": "mpcnode1",
                "enclave_measurement": meas1,
                "active": true,
            }),
        ))
        .expect("setmember mpcnode1");
    assert_executed(&m1, "setmember mpcnode1");
    assert_eq!(
        extract_return_i128(&m1),
        Some(1),
        "first committee member must bump epoch to 1"
    );

    let m2_add = sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "setmember",
            "dev",
            json!({
                "account": "mpcnode2",
                "enclave_measurement": meas2,
                "active": true,
            }),
        ))
        .expect("setmember mpcnode2 active");
    assert_executed(&m2_add, "setmember mpcnode2 active");
    assert_eq!(extract_return_i128(&m2_add), Some(2));

    // Idempotent repeat of identical member metadata must NOT bump epoch.
    let m2_noop = sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "setmember",
            "dev",
            json!({
                "account": "mpcnode2",
                "enclave_measurement": meas2,
                "active": true,
            }),
        ))
        .expect("setmember mpcnode2 noop");
    assert_executed(&m2_noop, "setmember mpcnode2 noop");
    assert_eq!(extract_return_i128(&m2_noop), Some(2));

    // Deactivating `mpcnode2` bumps epoch 2 -> 3.
    let m2_off = sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "setmember",
            "dev",
            json!({
                "account": "mpcnode2",
                "enclave_measurement": meas2,
                "active": false,
            }),
        ))
        .expect("setmember mpcnode2 inactive");
    assert_executed(&m2_off, "setmember mpcnode2 inactive");
    assert_eq!(extract_return_i128(&m2_off), Some(3));

    DeployedFixture {
        sb,
        chain_id_hex,
        mpc_compiled,
        root_k1_sk,
        root_k1_pk,
        root_ed_pk,
        root_bls_pk,
    }
}

fn assert_executed(rep: &ExecutionReport, label: &str) {
    assert_eq!(
        rep.status,
        ExecutionStatus::Executed,
        "{label} expected Executed, got {:?} (error={:?}, diagnostics={:?})",
        rep.status,
        rep.error,
        rep.diagnostics
    );
}

fn assert_rejected(rep: &ExecutionReport, label: &str, needle: &str) {
    assert_eq!(
        rep.status,
        ExecutionStatus::Rejected,
        "{label} expected Rejected, got {:?} (error={:?}, diagnostics={:?})",
        rep.status,
        rep.error,
        rep.diagnostics
    );
    let err_blob = format!("{:?} {:?}", rep.error, rep.diagnostics).to_ascii_lowercase();
    assert!(
        err_blob.contains(&needle.to_ascii_lowercase()),
        "{label} rejection did not mention `{needle}`: {err_blob}"
    );
}

fn extract_return_i128(rep: &ExecutionReport) -> Option<i128> {
    let ret = rep.action_traces.first()?.return_value_json.as_ref()?;
    extract_field_i128(&json!({ "v": ret }), "v")
}

fn return_json(rep: &ExecutionReport) -> &Value {
    rep.action_traces
        .first()
        .expect("action trace present")
        .return_value_json
        .as_ref()
        .expect("ABI-decoded action return_value_json present")
}

fn ram_delta_for(rep: &ExecutionReport, account: &str) -> i64 {
    rep.ram_deltas
        .iter()
        .find(|d| d.account == account)
        .map_or(0, |d| d.delta_bytes)
}

fn assert_hex_eq(val: &Value, expected_hex: &str, ctx: &str) {
    let actual = val
        .as_str()
        .unwrap_or_else(|| panic!("{ctx}: expected hex string, got {val:?}"));
    assert!(
        actual.eq_ignore_ascii_case(expected_hex),
        "{ctx}: hex mismatch (actual={actual}, expected={expected_hex})"
    );
}

// ============================================================================
// Tests
// ============================================================================

#[test]
fn reference_sha3_256_matches_nist_fips_202_vectors() {
    assert_eq!(
        hex::encode(ref_sha3_256(b"")),
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    );
    assert_eq!(
        hex::encode(ref_sha3_256(b"abc")),
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );
}

#[test]
fn mpc_signer_compiles_to_strict_spring_0_0_wasm_and_valid_abi_1_2() {
    let compiled = compile_mpc_signer();

    // Zero error diagnostics, zero floats, zero dynamic memory growth.
    assert!(
        !compiled
            .diagnostics
            .iter()
            .any(|d| matches!(d.level, antelope_playground::types::DiagnosticLevel::Error)),
        "unexpected compiler error diagnostics: {:?}",
        compiled.diagnostics
    );
    assert!(!compiled.uses_floats, "contract must not use floats");
    assert!(
        !compiled.uses_memory_grow,
        "contract must not grow linear memory"
    );
    assert!(!compiled.wasm_bytes.is_empty());
    assert_eq!(
        compiled.code_hash_hex,
        hex::encode(Sha256::digest(&compiled.wasm_bytes))
    );

    // Independent strict Spring (0, 0) Setcode validation via `antelope-wasm-frontend`.
    let code_hash = Checksum256(Sha256::digest(&compiled.wasm_bytes).into());
    let whitelist = whitelisted_intrinsics_for_mask(FEAT_ALL);
    WasmFrontend::for_wasmi()
        .validate(
            code_hash,
            &compiled.wasm_bytes,
            ValidationMode::Setcode,
            &WasmConfig::SPRING_DEFAULT,
            &whitelist,
        )
        .expect(
            "compiled mpc.signer must pass strict Spring (0, 0) Setcode validation with 0 errors",
        );

    // Verify native Antelope cryptographic, DB, and inline-callback host imports are wired.
    for required_import in [
        "sha3",
        "k1_recover",
        "get_block_num",
        "send_inline",
        "require_auth",
        "db_store_i64",
        "db_update_i64",
        "db_remove_i64",
        "set_action_return_value",
    ] {
        assert!(
            compiled
                .env_imports
                .iter()
                .any(|imp| imp == required_import),
            "missing required native host import `env.{required_import}` in {:?}",
            compiled.env_imports
        );
    }

    // Verify synthesized ABI 1.2 JSON + binary round-trip contains all tables and actions.
    let abi_json = compiled
        .abi_json
        .as_deref()
        .expect("synthesized ABI JSON must be present");
    assert!(abi_json.contains("eosio::abi/1.2"));
    assert!(!compiled.abi_binary.is_empty());
    let roundtrip =
        abi_bin_to_json_def(&compiled.abi_binary).expect("ABI binary round-trip decode");
    for symbol in [
        "config",
        "domains",
        "committee",
        "requests",
        "init",
        "setpaused",
        "adddomain",
        "setmember",
        "sign",
        "respond",
        "cancelreq",
        "sign_receipt",
        "respond_receipt",
        "cancel_receipt",
    ] {
        assert!(
            roundtrip.contains(symbol),
            "ABI binary round-trip missing `{symbol}`"
        );
    }

    println!(
        "[mpc.signer] compiled_wasm_bytes={} abi_binary_bytes={} compile_ms={} env_imports={}",
        compiled.wasm_bytes.len(),
        compiled.abi_binary.len(),
        compiled.compile_ms,
        compiled.env_imports.len()
    );
}

#[test]
fn mpc_signer_e2e_lifecycle_mode1_callback_mode2_offchain_and_lockstep() {
    let mut fx = boot_and_deploy(3);

    // Verify initial persisted tables decode cleanly via ABI 1.2.
    let cfg_rows = fx
        .sb
        .query_table("mpc.signer", "mpc.signer", "config", 10)
        .expect("query config");
    assert_eq!(cfg_rows.rows.len(), 1);
    let cfg_json = cfg_rows.rows[0].json.as_ref().expect("decoded config");
    assert_eq!(cfg_json["admin"], "dev");
    assert_hex_eq(&cfg_json["chain_id"], &fx.chain_id_hex, "config.chain_id");
    assert_eq!(extract_field_i128(cfg_json, "epoch"), Some(3));
    assert_eq!(extract_field_i128(cfg_json, "min_timeout_blocks"), Some(3));
    assert_eq!(cfg_json["paused"], json!(false));

    let dom_rows = fx
        .sb
        .query_table("mpc.signer", "mpc.signer", "domains", 10)
        .expect("query domains");
    assert_eq!(dom_rows.rows.len(), 4);
    assert_hex_eq(
        &dom_rows.rows[0].json.as_ref().unwrap()["root_pubkey"],
        &hex::encode(fx.root_k1_pk),
        "domains[0].root_pubkey",
    );
    assert_hex_eq(
        &dom_rows.rows[1].json.as_ref().unwrap()["root_pubkey"],
        &hex::encode(fx.root_ed_pk),
        "domains[1].root_pubkey",
    );
    assert_hex_eq(
        &dom_rows.rows[2].json.as_ref().unwrap()["root_pubkey"],
        &hex::encode(fx.root_bls_pk),
        "domains[2].root_pubkey",
    );

    let comm_rows = fx
        .sb
        .query_table("mpc.signer", "mpc.signer", "committee", 10)
        .expect("query committee");
    assert_eq!(comm_rows.rows.len(), 2);

    // ------------------------------------------------------------------------
    // Mode 1: On-chain composable callback (`callback_contract = "receiver"`, `onsig`)
    // ------------------------------------------------------------------------
    let path1 = "eth/treasury/0";
    let payload1 = sha256(b"eip1559-tx:chain=1:nonce=42:to=0xdeadbeef");
    let expected_tweak1 = derive_epsilon_tweak(&fx.chain_id_hex, "alice", path1);

    let sign1 = fx
        .sb
        .execute_action(
            ActionRequest::json(
                "mpc.signer",
                "sign",
                "alice",
                json!({
                    "caller": "alice",
                    "domain_id": 0,
                    "path": path1,
                    "payload_hash": payload1.to_string(),
                    "callback_contract": "receiver",
                    "callback_action": "onsig",
                }),
            )
            .with_lockstep(),
        )
        .expect("execute Mode 1 sign");
    assert_executed(&sign1, "Mode 1 sign");
    assert!(sign1.lockstep_verified, "wasmi == winch lockstep on sign");

    // Verify canonical `sign_receipt` committed into `action_return_value` for Savanna proofs.
    let rcpt1 = return_json(&sign1);
    assert_eq!(extract_field_i128(rcpt1, "request_id"), Some(1));
    assert_eq!(rcpt1["caller"], "alice");
    assert_eq!(extract_field_i128(rcpt1, "domain_id"), Some(0));
    assert_eq!(extract_field_i128(rcpt1, "curve"), Some(0));
    assert_eq!(extract_field_i128(rcpt1, "purpose"), Some(0));
    assert_eq!(extract_field_i128(rcpt1, "epoch"), Some(3));
    assert_hex_eq(
        &rcpt1["chain_id"],
        &fx.chain_id_hex,
        "sign_receipt.chain_id",
    );
    assert_hex_eq(
        &rcpt1["payload_hash"],
        &payload1.to_string(),
        "sign_receipt.payload_hash",
    );
    assert_hex_eq(
        &rcpt1["tweak"],
        &hex::encode(expected_tweak1),
        "on-chain native sha3 tweak must match reference FIPS-202 SHA3-256",
    );
    assert_eq!(rcpt1["callback_contract"], "receiver");
    assert_eq!(rcpt1["callback_action"], "onsig");

    // Caller (`alice`) paid RAM for the pending row (including pre-allocated result slots).
    let alice_sign_ram = ram_delta_for(&sign1, "alice");
    assert!(
        alice_sign_ram > 0,
        "alice should pay RAM for pending request: {:?}",
        sign1.ram_deltas
    );

    // Derive the exact secp256k1 child key from `root_k1_sk + expected_tweak1` and sign `payload1`.
    let (child_pk1, sig1) = sign_derived_k1(&fx.root_k1_sk, &expected_tweak1, &payload1);

    let resp1 = fx
        .sb
        .execute_action(
            ActionRequest::json(
                "mpc.signer",
                "respond",
                "mpcnode1",
                json!({
                    "responder": "mpcnode1",
                    "request_id": 1,
                    "derived_pubkey": hex::encode(child_pk1),
                    "signature": hex::encode(sig1),
                }),
            )
            .with_lockstep(),
        )
        .expect("execute Mode 1 respond");
    assert_executed(&resp1, "Mode 1 respond");
    assert!(
        resp1.lockstep_verified,
        "wasmi == winch lockstep on respond"
    );

    // Pre-allocated result slots mean `respond` incurs 0 RAM delta on `alice` and `mpc.signer`!
    assert_eq!(ram_delta_for(&resp1, "alice"), 0);
    assert_eq!(ram_delta_for(&resp1, "mpc.signer"), 0);

    // Verify inline callback executed cleanly inside `receiver::onsig`!
    let top_trace = &resp1.action_traces[0];
    assert_eq!(
        top_trace.inline_traces.len(),
        1,
        "Mode 1 respond must dispatch exactly 1 inline callback trace"
    );
    let cb_trace = &top_trace.inline_traces[0];
    assert_eq!(cb_trace.receiver, "receiver");
    assert_eq!(cb_trace.account, "receiver");
    assert_eq!(cb_trace.action, "onsig");
    assert!(
        resp1.console.contains("callback received req=1"),
        "expected receiver console log, got {:?}",
        resp1.console
    );

    // Verify `receiver`'s `receipts` table persisted the exact signature with `sender == mpc.signer`.
    let recv_rows = fx
        .sb
        .query_table("receiver", "receiver", "receipts", 10)
        .expect("query receiver receipts");
    assert_eq!(recv_rows.rows.len(), 1);
    let cb_row = recv_rows.rows[0].json.as_ref().expect("decoded receipt");
    assert_eq!(extract_field_i128(cb_row, "request_id"), Some(1));
    assert_eq!(cb_row["caller"], "alice");
    assert_hex_eq(
        &cb_row["payload_hash"],
        &payload1.to_string(),
        "receipts[1].payload_hash",
    );
    assert_hex_eq(
        &cb_row["derived_pubkey"],
        &hex::encode(child_pk1),
        "receipts[1].derived_pubkey",
    );
    assert_hex_eq(
        &cb_row["signature"],
        &hex::encode(sig1),
        "receipts[1].signature",
    );
    assert_eq!(cb_row["sender"], "mpc.signer");

    // Verify `mpc.signer::requests` row 1 is now `Fulfilled (1)` with stored signature result.
    let req_rows = fx
        .sb
        .query_table("mpc.signer", "mpc.signer", "requests", 10)
        .expect("query requests");
    assert_eq!(req_rows.rows.len(), 1);
    let req1_json = req_rows.rows[0].json.as_ref().expect("decoded request");
    assert_eq!(extract_field_i128(req1_json, "status"), Some(1));
    assert_eq!(req1_json["responder"], "mpcnode1");
    assert_hex_eq(
        &req1_json["derived_pubkey"],
        &hex::encode(child_pk1),
        "requests[1].derived_pubkey",
    );
    assert_hex_eq(
        &req1_json["signature"],
        &hex::encode(sig1),
        "requests[1].signature",
    );

    // Verify `respond_receipt` action return value.
    let rrcpt1 = return_json(&resp1);
    assert_eq!(extract_field_i128(rrcpt1, "request_id"), Some(1));
    assert_eq!(rrcpt1["responder"], "mpcnode1");
    assert_hex_eq(
        &rrcpt1["derived_pubkey"],
        &hex::encode(child_pk1),
        "respond_receipt.derived_pubkey",
    );
    assert_hex_eq(
        &rrcpt1["signature"],
        &hex::encode(sig1),
        "respond_receipt.signature",
    );

    // ------------------------------------------------------------------------
    // Mode 2: Off-chain fetch (`callback_contract = ""`, `callback_action = ""`)
    // across Secp256k1 (Domain 0), Ed25519 (Domain 1), and Bls12381Ckd (Domain 2)
    // ------------------------------------------------------------------------

    // 2A. Mode 2 Secp256k1 (`sign` + on-chain `respond` with NO inline callback + RAM cleanup)
    let path2 = "btc/vault/segwit";
    let payload2 = sha256(b"btc-sighash:p2wpkh:vout=0");
    let expected_tweak2 = derive_epsilon_tweak(&fx.chain_id_hex, "bob", path2);
    let sign2 = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "sign",
            "bob",
            json!({
                "caller": "bob",
                "domain_id": 0,
                "path": path2,
                "payload_hash": payload2.to_string(),
                "callback_contract": "",
                "callback_action": "",
            }),
        ))
        .expect("Mode 2 secp256k1 sign");
    assert_executed(&sign2, "Mode 2 secp256k1 sign");
    let bob_sign_ram = ram_delta_for(&sign2, "bob");
    assert!(bob_sign_ram > 0);
    assert_hex_eq(
        &return_json(&sign2)["tweak"],
        &hex::encode(expected_tweak2),
        "Mode 2 secp256k1 tweak",
    );

    let (child_pk2, sig2) = sign_derived_k1(&fx.root_k1_sk, &expected_tweak2, &payload2);
    let resp2 = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "respond",
            "mpcnode1",
            json!({
                "responder": "mpcnode1",
                "request_id": 2,
                "derived_pubkey": hex::encode(child_pk2),
                "signature": hex::encode(sig2),
            }),
        ))
        .expect("Mode 2 secp256k1 respond");
    assert_executed(&resp2, "Mode 2 secp256k1 respond");
    assert!(
        resp2.action_traces[0].inline_traces.is_empty(),
        "Mode 2 respond must NOT dispatch any inline callback"
    );

    // Caller (`bob`) reclaims exact RAM of the fulfilled Mode 2 row via `cancelreq`!
    let cleanup2 = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "cancelreq",
            "bob",
            json!({ "caller": "bob", "request_id": 2 }),
        ))
        .expect("cleanup fulfilled Mode 2 row");
    assert_executed(&cleanup2, "cleanup fulfilled Mode 2 row");
    assert_eq!(
        ram_delta_for(&cleanup2, "bob"),
        -bob_sign_ram,
        "cleanup of fulfilled request must refund 100% of bob's RAM"
    );

    // 2B. Mode 2 Ed25519 (Domain 1): emits canonical Savanna action receipt with epsilon tweak.
    let path_ed = "sol/spl-treasury";
    let payload_ed = sha256(b"solana-tx-v0:transfer");
    let expected_tweak_ed = derive_epsilon_tweak(&fx.chain_id_hex, "alice", path_ed);
    let sign_ed = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "sign",
            "alice",
            json!({
                "caller": "alice",
                "domain_id": 1,
                "path": path_ed,
                "payload_hash": payload_ed.to_string(),
                "callback_contract": "",
                "callback_action": "",
            }),
        ))
        .expect("Mode 2 Ed25519 sign");
    assert_executed(&sign_ed, "Mode 2 Ed25519 sign");
    let rcpt_ed = return_json(&sign_ed);
    assert_eq!(extract_field_i128(rcpt_ed, "request_id"), Some(3));
    assert_eq!(extract_field_i128(rcpt_ed, "curve"), Some(1));
    assert_hex_eq(
        &rcpt_ed["tweak"],
        &hex::encode(expected_tweak_ed),
        "Mode 2 Ed25519 tweak",
    );

    // 2C. Mode 2 Bls12381Ckd (Domain 2): uses the CKD `app_id` domain separator!
    let path_ckd = "tee/enclave-app/v1";
    let payload_ckd = sha256(b"ephemeral-g1-pubkey-commitment");
    let expected_app_id = derive_ckd_app_id(&fx.chain_id_hex, "bob", path_ckd);
    let sign_ckd = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "sign",
            "bob",
            json!({
                "caller": "bob",
                "domain_id": 2,
                "path": path_ckd,
                "payload_hash": payload_ckd.to_string(),
                "callback_contract": "",
                "callback_action": "",
            }),
        ))
        .expect("Mode 2 Bls12381Ckd sign");
    assert_executed(&sign_ckd, "Mode 2 Bls12381Ckd sign");
    let rcpt_ckd = return_json(&sign_ckd);
    assert_eq!(extract_field_i128(rcpt_ckd, "request_id"), Some(4));
    assert_eq!(extract_field_i128(rcpt_ckd, "curve"), Some(2));
    assert_eq!(extract_field_i128(rcpt_ckd, "purpose"), Some(1));
    assert_hex_eq(
        &rcpt_ckd["tweak"],
        &hex::encode(expected_app_id),
        "CKD domain must use the `app_id` derivation prefix",
    );
}

#[test]
fn mpc_signer_taproot_verifies_threshold_signature_and_preserves_callback_ram() {
    use antelope_mpc::curve::{MpcCurve, Secp256k1};
    use antelope_mpc::frost_bip340::TaprootTweakMode;
    use antelope_mpc::relayer::extract_respond_wire_bytes;
    use antelope_mpc::service::MpcCoordinator;

    let mut fx = boot_and_deploy(3);
    let chain_id = fx.chain_id_hex.parse().unwrap();
    let alice = "alice".parse().unwrap();
    let mut coordinator = MpcCoordinator::bootstrap_dkg(chain_id, 2, 3, 2).unwrap();
    let root = hex::encode(Secp256k1::point_to_bytes(&coordinator.ecdsa_root_pk()));
    let add = |sb: &mut PlaygroundSandbox, domain_id, curve, purpose, root_pubkey: &str| {
        sb.execute_action(ActionRequest::json(
            "mpc.signer",
            "adddomain",
            "dev",
            json!({
                "domain_id": domain_id, "curve": curve, "purpose": purpose,
                "threshold": 2, "root_pubkey": root_pubkey,
            }),
        ))
        .unwrap()
    };
    assert_rejected(
        &add(&mut fx.sb, 5, 0, 3, &root),
        "wrong domain",
        "domain_id 3",
    );
    assert_rejected(
        &add(&mut fx.sb, 3, 0, 2, &root),
        "ForeignTx on reserved domain",
        "domain_id 3 and Taproot purpose",
    );
    assert_rejected(
        &add(&mut fx.sb, 3, 1, 3, &root),
        "wrong curve",
        "incompatible",
    );
    let off_curve = format!("02{}", "00".repeat(32));
    assert_rejected(
        &add(&mut fx.sb, 3, 0, 3, &off_curve),
        "off-curve root",
        "invalid Taproot root",
    );
    assert_executed(&add(&mut fx.sb, 3, 0, 3, &root), "register Taproot");

    let path = "bitcoin/testnet/key-path/0";
    let payload = sha256(b"Taproot key-path digest");
    let sign = fx.sb.execute_action(ActionRequest::json(
        "mpc.signer",
        "sign",
        "alice",
        json!({
            "caller": "alice", "domain_id": 3, "path": path, "payload_hash": payload.to_string(),
            "callback_contract": "receiver", "callback_action": "onsig",
        }),
    ).with_lockstep()).unwrap();
    assert_executed(&sign, "request Taproot signature");
    assert!(sign.lockstep_verified);
    let receipt = return_json(&sign);
    let request_id = extract_field_i128(receipt, "request_id").unwrap();
    assert_eq!(extract_field_i128(receipt, "purpose"), Some(3));

    let (_, signed) = coordinator
        .sign_taproot_bip340(
            &[1, 2],
            alice,
            path,
            payload.as_bytes(),
            TaprootTweakMode::KeyPathOnly,
            None,
        )
        .unwrap();
    assert_hex_eq(
        &receipt["tweak"],
        &signed.derivation_digest_hex,
        "Taproot KDF",
    );
    let (pk, sig) = extract_respond_wire_bytes(&signed).unwrap();
    let (_, untweaked) = coordinator
        .sign_taproot_bip340(
            &[1, 2],
            alice,
            path,
            payload.as_bytes(),
            TaprootTweakMode::Untweaked,
            None,
        )
        .unwrap();
    let (wrong_pk, wrong_sig) = extract_respond_wire_bytes(&untweaked).unwrap();
    let (_, wrong_message) = coordinator
        .sign_taproot_bip340(
            &[1, 2],
            alice,
            path,
            &[0; 32],
            TaprootTweakMode::KeyPathOnly,
            None,
        )
        .unwrap();
    let (_, wrong_message_sig) = extract_respond_wire_bytes(&wrong_message).unwrap();
    let respond = |pk: &[u8], sig: &[u8]| {
        ActionRequest::json(
            "mpc.signer",
            "respond",
            "mpcnode1",
            json!({
                "responder": "mpcnode1", "request_id": request_id,
                "derived_pubkey": hex::encode(pk), "signature": hex::encode(sig),
            }),
        )
    };

    let mut sig_with_suffix = sig.clone();
    sig_with_suffix.push(0);
    let mut zero_s = sig.clone();
    zero_s[32..].fill(0);
    let mut noncanonical_s = sig.clone();
    noncanonical_s[32..].copy_from_slice(&limbs_to_be32(&SECP256K1_N));
    let mut noncanonical_r = sig.clone();
    noncanonical_r[..32].fill(0xff);
    for (label, key, signature, error) in [
        (
            "untweaked key",
            wrong_pk.as_slice(),
            wrong_sig.as_slice(),
            "output key does not match",
        ),
        (
            "wrong digest",
            pk.as_slice(),
            wrong_message_sig.as_slice(),
            "signature does not verify",
        ),
        (
            "trailing byte",
            pk.as_slice(),
            sig_with_suffix.as_slice(),
            "must be 64 bytes",
        ),
        (
            "zero scalar",
            pk.as_slice(),
            zero_s.as_slice(),
            "scalar s is out of range",
        ),
        (
            "scalar n",
            pk.as_slice(),
            noncanonical_s.as_slice(),
            "scalar s is out of range",
        ),
        (
            "x above field",
            pk.as_slice(),
            noncanonical_r.as_slice(),
            "signature does not verify",
        ),
    ] {
        let rejected = fx.sb.execute_action(respond(key, signature)).unwrap();
        assert_rejected(&rejected, label, error);
    }

    let response = fx
        .sb
        .execute_action(respond(&pk, &sig).with_lockstep())
        .unwrap();
    assert_executed(&response, "verified Taproot respond");
    assert!(response.lockstep_verified);
    assert_eq!(
        ram_delta_for(&response, "alice"),
        0,
        "caller pre-paid the result"
    );
    assert_hex_eq(
        &return_json(&response)["derived_pubkey"],
        &hex::encode(&pk),
        "Taproot receipt key",
    );
    assert_hex_eq(
        &return_json(&response)["signature"],
        &hex::encode(&sig),
        "Taproot receipt signature",
    );
    let callbacks = fx
        .sb
        .query_table("receiver", "receiver", "receipts", 10)
        .unwrap();
    assert_eq!(callbacks.rows.len(), 1);
    let callback = callbacks.rows[0].json.as_ref().unwrap();
    assert_hex_eq(
        &callback["derived_pubkey"],
        &hex::encode(&pk),
        "Taproot callback key",
    );
    assert_hex_eq(
        &callback["signature"],
        &hex::encode(&sig),
        "Taproot callback signature",
    );
}

#[test]
fn mpc_signer_taproot_supports_valid_root_x_at_and_above_group_order() {
    for x in [SECP256K1_N, {
        let mut x = SECP256K1_N;
        x[0] += 2;
        x
    }] {
        // Both x coordinates lift to curve points. `k1_recover` cannot encode r=0 for
        // the first, and needs its overflow recovery-ID bit for the second.
        let mut fx = boot_and_deploy(3);
        let result = fx
            .sb
            .execute_action(ActionRequest::json(
                "mpc.signer",
                "adddomain",
                "dev",
                json!({
                    "domain_id": 3, "curve": 0, "purpose": 3, "threshold": 2,
                    "root_pubkey": format!("03{}", hex::encode(limbs_to_be32(&x))),
                }),
            ))
            .unwrap();
        assert_executed(&result, "register valid high-X Taproot root");
    }
}

#[test]
fn mpc_signer_adversarial_rejections_and_cancelreq_ram_reclamation() {
    let mut fx = boot_and_deploy(3);
    let payload = sha256(b"adversarial-test-payload");

    // 1. Double `init` rejected.
    let reinit = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "init",
            "mpc.signer",
            json!({
                "admin": "dev",
                "chain_id": fx.chain_id_hex,
                "min_timeout_blocks": 5,
            }),
        ))
        .expect("reinit report");
    assert_rejected(&reinit, "double init", "already initialized");

    // 2. Unauthorized admin actions rejected (`alice` != `dev`).
    let unauth_domain = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "adddomain",
            "alice",
            json!({
                "domain_id": 99,
                "curve": 0,
                "purpose": 0,
                "threshold": 2,
                "root_pubkey": hex::encode(fx.root_k1_pk),
            }),
        ))
        .expect("unauth adddomain");
    assert_rejected(&unauth_domain, "unauth adddomain", "missing_authority");

    let unauth_member = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "setmember",
            "alice",
            json!({
                "account": "bob",
                "enclave_measurement": hex::encode([0x11u8; 32]),
                "active": true,
            }),
        ))
        .expect("unauth setmember");
    assert_rejected(&unauth_member, "unauth setmember", "missing_authority");

    // 3. Unauthorized caller on `sign` (`bob` tries to sign as `alice`).
    let unauth_sign = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "sign",
            "bob",
            json!({
                "caller": "alice",
                "domain_id": 0,
                "path": "eth/0",
                "payload_hash": payload.to_string(),
                "callback_contract": "",
                "callback_action": "",
            }),
        ))
        .expect("unauth sign");
    assert_rejected(&unauth_sign, "unauth caller sign", "missing_authority");

    // 4. Paused contract rejects new `sign` requests until unpaused.
    let pause = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "setpaused",
            "dev",
            json!({ "paused": true }),
        ))
        .expect("pause");
    assert_executed(&pause, "setpaused(true)");
    let paused_sign = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "sign",
            "alice",
            json!({
                "caller": "alice",
                "domain_id": 0,
                "path": "eth/paused",
                "payload_hash": payload.to_string(),
                "callback_contract": "",
                "callback_action": "",
            }),
        ))
        .expect("sign while paused");
    assert_rejected(&paused_sign, "sign while paused", "paused");
    let unpause = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "setpaused",
            "dev",
            json!({ "paused": false }),
        ))
        .expect("unpause");
    assert_executed(&unpause, "setpaused(false)");

    // 5. Create a real Mode 1 request (`request_id = 1`) for adversarial `respond` attacks.
    let path = "eth/hotwallet/1";
    let tweak = derive_epsilon_tweak(&fx.chain_id_hex, "alice", path);
    let (child_pk, valid_sig) = sign_derived_k1(&fx.root_k1_sk, &tweak, &payload);

    let req1 = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "sign",
            "alice",
            json!({
                "caller": "alice",
                "domain_id": 0,
                "path": path,
                "payload_hash": payload.to_string(),
                "callback_contract": "receiver",
                "callback_action": "onsig",
            }),
        ))
        .expect("create request 1");
    assert_executed(&req1, "create request 1");

    // 5a. Non-member responder (`bob`) rejected.
    let non_member_resp = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "respond",
            "bob",
            json!({
                "responder": "bob",
                "request_id": 1,
                "derived_pubkey": hex::encode(child_pk),
                "signature": hex::encode(valid_sig),
            }),
        ))
        .expect("non-member respond");
    assert_rejected(
        &non_member_resp,
        "non-member responder",
        "not a committee member",
    );

    // 5b. Deactivated committee member (`mpcnode2`) rejected.
    let inactive_resp = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "respond",
            "mpcnode2",
            json!({
                "responder": "mpcnode2",
                "request_id": 1,
                "derived_pubkey": hex::encode(child_pk),
                "signature": hex::encode(valid_sig),
            }),
        ))
        .expect("inactive member respond");
    assert_rejected(
        &inactive_resp,
        "inactive member responder",
        "not an active committee member",
    );

    // 5c. Responder impersonation (`bob` signs action claiming `responder = mpcnode1`) rejected.
    let spoof_resp = fx
        .sb
        .execute_action(ActionRequest {
            account: "mpc.signer".to_owned(),
            action: "respond".to_owned(),
            actor: Some("bob".to_owned()),
            authorization: vec![ActionAuthorization::active("bob")],
            args_json: Some(json!({
                "responder": "mpcnode1",
                "request_id": 1,
                "derived_pubkey": hex::encode(child_pk),
                "signature": hex::encode(valid_sig),
            })),
            hex_data: None,
            verify_lockstep: false,
        })
        .expect("spoof responder");
    assert_rejected(&spoof_resp, "spoofed responder auth", "missing_authority");

    // 5d. Tampered signature (1 bit flipped in `s`) rejected by native `k1_recover`.
    let mut tampered_sig = valid_sig;
    tampered_sig[64] ^= 0x01;
    let tampered_resp = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "respond",
            "mpcnode1",
            json!({
                "responder": "mpcnode1",
                "request_id": 1,
                "derived_pubkey": hex::encode(child_pk),
                "signature": hex::encode(tampered_sig),
            }),
        ))
        .expect("tampered sig respond");
    assert_rejected(
        &tampered_resp,
        "tampered signature",
        "signature does not verify against derived_pubkey",
    );

    // 5d-bis. Malleable high-S counterpart `(v^1, r, n - s)` recovers the same key under
    // non-canonical K1 yet MUST be rejected by `mpc.signer`'s low-S canonicality guard.
    let mut high_s_sig = valid_sig;
    high_s_sig[0] = if ((valid_sig[0] - 27) & 1) == 0 {
        valid_sig[0] + 1
    } else {
        valid_sig[0] - 1
    };
    let s_bytes: [u8; 32] = valid_sig[33..65].try_into().expect("32-byte s");
    let high_s = limbs_to_be32(&limbs_sub(&SECP256K1_N, &be32_to_limbs(&s_bytes)));
    high_s_sig[33..65].copy_from_slice(&high_s);
    assert_eq!(
        recover_k1(
            &payload,
            &high_s_sig,
            CanonicalCheckMode::AllowNonCanonicalK1
        )
        .expect("high-S sig still recovers child_pk under non-canonical K1"),
        child_pk
    );
    let high_s_resp = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "respond",
            "mpcnode1",
            json!({
                "responder": "mpcnode1",
                "request_id": 1,
                "derived_pubkey": hex::encode(child_pk),
                "signature": hex::encode(high_s_sig),
            }),
        ))
        .expect("high-S malleable sig respond");
    assert_rejected(
        &high_s_resp,
        "high-S malleable signature",
        "canonical low-s",
    );

    // 5e. Valid signature over the WRONG payload hash rejected by native `k1_recover`.
    let other_payload = sha256(b"different-message-digest");
    let (_, sig_wrong_msg) = sign_derived_k1(&fx.root_k1_sk, &tweak, &other_payload);
    let wrong_msg_resp = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "respond",
            "mpcnode1",
            json!({
                "responder": "mpcnode1",
                "request_id": 1,
                "derived_pubkey": hex::encode(child_pk),
                "signature": hex::encode(sig_wrong_msg),
            }),
        ))
        .expect("wrong payload sig respond");
    assert_rejected(
        &wrong_msg_resp,
        "wrong payload signature",
        "signature does not verify against derived_pubkey",
    );

    // 5f. Valid signature under `root_k1_sk` (skipping tweak derivation) rejected by `k1_recover`.
    let root_sig = sign_k1_compact(&fx.root_k1_sk, &payload).expect("sign with root_sk");
    let untweaked_resp = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "respond",
            "mpcnode1",
            json!({
                "responder": "mpcnode1",
                "request_id": 1,
                "derived_pubkey": hex::encode(fx.root_k1_pk),
                "signature": hex::encode(root_sig),
            }),
        ))
        .expect("untweaked root key respond");
    assert_rejected(
        &untweaked_resp,
        "untweaked root key",
        "derived_pubkey does not match root_pubkey + tweak*g",
    );

    // 5g. Cross-chain replay attack: signature derived with a WRONG `chain_id` tweak rejected!
    let wrong_chain_id = hex::encode([0xffu8; 32]);
    assert_ne!(wrong_chain_id, fx.chain_id_hex);
    let wrong_chain_tweak = derive_epsilon_tweak(&wrong_chain_id, "alice", path);
    let (wrong_chain_pk, wrong_chain_sig) =
        sign_derived_k1(&fx.root_k1_sk, &wrong_chain_tweak, &payload);

    // Variant A: attacker submits the wrong-chain derived key + matching wrong-chain sig.
    let replay_a = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "respond",
            "mpcnode1",
            json!({
                "responder": "mpcnode1",
                "request_id": 1,
                "derived_pubkey": hex::encode(wrong_chain_pk),
                "signature": hex::encode(wrong_chain_sig),
            }),
        ))
        .expect("wrong chain_id variant A");
    assert_rejected(
        &replay_a,
        "wrong chain_id tweak (variant A)",
        "derived_pubkey does not match root_pubkey + tweak*g",
    );

    // Variant B: attacker submits the real derived key + wrong-chain sig.
    let replay_b = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "respond",
            "mpcnode1",
            json!({
                "responder": "mpcnode1",
                "request_id": 1,
                "derived_pubkey": hex::encode(child_pk),
                "signature": hex::encode(wrong_chain_sig),
            }),
        ))
        .expect("wrong chain_id variant B");
    assert_rejected(
        &replay_b,
        "wrong chain_id tweak (variant B)",
        "signature does not verify against derived_pubkey",
    );

    // 5h. Spoofed direct call to `receiver::onsig` rejected by `get_sender() == mpc.signer`.
    let spoof_cb = fx
        .sb
        .execute_action(ActionRequest::json(
            "receiver",
            "onsig",
            "bob",
            json!({
                "request_id": 1,
                "caller": "alice",
                "payload_hash": payload.to_string(),
                "derived_pubkey": hex::encode(child_pk),
                "signature": hex::encode(valid_sig),
            }),
        ))
        .expect("spoof callback");
    assert_rejected(
        &spoof_cb,
        "direct spoofed callback",
        "callback sender must be mpc.signer",
    );

    // 5i. Legitimate `respond` succeeds once, then duplicate `respond` is rejected!
    let ok_resp = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "respond",
            "mpcnode1",
            json!({
                "responder": "mpcnode1",
                "request_id": 1,
                "derived_pubkey": hex::encode(child_pk),
                "signature": hex::encode(valid_sig),
            }),
        ))
        .expect("valid respond");
    assert_executed(&ok_resp, "valid respond");

    let dup_resp = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "respond",
            "mpcnode1",
            json!({
                "responder": "mpcnode1",
                "request_id": 1,
                "derived_pubkey": hex::encode(child_pk),
                "signature": hex::encode(valid_sig),
            }),
        ))
        .expect("duplicate respond");
    assert_rejected(&dup_resp, "duplicate respond", "request is not pending");

    // ------------------------------------------------------------------------
    // 6. `cancelreq`: timeout enforcement, caller ownership, and exact RAM refund
    // ------------------------------------------------------------------------
    let req2 = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "sign",
            "alice",
            json!({
                "caller": "alice",
                "domain_id": 0,
                "path": "eth/will-timeout",
                "payload_hash": payload.to_string(),
                "callback_contract": "",
                "callback_action": "",
            }),
        ))
        .expect("create pending request 2");
    assert_executed(&req2, "create pending request 2");
    let sign2_ram = ram_delta_for(&req2, "alice");
    assert!(sign2_ram > 0, "expected positive RAM debit on sign");

    // 6a. Non-caller (`bob`) cannot cancel `alice`'s request.
    let bob_cancel = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "cancelreq",
            "bob",
            json!({ "caller": "bob", "request_id": 2 }),
        ))
        .expect("bob cancel");
    assert_rejected(
        &bob_cancel,
        "non-caller cancelreq",
        "only the original caller may cancel",
    );

    // 6b. Premature `cancelreq` by `alice` before `min_timeout_blocks` (3) elapsed is rejected.
    let early_cancel = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "cancelreq",
            "alice",
            json!({ "caller": "alice", "request_id": 2 }),
        ))
        .expect("early cancel");
    assert_rejected(
        &early_cancel,
        "premature cancelreq",
        "has not timed out yet",
    );

    // Advance 2 blocks via benign `setpaused(false)` transactions so the next tx runs at
    // `created_block + 3 >= created_block + min_timeout_blocks`.
    for _ in 0..2 {
        let adv = fx
            .sb
            .execute_action(ActionRequest::json(
                "mpc.signer",
                "setpaused",
                "dev",
                json!({ "paused": false }),
            ))
            .expect("advance block");
        assert_executed(&adv, "advance block");
    }

    // 6c. Timed-out `cancelreq` by `alice` succeeds, erases row 2, and refunds 100% of RAM!
    let cancel_ok = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "cancelreq",
            "alice",
            json!({ "caller": "alice", "request_id": 2 }),
        ))
        .expect("timed-out cancelreq");
    assert_executed(&cancel_ok, "timed-out cancelreq");
    assert_eq!(
        ram_delta_for(&cancel_ok, "alice"),
        -sign2_ram,
        "cancelreq must refund 100% of alice's RAM (expected {}, got {})",
        -sign2_ram,
        ram_delta_for(&cancel_ok, "alice")
    );
    assert!(
        cancel_ok
            .state_diffs
            .iter()
            .any(|d| d.table == "requests" && d.primary_key == 2 && d.kind == DiffKind::Erased),
        "expected Erased diff for requests[2]: {:?}",
        cancel_ok.state_diffs
    );
    let crcpt = return_json(&cancel_ok);
    assert_eq!(extract_field_i128(crcpt, "request_id"), Some(2));
    assert_eq!(extract_field_i128(crcpt, "prior_status"), Some(0));
    assert_eq!(extract_field_i128(crcpt, "status"), Some(2));

    // Responding to the cancelled/erased request is rejected.
    let late_resp = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "respond",
            "mpcnode1",
            json!({
                "responder": "mpcnode1",
                "request_id": 2,
                "derived_pubkey": hex::encode(child_pk),
                "signature": hex::encode(valid_sig),
            }),
        ))
        .expect("respond after cancel");
    assert_rejected(&late_resp, "respond after cancel", "request not found");
}

#[test]
fn mpc_signer_wasm_size_and_sign_respond_latency_benchmark() {
    let mut fx = boot_and_deploy(3);
    const ITERS: usize = 10;

    let mut sign_wasm_us_total = 0u64;
    let mut respond_wasm_us_total = 0u64;
    let mut sign_block_us_total = 0u64;
    let mut respond_block_us_total = 0u64;

    for i in 0..ITERS {
        let path = format!("bench/eth/{i}");
        let payload = sha256(format!("bench-payload-{i}").as_bytes());
        let tweak = derive_epsilon_tweak(&fx.chain_id_hex, "alice", &path);
        let (child_pk, sig) = sign_derived_k1(&fx.root_k1_sk, &tweak, &payload);

        let s_rep = fx
            .sb
            .execute_action(ActionRequest::json(
                "mpc.signer",
                "sign",
                "alice",
                json!({
                    "caller": "alice",
                    "domain_id": 0,
                    "path": path,
                    "payload_hash": payload.to_string(),
                    "callback_contract": "receiver",
                    "callback_action": "onsig",
                }),
            ))
            .expect("bench sign");
        assert_executed(&s_rep, "bench sign");
        sign_wasm_us_total += s_rep.action_traces[0].elapsed_us;
        sign_block_us_total += s_rep.elapsed_us;

        let req_id = (i + 1) as u64;
        let r_rep = fx
            .sb
            .execute_action(ActionRequest::json(
                "mpc.signer",
                "respond",
                "mpcnode1",
                json!({
                    "responder": "mpcnode1",
                    "request_id": req_id,
                    "derived_pubkey": hex::encode(child_pk),
                    "signature": hex::encode(sig),
                }),
            ))
            .expect("bench respond");
        assert_executed(&r_rep, "bench respond");
        respond_wasm_us_total += r_rep.action_traces[0].elapsed_us;
        respond_block_us_total += r_rep.elapsed_us;
    }

    let avg_sign_wasm_us = sign_wasm_us_total / ITERS as u64;
    let avg_respond_wasm_us = respond_wasm_us_total / ITERS as u64;
    let avg_sign_block_us = sign_block_us_total / ITERS as u64;
    let avg_respond_block_us = respond_block_us_total / ITERS as u64;

    println!(
        "[mpc.signer bench ({ITERS} iters)] wasm_bytes={} abi_bytes={} avg_sign_wasm_us={} avg_respond_wasm_us={} avg_sign_block_us={} avg_respond_block_us={}",
        fx.mpc_compiled.wasm_bytes.len(),
        fx.mpc_compiled.abi_binary.len(),
        avg_sign_wasm_us,
        avg_respond_wasm_us,
        avg_sign_block_us,
        avg_respond_block_us
    );
}

#[test]
fn antelope_mpc_dkg_and_3round_ecdsa_verify_end_to_end_on_compiled_mpc_signer_wasm() {
    use antelope_mpc::cross_chain::{Eip1559Tx, eth_address_eip55, secp256k1_to_eth_address};
    use antelope_mpc::curve::{MpcCurve, Secp256k1};
    use antelope_mpc::observer::OnChainSignReceipt;
    use antelope_mpc::service::{MpcCoordinator, ThresholdOutput};
    use antelope_primitives::{Checksum256, Name};
    use std::str::FromStr;

    let mut fx = boot_and_deploy(3);

    // 1. Contract hardening checks: reject self-reentrant callback_contract == mpc.signer!
    let self_cb = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "sign",
            "alice",
            json!({
                "caller": "alice",
                "domain_id": 0,
                "path": "reentrant/0",
                "payload_hash": sha256(b"self-cb").to_string(),
                "callback_contract": "mpc.signer",
                "callback_action": "respond",
            }),
        ))
        .expect("self callback attempt");
    assert_rejected(
        &self_cb,
        "self-reentrant callback",
        "callback_contract cannot be mpc.signer itself",
    );

    // 2. Real 2-of-3 dealerless Pedersen DKG inside `antelope-mpc` bound to this sandbox's chain_id.
    let chain_id = Checksum256::from_str(&fx.chain_id_hex).expect("sandbox chain_id");
    let mut coord = MpcCoordinator::bootstrap_dkg(chain_id, 2, 3, 2).expect("bootstrap DKG");
    let root_k1_bytes = Secp256k1::point_to_bytes(&coord.ecdsa_root_pk());
    assert_eq!(root_k1_bytes.len(), 33);

    // 3. Register Domain 10 on compiled `mpc.signer.wasm` using the real Pedersen DKG root public key!
    let add_dom = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "adddomain",
            "dev",
            json!({
                "domain_id": 10,
                "curve": 0,
                "purpose": 0,
                "threshold": 2,
                "root_pubkey": hex::encode(&root_k1_bytes),
            }),
        ))
        .expect("register DKG domain");
    assert_executed(&add_dom, "adddomain with real Pedersen DKG root_pubkey");

    // 4. Derive Alice's Ethereum EIP-55 address and construct a real EIP-1559 Sepolia tx.
    let alice = Name::from_str("alice").unwrap();
    let pk_info = coord
        .derive_public_key(0, alice, "ethereum/sepolia/0")
        .expect("derive child pubkey");
    let derived_pk_bytes: [u8; 33] = hex::decode(&pk_info.derived_public_key_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let eth_addr = secp256k1_to_eth_address(&derived_pk_bytes).unwrap();
    let eth_tx = Eip1559Tx {
        chain_id: 11_155_111,
        nonce: 0,
        max_priority_fee_per_gas: 1_500_000_000,
        max_fee_per_gas: 25_000_000_000,
        gas_limit: 21_000,
        to: Some(eth_addr),
        value: 500_000_000_000_000,
        data: Vec::new(),
    };
    let eth_hash = eth_tx.signing_hash();

    // 5. Alice pushes `mpc.signer::sign` on-chain -> compiled WASM computes native `env.sha3` tweak
    //    and emits `OnChainSignReceipt` via `set_action_return_value`.
    let sign_rep = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "sign",
            "alice",
            json!({
                "caller": "alice",
                "domain_id": 10,
                "path": "ethereum/sepolia/0",
                "payload_hash": hex::encode(eth_hash),
                "callback_contract": "receiver",
                "callback_action": "onsig",
            }),
        ))
        .expect("mpc.signer::sign");
    assert_executed(&sign_rep, "mpc.signer::sign for real DKG domain");

    // 6. Decode exact raw WASM `return_value` bytes using `antelope-mpc`'s `OnChainSignReceipt`
    //    decoder and assert 100% bit-exact parity with `antelope-mpc`'s KDF tweak!
    let raw_rv =
        hex::decode(&sign_rep.action_traces[0].return_value_hex).expect("hex decode return_value");
    let parsed_rcpt =
        OnChainSignReceipt::from_fc_bytes(&raw_rv).expect("decode OnChainSignReceipt");
    assert_eq!(parsed_rcpt.domain_id, 10);
    assert_eq!(parsed_rcpt.caller, alice);
    assert_eq!(parsed_rcpt.chain_id, chain_id);
    assert_eq!(parsed_rcpt.payload_hash, Checksum256(eth_hash));
    assert_eq!(
        hex::encode(parsed_rcpt.tweak.as_bytes()),
        pk_info.derivation_digest_hex,
        "on-chain env.sha3 tweak MUST match off-chain antelope-mpc SHA3-256 tweak bit-for-bit!"
    );

    // 7. Run real presignature-free 3-round 2-of-3 OT ECDSA signing in `antelope-mpc` ({1, 2})!
    let (sig, signed_resp) = coord
        .sign_ecdsa(&[1, 2], alice, "ethereum/sepolia/0", &eth_hash, None)
        .expect("threshold ECDSA sign {1,2}");
    assert_eq!(
        signed_resp.derived_public_key_hex,
        pk_info.derived_public_key_hex
    );
    eth_tx
        .verify_signed_sender(&sig, &eth_addr)
        .expect("EIP-1559 ecrecover");

    // 8. Submit `antelope-mpc`'s compact signature directly to compiled `mpc.signer.wasm::respond`!
    //    Verified on-chain by Spring (0,0) dual `env.k1_recover` + dispatches Mode 1 inline callback!
    let compact_hex = match &signed_resp.output {
        ThresholdOutput::EcdsaSecp256k1 {
            antelope_compact_hex,
            ..
        } => antelope_compact_hex.clone(),
        _ => panic!("expected ECDSA output"),
    };
    let resp_rep = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "respond",
            "mpcnode1",
            json!({
                "responder": "mpcnode1",
                "request_id": parsed_rcpt.request_id,
                "derived_pubkey": signed_resp.derived_public_key_hex,
                "signature": compact_hex,
            }),
        ))
        .expect("mpc.signer::respond");
    assert_executed(
        &resp_rep,
        "on-chain dual k1_recover verification of threshold ECDSA",
    );
    assert!(
        resp_rep.action_traces[0]
            .inline_traces
            .iter()
            .any(|t| t.receiver == "receiver" && t.action == "onsig"),
        "Mode 1 inline callback did not fire on receiver::onsig!"
    );

    // 9. Proactive refresh (`epoch 0 -> 1`), then sign a second EIP-1559 tx with subset `{2, 3}`
    //    and confirm compiled `mpc.signer.wasm` verifies it against the EXACT same derived address!
    assert_eq!(
        coord.proactive_refresh_all(2).expect("proactive refresh"),
        1
    );
    let mut eth_tx2 = eth_tx.clone();
    eth_tx2.nonce = 1;
    let eth_hash2 = eth_tx2.signing_hash();
    let sign2 = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "sign",
            "alice",
            json!({
                "caller": "alice",
                "domain_id": 10,
                "path": "ethereum/sepolia/0",
                "payload_hash": hex::encode(eth_hash2),
                "callback_contract": "",
                "callback_action": "",
            }),
        ))
        .expect("post-refresh sign");
    assert_executed(&sign2, "post-refresh sign");
    let rcpt2 = OnChainSignReceipt::from_fc_bytes(
        &hex::decode(&sign2.action_traces[0].return_value_hex).unwrap(),
    )
    .unwrap();
    let (sig2, resp2) = coord
        .sign_ecdsa(&[2, 3], alice, "ethereum/sepolia/0", &eth_hash2, None)
        .expect("post-refresh ECDSA {2,3}");
    eth_tx2.verify_signed_sender(&sig2, &eth_addr).unwrap();
    let respond2 = fx
        .sb
        .execute_action(ActionRequest::json(
            "mpc.signer",
            "respond",
            "mpcnode1",
            json!({
                "responder": "mpcnode1",
                "request_id": rcpt2.request_id,
                "derived_pubkey": resp2.derived_public_key_hex,
                "signature": hex::encode(sig2.to_antelope_compact()),
            }),
        ))
        .expect("post-refresh respond");
    assert_executed(
        &respond2,
        "post-refresh on-chain dual k1_recover verification",
    );
    println!(
        "[antelope-mpc <-> mpc.signer.wasm bridge] verified EIP-55={} across DKG + proactive refresh",
        eth_address_eip55(&eth_addr)
    );
}

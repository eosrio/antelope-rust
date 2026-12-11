//! # `mpc.signer` — Antelope MPC Chain-Signatures request/response contract
//!
//! Zero-CDT `#![no_std]` Rust smart contract compiled by `antelope-playground`'s Rust
//! frontend (bundled `antelope_sdk` prelude + `//@abi` synthesizer) into strict Spring
//! `(0, 0)` WebAssembly 1.0 MVP bytecode plus an `eosio::abi/1.2` ABI.
//!
//! Implements the Option A "zero-consensus-change companion MPC network" contract from
//! `docs/research/near-mpc-integration.md`:
//!
//! - `init` / `setpaused` / `adddomain` / `setmember`: admin-governed configuration, MPC
//!   signing domains (curve + purpose + root public key) and an independent opt-in TEE
//!   committee whose membership changes bump the governance `epoch`.
//! - `sign`: caller-authorized request. Computes the deterministic, `chain_id`-bound
//!   SHA3-256 tweak on-chain with the native `sha3` host intrinsic (`CRYPTO_PRIMITIVES`),
//!   persists a pending row (caller pays RAM, including pre-allocated result slots) and
//!   returns a canonical `sign_receipt` action return value that light-client
//!   `SavannaActionProof` observers verify from the finalized `action_mroot`.
//!   - Mode 1 (`callback_contract != 0`): composable on-chain inline callback.
//!   - Mode 2 (`callback_contract == 0`): off-chain fetch (row / `respond_receipt`).
//!   - `Bls12381Ckd` domains: `payload_hash` must commit to the requester's blinding key,
//!     `SHA-256("antelope-mpc/ckd-request-binding/v1" || A_g1 (48 B) || A_g2 (96 B))`;
//!     MPC nodes refuse CKD requests whose blinding key does not match it.
//! - `respond`: active committee member submits the threshold signature. For `Secp256k1`
//!   the contract verifies on legacy `(0, 0)` with zero consensus fork using two native
//!   `env.k1_recover` calls (`CRYPTO_PRIMITIVES`, per `docs/research/near-mpc-integration.md` §2.1):
//!   1. `derived_pubkey == root_pubkey + tweak * G` (`s = r = x(root)`, `z = -tweak * r mod n`);
//!   2. `k1_recover(signature, payload_hash) == derived_pubkey` (plus low-S canonicality check).
//!   Domain 3 instead derives the BIP-341 key-path output key and verifies the 64-byte
//!   BIP-340 signature against the request's 32-byte payload hash on Spring `(0, 0)`.
//! - `cancelreq`: caller reclaims RAM for timed-out pending (or already fulfilled) requests.
//!
//! The only `unsafe` code is the three-call FFI shim in [`host_ext`] for host intrinsics that
//! the bundled SDK does not wrap (`sha3`, `k1_recover`, `get_block_num`); each wrapper passes
//! in-bounds slices only, exactly like the bundled `antelope_sdk` wrappers.
#![no_std]
#![no_main]

// ---------------------------------------------------------------------------------------
// ABI (synthesized into `eosio::abi/1.2` by antelope-playground)
// ---------------------------------------------------------------------------------------
//@abi table config i64 { admin:name, chain_id:checksum256, epoch:uint64, min_timeout_blocks:uint32, paused:bool, next_request_id:uint64 }
//@abi table domains i64 { domain_id:uint64, curve:uint8, purpose:uint8, threshold:uint16, root_pubkey:bytes, epoch:uint64 }
//@abi table committee i64 { account:name, enclave_measurement:checksum256, active:bool, joined_epoch:uint64 }
//@abi table requests i64 { request_id:uint64, caller:name, domain_id:uint64, path:string, payload_hash:checksum256, tweak:checksum256, callback_contract:name, callback_action:name, status:uint8, created_time:uint64, created_block:uint32, responder:name, derived_pubkey:bytes, signature:bytes }
//@abi struct sign_receipt { request_id:uint64, caller:name, domain_id:uint64, curve:uint8, purpose:uint8, epoch:uint64, chain_id:checksum256, payload_hash:checksum256, tweak:checksum256, callback_contract:name, callback_action:name, created_block:uint32 }
//@abi struct respond_receipt { request_id:uint64, caller:name, domain_id:uint64, responder:name, payload_hash:checksum256, derived_pubkey:bytes, signature:bytes }
//@abi struct cancel_receipt { request_id:uint64, caller:name, prior_status:uint8, status:uint8 }
//@abi action init(admin:name, chain_id:checksum256, min_timeout_blocks:uint32)
//@abi action setpaused(paused:bool)
//@abi action adddomain(domain_id:uint64, curve:uint8, purpose:uint8, threshold:uint16, root_pubkey:bytes)
//@abi action setmember(account:name, enclave_measurement:checksum256, active:bool) -> uint64
//@abi action sign(caller:name, domain_id:uint64, path:string, payload_hash:checksum256, callback_contract:name, callback_action:name) -> sign_receipt
//@abi action respond(responder:name, request_id:uint64, derived_pubkey:bytes, signature:bytes) -> respond_receipt
//@abi action cancelreq(caller:name, request_id:uint64) -> cancel_receipt

use antelope_sdk::*;

// ---------------------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------------------

const ACT_INIT: u64 = name("init");
const ACT_SETPAUSED: u64 = name("setpaused");
const ACT_ADDDOMAIN: u64 = name("adddomain");
const ACT_SETMEMBER: u64 = name("setmember");
const ACT_SIGN: u64 = name("sign");
const ACT_RESPOND: u64 = name("respond");
const ACT_CANCELREQ: u64 = name("cancelreq");

const TBL_CONFIG: u64 = name("config");
const TBL_DOMAINS: u64 = name("domains");
const TBL_COMMITTEE: u64 = name("committee");
const TBL_REQUESTS: u64 = name("requests");
/// Singleton primary key (CDT `eosio::singleton` convention: `name("config").value`).
const CONFIG_PK: u64 = name("config");

const CURVE_SECP256K1: u8 = 0;
const CURVE_ED25519: u8 = 1;
const CURVE_BLS12381: u8 = 2;

const PURPOSE_SIGN: u8 = 0;
const PURPOSE_CKD: u8 = 1;
const PURPOSE_FOREIGN_TX: u8 = 2;
const PURPOSE_TAPROOT: u8 = 3;
const DOMAIN_TAPROOT: u64 = 3;

const STATUS_PENDING: u8 = 0;
const STATUS_FULFILLED: u8 = 1;
const STATUS_CANCELLED: u8 = 2;

const MAX_PATH_LEN: usize = 128;
const MAX_ROOT_PUBKEY_LEN: usize = 192;
const SECP256K1_PUBKEY_LEN: usize = 33;
const SECP256K1_SIG_LEN: usize = 65;
const BIP340_PUBKEY_LEN: usize = 32;
const BIP340_SIG_LEN: usize = 64;

const ACT_BUF: usize = 512;
const ROW_BUF: usize = 512;

/// KDF domain separator for signing tweaks (`Sign` / `ForeignTx` purposes).
const EPSILON_PREFIX: &[u8] = b"antelope-mpc v0.1.0 epsilon derivation:";
/// KDF domain separator for Confidential Key Derivation `app_id` (`Ckd` purpose).
const APP_ID_PREFIX: &[u8] = b"antelope-mpc v0.1.0 app_id derivation:";
/// Domain 3 uses a separate derivation namespace even though it shares the secp256k1 root.
const TAPROOT_PREFIX: &[u8] = b"antelope-mpc v0.1.0 taproot derivation:";

const ZEROS: [u8; 96] = [0u8; 96];

// ---------------------------------------------------------------------------------------
// Host intrinsic shim (intrinsics not wrapped by the bundled antelope_sdk)
// ---------------------------------------------------------------------------------------

mod host_ext {
    #[link(wasm_import_module = "env")]
    extern "C" {
        fn sha3(data: *const u8, data_len: u32, hash: *mut u8, hash_len: u32, keccak: i32);
        fn k1_recover(
            sig: *const u8,
            sig_len: u32,
            digest: *const u8,
            digest_len: u32,
            pubkey: *mut u8,
            pubkey_len: u32,
        ) -> i32;
        fn get_block_num() -> u32;
    }

    /// NIST FIPS-202 SHA3-256 (`keccak = 0`) via Spring's native `env.sha3`.
    pub fn sha3_256(data: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        // SAFETY: input/output spans are valid, non-aliasing, and exactly sized.
        unsafe { sha3(data.as_ptr(), data.len() as u32, out.as_mut_ptr(), 32, 0) };
        out
    }

    /// Native `env.k1_recover` (`CRYPTO_PRIMITIVES`, non-canonical K1 allowed), returning the
    /// 65-byte uncompressed SEC1 key (`0x04 || x || y`) or `None` on recovery failure.
    pub fn k1_recover_uncompressed(sig65: &[u8; 65], digest: &[u8; 32]) -> Option<[u8; 65]> {
        let mut out = [0u8; 65];
        // SAFETY: 65-byte signature, 32-byte digest, and 65-byte output buffers are in bounds.
        let rc = unsafe {
            k1_recover(
                sig65.as_ptr(),
                65,
                digest.as_ptr(),
                32,
                out.as_mut_ptr(),
                65,
            )
        };
        if rc == 0 {
            Some(out)
        } else {
            None
        }
    }

    /// Current pending block number (`GET_BLOCK_NUM`).
    pub fn block_num() -> u32 {
        // SAFETY: zero-argument host call.
        unsafe { get_block_num() }
    }
}

// ---------------------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------------------

fn need<T>(v: Option<T>, msg: &str) -> T {
    match v {
        Some(x) => x,
        None => assert_fail(msg),
    }
}

fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < a.len() {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

fn read_checksum(r: &mut Reader, msg: &str) -> [u8; 32] {
    let s = need(r.read_fixed(32), msg);
    let mut out = [0u8; 32];
    copy_bytes(&mut out, s);
    out
}

fn read_action(buf: &mut [u8; ACT_BUF]) -> Reader<'_> {
    check(action_data_size() <= ACT_BUF, "action payload too large");
    let n = read_action_data(&mut buf[..]);
    Reader::new(&buf[..n])
}

fn read_row<'a>(t: &TableI64, itr: i32, buf: &'a mut [u8; ROW_BUF]) -> &'a [u8] {
    let n = t.get(itr, &mut buf[..]);
    check(n > 0 && n < ROW_BUF, "corrupt or oversized table row");
    &buf[..n]
}

/// Antelope `name::to_string` (base32, trailing dots trimmed).
fn name_to_str(value: u64, out: &mut [u8; 13]) -> usize {
    const CHARMAP: &[u8; 32] = b".12345abcdefghijklmnopqrstuvwxyz";
    let mut tmp = value;
    let mut i = 0usize;
    while i < 13 {
        let c = if i == 0 { tmp & 0x0f } else { tmp & 0x1f };
        out[12 - i] = CHARMAP[c as usize];
        tmp >>= if i == 0 { 4 } else { 5 };
        i += 1;
    }
    let mut len = 13usize;
    while len > 0 && out[len - 1] == b'.' {
        len -= 1;
    }
    len
}

fn hex_lower(input: &[u8; 32], out: &mut [u8; 64]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut i = 0usize;
    while i < 32 {
        out[2 * i] = HEX[(input[i] >> 4) as usize];
        out[2 * i + 1] = HEX[(input[i] & 0x0f) as usize];
        i += 1;
    }
}

/// Deterministic caller-isolated, `chain_id`-bound KDF tweak:
/// `SHA3-256(prefix || hex(chain_id) || ":" || caller || ":" || path)`.
fn derive_tweak(purpose: u8, chain_id: &[u8; 32], caller: u64, path: &[u8]) -> [u8; 32] {
    let mut hex = [0u8; 64];
    hex_lower(chain_id, &mut hex);
    let mut nm = [0u8; 13];
    let nlen = name_to_str(caller, &mut nm);
    let prefix = match purpose {
        PURPOSE_CKD => APP_ID_PREFIX,
        PURPOSE_TAPROOT => TAPROOT_PREFIX,
        _ => EPSILON_PREFIX,
    };
    let mut pre = [0u8; 256];
    let mut w = Writer::new(&mut pre);
    let ok = w.write_fixed(prefix)
        && w.write_fixed(&hex)
        && w.write_u8(b':')
        && w.write_fixed(&nm[..nlen])
        && w.write_u8(b':')
        && w.write_fixed(path);
    check(ok, "tweak preimage overflow");
    let len = w.len();
    host_ext::sha3_256(&pre[..len])
}

// ---------------------------------------------------------------------------------------
// secp256k1 scalar arithmetic mod n (4 x u64 little-endian limbs, integer-only)
// ---------------------------------------------------------------------------------------

type U256 = [u64; 4];

/// secp256k1 group order `n`.
const SECP256K1_N: U256 = [
    0xBFD2_5E8C_D036_4141,
    0xBAAE_DCE6_AF48_A03B,
    0xFFFF_FFFF_FFFF_FFFE,
    0xFFFF_FFFF_FFFF_FFFF,
];

/// `(n >> 1) + 1`: any ECDSA signature scalar `s >= SECP256K1_HALF_N_PLUS_1` is high-S malleable.
const SECP256K1_HALF_N_PLUS_1: U256 = [
    0xDFE9_2F46_681B_20A1,
    0x5D57_6E73_57A4_501D,
    0xFFFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
];

fn u256_from_be(b: &[u8]) -> U256 {
    let mut out = [0u64; 4];
    let mut limb = 0usize;
    while limb < 4 {
        let base = 32 - 8 * (limb + 1);
        let mut v = 0u64;
        let mut j = 0usize;
        while j < 8 {
            v = (v << 8) | b[base + j] as u64;
            j += 1;
        }
        out[limb] = v;
        limb += 1;
    }
    out
}

fn u256_to_be(a: &U256) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut limb = 0usize;
    while limb < 4 {
        let base = 32 - 8 * (limb + 1);
        let mut j = 0usize;
        while j < 8 {
            out[base + j] = (a[limb] >> (56 - 8 * j)) as u8;
            j += 1;
        }
        limb += 1;
    }
    out
}

fn u256_is_zero(a: &U256) -> bool {
    (a[0] | a[1] | a[2] | a[3]) == 0
}

fn u256_geq(a: &U256, b: &U256) -> bool {
    let mut i = 4usize;
    while i > 0 {
        i -= 1;
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn u256_add(a: &U256, b: &U256) -> (U256, bool) {
    let mut out = [0u64; 4];
    let mut carry = false;
    let mut i = 0usize;
    while i < 4 {
        let (s1, c1) = a[i].overflowing_add(b[i]);
        let (s2, c2) = s1.overflowing_add(carry as u64);
        out[i] = s2;
        carry = c1 | c2;
        i += 1;
    }
    (out, carry)
}

fn u256_sub(a: &U256, b: &U256) -> U256 {
    let mut out = [0u64; 4];
    let mut borrow = false;
    let mut i = 0usize;
    while i < 4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow as u64);
        out[i] = d2;
        borrow = b1 | b2;
        i += 1;
    }
    out
}

/// `(a + b) mod n` for `a, b < n`.
fn add_mod_n(a: &U256, b: &U256) -> U256 {
    let (s, carry) = u256_add(a, b);
    if carry || u256_geq(&s, &SECP256K1_N) {
        u256_sub(&s, &SECP256K1_N)
    } else {
        s
    }
}

/// `(a * b) mod n` for `b < n` via constant-iteration double-and-add.
fn mul_mod_n(a: &U256, b: &U256) -> U256 {
    let mut acc = [0u64; 4];
    let mut bit = 256usize;
    while bit > 0 {
        bit -= 1;
        acc = add_mod_n(&acc, &acc);
        if (a[bit / 64] >> (bit % 64)) & 1 == 1 {
            acc = add_mod_n(&acc, b);
        }
    }
    acc
}

fn neg_mod_n(a: &U256) -> U256 {
    if u256_is_zero(a) {
        *a
    } else {
        u256_sub(&SECP256K1_N, a)
    }
}

/// Reduces a 256-bit integer modulo `n` (a single subtraction suffices).
fn reduce_mod_n(a: U256) -> U256 {
    if u256_geq(&a, &SECP256K1_N) {
        u256_sub(&a, &SECP256K1_N)
    } else {
        a
    }
}

const ONE: U256 = [1, 0, 0, 0];
const SECP256K1_G_X: U256 = [
    0x59F2_815B_16F8_1798,
    0x029B_FCDB_2DCE_28D9,
    0x55A0_6295_CE87_0B07,
    0x79BE_667E_F9DC_BBAC,
];
/// X coordinate of `lift_x(n) + G`; its Y coordinate is odd.
const SHIFTED_LIFT_N_X: U256 = [
    0xE56C_CAEE_A977_37F8,
    0xAE21_6965_FD3C_312D,
    0x63AD_25B8_B3FC_253D,
    0x4D73_90E2_F91D_5F6E,
];

/// Computes `a*P + b*G` using `k1_recover`. For the recovery nonce `P`, use
/// `r = x(P) mod n`, `s_ecdsa = a*r` and `z = -b*r`. Recovery computes
/// `r^-1 * (s_ecdsa*P - z*G)`. The recovery ID carries Y parity and whether x exceeded n.
fn secp256k1_linear_combination(
    mut x: U256,
    mut y_odd: u8,
    mut a: U256,
    mut b: U256,
) -> Option<[u8; 65]> {
    if u256_is_zero(&a) {
        // ECDSA cannot encode s_ecdsa=0. Express b*G as G + (b-1)*G.
        x = SECP256K1_G_X;
        y_odd = 0;
        a = ONE;
        b = add_mod_n(&b, &neg_mod_n(&ONE));
    } else if x == SECP256K1_N {
        // ECDSA cannot encode r=0. Substitute the shifted even lift and compensate
        // for the added generator. For the odd lift, negate the point coefficient first.
        if y_odd != 0 {
            a = neg_mod_n(&a);
        }
        x = SHIFTED_LIFT_N_X;
        y_odd = 1;
        b = add_mod_n(&b, &neg_mod_n(&a));
    }
    let r = reduce_mod_n(x);
    if u256_is_zero(&r) {
        return None;
    }
    let mut sig = [0u8; 65];
    sig[0] = 27 + y_odd + 2 * u8::from(x != r);
    copy_bytes(&mut sig[1..33], &u256_to_be(&r));
    let s = if a == ONE { r } else { mul_mod_n(&a, &r) };
    copy_bytes(&mut sig[33..65], &u256_to_be(&s));
    let z = if u256_is_zero(&b) {
        [0; 32]
    } else {
        u256_to_be(&neg_mod_n(&mul_mod_n(&b, &r)))
    };
    host_ext::k1_recover_uncompressed(&sig, &z)
}

/// Computes the uncompressed child point `root + tweak * G` with ONE native `k1_recover`:
/// for a recoverable signature `(v, r, s)` over digest `z`, recovery yields
/// `Q = r^-1 (s*R - z*G)`. Choosing `R = root` (`r = x(root)`, `v = parity(y(root))`),
/// `s = r`, and `z = -tweak * r mod n` gives `Q = root + tweak * G`.
fn secp256k1_child_point(root: &[u8], tweak: &[u8; 32]) -> [u8; 65] {
    check(
        root.len() == SECP256K1_PUBKEY_LEN && (root[0] == 0x02 || root[0] == 0x03),
        "secp256k1 root_pubkey must be a 33-byte compressed SEC1 key",
    );
    let r = u256_from_be(&root[1..33]);
    check(
        !u256_is_zero(&r) && !u256_geq(&r, &SECP256K1_N),
        "secp256k1 root x-coordinate must lie in [1, n)",
    );
    let eps = reduce_mod_n(u256_from_be(tweak));
    need(
        secp256k1_linear_combination(r, root[0] & 1, ONE, eps),
        "k1_recover failed to derive secp256k1 child key",
    )
}

fn compressed_matches(uncompressed: &[u8; 65], compressed: &[u8]) -> bool {
    compressed.len() == SECP256K1_PUBKEY_LEN
        && uncompressed[0] == 0x04
        && compressed[0] == 0x02 + (uncompressed[64] & 1)
        && bytes_eq(&compressed[1..33], &uncompressed[1..33])
}

fn taproot_internal_point(root: &[u8], tweak: &[u8; 32]) -> [u8; 65] {
    check(
        root.len() == SECP256K1_PUBKEY_LEN && (root[0] == 0x02 || root[0] == 0x03),
        "secp256k1 root_pubkey must be a 33-byte compressed SEC1 key",
    );
    need(
        secp256k1_linear_combination(
            u256_from_be(&root[1..]),
            root[0] & 1,
            ONE,
            reduce_mod_n(u256_from_be(tweak)),
        ),
        "invalid Taproot root or internal key",
    )
}

/// `SHA256(SHA256(tag) || SHA256(tag) || parts...)` for at most 96 bytes of input.
fn tagged_sha256(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let tag_hash = sha256(tag);
    let mut buf = [0u8; 160];
    copy_bytes(&mut buf[..32], &tag_hash);
    copy_bytes(&mut buf[32..64], &tag_hash);
    let mut len = 64;
    for part in parts {
        let end = len + part.len();
        copy_bytes(&mut buf[len..end], part);
        len = end;
    }
    sha256(&buf[..len])
}

fn verify_taproot_response(
    root: &[u8],
    tweak: &[u8; 32],
    message: &[u8; 32],
    pubkey: &[u8],
    signature: &[u8],
) {
    check(
        pubkey.len() == BIP340_PUBKEY_LEN,
        "Taproot key must be 32-byte x-only",
    );
    check(
        signature.len() == BIP340_SIG_LEN,
        "BIP-340 signature must be 64 bytes",
    );
    let s = u256_from_be(&signature[32..]);
    // Match the MPC coordinator, which never emits a zero aggregate scalar.
    check(
        !u256_is_zero(&s) && !u256_geq(&s, &SECP256K1_N),
        "BIP-340 scalar s is out of range",
    );

    // The request commits to key-path-only derivation (no script tree). Lift the internal
    // key to even Y before adding the canonical, non-reduced TapTweak scalar.
    let internal = taproot_internal_point(root, tweak);
    let internal_x = &internal[1..33];
    let t = u256_from_be(&tagged_sha256(b"TapTweak", &[internal_x]));
    check(
        !u256_geq(&t, &SECP256K1_N),
        "BIP-341 TapTweak is out of range",
    );
    let output = need(
        secp256k1_linear_combination(u256_from_be(internal_x), 0, ONE, t),
        "invalid BIP-341 output key",
    );
    check(
        bytes_eq(&output[1..33], pubkey),
        "Taproot output key does not match request",
    );

    let rx = &signature[..32];
    let e = reduce_mod_n(u256_from_be(&tagged_sha256(
        b"BIP0340/challenge",
        &[rx, pubkey, message],
    )));
    // R = s*G - e*lift_x(Q). A host error (including infinity), odd Y, or mismatched
    // X rejects the signature. An out-of-field r cannot match the recovered X.
    let valid = match secp256k1_linear_combination(u256_from_be(pubkey), 0, neg_mod_n(&e), s) {
        Some(nonce) => nonce[64] & 1 == 0 && bytes_eq(&nonce[1..33], rx),
        None => false,
    };
    check(
        valid,
        "BIP-340 signature does not verify against Taproot output key",
    );
}

// ---------------------------------------------------------------------------------------
// Table rows
// ---------------------------------------------------------------------------------------

struct Config {
    admin: u64,
    chain_id: [u8; 32],
    epoch: u64,
    min_timeout_blocks: u32,
    paused: bool,
    next_request_id: u64,
}

fn encode_config(c: &Config, out: &mut [u8]) -> usize {
    let mut w = Writer::new(out);
    let ok = w.write_name(c.admin)
        && w.write_fixed(&c.chain_id)
        && w.write_u64(c.epoch)
        && w.write_u32(c.min_timeout_blocks)
        && w.write_bool(c.paused)
        && w.write_u64(c.next_request_id);
    check(ok, "encode config failed");
    w.len()
}

/// Loads the config singleton, returning `(iterator, config)`.
fn load_config(self_: u64) -> (i32, Config) {
    let t = TableI64::new(self_, self_, TBL_CONFIG);
    let itr = t.find(CONFIG_PK);
    check(itr >= 0, "mpc.signer is not initialized");
    let mut buf = [0u8; ROW_BUF];
    let row = read_row(&t, itr, &mut buf);
    let mut r = Reader::new(row);
    let admin = need(r.read_name(), "corrupt config");
    let chain_id = read_checksum(&mut r, "corrupt config");
    let cfg = Config {
        admin,
        chain_id,
        epoch: need(r.read_u64(), "corrupt config"),
        min_timeout_blocks: need(r.read_u32(), "corrupt config"),
        paused: need(r.read_bool(), "corrupt config"),
        next_request_id: need(r.read_u64(), "corrupt config"),
    };
    (itr, cfg)
}

fn save_config(self_: u64, itr: i32, c: &Config) {
    let t = TableI64::new(self_, self_, TBL_CONFIG);
    let mut buf = [0u8; 128];
    let n = encode_config(c, &mut buf);
    t.update(itr, 0, &buf[..n]);
}

struct Domain<'a> {
    domain_id: u64,
    curve: u8,
    purpose: u8,
    threshold: u16,
    root_pubkey: &'a [u8],
    epoch: u64,
}

fn encode_domain(d: &Domain, out: &mut [u8]) -> usize {
    let mut w = Writer::new(out);
    let ok = w.write_u64(d.domain_id)
        && w.write_u8(d.curve)
        && w.write_u8(d.purpose)
        && w.write_u16(d.threshold)
        && w.write_bytes(d.root_pubkey)
        && w.write_u64(d.epoch);
    check(ok, "encode domain failed");
    w.len()
}

fn decode_domain(row: &[u8]) -> Domain<'_> {
    let mut r = Reader::new(row);
    Domain {
        domain_id: need(r.read_u64(), "corrupt domain"),
        curve: need(r.read_u8(), "corrupt domain"),
        purpose: need(r.read_u8(), "corrupt domain"),
        threshold: need(r.read_u16(), "corrupt domain"),
        root_pubkey: need(r.read_bytes(), "corrupt domain"),
        epoch: need(r.read_u64(), "corrupt domain"),
    }
}

struct Member {
    account: u64,
    enclave_measurement: [u8; 32],
    active: bool,
    joined_epoch: u64,
}

fn encode_member(m: &Member, out: &mut [u8]) -> usize {
    let mut w = Writer::new(out);
    let ok = w.write_name(m.account)
        && w.write_fixed(&m.enclave_measurement)
        && w.write_bool(m.active)
        && w.write_u64(m.joined_epoch);
    check(ok, "encode member failed");
    w.len()
}

fn decode_member(row: &[u8]) -> Member {
    let mut r = Reader::new(row);
    let account = need(r.read_name(), "corrupt member");
    let enclave_measurement = read_checksum(&mut r, "corrupt member");
    Member {
        account,
        enclave_measurement,
        active: need(r.read_bool(), "corrupt member"),
        joined_epoch: need(r.read_u64(), "corrupt member"),
    }
}

struct Request<'a> {
    request_id: u64,
    caller: u64,
    domain_id: u64,
    path: &'a [u8],
    payload_hash: [u8; 32],
    tweak: [u8; 32],
    callback_contract: u64,
    callback_action: u64,
    status: u8,
    created_time: u64,
    created_block: u32,
    responder: u64,
    derived_pubkey: &'a [u8],
    signature: &'a [u8],
}

fn encode_request(q: &Request, out: &mut [u8]) -> usize {
    let mut w = Writer::new(out);
    let ok = w.write_u64(q.request_id)
        && w.write_name(q.caller)
        && w.write_u64(q.domain_id)
        && w.write_bytes(q.path)
        && w.write_fixed(&q.payload_hash)
        && w.write_fixed(&q.tweak)
        && w.write_name(q.callback_contract)
        && w.write_name(q.callback_action)
        && w.write_u8(q.status)
        && w.write_u64(q.created_time)
        && w.write_u32(q.created_block)
        && w.write_name(q.responder)
        && w.write_bytes(q.derived_pubkey)
        && w.write_bytes(q.signature);
    check(ok, "encode request failed");
    w.len()
}

fn decode_request(row: &[u8]) -> Request<'_> {
    let mut r = Reader::new(row);
    let request_id = need(r.read_u64(), "corrupt request");
    let caller = need(r.read_name(), "corrupt request");
    let domain_id = need(r.read_u64(), "corrupt request");
    let path = need(r.read_bytes(), "corrupt request");
    let payload_hash = read_checksum(&mut r, "corrupt request");
    let tweak = read_checksum(&mut r, "corrupt request");
    Request {
        request_id,
        caller,
        domain_id,
        path,
        payload_hash,
        tweak,
        callback_contract: need(r.read_name(), "corrupt request"),
        callback_action: need(r.read_name(), "corrupt request"),
        status: need(r.read_u8(), "corrupt request"),
        created_time: need(r.read_u64(), "corrupt request"),
        created_block: need(r.read_u32(), "corrupt request"),
        responder: need(r.read_name(), "corrupt request"),
        derived_pubkey: need(r.read_bytes(), "corrupt request"),
        signature: need(r.read_bytes(), "corrupt request"),
    }
}

/// Result slot sizes `(derived_pubkey, signature)` pre-allocated (and pre-paid by the caller)
/// at `sign` time so `respond` rewrites the row in place with zero RAM delta.
fn result_slot_sizes(domain: &Domain<'_>) -> (usize, usize) {
    if domain.purpose == PURPOSE_TAPROOT {
        (BIP340_PUBKEY_LEN, BIP340_SIG_LEN)
    } else if domain.curve == CURVE_SECP256K1 {
        (SECP256K1_PUBKEY_LEN, SECP256K1_SIG_LEN)
    } else {
        (0, 0)
    }
}

// ---------------------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------------------

fn act_init(self_: u64) {
    let mut abuf = [0u8; ACT_BUF];
    let mut r = read_action(&mut abuf);
    let admin = need(r.read_name(), "missing admin");
    let chain_id = read_checksum(&mut r, "missing chain_id");
    let min_timeout_blocks = need(r.read_u32(), "missing min_timeout_blocks");
    require_auth(self_);
    check(is_account(admin), "admin account does not exist");
    check(
        !bytes_eq(&chain_id, &ZEROS[..32]),
        "chain_id cannot be all zeros",
    );
    check(min_timeout_blocks >= 1, "min_timeout_blocks must be >= 1");
    let t = TableI64::new(self_, self_, TBL_CONFIG);
    check(t.find(CONFIG_PK) < 0, "mpc.signer is already initialized");
    let cfg = Config {
        admin,
        chain_id,
        epoch: 0,
        min_timeout_blocks,
        paused: false,
        next_request_id: 1,
    };
    let mut buf = [0u8; 128];
    let n = encode_config(&cfg, &mut buf);
    t.store(self_, CONFIG_PK, &buf[..n]);
}

fn act_setpaused(self_: u64) {
    let mut abuf = [0u8; ACT_BUF];
    let mut r = read_action(&mut abuf);
    let paused = need(r.read_bool(), "missing paused");
    let (itr, mut cfg) = load_config(self_);
    require_auth(cfg.admin);
    cfg.paused = paused;
    save_config(self_, itr, &cfg);
}

fn act_adddomain(self_: u64) {
    let mut abuf = [0u8; ACT_BUF];
    let mut r = read_action(&mut abuf);
    let domain_id = need(r.read_u64(), "missing domain_id");
    let curve = need(r.read_u8(), "missing curve");
    let purpose = need(r.read_u8(), "missing purpose");
    let threshold = need(r.read_u16(), "missing threshold");
    let root_pubkey = need(r.read_bytes(), "missing root_pubkey");

    let (_, cfg) = load_config(self_);
    require_auth(cfg.admin);
    check(curve <= CURVE_BLS12381, "unknown curve");
    check(purpose <= PURPOSE_TAPROOT, "unknown purpose");
    check(
        (purpose == PURPOSE_TAPROOT) == (domain_id == DOMAIN_TAPROOT),
        "domain_id 3 and Taproot purpose must be used together",
    );
    check(threshold >= 1, "threshold must be >= 1");
    let compatible = match purpose {
        PURPOSE_SIGN => curve == CURVE_SECP256K1 || curve == CURVE_ED25519,
        PURPOSE_CKD => curve == CURVE_BLS12381,
        PURPOSE_FOREIGN_TX | PURPOSE_TAPROOT => curve == CURVE_SECP256K1,
        _ => false,
    };
    check(compatible, "curve is incompatible with domain purpose");
    check(
        root_pubkey.len() <= MAX_ROOT_PUBKEY_LEN,
        "root_pubkey too long",
    );
    match curve {
        CURVE_SECP256K1 if purpose == PURPOSE_TAPROOT => {
            let same = taproot_internal_point(root_pubkey, &[0; 32]);
            check(
                compressed_matches(&same, root_pubkey),
                "secp256k1 root_pubkey is not a valid curve point",
            );
        }
        CURVE_SECP256K1 => {
            // Validates the 33-byte encoding, x < n, and on-curve membership: deriving with a
            // zero tweak through `k1_recover` must reproduce the root key exactly.
            let same = secp256k1_child_point(root_pubkey, &[0u8; 32]);
            check(
                compressed_matches(&same, root_pubkey),
                "secp256k1 root_pubkey is not a valid curve point",
            );
        }
        CURVE_ED25519 => check(
            root_pubkey.len() == 32,
            "ed25519 root_pubkey must be 32 bytes",
        ),
        _ => check(
            root_pubkey.len() == 48 || root_pubkey.len() == 96 || root_pubkey.len() == 192,
            "bls12-381 root_pubkey must be 48, 96, or 192 bytes",
        ),
    }

    let t = TableI64::new(self_, self_, TBL_DOMAINS);
    check(t.find(domain_id) < 0, "domain_id already registered");
    let d = Domain {
        domain_id,
        curve,
        purpose,
        threshold,
        root_pubkey,
        epoch: cfg.epoch,
    };
    let mut buf = [0u8; ROW_BUF];
    let n = encode_domain(&d, &mut buf);
    t.store(cfg.admin, domain_id, &buf[..n]);
}

fn act_setmember(self_: u64) {
    let mut abuf = [0u8; ACT_BUF];
    let mut r = read_action(&mut abuf);
    let account = need(r.read_name(), "missing account");
    let enclave_measurement = read_checksum(&mut r, "missing enclave_measurement");
    let active = need(r.read_bool(), "missing active");

    let (cfg_itr, mut cfg) = load_config(self_);
    require_auth(cfg.admin);
    check(is_account(account), "committee account does not exist");

    let t = TableI64::new(self_, self_, TBL_COMMITTEE);
    let itr = t.find(account);
    let mut buf = [0u8; 128];
    if itr < 0 {
        cfg.epoch += 1;
        let m = Member {
            account,
            enclave_measurement,
            active,
            joined_epoch: cfg.epoch,
        };
        let n = encode_member(&m, &mut buf);
        t.store(cfg.admin, account, &buf[..n]);
        save_config(self_, cfg_itr, &cfg);
    } else {
        let mut rbuf = [0u8; ROW_BUF];
        let prev = decode_member(read_row(&t, itr, &mut rbuf));
        let changed =
            prev.active != active || !bytes_eq(&prev.enclave_measurement, &enclave_measurement);
        if changed {
            cfg.epoch += 1;
            let m = Member {
                account,
                enclave_measurement,
                active,
                joined_epoch: cfg.epoch,
            };
            let n = encode_member(&m, &mut buf);
            t.update(itr, 0, &buf[..n]);
            save_config(self_, cfg_itr, &cfg);
        }
    }
    set_action_return_value(&cfg.epoch.to_le_bytes());
}

fn act_sign(self_: u64) {
    let mut abuf = [0u8; ACT_BUF];
    let mut r = read_action(&mut abuf);
    let caller = need(r.read_name(), "missing caller");
    let domain_id = need(r.read_u64(), "missing domain_id");
    let path = need(r.read_str(), "missing or non-UTF-8 path").as_bytes();
    let payload_hash = read_checksum(&mut r, "missing payload_hash");
    let callback_contract = need(r.read_name(), "missing callback_contract");
    let callback_action = need(r.read_name(), "missing callback_action");

    require_auth(caller);
    let (cfg_itr, mut cfg) = load_config(self_);
    check(!cfg.paused, "mpc.signer is paused");
    check(path.len() <= MAX_PATH_LEN, "path exceeds 128 bytes");

    let dt = TableI64::new(self_, self_, TBL_DOMAINS);
    let ditr = dt.find(domain_id);
    check(ditr >= 0, "domain not found");
    let mut dbuf = [0u8; ROW_BUF];
    let domain = decode_domain(read_row(&dt, ditr, &mut dbuf));

    if callback_contract != 0 {
        check(
            callback_contract != self_,
            "callback_contract cannot be mpc.signer itself",
        );
        check(
            is_account(callback_contract),
            "callback_contract does not exist",
        );
        check(callback_action != 0, "Mode 1 requires a callback_action");
        check(
            domain.curve == CURVE_SECP256K1,
            "Mode 1 callbacks require an on-chain verifiable curve on (0,0); use Mode 2",
        );
    } else {
        check(
            callback_action == 0,
            "Mode 2 (off-chain fetch) requires an empty callback_action",
        );
    }

    let tweak = derive_tweak(domain.purpose, &cfg.chain_id, caller, path);
    let request_id = cfg.next_request_id;
    cfg.next_request_id += 1;
    save_config(self_, cfg_itr, &cfg);

    let created_block = host_ext::block_num();
    let (pk_len, sig_len) = result_slot_sizes(&domain);
    let q = Request {
        request_id,
        caller,
        domain_id,
        path,
        payload_hash,
        tweak,
        callback_contract,
        callback_action,
        status: STATUS_PENDING,
        created_time: current_time(),
        created_block,
        responder: 0,
        derived_pubkey: &ZEROS[..pk_len],
        signature: &ZEROS[..sig_len],
    };
    let rt = TableI64::new(self_, self_, TBL_REQUESTS);
    check(rt.find(request_id) < 0, "request_id collision");
    let mut rowbuf = [0u8; ROW_BUF];
    let n = encode_request(&q, &mut rowbuf);
    rt.store(caller, request_id, &rowbuf[..n]);

    // Canonical receipt committed into the action receipt digest (`action_mroot`).
    let mut rcpt = [0u8; 192];
    let mut w = Writer::new(&mut rcpt);
    let ok = w.write_u64(request_id)
        && w.write_name(caller)
        && w.write_u64(domain_id)
        && w.write_u8(domain.curve)
        && w.write_u8(domain.purpose)
        && w.write_u64(cfg.epoch)
        && w.write_fixed(&cfg.chain_id)
        && w.write_fixed(&payload_hash)
        && w.write_fixed(&tweak)
        && w.write_name(callback_contract)
        && w.write_name(callback_action)
        && w.write_u32(created_block);
    check(ok, "encode sign receipt failed");
    set_action_return_value(w.as_bytes());
}

fn dispatch_callback(q: &Request, derived_pubkey: &[u8], signature: &[u8]) {
    let mut payload = [0u8; 192];
    let mut pw = Writer::new(&mut payload);
    let ok = pw.write_u64(q.request_id)
        && pw.write_name(q.caller)
        && pw.write_fixed(&q.payload_hash)
        && pw.write_bytes(derived_pubkey)
        && pw.write_bytes(signature);
    check(ok, "encode callback payload failed");
    let plen = pw.len();

    // Inline action with EMPTY authorization: the receiver authenticates the dispatch via
    // `get_sender() == mpc.signer`, so no `eosio.code` permission is required.
    let mut act = [0u8; 256];
    let mut w = Writer::new(&mut act);
    let ok = w.write_name(q.callback_contract)
        && w.write_name(q.callback_action)
        && w.write_varuint32(0)
        && w.write_bytes(&payload[..plen]);
    check(ok, "encode callback action failed");
    send_inline(w.as_bytes());
}

fn act_respond(self_: u64) {
    let mut abuf = [0u8; ACT_BUF];
    let mut r = read_action(&mut abuf);
    let responder = need(r.read_name(), "missing responder");
    let request_id = need(r.read_u64(), "missing request_id");
    let derived_pubkey = need(r.read_bytes(), "missing derived_pubkey");
    let signature = need(r.read_bytes(), "missing signature");

    require_auth(responder);

    let ct = TableI64::new(self_, self_, TBL_COMMITTEE);
    let citr = ct.find(responder);
    check(citr >= 0, "responder is not a committee member");
    let mut cbuf = [0u8; ROW_BUF];
    let member = decode_member(read_row(&ct, citr, &mut cbuf));
    check(member.active, "responder is not an active committee member");

    let rt = TableI64::new(self_, self_, TBL_REQUESTS);
    let ritr = rt.find(request_id);
    check(ritr >= 0, "request not found");
    let mut rbuf = [0u8; ROW_BUF];
    let q = decode_request(read_row(&rt, ritr, &mut rbuf));
    check(q.status == STATUS_PENDING, "request is not pending");

    let dt = TableI64::new(self_, self_, TBL_DOMAINS);
    let ditr = dt.find(q.domain_id);
    check(ditr >= 0, "domain not found");
    let mut dbuf = [0u8; ROW_BUF];
    let domain = decode_domain(read_row(&dt, ditr, &mut dbuf));

    if domain.purpose == PURPOSE_TAPROOT {
        verify_taproot_response(
            domain.root_pubkey,
            &q.tweak,
            &q.payload_hash,
            derived_pubkey,
            signature,
        );
    } else if domain.curve == CURVE_SECP256K1 {
        check(
            derived_pubkey.len() == SECP256K1_PUBKEY_LEN
                && (derived_pubkey[0] == 0x02 || derived_pubkey[0] == 0x03),
            "derived_pubkey must be a 33-byte compressed secp256k1 key",
        );
        check(
            signature.len() == SECP256K1_SIG_LEN,
            "signature must be a 65-byte compact secp256k1 signature",
        );
        let sig_s = u256_from_be(&signature[33..65]);
        check(
            !u256_is_zero(&sig_s) && !u256_geq(&sig_s, &SECP256K1_HALF_N_PLUS_1),
            "secp256k1 signature must use canonical low-S scalar",
        );
        // 1. Additive key derivation bound to the on-chain, chain_id-bound tweak (1st k1_recover).
        let child = secp256k1_child_point(domain.root_pubkey, &q.tweak);
        check(
            compressed_matches(&child, derived_pubkey),
            "derived_pubkey does not match root_pubkey + tweak*G",
        );
        // 2. Native `k1_recover` over the request's payload hash (2nd k1_recover, zero fork).
        let mut sig_arr = [0u8; SECP256K1_SIG_LEN];
        copy_bytes(&mut sig_arr, signature);
        let recovered = need(
            host_ext::k1_recover_uncompressed(&sig_arr, &q.payload_hash),
            "k1_recover failed to recover key from signature",
        );
        check(
            bytes_eq(&recovered, &child),
            "signature does not verify against derived_pubkey",
        );
    } else {
        assert_fail(
            "on-chain verification for this curve requires Modern Profile (0,1); use Mode 2 off-chain delivery",
        );
    }

    let updated = Request {
        request_id: q.request_id,
        caller: q.caller,
        domain_id: q.domain_id,
        path: q.path,
        payload_hash: q.payload_hash,
        tweak: q.tweak,
        callback_contract: q.callback_contract,
        callback_action: q.callback_action,
        status: STATUS_FULFILLED,
        created_time: q.created_time,
        created_block: q.created_block,
        responder,
        derived_pubkey,
        signature,
    };
    let mut obuf = [0u8; ROW_BUF];
    let n = encode_request(&updated, &mut obuf);
    // Same byte length as the pre-allocated pending row: zero RAM delta, payer unchanged.
    rt.update(ritr, 0, &obuf[..n]);

    if q.callback_contract != 0 {
        dispatch_callback(&q, derived_pubkey, signature);
    }

    let mut rcpt = [0u8; 256];
    let mut w = Writer::new(&mut rcpt);
    let ok = w.write_u64(q.request_id)
        && w.write_name(q.caller)
        && w.write_u64(q.domain_id)
        && w.write_name(responder)
        && w.write_fixed(&q.payload_hash)
        && w.write_bytes(derived_pubkey)
        && w.write_bytes(signature);
    check(ok, "encode respond receipt failed");
    set_action_return_value(w.as_bytes());
}

fn act_cancelreq(self_: u64) {
    let mut abuf = [0u8; ACT_BUF];
    let mut r = read_action(&mut abuf);
    let caller = need(r.read_name(), "missing caller");
    let request_id = need(r.read_u64(), "missing request_id");

    require_auth(caller);
    let (_, cfg) = load_config(self_);
    let rt = TableI64::new(self_, self_, TBL_REQUESTS);
    let ritr = rt.find(request_id);
    check(ritr >= 0, "request not found");
    let mut rbuf = [0u8; ROW_BUF];
    let q = decode_request(read_row(&rt, ritr, &mut rbuf));
    check(
        q.caller == caller,
        "only the original caller may cancel a request",
    );
    let prior_status = q.status;
    if prior_status == STATUS_PENDING {
        let now = host_ext::block_num();
        let deadline = q.created_block.saturating_add(cfg.min_timeout_blocks);
        check(now >= deadline, "pending request has not timed out yet");
    }
    // Erasing the row refunds the caller's RAM (pending timeout or fulfilled-result cleanup).
    rt.remove(ritr);

    let mut rcpt = [0u8; 32];
    let mut w = Writer::new(&mut rcpt);
    let status = if prior_status == STATUS_PENDING {
        STATUS_CANCELLED
    } else {
        prior_status
    };
    let ok = w.write_u64(request_id)
        && w.write_name(caller)
        && w.write_u8(prior_status)
        && w.write_u8(status);
    check(ok, "encode cancel receipt failed");
    set_action_return_value(w.as_bytes());
}

#[no_mangle]
pub extern "C" fn apply(receiver: u64, code: u64, action: u64) {
    if code != receiver {
        return;
    }
    if action == ACT_SIGN {
        act_sign(receiver);
    } else if action == ACT_RESPOND {
        act_respond(receiver);
    } else if action == ACT_CANCELREQ {
        act_cancelreq(receiver);
    } else if action == ACT_SETMEMBER {
        act_setmember(receiver);
    } else if action == ACT_ADDDOMAIN {
        act_adddomain(receiver);
    } else if action == ACT_SETPAUSED {
        act_setpaused(receiver);
    } else if action == ACT_INIT {
        act_init(receiver);
    } else {
        assert_fail("unknown mpc.signer action");
    }
}

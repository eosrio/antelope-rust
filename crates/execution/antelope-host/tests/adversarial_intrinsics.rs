//! Independent Spring-derived adversarial tests for `antelope-host`:
//! - **Fork #6:** `send_deferred` and `cancel_deferred` MUST succeed as no-ops
//!   when `DISABLE_DEFERRED_TRXS_STAGE_1` is active (even in read-only mode),
//!   and schedule/cancel normally (rejecting read-only) when inactive.
//! - **All 18 newly wired intrinsics** verified end-to-end via
//!   `HostRuntime::dispatch` with linear memory against real MIT Spring C++
//!   test vectors from MIT `AntelopeIO/spring` (`unittests/`):
//!   - `sha3` (Keccak-256 `keccak=1` and NIST SHA3-256 `keccak=0`)
//!   - `blake2_f` (all 5 cases from `libfc/test/crypto/test_blake2.cpp`)
//!   - `mod_exp` (all 3 cases from `crypto_primitives_tests.cpp`)
//!   - `alt_bn128_add`, `alt_bn128_mul`, `alt_bn128_pair`
//!   - All 10 `bls_*` intrinsics (`bls_g1_add`, `bls_g2_add`,
//!     `bls_g1_weighted_sum`, `bls_g2_weighted_sum`, `bls_pairing`,
//!     `bls_g1_map`, `bls_g2_map`, `bls_fp_mod`, `bls_fp_mul`, `bls_fp_exp`)
//!   - `set_parameters_packed`, `get_parameters_packed`,
//!     `set_wasm_parameters_packed`, `get_wasm_parameters_packed`,
//!     `preactivate_feature`.
//!
//! Derived directly from MIT `AntelopeIO/spring` (`e6a99f68b`):
//! - `libraries/chain/apply_context.cpp` (`schedule_deferred_transaction`, `cancel_deferred_transaction`)
//! - `libraries/chain/webassembly/{crypto,transaction,privileged}.cpp`
//! - `unittests/crypto_primitives_tests.cpp`
//! - `libraries/libfc/test/crypto/test_blake2.cpp`
//! - `unittests/bls_primitives_tests.cpp`

use std::str::FromStr;

use antelope_host::backend::DISABLE_DEFERRED_TRXS_STAGE_1_DIGEST;
use antelope_host::{HostError, HostRuntime, InMemoryHostBackend};
use antelope_primitives::codec::FcEncode;
use antelope_primitives::{
    Action, Checksum256, Name, PermissionLevel, Transaction, TransactionHeader, VarUint32,
};

const RETURN_SUCCESS: u64 = 0;
const RETURN_FAILURE: u64 = u32::MAX as u64; // int32_t(-1) zero-extended to u64

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid antelope name")
}

fn h(hex_str: &str) -> Vec<u8> {
    hex::decode(hex_str).expect("valid hex vector")
}

/// Simple bump allocator inside a 64 KiB WASM linear memory buffer.
/// Starts at offset 16 so no allocation ever returns null pointer `0`.
struct MemArena {
    mem: Vec<u8>,
    cursor: usize,
}

impl MemArena {
    fn new() -> Self {
        Self {
            mem: vec![0u8; 65_536],
            cursor: 16,
        }
    }

    fn alloc_bytes(&mut self, data: &[u8]) -> (u64, u64) {
        let ptr = self.cursor;
        let end = ptr + data.len();
        assert!(end <= self.mem.len(), "arena overflow");
        self.mem[ptr..end].copy_from_slice(data);
        // 8-byte align next slot
        self.cursor = (end + 7) & !7;
        (ptr as u64, data.len() as u64)
    }

    fn alloc_out(&mut self, len: usize) -> (u64, u64) {
        let ptr = self.cursor;
        let end = ptr + len;
        assert!(end <= self.mem.len(), "arena overflow");
        self.mem[ptr..end].fill(0xAA); // sentinel to detect untouched vs written bytes
        self.cursor = (end + 7) & !7;
        (ptr as u64, len as u64)
    }

    fn slice(&self, ptr: u64, len: u64) -> &[u8] {
        let p = ptr as usize;
        let l = len as usize;
        &self.mem[p..p + l]
    }
}

fn make_runtime(privileged: bool) -> HostRuntime<InMemoryHostBackend> {
    let mut backend = InMemoryHostBackend::new(n("tester1"));
    backend.privileged_receiver = privileged;
    HostRuntime::new(backend)
}

fn sample_packed_transaction() -> Vec<u8> {
    let trx = Transaction {
        header: TransactionHeader {
            expiration: 1_700_000_000,
            ref_block_num: 100,
            ref_block_prefix: 0x1234_5678,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(5),
        },
        context_free_actions: vec![],
        actions: vec![Action {
            account: n("tester1"),
            name: n("ping"),
            authorization: vec![PermissionLevel {
                actor: n("tester1"),
                permission: n("active"),
            }],
            data: vec![1, 2, 3, 4],
        }],
        transaction_extensions: vec![],
    };
    trx.to_fc_bytes().expect("pack transaction")
}

// ============================================================================
// Fork #6: `send_deferred` & `cancel_deferred` no-ops under DISABLE_DEFERRED_TRXS_STAGE_1
// ============================================================================

#[test]
fn fork6_send_and_cancel_deferred_noop_when_stage1_active_and_behave_when_inactive() {
    assert_eq!(
        hex::encode(DISABLE_DEFERRED_TRXS_STAGE_1_DIGEST.as_bytes()),
        "440c3efaaab212c387ce967c574dc813851cf8332d041beb418dfaf55facd5a9",
        "DISABLE_DEFERRED_TRXS_STAGE_1 builtin digest must match Spring"
    );

    let trx_bytes = sample_packed_transaction();
    let sender_id: u128 = 0x0102_0304_0506_0708_1112_1314_1516_1718;

    // --- Part A: DISABLE_DEFERRED_TRXS_STAGE_1 ACTIVE -> both are clean no-ops ---
    {
        let mut rt = make_runtime(false);
        rt.backend_mut()
            .activated_features
            .insert(DISABLE_DEFERRED_TRXS_STAGE_1_DIGEST);
        // Pre-seed a deferred tx to prove cancel_deferred does NOT touch it and returns 0.
        rt.backend_mut()
            .deferred_transactions
            .insert(sender_id, (n("tester1"), trx_bytes.clone()));

        let mut arena = MemArena::new();
        let (sid_ptr, _) = arena.alloc_bytes(&sender_id.to_le_bytes());
        let (trx_ptr, trx_len) = arena.alloc_bytes(&trx_bytes);

        // Even in read-only mode, Spring returns early BEFORE read-only check (`apply_context.cpp:421,627`)!
        rt.backend_mut().read_only = true;

        let res_send = rt.dispatch(
            "send_deferred",
            &[sid_ptr, n("tester1").as_u64(), trx_ptr, trx_len, 1],
            Some(&mut arena.mem),
        );
        assert_eq!(
            res_send.expect("Fork #6: send_deferred MUST succeed as no-op when STAGE_1 active"),
            None
        );
        assert_eq!(
            rt.backend().deferred_transactions.len(),
            1,
            "send_deferred no-op must not insert any new deferred tx"
        );

        let res_cancel = rt.dispatch("cancel_deferred", &[sid_ptr], Some(&mut arena.mem));
        assert_eq!(
            res_cancel.expect("Fork #6: cancel_deferred MUST succeed as no-op when STAGE_1 active"),
            Some(0),
            "Fork #6: cancel_deferred MUST return 0 (false) when STAGE_1 active"
        );
        assert!(
            rt.backend().deferred_transactions.contains_key(&sender_id),
            "cancel_deferred no-op must not remove pre-existing entry"
        );

        // Pointer validation & transaction unpack still execute BEFORE `schedule_deferred_transaction`
        // (`webassembly/transaction.cpp:26-29`): null sender_id traps!
        let err_null = rt.dispatch(
            "send_deferred",
            &[0, n("tester1").as_u64(), trx_ptr, trx_len, 0],
            Some(&mut arena.mem),
        );
        assert!(
            matches!(err_null, Err(HostError::Pointer(_))),
            "null legacy_ptr sender_id must still fail pointer check, got {err_null:?}"
        );
    }

    // --- Part B: DISABLE_DEFERRED_TRXS_STAGE_1 INACTIVE -> real schedule/cancel & read-only rejection ---
    {
        let mut rt = make_runtime(false);
        let mut arena = MemArena::new();
        let (sid_ptr, _) = arena.alloc_bytes(&sender_id.to_le_bytes());
        let (trx_ptr, trx_len) = arena.alloc_bytes(&trx_bytes);

        // Read-only transaction MUST reject send_deferred & cancel_deferred when STAGE_1 is NOT active.
        rt.backend_mut().read_only = true;
        assert!(
            matches!(
                rt.dispatch(
                    "send_deferred",
                    &[sid_ptr, n("tester1").as_u64(), trx_ptr, trx_len, 0],
                    Some(&mut arena.mem)
                ),
                Err(HostError::ReadOnlyViolation { .. })
            ),
            "read-only send_deferred must fail when STAGE_1 is inactive"
        );
        assert!(
            matches!(
                rt.dispatch("cancel_deferred", &[sid_ptr], Some(&mut arena.mem)),
                Err(HostError::ReadOnlyViolation { .. })
            ),
            "read-only cancel_deferred must fail when STAGE_1 is inactive"
        );

        // Normal writable transaction schedules and cancels cleanly.
        rt.backend_mut().read_only = false;
        rt.dispatch(
            "send_deferred",
            &[sid_ptr, n("tester1").as_u64(), trx_ptr, trx_len, 0],
            Some(&mut arena.mem),
        )
        .expect("send_deferred schedules when STAGE_1 inactive");
        assert!(rt.backend().deferred_transactions.contains_key(&sender_id));

        assert_eq!(
            rt.dispatch("cancel_deferred", &[sid_ptr], Some(&mut arena.mem))
                .expect("cancel existing deferred"),
            Some(1)
        );
        assert!(!rt.backend().deferred_transactions.contains_key(&sender_id));
        assert_eq!(
            rt.dispatch("cancel_deferred", &[sid_ptr], Some(&mut arena.mem))
                .expect("cancel already-removed deferred"),
            Some(0)
        );
    }
}

// ============================================================================
// `sha3` (Keccak-256 & NIST SHA3-256) — Spring `crypto_primitives_tests.cpp:725-795`
// ============================================================================

#[test]
fn spring_vectors_sha3_and_keccak256() {
    let mut rt = make_runtime(false);

    let keccak_vectors = [
        (
            "",
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        ),
        (
            "abc",
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
        ),
        (
            "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "45d3b367a6904e6e8d502ee04999a7c27647f91fa845d456525fd352ae3d7371",
        ),
    ];
    let sha3_vectors = [
        (
            "",
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
        ),
        (
            "abc",
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
        ),
        (
            "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376",
        ),
    ];

    for (is_keccak, vectors) in [(1u64, &keccak_vectors[..]), (0u64, &sha3_vectors[..])] {
        for &(input, expected_hex) in vectors {
            let mut arena = MemArena::new();
            let (in_ptr, in_len) = arena.alloc_bytes(input.as_bytes());
            let (out_ptr, out_len) = arena.alloc_out(32);

            let res = rt
                .dispatch(
                    "sha3",
                    &[in_ptr, in_len, out_ptr, out_len, is_keccak],
                    Some(&mut arena.mem),
                )
                .expect("sha3 dispatch");
            assert_eq!(res, None);
            assert_eq!(
                arena.slice(out_ptr, out_len),
                h(expected_hex).as_slice(),
                "sha3 mismatch for keccak={is_keccak}, input={input:?}"
            );
        }
    }

    // Truncated output buffer (`crypto.cpp:241`: copy_size = min(out.size(), 32))
    let mut arena = MemArena::new();
    let (in_ptr, in_len) = arena.alloc_bytes(b"abc");
    let (out_ptr, _) = arena.alloc_out(20);
    rt.dispatch(
        "sha3",
        &[in_ptr, in_len, out_ptr, 16, 1],
        Some(&mut arena.mem),
    )
    .expect("sha3 truncated out");
    assert_eq!(
        arena.slice(out_ptr, 16),
        &h("4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")[..16]
    );
    assert_eq!(arena.slice(out_ptr + 16, 4), &[0xAA; 4]);

    // Overlapping input & output spans MUST fail Spring `core_precondition` aliasing check!
    assert!(
        rt.dispatch("sha3", &[in_ptr, 3, in_ptr, 32, 1], Some(&mut arena.mem))
            .is_err(),
        "sha3 must reject aliasing input/output spans"
    );
}

// ============================================================================
// `blake2_f` — Spring `libfc/test/crypto/test_blake2.cpp:28-93`
// ============================================================================

#[test]
fn spring_vectors_blake2_f() {
    let mut rt = make_runtime(false);

    let state_valid = "48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b";
    let state_short = "c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b";
    let msg = "6162630000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
    let t0 = "0300000000000000";
    let t1 = "0000000000000000";

    let cases: &[(u32, &str, u64, u64, Option<&str>)] = &[
        // test1: 0 rounds, final=1
        (
            0,
            state_valid,
            1,
            RETURN_SUCCESS,
            Some(
                "08c9bcf367e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d282e6ad7f520e511f6c3e2b8c68059b9442be0454267ce079217e1319cde05b",
            ),
        ),
        // test2: 12 rounds, final=1
        (
            12,
            state_valid,
            1,
            RETURN_SUCCESS,
            Some(
                "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
            ),
        ),
        // test3: 12 rounds, final=0
        (
            12,
            state_valid,
            0,
            RETURN_SUCCESS,
            Some(
                "75ab69d3190a562c51aef8d88f1c2775876944407270c42c9844252c26d2875298743e7f6d5ea2f2d3e8d226039cd31b4e426ac4f2d3d666a610c2116fde4735",
            ),
        ),
        // test4: 1 round, final=1
        (
            1,
            state_valid,
            1,
            RETURN_SUCCESS,
            Some(
                "b63a380cb2897d521994a85234ee2c181b5f844d2c624c002677e9703449d2fba551b3a8333bcdf5f2f7e08993d53923de3d64fcc68c034e717b9293fed7a421",
            ),
        ),
        // test5: 63-byte state -> input_len_error -> return_code::failure (-1)
        (0, state_short, 1, RETURN_FAILURE, None),
    ];

    for &(rounds, st_hex, final_flag, expected_rc, expected_out) in cases {
        let mut arena = MemArena::new();
        let (st_p, st_l) = arena.alloc_bytes(&h(st_hex));
        let (m_p, m_l) = arena.alloc_bytes(&h(msg));
        let (t0_p, t0_l) = arena.alloc_bytes(&h(t0));
        let (t1_p, t1_l) = arena.alloc_bytes(&h(t1));
        let (out_p, out_l) = arena.alloc_out(64);

        let rc = rt
            .dispatch(
                "blake2_f",
                &[
                    u64::from(rounds),
                    st_p,
                    st_l,
                    m_p,
                    m_l,
                    t0_p,
                    t0_l,
                    t1_p,
                    t1_l,
                    final_flag,
                    out_p,
                    out_l,
                ],
                Some(&mut arena.mem),
            )
            .expect("blake2_f dispatch")
            .expect("blake2_f returns i32");
        assert_eq!(rc, expected_rc, "blake2_f rc mismatch for rounds={rounds}");
        if let Some(exp_hex) = expected_out {
            assert_eq!(arena.slice(out_p, 64), h(exp_hex).as_slice());
        }
    }

    // Output buffer smaller than 64 bytes -> return_code::failure (-1)
    let mut arena = MemArena::new();
    let (st_p, st_l) = arena.alloc_bytes(&h(state_valid));
    let (m_p, m_l) = arena.alloc_bytes(&h(msg));
    let (t0_p, t0_l) = arena.alloc_bytes(&h(t0));
    let (t1_p, t1_l) = arena.alloc_bytes(&h(t1));
    let (out_p, _) = arena.alloc_out(63);
    let rc_short = rt
        .dispatch(
            "blake2_f",
            &[
                12, st_p, st_l, m_p, m_l, t0_p, t0_l, t1_p, t1_l, 1, out_p, 63,
            ],
            Some(&mut arena.mem),
        )
        .unwrap()
        .unwrap();
    assert_eq!(rc_short, RETURN_FAILURE);
}

// ============================================================================
// `mod_exp` — Spring `crypto_primitives_tests.cpp:434-468`
// ============================================================================

#[test]
fn spring_vectors_mod_exp() {
    let mut rt = make_runtime(false);

    type ModExpCase<'a> = (&'a str, &'a str, &'a str, usize, u64, Option<&'a str>);
    let cases: &[ModExpCase<'_>] = &[
        // test1: 3^(p-2) mod p == 1
        (
            "03",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
            32,
            RETURN_SUCCESS,
            Some("0000000000000000000000000000000000000000000000000000000000000001"),
        ),
        // test2: 0^(p-2) mod p == 0 (empty base)
        (
            "",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
            32,
            RETURN_SUCCESS,
            Some("0000000000000000000000000000000000000000000000000000000000000000"),
        ),
        // test3: empty modulus -> failure (-1)
        ("01", "ff", "", 1, RETURN_FAILURE, None),
        // test4: output buffer shorter than modulus -> failure (-1)
        (
            "03",
            "02",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
            16,
            RETURN_FAILURE,
            None,
        ),
    ];

    for &(base_h, exp_h, mod_h, out_sz, expected_rc, expected_out) in cases {
        let mut arena = MemArena::new();
        let (bp, bl) = arena.alloc_bytes(&h(base_h));
        let (ep, el) = arena.alloc_bytes(&h(exp_h));
        let (mp, ml) = arena.alloc_bytes(&h(mod_h));
        let (op, ol) = arena.alloc_out(out_sz);

        let rc = rt
            .dispatch(
                "mod_exp",
                &[bp, bl, ep, el, mp, ml, op, ol],
                Some(&mut arena.mem),
            )
            .expect("mod_exp dispatch")
            .expect("mod_exp returns i32");
        assert_eq!(rc, expected_rc);
        if let Some(exp) = expected_out {
            assert_eq!(arena.slice(op, ol), h(exp).as_slice());
        }
    }
}

// ============================================================================
// `alt_bn128_add`, `alt_bn128_mul`, `alt_bn128_pair` — `crypto_primitives_tests.cpp:49-385`
// ============================================================================

#[test]
fn spring_vectors_alt_bn128_add_mul_pair() {
    let mut rt = make_runtime(false);

    // --- 1. alt_bn128_add ---
    let p1 = "222480c9f95409bfa4ac6ae890b9c150bc88542b87b352e92950c340458b0c092976efd698cf23b414ea622b3f720dd9080d679042482ff3668cb2e32cad8ae2";
    let p2 = "1bd20beca3d8d28e536d2b5bd3bf36d76af68af5e6c96ca6e5519ba9ff8f53322a53edf6b48bcf5cb1c0b4ad1d36dfce06a79dcd6526f1c386a14d8ce4649844";
    let sum = "16c7c4042e3a725ddbacf197c519c3dcad2bc87dfd9ac7e1e1631154ee0b7d9c19cd640dd28c9811ebaaa095a16b16190d08d6906c4f926fce581985fe35be0e";
    let p2_swapped_off_curve = "2a53edf6b48bcf5cb1c0b4ad1d36dfce06a79dcd6526f1c386a14d8ce46498441bd20beca3d8d28e536d2b5bd3bf36d76af68af5e6c96ca6e5519ba9ff8f5332";
    let p1_x_eq_fp = "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd472976efd698cf23b414ea622b3f720dd9080d679042482ff3668cb2e32cad8ae2";
    let zero64 = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

    let add_cases: &[(&str, &str, usize, u64, Option<&str>)] = &[
        (p1, p2, 64, RETURN_SUCCESS, Some(sum)),
        (p1, p2_swapped_off_curve, 64, RETURN_FAILURE, None),
        ("2a", p1, 64, RETURN_FAILURE, None),
        (p1_x_eq_fp, p2, 64, RETURN_FAILURE, None),
        (zero64, p2, 64, RETURN_SUCCESS, Some(p2)),
        (p1, p2, 63, RETURN_FAILURE, None),
        // Larger output buffer succeeds (writes first 64 bytes)
        (p1, p2, 65, RETURN_SUCCESS, Some(sum)),
    ];
    for &(a_h, b_h, out_sz, expected_rc, expected_out) in add_cases {
        let mut arena = MemArena::new();
        let (ap, al) = arena.alloc_bytes(&h(a_h));
        let (bp, bl) = arena.alloc_bytes(&h(b_h));
        let (op, ol) = arena.alloc_out(out_sz);
        let rc = rt
            .dispatch(
                "alt_bn128_add",
                &[ap, al, bp, bl, op, ol],
                Some(&mut arena.mem),
            )
            .unwrap()
            .unwrap();
        assert_eq!(rc, expected_rc);
        if let Some(exp) = expected_out {
            assert_eq!(arena.slice(op, 64), h(exp).as_slice());
        }
    }

    // --- 2. alt_bn128_mul ---
    let mp = "007c43fcd125b2b13e2521e395a81727710a46b34fe279adbf1b94c72f7f91360db2f980370fb8962751c6ff064f4516a6a93d563388518bb77ab9a6b30755be";
    let ms = "0312ed43559cf8ecbab5221256a56e567aac5035308e3f1d54954d8b97cd1c9b";
    let mres = "2d66cdeca5e1715896a5a924c50a149be87ddd2347b862150fbb0fd7d0b1833c11c76319ebefc5379f7aa6d85d40169a612597637242a4bbb39e5cd3b844becd";
    let mp_off = "0db2f980370fb8962751c6ff064f4516a6a93d563388518bb77ab9a6b30755be007c43fcd125b2b13e2521e395a81727710a46b34fe279adbf1b94c72f7f9136";
    let mp_y_eq_fp = "2976efd698cf23b414ea622b3f720dd9080d679042482ff3668cb2e32cad8ae230644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47";

    let mul_cases: &[(&str, &str, usize, u64, Option<&str>)] = &[
        (mp, ms, 64, RETURN_SUCCESS, Some(mres)),
        (mp, "01", 64, RETURN_FAILURE, None),
        (mp_off, ms, 64, RETURN_FAILURE, None),
        (
            mp_y_eq_fp,
            "0100010001000100010001000100010001000100010001000100010001000100",
            64,
            RETURN_FAILURE,
            None,
        ),
        (zero64, ms, 64, RETURN_SUCCESS, Some(zero64)),
        (mp, ms, 63, RETURN_FAILURE, None),
        (mp, ms, 65, RETURN_SUCCESS, Some(mres)),
    ];
    for &(pt_h, sc_h, out_sz, expected_rc, expected_out) in mul_cases {
        let mut arena = MemArena::new();
        let (pp, pl) = arena.alloc_bytes(&h(pt_h));
        let (sp, sl) = arena.alloc_bytes(&h(sc_h));
        let (op, ol) = arena.alloc_out(out_sz);
        let rc = rt
            .dispatch(
                "alt_bn128_mul",
                &[pp, pl, sp, sl, op, ol],
                Some(&mut arena.mem),
            )
            .unwrap()
            .unwrap();
        assert_eq!(rc, expected_rc);
        if let Some(exp) = expected_out {
            assert_eq!(arena.slice(op, 64), h(exp).as_slice());
        }
    }

    // --- 3. alt_bn128_pair ---
    let pair_a = concat!(
        "0f25929bcb43d5a57391564615c9e70a992b10eafa4db109709649cf48c50dd2",
        "16da2f5cb6be7a0aa72c440c53c9bbdfec6c36c7d515536431b3a865468acbba",
        "2e89718ad33c8bed92e210e81d1853435399a271913a6520736a4729cf0d51eb",
        "01a9e2ffa2e92599b68e44de5bcf354fa2642bd4f26b259daa6f7ce3ed57aeb3",
        "14a9a87b789a58af499b314e13c3d65bede56c07ea2d418d6874857b70763713",
        "178fb49a2d6cd347dc58973ff49613a20757d0fcc22079f9abd10c3baee24590",
    );
    let pair_b = concat!(
        "1b9e027bd5cfc2cb5db82d4dc9677ac795ec500ecd47deee3b5da006d6d049b8",
        "11d7511c78158de484232fc68daf8a45cf217d1c2fae693ff5871e8752d73b21",
        "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2",
        "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed",
        "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b",
        "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa",
    );
    let pair_g1_zero = concat!(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2",
        "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed",
        "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b",
        "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa",
    );
    let pair_off_curve = concat!(
        "16da2f5cb6be7a0aa72c440c53c9bbdfec6c36c7d515536431b3a865468acbba",
        "0f25929bcb43d5a57391564615c9e70a992b10eafa4db109709649cf48c50dd2",
        "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2",
        "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed",
        "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b",
        "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa",
    );

    let two_pairs = format!("{pair_a}{pair_b}");
    let pair_cases: &[(&str, u64)] = &[
        // Matching pair product == 1 -> returns 0 (true)
        (&two_pairs, 0),
        // Non-matching single valid pair -> returns 1 (false, NOT -1 error!)
        (pair_a, 1),
        // G1=(0,0) -> returns 0 (true)
        (pair_g1_zero, 0),
        // G1 off curve -> returns -1 (failure)
        (pair_off_curve, RETURN_FAILURE),
        // Wrong length (not multiple of 192) -> returns -1 (failure)
        ("000102", RETURN_FAILURE),
    ];
    for &(bytes_hex, expected_rc) in pair_cases {
        let mut arena = MemArena::new();
        let (p, l) = arena.alloc_bytes(&h(bytes_hex));
        let rc = rt
            .dispatch("alt_bn128_pair", &[p, l], Some(&mut arena.mem))
            .unwrap()
            .unwrap();
        assert_eq!(rc, expected_rc);
    }
}

// ============================================================================
// All 10 `bls_*` intrinsics — Spring `unittests/bls_primitives_tests.cpp`
// ============================================================================

#[test]
fn spring_vectors_all_10_bls_primitives() {
    let mut rt = make_runtime(false);

    let g1_zero = "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
    let g1_one = "bbc622db0af03afbef1a7af93fe8556c58ac1b173f3a4ea105b974974f8c68c30faca94f8c63952694d79731a7d3f117e1e7c5462923aa0ce48a88a244c73cd0edb3042ccb18db00f60ad0d595e0f5fce48a1d74ed309ea0f1a0aae381f4b308";
    let g1_two = "4e0fbf29558c9ac3427c1c8fbb758fe22aa658c30a2d90432501289130db21970c45a950ebc8088846674d90eacb7205289d7479198886ba1bbd16cdd4d9564c6ad75f1d02b93bf761e47086cb3eba22388e9d7773a6fd22a373c6ab8c9d6a16";

    let g2_zero = "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
    let g2_one = "b8bd21c1c85680d4efbb05a82603ac0b77d1e37a640b51b4023b40fad47ae4c65110c52d27050826910a8ff0b2a24a027e2b045d057dace5575d941312f14c3349507fdcbb61dab51ab62099d0d06b59654f2788a0d3ac7d609f7152602be0130128b808865493e189a2ac3bccc93a922cd16051699a426da7d3bd8caa9bfdad1a352edac6cdc98c116e7d7227d5e50cbe795ff05f07a9aaa11dec5c270d373fab992e57ab927426af63a7857e283ecb998bc22bb0d2ac32cc34a72ea0c40606";
    let g2_two = "53a027b8caaa52c9781b61f30b4bf181aedb004d1e1eeae10e5e82b895b9c03b86d57ecc170f37d2a940d557395338167735c3478c2878612ac77eb5f686c8c672151e03d11481727410ba04a96206d74f120a73470e529f727fedc1f9de4e0a99984c1ed7959d99bdf34b76e9ec8de88aaa471e22bde6bf9c0091bf69da669a7856522bca8deb0a63b0820d44fb6804f3cc366e8bfddeac67899ca5a01a2e42f508c3137a3f009716416cc6d95332a43671883f5461b33826dd65fa52456d0f";

    // --- 1. bls_g1_add ---
    for &(a, b, exp) in &[
        (g1_zero, g1_zero, g1_zero),
        (g1_one, g1_one, g1_two),
        (
            "aa83970268d80b50a68535d920954bd993217b9114cbe255e5c0b64e748c5683b6518071552148ec555cdb8fed0f07001e76e62761e8d828a74b81f216a0c5ebeb923550cafd110512cec20e33ec9b272c0ff2b88215953945153fc926691506",
            "e810c1d6ac7cbae0157a0fc958ef607c33e03dee20e72a97ae72de0dd9a0ef20d768ab4b659429255b87feda0be194062a77cd664976e6560b33c921d5968c19a5d5ae9e38c909690975c084c0a4e82481b01e4023b83d6a8ddcb9d38892f50f",
            "145cae227562a69bbf270b8ec8d1783bed4ad0fd43e9c81ac5caa7d3e7feaa3acda07d6033ece1f7f0649d6b75009a03e83ab8f9b44f94c4ab762611266b7a530ce05092ad38b7554a95caa2b63ad0969a902d69f34531dbccf8a4f2e12cf60d",
        ),
    ] {
        let mut arena = MemArena::new();
        let (ap, al) = arena.alloc_bytes(&h(a));
        let (bp, bl) = arena.alloc_bytes(&h(b));
        let (op, ol) = arena.alloc_out(96);
        let rc = rt
            .dispatch(
                "bls_g1_add",
                &[ap, al, bp, bl, op, ol],
                Some(&mut arena.mem),
            )
            .unwrap()
            .unwrap();
        assert_eq!(rc, RETURN_SUCCESS);
        assert_eq!(arena.slice(op, 96), h(exp).as_slice());
    }
    // Wrong length -> failure
    {
        let mut arena = MemArena::new();
        let (ap, _) = arena.alloc_bytes(&[0u8; 95]);
        let (bp, _) = arena.alloc_bytes(&h(g1_one));
        let (op, ol) = arena.alloc_out(96);
        assert_eq!(
            rt.dispatch(
                "bls_g1_add",
                &[ap, 95, bp, 96, op, ol],
                Some(&mut arena.mem)
            )
            .unwrap()
            .unwrap(),
            RETURN_FAILURE
        );
    }

    // --- 2. bls_g2_add ---
    for &(a, b, exp) in &[
        (g2_zero, g2_zero, g2_zero),
        (g2_one, g2_one, g2_two),
        (
            "a75a447bc0dd806bcdaee2cb429498193e409a4d370dfe0e9605c5a9ec4a09c0314c0321f2f918b72e5f37cf10ea7e0b69ac1a7fb3200e63e5cef9929cd2d9afde2fb957989e610c5b44649af8649d968baa0424b873b501be32c66ef040240b469127753f17ca28a072c2151b69d51fecff1ed0f4786b4e6fd4e52ec72f95ef73cf19fc2d6a28267bdf11a262b403110c2e901fb32d0e900082e4934a20c1c06c262533488fd7f9f47e4e2fde102fe98fb48344de25712d5e2e2887bc04d207",
            "11cc3115ad08c43ed0b7fc3945ca83c69d0a6663f05b25373ea3fdff14c722a7fddd7a1b4f1cf44290e1c480f50b6208419f6a208ea48a48cef5a345a35c052cf0db4a76c719eb90a5829a8f606e99c807a6ae71493f079c364d57f02cba7c124f344978bb539bea7c448eb96ccea9b6c7b7d2495212b88227fc269ac88391f4a6d23e2d47d4fe47e63f8e709b61450644ba13c08e29770bc397da41466cb26c9fa7a1ffd9b5dd5c51c3ddbfb88412998e41f72e63b7972dfd856b9f11530c01",
            "d9458632a7cfcf59e72cf6d1ad70ec8d65d9e81edd0da77c2b10ec4d2a4169f1b0ac46419796d3ed6ef66b34eb76651288d916a5e5b44e75cc849ecd257a223398f92683f2318bf5fe7aa2b5d45e97dad6c415dac4b9cdc1c72071a4c9845c15096b203deb2e071d3856983cb26a101eb193cbfe914000ade94a62339b2e418c4a53578fb177af1986cc9dee3ce9ff0f9598925cb7e5a29af31404fa8cd9c22e17eb1a44b6b461dd9b7dc4d384ad60b82d94e431a389a244b1724a5441ac6009",
        ),
    ] {
        let mut arena = MemArena::new();
        let (ap, al) = arena.alloc_bytes(&h(a));
        let (bp, bl) = arena.alloc_bytes(&h(b));
        let (op, ol) = arena.alloc_out(192);
        let rc = rt
            .dispatch(
                "bls_g2_add",
                &[ap, al, bp, bl, op, ol],
                Some(&mut arena.mem),
            )
            .unwrap()
            .unwrap();
        assert_eq!(rc, RETURN_SUCCESS);
        assert_eq!(arena.slice(op, 192), h(exp).as_slice());
    }

    // --- 3. bls_g1_weighted_sum (n=1, n=4, and n=0 failure) ---
    let g1_wsum_cases: &[(&str, &str, u64, u64, Option<&str>)] = &[
        (
            "9a2b8be9aa85b21fc3e57d951f82c725468b3d4896f559270f836a4ae233d0d61e31201df60459b4a8d7e64333fe00163c4c764f7fdbe3e03443155d8ebf4115bd46bfeb0385cd5e6834ee267b578a6064c82a061444d4c93a5af5064186f816",
            "94772651ebddc40c83063785c6051b1a04db86716740f608a19e9ac083dfdf34",
            1,
            RETURN_SUCCESS,
            Some(
                "213f55cf8287927bb4d6859b8e3785728975b4c6c2b1b85786ad8326dcaf1c7124522571feea1cc12e54c18fe9680d0628e254af0a07e90f0d5e8294032c7db51df0fdebbb9b970246e8d8fb2b6b5481b7238ca95880c1acfc6f96b47e148707",
            ),
        ),
        (
            "7a63674c35f9f2be4f0ec092110b82fad24a283316a846d960843b9a6a8a98bfdabd7e897b7da774fbbb05d7ad95fb18940a5f7a7345e1821e0203e156d677e88445385bc0779d25f51b772be3c3a6ba0b09b2533a8ee66053b2f3c853994112e74a97324685e515c86d44ff5a3ef5218e53c6f29e7df49a546c79cd1fb9d14e63f68aaf6b2df1f6f56e6250fdd6f20dcc36499a5aea69f4c77a18774eccf8460e77ab6b0236ce2d85083faeacf0f3378a3dcc95e1d3b0ae282b9bbec1ecee1793e63ca4730ec63df496546c07094e848625610a514d99dd0a6dd9f58d15c4e4ed5aca65025562177ebd0a4c2c3ae8139d24be936dd5dbec6a54897ba2a98a68a9c43ea3199695896789c958bc289a7275550b5670a351b262c10166a48baa161f841df4255408abb7186f78647422313fbe3a0a35699a487dd71482b76b8adc20622f44bb32e04a78b98e4f2cd42f16a6d35ec2463a484906dbb655969b900a15cc8a47694b1961bd4b2e9f074afd79e4c04344d31dd8fcd56d5147a9a47712",
            "2be3984dc7a5c9e6172df42c905be929ce5bb29d9aa31a03f3ed8816e7d1265a0669a674fef9254f0efffd3e89c30f1f05587472251d362e1acea03a76918d137b322778b8188c1bf68c36ef8e0ce933290c67f981611c13a286e42235f89855e49966a4e9ad8c64122f4f5e720986193e59771fa91aef113d8739642bdd6613",
            4,
            RETURN_SUCCESS,
            Some(
                "25038aea2d2d1c15dad2fa4c6e31162d1b79ca1b1bca608190a05dea451701e9fc95a8c441a25083df7fa56d54eae51241a8c9489719b9cc35852ce3d7e04b5ada5c65f45d1818f80ea161264b70ab6fa86e694691281b8110000d209aea5c17",
            ),
        ),
        ("", "", 0, RETURN_FAILURE, None),
    ];
    for &(pts, scs, count, expected_rc, expected_out) in g1_wsum_cases {
        let mut arena = MemArena::new();
        let (pp, pl) = arena.alloc_bytes(&h(pts));
        let (sp, sl) = arena.alloc_bytes(&h(scs));
        let (op, ol) = arena.alloc_out(96);
        let rc = rt
            .dispatch(
                "bls_g1_weighted_sum",
                &[pp, pl, sp, sl, count, op, ol],
                Some(&mut arena.mem),
            )
            .unwrap()
            .unwrap();
        assert_eq!(rc, expected_rc);
        if let Some(exp) = expected_out {
            assert_eq!(arena.slice(op, 96), h(exp).as_slice());
        }
    }

    // --- 4. bls_g2_weighted_sum (n=1, n=4, and n=0 failure) ---
    let g2_wsum_cases: &[(&str, &str, u64, u64, Option<&str>)] = &[
        (
            "8d0b9de21f956cc86123edc8610324754dbef1a95b81f457185428a77d7a609926870d9bfc823e072e625d54ff321c110ee726c8af6c06224a87ee4a8a051e3cf1fc3dec26368929582998941a322e6bb06fd86b288c7b4f6836dd1f5a9d4b11c983773bf970bb5bde020860f4686bdab904becd067b48cf8cbbcd4b2931335215ebb1860aafbc43fd1677c7f727810678f000303226d1238666615c1cc89965d73173971882beff2b41a3ee632401b97b159d91be8da485c5f325496308f716",
            "4c89b1c20cbb9dbc094eae3b5aea8c0725ebcd60af55421d9389197f2c30432b",
            1,
            RETURN_SUCCESS,
            Some(
                "7653c096a4ca440098f02b03b973a56dad8c33b2df9ce1676f79e07f858565415630326cd64b4b2702335aafeb37ca12fa8543a0db009a583e9122361ce052f7eaa4cf95671bc69265b3f2364952e0e8af89085d6bfb8751911643ff2b4b000959a5540acfc626325d9497bdc281436716fac51ed88537fde12554cf735d09dca909cf92751f0cbeb89c88fdd9660d0b42e6217cd362bb73d9837229b1a9489298bb912ee0055ed9463465b22c9949481cf27ffa1f4063097b4abfa63d2b0312",
            ),
        ),
        (
            "556524e3e80fcf448c0befd659ad744c409cdd1111291a81949324a02688999ab88e6ccb3e9dcecf57ccfe9aa7ada21540ba5407c0700ce81578bcee892ed385dd1ed476c465fe48cea2dd7e37784d8ae795fba842ce0f88baa76857ec1c7c137163beed84ff2c6a159d486d10c7128b2cbb6f10c547d202d0f6e68fb43a9a6a18a01823c4e70b5dc25d38b9c33d4916510de467f10922f3b284855c4accc816f542fe74fd0b331b1884dac6918d3c38860b0725809a19b6101e5d3942b9f40eee6901e17a0c50187e6385767b7d1e54eaacbb3c1939e2e995ec79569dd0200583a937891035475e1e5a733a0446f7063e77f9d564c60dfc6dc25572369bf7fe51b2607f73fd0fa9eee9d27b127a81c63bbd7f08dd64237d082e9735018d96024c56d32b55e991e84f39c6ffc0d56ef17307e82fc200df9259f83b7bdae719124f7151d855b8f51f703e087ea1540900c4eba1592de051db895689aeb5233dec52ccb74f93acc8fc14bcde4413a14dceb0ec386623021ddf9ad1fce429e1780c5a6877b00b17af384fd49b7077434387672218967f4a7647174162c07e99d9007380be10a7bef367181ba886a0e40c160a4b36548826c30710ea8238b0c37ec06e331fe1d3aaf1b5a73ae0880794d0c0a9623b8498d9bbd4754e1a8c1e2346091fec42aaeddc40f2ae06456e8ad9059c61db437089a855af3d1bc2a6d68e9c01474bdbaabfa185a58dba9808f8e0b20a3c51c51c5bca629aa061dfa5ff238a43e1e90242df403635869743c723276c0eca711c6c91b94a65310b6b869ee556179ed113a2b406a52de2fe54f61f4589f510924b2e3f8b14ead1541af2e1cc9dd35a91f6cd4bbc02c58a844d9e4906a106197b8ab39a539561aeecd265762bcf5106344ae2fe0a62c7af1bbc846e9b39ebe38a046461d7c0c4901caddb0fd7c70b86246d53bf3124af629596f6367e86f3456cc954e3581bfea600b6d2818259332fedeb88ece673626ffd4d5935d0310e5cf2462055d5fa4b6cc4531f11cf0722c8647dbfc7364c9b2e24e0066ef5b0e3497ce38537a7230e02f7edc2f53e980f",
            "e5a6afde5d144ed43bd1742b7ec7f5385a7d392f65465927e37afe7b9f0a9e368449cf52e36ca432b096f8562c98f318216d21a426b2d51f0a4db8fcafcd687326b548cd973f30d4fc47d79d853ec94239c620229ea0632b2570a1f8df08fe1ce323ef2cad610917a13d1157e25fac05ef6bafaa68e8ce265594d207a5d13c1e",
            4,
            RETURN_SUCCESS,
            Some(
                "889d8b750987cbce4aa4b872b29f22011752354e672b24ad4b229ca575ce14a8c081366db5cfd0f7a85ff68559bd4216b3cecfb6a2618a29c6c95b17147d083f28cc1fae5959fd7de74d986e7fd543ce1060cbdd8d4ae136910d8a15a1b3ee16d955657630d5f50aae107d13aa0c46040616e2d3018e5d07f9551e2a4c34565c9b59b8fd7751e025f473772120b4a511946e09fc93dcf9732399244c1fbb864fa09c2dd5d29543e794e64b6e1a2df39289245ff4b65dff0357a6621d151e4514",
            ),
        ),
        ("", "", 0, RETURN_FAILURE, None),
    ];
    for &(pts, scs, count, expected_rc, expected_out) in g2_wsum_cases {
        let mut arena = MemArena::new();
        let (pp, pl) = arena.alloc_bytes(&h(pts));
        let (sp, sl) = arena.alloc_bytes(&h(scs));
        let (op, ol) = arena.alloc_out(192);
        let rc = rt
            .dispatch(
                "bls_g2_weighted_sum",
                &[pp, pl, sp, sl, count, op, ol],
                Some(&mut arena.mem),
            )
            .unwrap()
            .unwrap();
        assert_eq!(rc, expected_rc);
        if let Some(exp) = expected_out {
            assert_eq!(arena.slice(op, 192), h(exp).as_slice());
        }
    }

    // --- 5. bls_pairing (n=1, n=4, and n=0 failure) ---
    let pairing_cases: &[(&str, &str, u64, u64, Option<&str>)] = &[
        (
            g1_one,
            g2_one,
            1,
            RETURN_SUCCESS,
            Some(
                "b68917caaa0543a808c53908f694d1b6e7b38de90ce9d83d505ca1ef1b442d2727d7d06831d8b2a7920afc71d8eb50120f17a0ea982a88591d9f43503e94a8f1abaf2e4589f65aafb7923c484540a868883432a5c60e75860b11e5465b1c9a08873ec29e844c1c888cb396933057ffdd541b03a5220eda16b2b3a6728ea678034ce39c6839f20397202d7c5c44bb68134f93193cec215031b17399577a1de5ff1f5b0666bdd8907c61a7651e4e79e0372951505a07fa73c25788db6eb8023519a5aa97b51f1cad1d43d8aabbff4dc319c79a58cafc035218747c2f75daf8f2fb7c00c44da85b129113173d4722f5b201b6b4454062e9ea8ba78c5ca3cadaf7238b47bace5ce561804ae16b8f4b63da4645b8457a93793cbd64a7254f150781019de87ee42682940f3e70a88683d512bb2c3fb7b2434da5dedbb2d0b3fb8487c84da0d5c315bdd69c46fb05d23763f2191aabd5d5c2e12a10b8f002ff681bfd1b2ee0bf619d80d2a795eb22f2aa7b85d5ffb671a70c94809f0dafc5b73ea2fb0657bae23373b4931bc9fa321e8848ef78894e987bff150d7d671aee30b3931ac8c50e0b3b0868effc38bf48cd24b4b811a2995ac2a09122bed9fd9fa0c510a87b10290836ad06c8203397b56a78e9a0c61c77e56ccb4f1bc3d3fcaea7550f3503efe30f2d24f00891cb45620605fcfaa4292687b3a7db7c1c0554a93579e889a121fd8f72649b2402996a084d2381c5043166673b3849e4fd1e7ee4af24aa8ed443f56dfd6b68ffde4435a92cd7a4ac3bc77e1ad0cb728606cf08bf6386e5410f",
            ),
        ),
        (
            "9242b29b93c61f033f960880f1f1fd98ab7a0973f4af51e116ccf7fddef30e969f81171672612d1b9e17506df16d94152f8ee0d5dd3659c8411d717dd03d0d9600597470cfe1d8acc3772d8ffad57152e78cd05ec59b3d5c8e0b1c8c89ede40a1c3ba9cddda02dd8bbc15562bdcaf2f1216c3c3763cf2578b2fb1dbd473b15e464c1e5060c1ce1985af46393c896c90f53593395b3830e85f203e559c191bbeda8e67b263cb1b0d2a9fe8232e2d513b25c90d42fff59770583546adb2f6de8133d2570b6ce051e42cef043f59838540ddd57d825d6b31bf85852059e0027f3cde7acd48d01ab7ff6a243a73046098702fe0ea3661ebd03aba475f8305bc40e2334e1affbba4fe683d9d86a82fbee2415899ef14edb8831393ba0dcc3bd496e12f6e44ef94f44de4fa3586008125e3f351c54e5c106339f26db74b4d5c675fce7471f9bb6ce6249d59b2b98dcd5b0e60135c42c797b19115242f897977e1980f1ee5f9687af05223da07d5a6012730ff07c735c3995e842bc09cbd4ff535cfe0d",
            "e3e8508bf6727b1b0999f8b65ffbfd71ad2ecb67b9bee6c57467e97b1769d22d89f821fa9233a93f87c991e6f1671214abd95421f0ec7a3a805e890b204e78d9344121045507a28684b93993d223b7d977a318613be2dcf326353d067fed1f09bec07dfab6eebf20e14af2d2fc7935b4779e85dc255d9f87a4e7732767803abde70a794154a8eaa69ff36ac04db6f70ba27c17660b56b15a6f0b42e5b9e2a0031e371827a41be40416818490eae20ac3402387c543e456272bf477b4e6646c13fc29abad46163be661b80d8a99f8243c946702131a32695d0bebbf26ba23bae9e9cb6926544ac895e0ecf9e2ff9e1207e743434a148da90f6163bdcb0eaf78a877d2ded8445ad37f88428ace820a0e300ea8653a3dabdb402f3c1438a7549c097436783a40f6177716f0561785b1edd02a83b43d04a4b3858b158de8b74d334421dc9b2d8873b22ec51797142b6c9104948fa5c4746251791febf4cc62ed7afed4d4d5301168e0b5d5b7ada253f3f18988c3c8d3d4e06d1b819120068b2d59131e8e77e518d8cb791e3c022d88d3f8a6a78b7f6b31b54bad80ca6d5c74a24e2fc2514581bcaa06b4a4ce38f9aa3906173a1557bb089dcc5f4a0bb739610fbe5cf247dfe4eda2fede230efa823e772483cc4c1a1161ec617876db25a37e156002e8cb0b3dc76313c84429621452fe30b3dd1b160e7dd4f477ff8bea01d86786831f95d1c3d40e40cb0acddcdfcb9d39121af50414e4ac7a4d148c641c13d620c08b139b33d31f0d14e7fdd7b8afafa7385f7aac7b200d26e1ab6686b92c58dd17098b370dcc1b6257476dc3fa9e02bce297706cbd67eee816e3df38556a6bdd6f6c07187e4b51426734470a052d7fbe08fdee46b80f60ffb4a5337403c5a1f9f133a9c744a2e122e68e03ea41a6bdc00e0413030b065224f23ce7e3ebd99f261424bef4e4bbb4d31808c204c4c643da0a121a17a009043905a1dbab772d170df99031b46bb89acb0f57b6aab53528761713f00547c1c45afd31017b8f6477522461b28714e2c0f8643de662489ac0e01f33a8aaba642f48de3e04432e5ec7e203",
            4,
            RETURN_SUCCESS,
            Some(
                "3accf1d0f0e50270fc76410f57eaf2a96acc165eebce48e3c6cec5932cadfed270a698919156a54f923a262e3ef7941796c8cb3693d4365349fd2eee88dfd1e6b594582dddc512c32a780bcc426a97d87e1f76d7c6a15a559d2029fe6e0f3317be03dc9c4de6d95b33600d89f5f7210527e98c4533e4c6a2bcf19a460ea2a6cea375a2623647b05c643aa5f2c3a3f10f2bb589eaeabbf087cf5080a17f7a360ac9db7210eeaac2f02a52a571e37d8645c1217324cf657cb50ce73181512c0b0eccda43a3593cb2cbfa3bda81c31e16b7ec0cc8df0cd51d0871defa799d261baa652b2d56032ee9894c7c0d695c89250e4b83ecc53f2fbb6da14cf9c3d53f3936c16e050b0407e7bdaf7f47b7cfb814bee9d45addb7229d81e6e278aae4d1e30da342ac502f0d329ff2ce4abf72374fa858aa594bfa793c0baade9d54cc497dcb849dbc65f51d50fae34111e1e55eae0c0da4a2a5762a9acc594e8ce9a2a304b236b28b092762d6feca7765c42dbb06c11ce6c04ebedf8c11fabe2e473d6efe06ec39692962464216a1d30730aadc370f2fe59ebae19913890f14ee942f89f5f13471bc00b91be0c57280ffc253a8960e74bd6f1d13ca101094d917778b4d90381a64dc786630fe58359f9ac634efa11d10b4f2408357b8be3963a768d99ca301e7ae8e9df45be75cc3ba4f2968129cc6a9b0db9cb9c63e592dd6972c84f9b73c70653d7d4b89961746c68e23c49bde19fecfcdf6dc5c7fb3237aa448059428c4c136bde48a8ff5d748a7ce294514c507980d6b805fed1604d1c3b321f152b107",
            ),
        ),
        ("", "", 0, RETURN_FAILURE, None),
    ];
    for &(g1s, g2s, count, expected_rc, expected_out) in pairing_cases {
        let mut arena = MemArena::new();
        let (p1, l1) = arena.alloc_bytes(&h(g1s));
        let (p2, l2) = arena.alloc_bytes(&h(g2s));
        let (op, ol) = arena.alloc_out(576);
        let rc = rt
            .dispatch(
                "bls_pairing",
                &[p1, l1, p2, l2, count, op, ol],
                Some(&mut arena.mem),
            )
            .unwrap()
            .unwrap();
        assert_eq!(rc, expected_rc);
        if let Some(exp) = expected_out {
            assert_eq!(arena.slice(op, 576), h(exp).as_slice());
        }
    }

    // --- 6. bls_g1_map ---
    for &(e_hex, expected_rc, expected_out) in &[
        (
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            RETURN_SUCCESS,
            Some(
                "15a40e7d0c871905db43ac11172e2f59acbc93fbd6f29750faf2d5454cfa732a37504ed19ade305c2d338f2b37a0a91133212273e76ea9ea9fdf2be2e8d42f3963cd476abce81651448cf5556b92ff40e28d78a34bc2519f71a06441990f2c09",
            ),
        ),
        (
            "6de1c03023f2b4e454559b97266ebc1f96cd5510c4f48e2acafbe73a536a1477f2c8d1c9b5f6615d01968ea59ef4fd07",
            RETURN_SUCCESS,
            Some(
                "2c7390d4bfbe0ccbaae9699aab5458d62f6d1aa91938b0ab0717249ad89209cb14ee8ed764a8952415382dbbfdef2312d5b2988b1ed7e6907d73ef2335cba7f9263b63003effa44ab8d6805d6ed0f08d87919230f0cb45d9ec35b2e0615d920f",
            ),
        ),
        (
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            RETURN_FAILURE,
            None,
        ),
    ] {
        let mut arena = MemArena::new();
        let (ep, el) = arena.alloc_bytes(&h(e_hex));
        let (op, ol) = arena.alloc_out(96);
        let rc = rt
            .dispatch("bls_g1_map", &[ep, el, op, ol], Some(&mut arena.mem))
            .unwrap()
            .unwrap();
        assert_eq!(rc, expected_rc);
        if let Some(exp) = expected_out {
            assert_eq!(arena.slice(op, 96), h(exp).as_slice());
        }
    }

    // --- 7. bls_g2_map ---
    for &(e_hex, expected_rc, expected_out) in &[
        (
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            RETURN_SUCCESS,
            Some(
                "cebf24b3a427ffb720bdd7a6db5d078bf161cd790cec449d9b1dd32dd013f466e29cc28d8419e6d5f9eec96e89208301928865ac51d20bb4d44daec3277a8a42fa6fe995fa25706db09fe33db90d41237efaebb3862e2db05ba3b51821d1670a4159c35b8671620078d842a0c743b14f6034d3a00651f55df8e6cb9038d1ca95b8d2ba46326b2521c3a2d14436e060025cdfaa769a6e8030aebdee3c9a26c627ae764f9b196d26707fac12617c0e4ecf183fe605589d6707da0b3fa47797c604",
            ),
        ),
        (
            "1449dbb73bbcb48b3b752e02dfa0edb5ede9419d8b601d3caf6d4298447b1db2fad35b44e4203eb885f3ad27785d770eca5e3e2d0530cf2d49254ead13700b8277167500205e7f30efce24ae70d4b1fb160aa7ca820ce7b767a21b7107bc5f02",
            RETURN_SUCCESS,
            Some(
                "4d9e217a0f270f7b3857dade18b09df0ac351a80a32e9317d58c730cfdf2681e37c763c4ae047ef0f9470bdafa4b7e02b89873bfd72bd20a5e9a64d6c191db420f002d04c951f7715a7e44b154c8ecd133220028a93cfa9d9fbfec7bb733430da73dd04ed8249a290af8e2f7877127c09382737d1206b023f17eab887fe27dc4e62473b3ed8f21dc6d51efa9cb743605db76e8502a1adf2b1cc72e8a5499084e7ef4cc166727fcd9e8846874b6af1f7b0a7af30410a4027e440dea77c76dc70c",
            ),
        ),
        (
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            RETURN_FAILURE,
            None,
        ),
    ] {
        let mut arena = MemArena::new();
        let (ep, el) = arena.alloc_bytes(&h(e_hex));
        let (op, ol) = arena.alloc_out(192);
        let rc = rt
            .dispatch("bls_g2_map", &[ep, el, op, ol], Some(&mut arena.mem))
            .unwrap()
            .unwrap();
        assert_eq!(rc, expected_rc);
        if let Some(exp) = expected_out {
            assert_eq!(arena.slice(op, 192), h(exp).as_slice());
        }
    }

    // --- 8. bls_fp_mod (all 5 vectors from bls_primitives_tests.cpp:802-826) ---
    for &(s_hex, exp_hex) in &[
        (
            "AAAAFFFFFFFFFEB9FFFF53B1FEFFAB1E24F6B0F6A0D23067BF1285F3844B7764D7AC4B43B6A71B4B9AE67F39EA11011A00000000000000000000000000000000",
            "AAAAFFFFFFFFFEB9FFFF53B1FEFFAB1E24F6B0F6A0D23067BF1285F3844B7764D7AC4B43B6A71B4B9AE67F39EA11011A",
        ),
        (
            "ABAAFFFFFFFFFEB9FFFF53B1FEFFAB1E24F6B0F6A0D23067BF1285F3844B7764D7AC4B43B6A71B4B9AE67F39EA11011A00000000000000000000000000000000",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "ACAAFFFFFFFFFEB9FFFF53B1FEFFAB1E24F6B0F6A0D23067BF1285F3844B7764D7AC4B43B6A71B4B9AE67F39EA11011A00000000000000000000000000000000",
            "010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ),
    ] {
        let mut arena = MemArena::new();
        let (sp, sl) = arena.alloc_bytes(&h(s_hex));
        let (op, ol) = arena.alloc_out(48);
        let rc = rt
            .dispatch("bls_fp_mod", &[sp, sl, op, ol], Some(&mut arena.mem))
            .unwrap()
            .unwrap();
        assert_eq!(rc, RETURN_SUCCESS);
        assert_eq!(arena.slice(op, 48), h(exp_hex).as_slice());
    }

    // --- 9. bls_fp_mul (all 4 vectors from bls_primitives_tests.cpp:671-694) ---
    let fp_ff = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    let fp_p = "ABAAFFFFFFFFFEB9FFFF53B1FEFFAB1E24F6B0F6A0D23067BF1285F3844B7764D7AC4B43B6A71B4B9AE67F39EA11011A";
    let fp_pm1 = "AAAAFFFFFFFFFEB9FFFF53B1FEFFAB1E24F6B0F6A0D23067BF1285F3844B7764D7AC4B43B6A71B4B9AE67F39EA11011A";
    let fp_one = "010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
    let fp_zero = "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

    for &(a, b, expected_rc, expected_out) in &[
        (fp_ff, fp_ff, RETURN_FAILURE, None),
        (fp_p, fp_p, RETURN_FAILURE, None),
        (fp_one, fp_one, RETURN_SUCCESS, Some(fp_one)),
        (fp_pm1, fp_pm1, RETURN_SUCCESS, Some(fp_one)),
    ] {
        let mut arena = MemArena::new();
        let (ap, al) = arena.alloc_bytes(&h(a));
        let (bp, bl) = arena.alloc_bytes(&h(b));
        let (op, ol) = arena.alloc_out(48);
        let rc = rt
            .dispatch(
                "bls_fp_mul",
                &[ap, al, bp, bl, op, ol],
                Some(&mut arena.mem),
            )
            .unwrap()
            .unwrap();
        assert_eq!(rc, expected_rc);
        if let Some(exp) = expected_out {
            assert_eq!(arena.slice(op, 48), h(exp).as_slice());
        }
    }

    // --- 10. bls_fp_exp (all 5 vectors from bls_primitives_tests.cpp:733-762) ---
    let exp_ff = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00000000000000000000000000000000";
    let exp_p = "ABAAFFFFFFFFFEB9FFFF53B1FEFFAB1E24F6B0F6A0D23067BF1285F3844B7764D7AC4B43B6A71B4B9AE67F39EA11011A00000000000000000000000000000000";
    let exp_pm1 = "AAAAFFFFFFFFFEB9FFFF53B1FEFFAB1E24F6B0F6A0D23067BF1285F3844B7764D7AC4B43B6A71B4B9AE67F39EA11011A00000000000000000000000000000000";
    let exp_one = "01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
    let exp_zero = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

    for &(base, exp, expected_rc, expected_out) in &[
        (fp_ff, exp_ff, RETURN_FAILURE, None),
        (fp_p, exp_p, RETURN_FAILURE, None),
        (fp_one, exp_one, RETURN_SUCCESS, Some(fp_one)),
        (fp_zero, exp_zero, RETURN_SUCCESS, Some(fp_one)),
        (fp_pm1, exp_pm1, RETURN_SUCCESS, Some(fp_one)),
    ] {
        let mut arena = MemArena::new();
        let (bp, bl) = arena.alloc_bytes(&h(base));
        let (ep, el) = arena.alloc_bytes(&h(exp));
        let (op, ol) = arena.alloc_out(48);
        let rc = rt
            .dispatch(
                "bls_fp_exp",
                &[bp, bl, ep, el, op, ol],
                Some(&mut arena.mem),
            )
            .unwrap()
            .unwrap();
        assert_eq!(rc, expected_rc);
        if let Some(expected) = expected_out {
            assert_eq!(arena.slice(op, 48), h(expected).as_slice());
        }
    }
}

// ============================================================================
// Packed parameters (`set/get_parameters_packed`, `set/get_wasm_parameters_packed`)
// & `preactivate_feature`
// ============================================================================

#[test]
fn packed_parameters_wasm_parameters_and_preactivate_feature() {
    // 1. Non-privileged receiver MUST be rejected on all 5 privileged intrinsics.
    {
        let mut rt = make_runtime(false);
        let mut arena = MemArena::new();
        let (p, l) = arena.alloc_bytes(&[0u8; 32]);
        let (out_p, out_l) = arena.alloc_out(64);
        for (sym, args) in [
            ("set_parameters_packed", vec![p, l]),
            ("get_parameters_packed", vec![p, l, out_p, out_l]),
            ("set_wasm_parameters_packed", vec![p, l]),
            ("get_wasm_parameters_packed", vec![out_p, out_l, 0]),
            ("preactivate_feature", vec![p]),
        ] {
            assert!(
                matches!(
                    rt.dispatch(sym, &args, Some(&mut arena.mem)),
                    Err(HostError::PrivilegedRequired { .. })
                ),
                "non-privileged call to {sym} MUST return PrivilegedRequired"
            );
        }
    }

    // 2. Privileged receiver: read-only rejects mutating ops, writable roundtrips cleanly!
    {
        let mut rt = make_runtime(true);
        let mut arena = MemArena::new();

        // Packed parameters wire payload: [len=1, id=0 (max_block_net_usage), u64=2_097_152]
        let mut params_wire = vec![1u8, 0u8];
        params_wire.extend_from_slice(&2_097_152u64.to_le_bytes());
        let ids_wire = vec![1u8, 0u8]; // [len=1, id=0]

        let (pp, pl) = arena.alloc_bytes(&params_wire);
        let (ip, il) = arena.alloc_bytes(&ids_wire);
        let (out_p, out_l) = arena.alloc_out(64);

        // Read-only rejects mutating set_* & preactivate_feature
        rt.backend_mut().read_only = true;
        assert!(matches!(
            rt.dispatch("set_parameters_packed", &[pp, pl], Some(&mut arena.mem)),
            Err(HostError::ReadOnlyViolation { .. })
        ));
        let (feat_p, _) = arena.alloc_bytes(&[0x77u8; 32]);
        assert!(matches!(
            rt.dispatch("preactivate_feature", &[feat_p], Some(&mut arena.mem)),
            Err(HostError::ReadOnlyViolation { .. })
        ));

        // Writable mode: set_parameters_packed -> get_parameters_packed size query & readback
        rt.backend_mut().read_only = false;
        rt.dispatch("set_parameters_packed", &[pp, pl], Some(&mut arena.mem))
            .expect("set_parameters_packed succeeds");
        assert_eq!(rt.backend().parameters_packed, params_wire);

        // Query size with out_len = 0
        let queried_size = rt
            .dispatch(
                "get_parameters_packed",
                &[ip, il, out_p, 0],
                Some(&mut arena.mem),
            )
            .expect("get_parameters_packed size query")
            .unwrap();
        assert_eq!(queried_size as usize, params_wire.len());

        // Read back full payload
        let written = rt
            .dispatch(
                "get_parameters_packed",
                &[ip, il, out_p, out_l],
                Some(&mut arena.mem),
            )
            .expect("get_parameters_packed readback")
            .unwrap();
        assert_eq!(written as usize, params_wire.len());
        assert_eq!(arena.slice(out_p, written), params_wire.as_slice());

        // set_wasm_parameters_packed / get_wasm_parameters_packed (version 0 + 11 x u32 LE)
        let mut wasm_wire = Vec::with_capacity(48);
        wasm_wire.extend_from_slice(&0u32.to_le_bytes()); // version = 0
        for v in [
            1024u32,
            1024,
            8192,
            65_536,
            8192,
            1024,
            8192,
            20 * 1024 * 1024,
            20 * 1024 * 1024,
            528,
            251,
        ] {
            wasm_wire.extend_from_slice(&v.to_le_bytes());
        }
        let (wp, wl) = arena.alloc_bytes(&wasm_wire);
        rt.dispatch(
            "set_wasm_parameters_packed",
            &[wp, wl],
            Some(&mut arena.mem),
        )
        .expect("set_wasm_parameters_packed succeeds");
        assert_eq!(rt.backend().wasm_parameters_packed, wasm_wire);

        let (wout_p, wout_l) = arena.alloc_out(64);
        let w_written = rt
            .dispatch(
                "get_wasm_parameters_packed",
                &[wout_p, wout_l, 0],
                Some(&mut arena.mem),
            )
            .expect("get_wasm_parameters_packed readback")
            .unwrap();
        assert_eq!(w_written as usize, wasm_wire.len());
        assert_eq!(arena.slice(wout_p, w_written), wasm_wire.as_slice());

        // preactivate_feature records exact 32-byte digest & rejects null pointer
        let expected_digest = Checksum256::from_bytes([0x77u8; 32]);
        rt.dispatch("preactivate_feature", &[feat_p], Some(&mut arena.mem))
            .expect("preactivate_feature succeeds");
        assert_eq!(rt.backend().preactivated_features, vec![expected_digest]);
        assert!(matches!(
            rt.dispatch("preactivate_feature", &[0], Some(&mut arena.mem)),
            Err(HostError::Pointer(_))
        ));
    }
}

//! End-to-end integration tests for out-of-process `ANCR` v1 subprocess IPC,
//! differential comparison across all 6 conformance harnesses, divergence
//! minimization, timeout termination + recovery, crash recovery, and live
//! `antelope-softfloat` execution across real OS stdin/stdout pipes.

use std::time::Instant;

use antelope_conformance::softfloat_codec::{
    SoftFloatOpcode, encode_f32_binary, encode_f32_unary, encode_f64_binary, encode_f64_unary,
    encode_f128_binary,
};
use antelope_conformance::{
    ConformanceError, ConformanceOracle, DifferentialRunner, FixtureEnvelope, HarnessKind,
    IpcTransportConfig, OracleStatus, RustSoftFloatOracle, SubprocessOracle,
};
use antelope_primitives::Checksum256;
use antelope_softfloat::{
    F32Bits, F64Bits, F128Bits, f32_add, f32_min, f64_div, f64_sqrt, f128_add, f128_mul,
};
use sha2::{Digest, Sha256};

const MOCK_BIN: &str = env!("CARGO_BIN_EXE_antelope-compat-mock");

fn sha256(bytes: &[u8]) -> Checksum256 {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Checksum256(out)
}

fn spawn_mock(args: &[&str], timeout_ms: u64) -> SubprocessOracle {
    let mut cfg = IpcTransportConfig::new(MOCK_BIN, args.iter().map(|s| (*s).to_owned()).collect());
    cfg.request_timeout_ms = timeout_ms;
    SubprocessOracle::spawn(cfg).expect("spawn mock oracle worker")
}

#[test]
fn end_to_end_ipc_roundtrip_all_six_harnesses() {
    let reference = spawn_mock(&["--oracle-name", "spring-mock-ref"], 5_000);
    let candidate = spawn_mock(&["--oracle-name", "antelope-rust-cand"], 5_000);

    assert_eq!(reference.oracle_name(), "spring-mock-ref");
    assert_eq!(candidate.oracle_name(), "antelope-rust-cand");
    assert_eq!(reference.supported_harnesses(), &HarnessKind::ALL);

    let f32_sum_input = encode_f32_binary(SoftFloatOpcode::F32Add, 0x3F80_0000, 0x4000_0000);
    let f32_sum_expected = f32_add(F32Bits(0x3F80_0000), F32Bits(0x4000_0000))
        .to_bits()
        .to_le_bytes();

    let fixtures = vec![
        FixtureEnvelope {
            harness: HarnessKind::CodecV1,
            fixture_id: "codec_varuint_01".into(),
            input_bytes: vec![0x80, 0x01, 0xde, 0xad, 0xbe, 0xef],
            expected_output_digest: None,
        },
        FixtureEnvelope {
            harness: HarnessKind::SoftFloatV1,
            fixture_id: "softfloat_f32_add_1_plus_2".into(),
            input_bytes: f32_sum_input,
            expected_output_digest: Some(sha256(&f32_sum_expected)),
        },
        FixtureEnvelope {
            harness: HarnessKind::WasmValidateV1,
            fixture_id: "wasm_minimal_mvp_01".into(),
            input_bytes: vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00],
            expected_output_digest: None,
        },
        FixtureEnvelope {
            harness: HarnessKind::HostFnV1,
            fixture_id: "host_bls_overflow_guard_01".into(),
            input_bytes: vec![0x01, 0x00, 0x00, 0x08],
            expected_output_digest: None,
        },
        FixtureEnvelope {
            harness: HarnessKind::TrxV1,
            fixture_id: "trx_transfer_nested_undo_01".into(),
            input_bytes: vec![0x10, 0x20, 0x30, 0x40, 0x50],
            expected_output_digest: None,
        },
        FixtureEnvelope {
            harness: HarnessKind::BlockFinalityV1,
            fixture_id: "savanna_dual_policy_qc_01".into(),
            input_bytes: vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
            expected_output_digest: None,
        },
    ];

    let runner = DifferentialRunner::new(&reference, &candidate);
    let report = runner.run_suite(&fixtures);

    assert!(report.all_passed(), "unexpected suite report: {report:?}");
    assert_eq!(report.total, 6);
    assert_eq!(report.matched, 6);
    assert_eq!(report.diverged, 0);
    assert_eq!(report.errors, 0);
    assert_eq!(report.by_harness.len(), 6);
    for kind in HarnessKind::ALL {
        let stats = report.by_harness.get(&kind).expect("harness stats present");
        assert_eq!(stats.total, 1);
        assert_eq!(stats.matched, 1);
    }
}

#[test]
fn detects_one_byte_divergence_and_emits_minimized_report() {
    let reference = spawn_mock(&["--oracle-name", "ref-clean"], 5_000);
    let candidate = spawn_mock(
        &[
            "--oracle-name",
            "cand-corrupt",
            "--corrupt-fixture",
            "trx_divergent_01",
            "--corrupt-offset",
            "5",
        ],
        5_000,
    );

    let fixtures = vec![
        FixtureEnvelope {
            harness: HarnessKind::CodecV1,
            fixture_id: "codec_ok_01".into(),
            input_bytes: b"good-codec-payload".to_vec(),
            expected_output_digest: None,
        },
        FixtureEnvelope {
            harness: HarnessKind::TrxV1,
            fixture_id: "trx_divergent_01".into(),
            input_bytes: b"trx-binary-payload-0123456789".to_vec(),
            expected_output_digest: None,
        },
    ];

    let runner = DifferentialRunner::new(&reference, &candidate);
    let report = runner.run_suite(&fixtures);

    assert!(!report.all_passed());
    assert_eq!(report.total, 2);
    assert_eq!(report.matched, 1);
    assert_eq!(report.diverged, 1);
    assert_eq!(report.errors, 0);

    let div = &report.divergences[0];
    assert_eq!(div.harness, HarnessKind::TrxV1);
    assert_eq!(div.fixture_id, "trx_divergent_01");
    assert_eq!(div.first_diff_offset, Some(5));
    assert_eq!(
        div.reference_byte.unwrap() ^ div.candidate_byte.unwrap(),
        0x01
    );
    assert_ne!(div.reference_output_sha256, div.candidate_output_sha256);
    assert!(!div.reference_window_hex.is_empty());
    assert_ne!(div.reference_window_hex, div.candidate_window_hex);

    let json = div.to_pretty_json().expect("serialize divergence report");
    assert!(json.contains("\"first_diff_offset\": 5"));
    assert!(json.contains("\"trx_divergent_01\""));
}

#[test]
fn detects_status_divergence_on_rejected_fixture() {
    let reference = spawn_mock(&["--oracle-name", "ref-ok"], 5_000);
    let candidate = spawn_mock(
        &[
            "--oracle-name",
            "cand-reject",
            "--reject-fixture",
            "wasm_relaxed_01",
        ],
        5_000,
    );

    let fixture = FixtureEnvelope {
        harness: HarnessKind::WasmValidateV1,
        fixture_id: "wasm_relaxed_01".into(),
        input_bytes: vec![0x00, 0x61, 0x73, 0x6d],
        expected_output_digest: None,
    };

    let runner = DifferentialRunner::new(&reference, &candidate);
    let div = runner
        .run_fixture(&fixture)
        .expect("transport ok")
        .expect("divergence expected");
    assert_eq!(div.reference_status, OracleStatus::Ok);
    assert_eq!(div.candidate_status, OracleStatus::Rejected);
    assert!(div.reason.contains("status mismatch"));
}

#[test]
fn terminates_hung_subprocess_on_timeout_and_recovers() {
    let oracle = spawn_mock(
        &[
            "--oracle-name",
            "hang-worker",
            "--hang-fixture",
            "slow_trx",
            "--hang-ms",
            "60000",
        ],
        300,
    );

    let slow = FixtureEnvelope {
        harness: HarnessKind::TrxV1,
        fixture_id: "slow_trx".into(),
        input_bytes: vec![0x01, 0x02, 0x03],
        expected_output_digest: None,
    };

    let started = Instant::now();
    let err = oracle
        .execute(&slow)
        .expect_err("hung worker must time out");
    let elapsed = started.elapsed();

    assert!(
        matches!(
            err,
            ConformanceError::Timeout {
                ref fixture_id,
                timeout_ms: 300
            } if fixture_id == "slow_trx"
        ),
        "unexpected error: {err:?}"
    );
    assert!(
        elapsed.as_secs() < 10,
        "timeout cleanup took too long: {elapsed:?}"
    );
    assert_eq!(oracle.respawn_count(), 0);

    // Subsequent healthy fixture must automatically respawn a clean worker and succeed.
    let healthy = FixtureEnvelope {
        harness: HarnessKind::CodecV1,
        fixture_id: "post_timeout_ok".into(),
        input_bytes: b"recovered".to_vec(),
        expected_output_digest: None,
    };
    let resp = oracle
        .execute(&healthy)
        .expect("worker must recover after timeout");
    assert_eq!(resp.status, OracleStatus::Ok);
    assert_eq!(resp.fixture_id, "post_timeout_ok");
    assert_eq!(oracle.respawn_count(), 1);
}

#[test]
fn detects_crashed_subprocess_captures_stderr_and_recovers() {
    let oracle = spawn_mock(
        &[
            "--oracle-name",
            "crash-worker",
            "--crash-fixture",
            "boom_blk",
        ],
        5_000,
    );

    let crash_req = FixtureEnvelope {
        harness: HarnessKind::BlockFinalityV1,
        fixture_id: "boom_blk".into(),
        input_bytes: vec![0xde, 0xad],
        expected_output_digest: None,
    };

    let err = oracle
        .execute(&crash_req)
        .expect_err("crashed worker must surface Transport error");
    assert!(
        matches!(err, ConformanceError::Transport(ref msg) if msg.contains("boom_blk")),
        "unexpected crash error: {err:?}"
    );

    // Next request respawns cleanly.
    let ok_req = FixtureEnvelope {
        harness: HarnessKind::BlockFinalityV1,
        fixture_id: "after_crash_ok".into(),
        input_bytes: vec![0xca, 0xfe],
        expected_output_digest: None,
    };
    let resp = oracle
        .execute(&ok_req)
        .expect("oracle must recover after crash");
    assert_eq!(resp.status, OracleStatus::Ok);
    assert_eq!(oracle.respawn_count(), 1);
}

#[test]
fn real_softfloat_v1_end_to_end_over_ipc_matches_in_process_oracle() {
    let ipc_oracle = spawn_mock(&["--oracle-name", "ipc-softfloat"], 5_000);
    let local_oracle = RustSoftFloatOracle::new();

    // Antelope sNaN-preserving f32_min quirk (returns sNaN unquieted!) + arithmetic + f64 div/sqrt + f128 add/mul + invalid opcode.
    let snan_f32: u32 = 0x7F80_0001;
    let one_f32: u32 = 0x3F80_0000;
    let expected_snan_min = f32_min(F32Bits(snan_f32), F32Bits(one_f32))
        .to_bits()
        .to_le_bytes();
    assert_eq!(u32::from_le_bytes(expected_snan_min), 0x7F80_0001);

    let f64_22: u64 = 0x4036_0000_0000_0000; // 22.0
    let f64_7: u64 = 0x401C_0000_0000_0000; // 7.0
    let expected_f64_div = f64_div(F64Bits(f64_22), F64Bits(f64_7))
        .to_bits()
        .to_le_bytes();
    let expected_f64_sqrt = f64_sqrt(F64Bits(0x4000_0000_0000_0000))
        .to_bits()
        .to_le_bytes(); // sqrt(2.0)

    let f128_one: [u64; 2] = [0x0000_0000_0000_0000, 0x3FFF_0000_0000_0000];
    let f128_two: [u64; 2] = [0x0000_0000_0000_0000, 0x4000_0000_0000_0000];
    let f128_sum = f128_add(F128Bits(f128_one), F128Bits(f128_two));
    let mut expected_f128_sum = Vec::with_capacity(16);
    expected_f128_sum.extend_from_slice(&f128_sum.lo().to_le_bytes());
    expected_f128_sum.extend_from_slice(&f128_sum.hi().to_le_bytes());

    let f128_prod = f128_mul(F128Bits(f128_two), F128Bits(f128_two));
    let mut expected_f128_prod = Vec::with_capacity(16);
    expected_f128_prod.extend_from_slice(&f128_prod.lo().to_le_bytes());
    expected_f128_prod.extend_from_slice(&f128_prod.hi().to_le_bytes());

    let fixtures = vec![
        FixtureEnvelope {
            harness: HarnessKind::SoftFloatV1,
            fixture_id: "sf_f32_min_snan_payload".into(),
            input_bytes: encode_f32_binary(SoftFloatOpcode::F32Min, snan_f32, one_f32),
            expected_output_digest: Some(sha256(&expected_snan_min)),
        },
        FixtureEnvelope {
            harness: HarnessKind::SoftFloatV1,
            fixture_id: "sf_f32_sqrt_2".into(),
            input_bytes: encode_f32_unary(SoftFloatOpcode::F32Sqrt, 0x4000_0000),
            expected_output_digest: None,
        },
        FixtureEnvelope {
            harness: HarnessKind::SoftFloatV1,
            fixture_id: "sf_f64_div_22_7".into(),
            input_bytes: encode_f64_binary(SoftFloatOpcode::F64Div, f64_22, f64_7),
            expected_output_digest: Some(sha256(&expected_f64_div)),
        },
        FixtureEnvelope {
            harness: HarnessKind::SoftFloatV1,
            fixture_id: "sf_f64_sqrt_2".into(),
            input_bytes: encode_f64_unary(SoftFloatOpcode::F64Sqrt, 0x4000_0000_0000_0000),
            expected_output_digest: Some(sha256(&expected_f64_sqrt)),
        },
        FixtureEnvelope {
            harness: HarnessKind::SoftFloatV1,
            fixture_id: "sf_f128_add_1_2".into(),
            input_bytes: encode_f128_binary(SoftFloatOpcode::F128Add, f128_one, f128_two),
            expected_output_digest: Some(sha256(&expected_f128_sum)),
        },
        FixtureEnvelope {
            harness: HarnessKind::SoftFloatV1,
            fixture_id: "sf_f128_mul_2_2".into(),
            input_bytes: encode_f128_binary(SoftFloatOpcode::F128Mul, f128_two, f128_two),
            expected_output_digest: Some(sha256(&expected_f128_prod)),
        },
        FixtureEnvelope {
            harness: HarnessKind::SoftFloatV1,
            fixture_id: "sf_unknown_opcode_rejected".into(),
            input_bytes: vec![0xff, 0x00, 0x00],
            expected_output_digest: None,
        },
    ];

    let runner = DifferentialRunner::new(&ipc_oracle, &local_oracle);
    let report = runner.run_suite(&fixtures);
    assert!(report.all_passed(), "softfloat suite failed: {report:?}");
    assert_eq!(report.matched, 7);

    // Verify intentional 1-bit sNaN payload flip over IPC is caught at exact byte offset 0.
    let corrupted_ipc = spawn_mock(
        &[
            "--oracle-name",
            "ipc-softfloat-corrupted",
            "--corrupt-fixture",
            "sf_f32_min_snan_payload",
            "--corrupt-offset",
            "0",
        ],
        5_000,
    );
    let div_runner = DifferentialRunner::new(&corrupted_ipc, &local_oracle);
    let div = div_runner
        .run_fixture(&fixtures[0])
        .expect("transport ok")
        .expect("sNaN 1-bit flip must be caught");
    assert_eq!(div.first_diff_offset, Some(0));
    assert_eq!(div.candidate_byte, Some(0x01));
    assert_eq!(div.reference_byte, Some(0x00));
}

#[test]
fn frame_size_limit_rejects_oversized_request_and_keeps_worker_alive() {
    let mut cfg =
        IpcTransportConfig::new(MOCK_BIN, vec!["--oracle-name".into(), "small-frame".into()]);
    cfg.max_frame_bytes = 256;
    cfg.request_timeout_ms = 5_000;
    let oracle = SubprocessOracle::spawn(cfg).expect("spawn worker");

    let oversized = FixtureEnvelope {
        harness: HarnessKind::CodecV1,
        fixture_id: "too_big".into(),
        input_bytes: vec![0xab; 512],
        expected_output_digest: None,
    };
    let err = oracle
        .execute(&oversized)
        .expect_err("oversized payload must return FrameTooLarge");
    assert!(matches!(
        err,
        ConformanceError::FrameTooLarge { limit: 256, .. }
    ));

    // Worker must still be alive without needing respawn.
    let small = FixtureEnvelope {
        harness: HarnessKind::CodecV1,
        fixture_id: "tiny_ok".into(),
        input_bytes: vec![0x01, 0x02],
        expected_output_digest: None,
    };
    let resp = oracle.execute(&small).expect("small fixture succeeds");
    assert_eq!(resp.status, OracleStatus::Ok);
    assert_eq!(oracle.respawn_count(), 0);
}

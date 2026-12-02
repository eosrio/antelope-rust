//! Built-in out-of-process `ANCR` v1 conformance worker binary used by
//! `antelope-conformance` integration tests and local protocol validation.
//!
//! - Speaks the exact length-prefixed `ANCR` v1 stdin/stdout protocol (`PROTOCOL.md`).
//! - Executes `softfloat_v1` directly through pure-Rust `antelope-softfloat`.
//! - Executes deterministic canonical digest+echo outputs for the remaining 5 harnesses.
//! - Supports CLI fault-injection switches (`--corrupt-fixture`, `--hang-fixture`,
//!   `--crash-fixture`, `--reject-fixture`) to test divergence minimization,
//!   timeout termination, and crash recovery end-to-end across real OS pipes.

use std::io::{self, BufReader, BufWriter};
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use antelope_conformance::protocol::{
    PROTOCOL_VERSION, WireEnvelope, WireErrorCode, read_frame, write_frame,
};
use antelope_conformance::softfloat_codec::execute_softfloat_v1;
use antelope_conformance::{DEFAULT_MAX_FRAME_BYTES, HarnessKind, OracleResponse, OracleStatus};
use sha2::{Digest, Sha256};

#[derive(Debug)]
struct WorkerArgs {
    oracle_name: String,
    corrupt_fixture: Option<String>,
    corrupt_offset: usize,
    hang_fixture: Option<String>,
    hang_ms: u64,
    crash_fixture: Option<String>,
    reject_fixture: Option<String>,
    only_harness: Option<HarnessKind>,
}

impl Default for WorkerArgs {
    fn default() -> Self {
        Self {
            oracle_name: "antelope-compat-mock".into(),
            corrupt_fixture: None,
            corrupt_offset: 0,
            hang_fixture: None,
            hang_ms: 60_000,
            crash_fixture: None,
            reject_fixture: None,
            only_harness: None,
        }
    }
}

fn parse_args() -> Result<WorkerArgs, String> {
    let mut cfg = WorkerArgs::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--oracle-name" => {
                cfg.oracle_name = args.next().ok_or("--oracle-name requires a value")?;
            }
            "--corrupt-fixture" => {
                cfg.corrupt_fixture =
                    Some(args.next().ok_or("--corrupt-fixture requires a value")?);
            }
            "--corrupt-offset" => {
                let raw = args.next().ok_or("--corrupt-offset requires a value")?;
                cfg.corrupt_offset = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --corrupt-offset '{raw}'"))?;
            }
            "--hang-fixture" => {
                cfg.hang_fixture = Some(args.next().ok_or("--hang-fixture requires a value")?);
            }
            "--hang-ms" => {
                let raw = args.next().ok_or("--hang-ms requires a value")?;
                cfg.hang_ms = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --hang-ms '{raw}'"))?;
            }
            "--crash-fixture" => {
                cfg.crash_fixture = Some(args.next().ok_or("--crash-fixture requires a value")?);
            }
            "--reject-fixture" => {
                cfg.reject_fixture = Some(args.next().ok_or("--reject-fixture requires a value")?);
            }
            "--only-harness" => {
                let raw = args.next().ok_or("--only-harness requires a value")?;
                cfg.only_harness = Some(
                    HarnessKind::from_wire_name(&raw)
                        .ok_or_else(|| format!("unknown harness '{raw}'"))?,
                );
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }
    Ok(cfg)
}

fn deterministic_mock_output(harness: HarnessKind, input: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(harness.wire_name().as_bytes());
    hasher.update(b":");
    hasher.update(input);
    let digest = hasher.finalize();

    let mut out = Vec::with_capacity(32 + input.len());
    out.extend_from_slice(&digest);
    out.extend_from_slice(input);
    out
}

fn main() -> ExitCode {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("antelope-compat-mock argument error: {msg}");
            return ExitCode::from(2);
        }
    };

    let supported: Vec<HarnessKind> = match cfg.only_harness {
        Some(h) => vec![h],
        None => HarnessKind::ALL.to_vec(),
    };

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = BufWriter::new(stdout.lock());

    loop {
        let frame = match read_frame(&mut reader, DEFAULT_MAX_FRAME_BYTES) {
            Ok(Some(env)) => env,
            Ok(None) => return ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("antelope-compat-mock read error: {err}");
                let _ = write_frame(
                    &mut writer,
                    &WireEnvelope::Error {
                        request_id: None,
                        code: WireErrorCode::InvalidRequest,
                        message: err.to_string(),
                    },
                    DEFAULT_MAX_FRAME_BYTES,
                );
                return ExitCode::from(1);
            }
        };

        match frame {
            WireEnvelope::Hello {
                protocol_version, ..
            } => {
                let reply = if protocol_version != PROTOCOL_VERSION {
                    WireEnvelope::Error {
                        request_id: None,
                        code: WireErrorCode::InvalidRequest,
                        message: format!(
                            "unsupported protocol version {protocol_version} (expected {PROTOCOL_VERSION})"
                        ),
                    }
                } else {
                    WireEnvelope::HelloAck {
                        oracle_name: cfg.oracle_name.clone(),
                        oracle_version: env!("CARGO_PKG_VERSION").to_owned(),
                        protocol_version: PROTOCOL_VERSION,
                        supported_harnesses: supported.clone(),
                    }
                };
                if let Err(err) = write_frame(&mut writer, &reply, DEFAULT_MAX_FRAME_BYTES) {
                    eprintln!("antelope-compat-mock write error: {err}");
                    return ExitCode::from(1);
                }
            }
            WireEnvelope::Execute { .. } => {
                let (request_id, fixture) = match frame.into_fixture() {
                    Ok(parsed) => parsed,
                    Err(err) => {
                        let _ = write_frame(
                            &mut writer,
                            &WireEnvelope::Error {
                                request_id: None,
                                code: WireErrorCode::InvalidRequest,
                                message: err.to_string(),
                            },
                            DEFAULT_MAX_FRAME_BYTES,
                        );
                        continue;
                    }
                };

                if !supported.contains(&fixture.harness) {
                    let _ = write_frame(
                        &mut writer,
                        &WireEnvelope::Error {
                            request_id: Some(request_id),
                            code: WireErrorCode::UnsupportedHarness,
                            message: format!(
                                "harness '{}' not supported by '{}'",
                                fixture.harness.wire_name(),
                                cfg.oracle_name
                            ),
                        },
                        DEFAULT_MAX_FRAME_BYTES,
                    );
                    continue;
                }

                if cfg.hang_fixture.as_deref() == Some(fixture.fixture_id.as_str()) {
                    eprintln!(
                        "antelope-compat-mock simulating hang ({}ms) on '{}'",
                        cfg.hang_ms, fixture.fixture_id
                    );
                    thread::sleep(Duration::from_millis(cfg.hang_ms));
                }

                if cfg.crash_fixture.as_deref() == Some(fixture.fixture_id.as_str()) {
                    eprintln!(
                        "antelope-compat-mock simulated crash on fixture '{}'",
                        fixture.fixture_id
                    );
                    return ExitCode::from(42);
                }

                let (mut status, mut output_bytes, mut diagnostic) = match fixture.harness {
                    HarnessKind::SoftFloatV1 => execute_softfloat_v1(&fixture.input_bytes),
                    other => (
                        OracleStatus::Ok,
                        deterministic_mock_output(other, &fixture.input_bytes),
                        Some(format!("{}:{}", cfg.oracle_name, other.wire_name())),
                    ),
                };

                if cfg.reject_fixture.as_deref() == Some(fixture.fixture_id.as_str()) {
                    status = OracleStatus::Rejected;
                    output_bytes.clear();
                    diagnostic = Some("simulated rejection".into());
                } else if cfg.corrupt_fixture.as_deref() == Some(fixture.fixture_id.as_str())
                    && !output_bytes.is_empty()
                {
                    let idx = cfg.corrupt_offset.min(output_bytes.len() - 1);
                    output_bytes[idx] ^= 0x01;
                }

                let response = OracleResponse {
                    harness: fixture.harness,
                    fixture_id: fixture.fixture_id,
                    status,
                    output_bytes,
                    diagnostic,
                };
                let reply = WireEnvelope::from_response(request_id, &response);
                if let Err(err) = write_frame(&mut writer, &reply, DEFAULT_MAX_FRAME_BYTES) {
                    eprintln!("antelope-compat-mock write error: {err}");
                    return ExitCode::from(1);
                }
            }
            WireEnvelope::Shutdown => {
                return ExitCode::SUCCESS;
            }
            other => {
                let _ = write_frame(
                    &mut writer,
                    &WireEnvelope::Error {
                        request_id: None,
                        code: WireErrorCode::InvalidRequest,
                        message: format!("unexpected client frame: {other:?}"),
                    },
                    DEFAULT_MAX_FRAME_BYTES,
                );
            }
        }
    }
}

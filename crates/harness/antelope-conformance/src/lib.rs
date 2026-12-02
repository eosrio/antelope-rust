//! Out-of-process IPC conformance oracle boundary for cross-client testing.
//!
//! # Strict License Isolation (`EOS VM License v1.0` Clause 3)
//! This crate NEVER links `eos-vm` or Spring C++ in-process. The reference C++
//! conformance worker (`antelope-compat-cpp`) lives in a separate repository and
//! communicates exclusively across an OS process boundary (length-prefixed frames
//! over stdin/stdout pipes or Unix domain sockets).
//!
//! Covers the 6 language-neutral conformance harnesses defined in `PLAN.md`:
//! `codec_v1`, `softfloat_v1`, `wasm_validate_v1`, `host_fn_v1`, `trx_v1`, and
//! `block_finality_v1`.

pub mod protocol;
pub mod runner;
pub mod softfloat_codec;
pub mod subprocess;

pub use protocol::{
    FRAME_HEADER_LEN, PROTOCOL_MAGIC, PROTOCOL_VERSION, WireCodec, WireEnvelope, WireErrorCode,
};
pub use runner::{
    DifferentialRunner, DivergenceReport, FixtureExecutionError, HarnessStats, OracleClient,
    SuiteReport,
};
pub use softfloat_codec::{RustSoftFloatOracle, SoftFloatOpcode, execute_softfloat_v1};
pub use subprocess::SubprocessOracle;

use antelope_primitives::Checksum256;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default maximum IPC frame size (64 MiB — exceeds Spring's 20 MiB max WASM module limit).
pub const DEFAULT_MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Default per-fixture IPC timeout in milliseconds.
pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 30_000;

/// Exhaustive enumeration of the 6 cross-client conformance harnesses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum HarnessKind {
    /// `fc::raw` binary codec, ABI, and snapshot section serialization fixtures.
    CodecV1,
    /// Berkeley SoftFloat 3e (8086-SSE) 58-op + 128-bit builtin bitwise/sNaN fixtures.
    SoftFloatV1,
    /// WebAssembly `setcode` vs. `apply` validation, parser relaxations, and `wasm_config` limits.
    WasmValidateV1,
    /// Individual `env.*` host-function semantics, pointer bounds, and error-code fixtures.
    HostFnV1,
    /// Single-transaction execution, RAM accounting, authorization, and nested undo fixtures.
    TrxV1,
    /// Block header, receipt merkle, Savanna QC, and two-chain finality transition fixtures.
    BlockFinalityV1,
}

impl HarnessKind {
    /// All 6 conformance harnesses in leaf-to-node order.
    pub const ALL: [Self; 6] = [
        Self::CodecV1,
        Self::SoftFloatV1,
        Self::WasmValidateV1,
        Self::HostFnV1,
        Self::TrxV1,
        Self::BlockFinalityV1,
    ];

    /// Stable wire identifier used in IPC frames and fixture directory layouts.
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::CodecV1 => "codec_v1",
            Self::SoftFloatV1 => "softfloat_v1",
            Self::WasmValidateV1 => "wasm_validate_v1",
            Self::HostFnV1 => "host_fn_v1",
            Self::TrxV1 => "trx_v1",
            Self::BlockFinalityV1 => "block_finality_v1",
        }
    }

    /// Parses a wire identifier back into a [`HarnessKind`].
    #[must_use]
    pub fn from_wire_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|kind| kind.wire_name() == name)
    }
}

/// Configuration for launching or connecting to an out-of-process oracle worker.
///
/// All worker paths/commands MUST be supplied dynamically via CLI arguments or
/// environment variables; no host-specific paths are hardcoded in this crate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcTransportConfig {
    /// Executable name or path for the external worker process (e.g. from `--oracle-bin`).
    pub worker_command: String,
    /// CLI arguments forwarded to the external worker process.
    pub worker_args: Vec<String>,
    /// Maximum allowed IPC frame payload size in bytes.
    pub max_frame_bytes: usize,
    /// Per-request execution timeout in milliseconds.
    pub request_timeout_ms: u64,
}

impl IpcTransportConfig {
    /// Creates a new transport config with safe default frame size and timeout bounds.
    #[must_use]
    pub fn new(worker_command: impl Into<String>, worker_args: Vec<String>) -> Self {
        Self {
            worker_command: worker_command.into(),
            worker_args,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            request_timeout_ms: DEFAULT_REQUEST_TIMEOUT_MS,
        }
    }
}

/// Language-neutral fixture request sent across the out-of-process IPC boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixtureEnvelope {
    /// Target conformance harness.
    pub harness: HarnessKind,
    /// Stable identifier (e.g., fixture filename or minimized corpus hash).
    pub fixture_id: String,
    /// Wire-encoded fixture input payload (Protobuf / embedded `fc::raw` bytes).
    pub input_bytes: Vec<u8>,
    /// Optional expected SHA-256 digest of the canonical output payload.
    pub expected_output_digest: Option<Checksum256>,
}

/// High-level execution disposition reported by an oracle worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OracleStatus {
    /// Fixture executed and produced canonical output bytes.
    Ok,
    /// Fixture was deterministically rejected by validation/consensus rules.
    Rejected,
    /// Contract execution trapped (e.g., OOB memory, call depth, unreachable).
    Trapped,
}

/// Wire response returned by a [`ConformanceOracle`] implementation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleResponse {
    /// Conformance harness that processed the fixture.
    pub harness: HarnessKind,
    /// Matching fixture identifier echoed back for framing correlation.
    pub fixture_id: String,
    /// Execution status category.
    pub status: OracleStatus,
    /// Canonical wire output bytes (e.g., serialized receipt, state diff, or float bits).
    pub output_bytes: Vec<u8>,
    /// Optional human-readable diagnostic message (never used as a consensus equality key).
    pub diagnostic: Option<String>,
}

/// Verdict returned when differentially comparing a reference and candidate response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DifferentialVerdict {
    /// Status and canonical output bytes matched identically.
    Matched,
    /// Consensus-relevant divergence detected; fixture should be minimized and archived.
    Diverged {
        /// Diagnostic summary of the mismatch.
        reason: String,
        /// Status reported by the reference oracle.
        reference_status: OracleStatus,
        /// Status reported by the candidate implementation.
        candidate_status: OracleStatus,
    },
}

/// Compares a reference oracle response (e.g., out-of-process Spring C++ worker)
/// against a candidate response (Rust implementation).
#[must_use]
pub fn compare_responses(
    reference: &OracleResponse,
    candidate: &OracleResponse,
) -> DifferentialVerdict {
    if reference.harness != candidate.harness {
        return DifferentialVerdict::Diverged {
            reason: format!(
                "harness mismatch: reference={} candidate={}",
                reference.harness.wire_name(),
                candidate.harness.wire_name()
            ),
            reference_status: reference.status,
            candidate_status: candidate.status,
        };
    }
    if reference.status != candidate.status {
        return DifferentialVerdict::Diverged {
            reason: format!(
                "status mismatch on fixture '{}': reference={:?} candidate={:?}",
                reference.fixture_id, reference.status, candidate.status
            ),
            reference_status: reference.status,
            candidate_status: candidate.status,
        };
    }
    if reference.output_bytes != candidate.output_bytes {
        return DifferentialVerdict::Diverged {
            reason: format!(
                "output bytes mismatch on fixture '{}': reference {} bytes vs candidate {} bytes",
                reference.fixture_id,
                reference.output_bytes.len(),
                candidate.output_bytes.len()
            ),
            reference_status: reference.status,
            candidate_status: candidate.status,
        };
    }
    DifferentialVerdict::Matched
}

/// Error returned by an out-of-process [`ConformanceOracle`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConformanceError {
    /// Requested harness is not supported by this oracle worker.
    #[error("harness '{}' is not supported by oracle '{oracle}'", .harness.wire_name())]
    UnsupportedHarness {
        /// Oracle implementation name.
        oracle: String,
        /// Requested harness kind.
        harness: HarnessKind,
    },
    /// IPC frame exceeded configured maximum byte limit.
    #[error("IPC frame size {actual} exceeds limit {limit}")]
    FrameTooLarge {
        /// Frame size in bytes.
        actual: usize,
        /// Configured limit in bytes.
        limit: usize,
    },
    /// Worker process failed to start, crashed, or closed the IPC pipe unexpectedly.
    #[error("oracle worker transport error: {0}")]
    Transport(String),
    /// Worker did not reply before `request_timeout_ms`.
    #[error("oracle worker timed out after {timeout_ms}ms on fixture '{fixture_id}'")]
    Timeout {
        /// Fixture that timed out.
        fixture_id: String,
        /// Configured timeout duration.
        timeout_ms: u64,
    },
}

/// Phase 0.5 frozen trait for executing conformance fixtures across an IPC boundary.
///
/// Both the external out-of-process C++ Spring worker adapter and the in-repo Rust
/// target adapter implement this trait so differential runners treat them uniformly.
pub trait ConformanceOracle: Send + Sync {
    /// Human-readable identifier (e.g., `"spring-ipc-v1.3.0-dev"` or `"antelope-rust"`).
    fn oracle_name(&self) -> &str;

    /// Subset of the 6 [`HarnessKind`]s implemented by this worker.
    fn supported_harnesses(&self) -> &[HarnessKind];

    /// Executes a single [`FixtureEnvelope`] and returns the canonical [`OracleResponse`].
    fn execute(&self, request: &FixtureEnvelope) -> Result<OracleResponse, ConformanceError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_six_harnesses_round_trip_wire_names() {
        assert_eq!(HarnessKind::ALL.len(), 6);
        let expected = [
            "codec_v1",
            "softfloat_v1",
            "wasm_validate_v1",
            "host_fn_v1",
            "trx_v1",
            "block_finality_v1",
        ];
        for (kind, name) in HarnessKind::ALL.into_iter().zip(expected) {
            assert_eq!(kind.wire_name(), name);
            assert_eq!(HarnessKind::from_wire_name(name), Some(kind));
        }
        assert_eq!(HarnessKind::from_wire_name("unknown_v9"), None);
    }

    #[test]
    fn differential_comparison_catches_status_and_payload_divergences() {
        let reference = OracleResponse {
            harness: HarnessKind::SoftFloatV1,
            fixture_id: "f32_min_snan_01".into(),
            status: OracleStatus::Ok,
            output_bytes: vec![0x01, 0x00, 0x80, 0x7f],
            diagnostic: Some("spring".into()),
        };
        let identical = OracleResponse {
            diagnostic: Some("rust-different-log-ignored".into()),
            ..reference.clone()
        };
        assert_eq!(
            compare_responses(&reference, &identical),
            DifferentialVerdict::Matched
        );

        let wrong_bytes = OracleResponse {
            output_bytes: vec![0x01, 0x00, 0xc0, 0x7f],
            ..reference.clone()
        };
        assert!(matches!(
            compare_responses(&reference, &wrong_bytes),
            DifferentialVerdict::Diverged { .. }
        ));

        let wrong_status = OracleResponse {
            status: OracleStatus::Trapped,
            ..reference.clone()
        };
        assert!(matches!(
            compare_responses(&reference, &wrong_status),
            DifferentialVerdict::Diverged {
                reference_status: OracleStatus::Ok,
                candidate_status: OracleStatus::Trapped,
                ..
            }
        ));
    }
}

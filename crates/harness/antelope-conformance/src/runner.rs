//! Differential conformance runner and minimized divergence reporting across all 6 harnesses.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    ConformanceError, ConformanceOracle, DifferentialVerdict, FixtureEnvelope, HarnessKind,
    OracleResponse, OracleStatus, compare_responses,
};

const DIFF_CONTEXT_RADIUS: usize = 16;

/// Trait alias implemented for every [`ConformanceOracle`] client (in-process or subprocess).
pub trait OracleClient: ConformanceOracle {}

impl<T: ConformanceOracle + ?Sized> OracleClient for T {}

/// Minimized failure report emitted whenever two oracles diverge on a fixture
/// or violate a pinned `expected_output_digest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DivergenceReport {
    /// Harness that detected the divergence.
    pub harness: HarnessKind,
    /// Stable fixture identifier.
    pub fixture_id: String,
    /// Human-readable summary of the mismatch.
    pub reason: String,
    /// Identifier of the reference oracle (e.g., `"spring-ipc-v1.3.0-dev"`).
    pub reference_oracle: String,
    /// Identifier of the candidate oracle (e.g., `"antelope-rust"`).
    pub candidate_oracle: String,
    /// Status returned by the reference oracle.
    pub reference_status: OracleStatus,
    /// Status returned by the candidate oracle.
    pub candidate_status: OracleStatus,
    /// Byte length of the fixture input.
    pub input_len: usize,
    /// Lowercase SHA-256 hex digest of the fixture input bytes.
    pub input_sha256: String,
    /// Byte length of the reference output.
    pub reference_output_len: usize,
    /// Byte length of the candidate output.
    pub candidate_output_len: usize,
    /// Lowercase SHA-256 hex digest of the reference output bytes.
    pub reference_output_sha256: String,
    /// Lowercase SHA-256 hex digest of the candidate output bytes.
    pub candidate_output_sha256: String,
    /// Zero-based byte offset of the first differing output byte (if payloads differ).
    pub first_diff_offset: Option<usize>,
    /// Reference byte value at `first_diff_offset`, if within bounds.
    pub reference_byte: Option<u8>,
    /// Candidate byte value at `first_diff_offset`, if within bounds.
    pub candidate_byte: Option<u8>,
    /// Minimized hex context window around `first_diff_offset` from reference output.
    pub reference_window_hex: String,
    /// Minimized hex context window around `first_diff_offset` from candidate output.
    pub candidate_window_hex: String,
    /// Optional reference diagnostic message (informational only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_diagnostic: Option<String>,
    /// Optional candidate diagnostic message (informational only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_diagnostic: Option<String>,
}

impl DivergenceReport {
    /// Serializes this minimized failure report as pretty-printed JSON suitable
    /// for CI artifact upload and regression archiving.
    pub fn to_pretty_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

/// Transport or execution error encountered while running a single fixture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixtureExecutionError {
    /// Target harness.
    pub harness: HarnessKind,
    /// Fixture identifier.
    pub fixture_id: String,
    /// Oracle that raised the error.
    pub oracle_name: String,
    /// Formatted error string.
    pub error: String,
}

/// Per-harness pass/fail tally inside [`SuiteReport`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessStats {
    /// Total fixtures attempted for this harness.
    pub total: usize,
    /// Fixtures where reference and candidate matched identically.
    pub matched: usize,
    /// Fixtures where consensus-relevant divergence occurred.
    pub diverged: usize,
    /// Fixtures that failed with transport/timeout/unsupported errors.
    pub errors: usize,
}

/// Aggregate result of running a conformance suite across two [`OracleClient`]s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiteReport {
    /// Reference oracle identifier.
    pub reference_oracle: String,
    /// Candidate oracle identifier.
    pub candidate_oracle: String,
    /// Total fixtures executed.
    pub total: usize,
    /// Total fixtures matched.
    pub matched: usize,
    /// Total fixtures diverged.
    pub diverged: usize,
    /// Total fixtures that errored (transport/timeout/unsupported).
    pub errors: usize,
    /// Per-harness breakdown across all executed harnesses.
    pub by_harness: BTreeMap<HarnessKind, HarnessStats>,
    /// Minimized reports for every detected divergence.
    pub divergences: Vec<DivergenceReport>,
    /// Details for every transport/timeout/unsupported error.
    pub execution_errors: Vec<FixtureExecutionError>,
}

impl SuiteReport {
    /// Returns `true` iff every fixture matched with zero divergences and zero errors.
    #[must_use]
    pub fn all_passed(&self) -> bool {
        self.total > 0 && self.diverged == 0 && self.errors == 0 && self.matched == self.total
    }
}

/// Differential harness runner comparing a reference [`OracleClient`] (e.g., out-of-process
/// Spring C++ worker) against a candidate [`OracleClient`] (e.g., Rust implementation).
pub struct DifferentialRunner<'a> {
    reference: &'a dyn ConformanceOracle,
    candidate: &'a dyn ConformanceOracle,
}

impl<'a> DifferentialRunner<'a> {
    /// Creates a new differential runner comparing `reference` and `candidate`.
    #[must_use]
    pub fn new(reference: &'a dyn ConformanceOracle, candidate: &'a dyn ConformanceOracle) -> Self {
        Self {
            reference,
            candidate,
        }
    }

    /// Executes a single fixture against both oracles and returns `Ok(None)` on exact match,
    /// `Ok(Some(DivergenceReport))` on consensus divergence, or `Err(FixtureExecutionError)`
    /// on transport/timeout/unsupported-harness error.
    pub fn run_fixture(
        &self,
        fixture: &FixtureEnvelope,
    ) -> Result<Option<DivergenceReport>, FixtureExecutionError> {
        let ref_resp = self
            .reference
            .execute(fixture)
            .map_err(|err| make_exec_err(fixture, self.reference.oracle_name(), err))?;
        let cand_resp = self
            .candidate
            .execute(fixture)
            .map_err(|err| make_exec_err(fixture, self.candidate.oracle_name(), err))?;

        if let DifferentialVerdict::Diverged { reason, .. } =
            compare_responses(&ref_resp, &cand_resp)
        {
            return Ok(Some(build_divergence_report(
                fixture,
                self.reference.oracle_name(),
                self.candidate.oracle_name(),
                &ref_resp,
                &cand_resp,
                reason,
            )));
        }

        if let Some(expected_digest) = fixture.expected_output_digest {
            let actual_digest = sha256_bytes(&cand_resp.output_bytes);
            if actual_digest != expected_digest.0 {
                let reason = format!(
                    "expected_output_digest mismatch on fixture '{}': expected {}, both oracles produced {}",
                    fixture.fixture_id,
                    hex::encode(expected_digest.0),
                    hex::encode(actual_digest)
                );
                return Ok(Some(build_divergence_report(
                    fixture,
                    self.reference.oracle_name(),
                    self.candidate.oracle_name(),
                    &ref_resp,
                    &cand_resp,
                    reason,
                )));
            }
        }

        Ok(None)
    }

    /// Executes all `fixtures` in order, collecting per-harness tallies and minimized
    /// failure reports for every divergence or transport error.
    #[must_use]
    pub fn run_suite(&self, fixtures: &[FixtureEnvelope]) -> SuiteReport {
        let mut report = SuiteReport {
            reference_oracle: self.reference.oracle_name().to_owned(),
            candidate_oracle: self.candidate.oracle_name().to_owned(),
            total: fixtures.len(),
            matched: 0,
            diverged: 0,
            errors: 0,
            by_harness: BTreeMap::new(),
            divergences: Vec::new(),
            execution_errors: Vec::new(),
        };

        for fixture in fixtures {
            let stats = report.by_harness.entry(fixture.harness).or_default();
            stats.total += 1;

            match self.run_fixture(fixture) {
                Ok(None) => {
                    report.matched += 1;
                    stats.matched += 1;
                }
                Ok(Some(divergence)) => {
                    report.diverged += 1;
                    stats.diverged += 1;
                    report.divergences.push(divergence);
                }
                Err(exec_err) => {
                    report.errors += 1;
                    stats.errors += 1;
                    report.execution_errors.push(exec_err);
                }
            }
        }

        report
    }
}

fn make_exec_err(
    fixture: &FixtureEnvelope,
    oracle_name: &str,
    err: ConformanceError,
) -> FixtureExecutionError {
    FixtureExecutionError {
        harness: fixture.harness,
        fixture_id: fixture.fixture_id.clone(),
        oracle_name: oracle_name.to_owned(),
        error: err.to_string(),
    }
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn first_diff_offset(a: &[u8], b: &[u8]) -> Option<usize> {
    for (idx, (lhs, rhs)) in a.iter().zip(b.iter()).enumerate() {
        if lhs != rhs {
            return Some(idx);
        }
    }
    if a.len() != b.len() {
        Some(a.len().min(b.len()))
    } else {
        None
    }
}

fn context_window_hex(bytes: &[u8], offset: Option<usize>) -> String {
    let Some(pos) = offset else {
        let end = bytes.len().min(DIFF_CONTEXT_RADIUS * 2);
        return hex::encode(&bytes[..end]);
    };
    let start = pos.saturating_sub(DIFF_CONTEXT_RADIUS).min(bytes.len());
    let end = pos.saturating_add(DIFF_CONTEXT_RADIUS).min(bytes.len());
    hex::encode(&bytes[start..end])
}

fn build_divergence_report(
    fixture: &FixtureEnvelope,
    reference_oracle: &str,
    candidate_oracle: &str,
    ref_resp: &OracleResponse,
    cand_resp: &OracleResponse,
    reason: String,
) -> DivergenceReport {
    let diff_offset = first_diff_offset(&ref_resp.output_bytes, &cand_resp.output_bytes);
    DivergenceReport {
        harness: fixture.harness,
        fixture_id: fixture.fixture_id.clone(),
        reason,
        reference_oracle: reference_oracle.to_owned(),
        candidate_oracle: candidate_oracle.to_owned(),
        reference_status: ref_resp.status,
        candidate_status: cand_resp.status,
        input_len: fixture.input_bytes.len(),
        input_sha256: hex::encode(sha256_bytes(&fixture.input_bytes)),
        reference_output_len: ref_resp.output_bytes.len(),
        candidate_output_len: cand_resp.output_bytes.len(),
        reference_output_sha256: hex::encode(sha256_bytes(&ref_resp.output_bytes)),
        candidate_output_sha256: hex::encode(sha256_bytes(&cand_resp.output_bytes)),
        first_diff_offset: diff_offset,
        reference_byte: diff_offset.and_then(|i| ref_resp.output_bytes.get(i).copied()),
        candidate_byte: diff_offset.and_then(|i| cand_resp.output_bytes.get(i).copied()),
        reference_window_hex: context_window_hex(&ref_resp.output_bytes, diff_offset),
        candidate_window_hex: context_window_hex(&cand_resp.output_bytes, diff_offset),
        reference_diagnostic: ref_resp.diagnostic.clone(),
        candidate_diagnostic: cand_resp.diagnostic.clone(),
    }
}

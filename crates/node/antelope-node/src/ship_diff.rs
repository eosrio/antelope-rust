//! Dual-client Spring vs. Rust SHiP v1 live shadow comparator (`antelope-node ship diff`).
//!
//! Connects concurrently to two Spring `state_history_plugin`-compatible WebSocket endpoints
//! (a reference Spring `nodeos` and an `antelope-node` shadow) through the pure-Rust
//! [`ShipWsClient`], then:
//!
//! 1. validates that both serve the same `chain_id` and that their available block ranges
//!    (from `get_status_result_v1`, or `get_status_result_v0` with `--no-finality`) overlap
//!    for every requested stream;
//! 2. streams the same `get_blocks_request_v1` (or `v0`) window from both with independent
//!    `max_messages_in_flight` credit windows and batched `get_blocks_ack_request_v0` acks;
//! 3. aligns results by `this_block.block_num` and compares every aligned block
//!    byte-for-byte across `this_block`, `prev_block`, `block`, `traces`, `deltas`, and
//!    `finality_data`, recording the exact first differing byte offset, length delta, and
//!    SHA-256 of both sides on any mismatch;
//! 4. records per-endpoint latency / throughput telemetry.
//!
//! `head` and `last_irreversible` inside each `get_blocks_result` are deliberately excluded
//! from the comparison: they describe each node's *current* tip at emission time and are
//! expected to differ between two independently-running nodes.
//!
//! Exit-code contract (CI / `fleet-router` soak-gate ready): [`ShipDiffReport::exit_code`]
//! returns `0` when zero divergences were found and `1` otherwise; the CLI exits `2` on any
//! operational error (unreachable endpoint, `chain_id` mismatch, no range overlap, timeout).
//!
//! Memory is bounded: each endpoint is credit-limited by `max_in_flight`, the per-endpoint
//! hand-off channel is bounded, and the comparator stops draining an endpoint that is more
//! than a fixed window ahead of the other (propagating backpressure to that server).

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use antelope_primitives::Checksum256;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::ship_server::{
    BlockPosition, GetBlocksRequestV0, GetBlocksRequestV1, GetBlocksResultV0, GetBlocksResultV1,
    GetStatusResultV0, GetStatusResultV1, ShipError, ShipLargeBytes, ShipReceivedResult,
    ShipRequest, ShipResult, ShipWsClient,
};

/// Default per-endpoint `max_messages_in_flight` credit window.
pub const DEFAULT_SHIP_DIFF_MAX_IN_FLIGHT: u32 = 32;

/// Default per-operation socket timeout.
pub const DEFAULT_SHIP_DIFF_TIMEOUT: Duration = Duration::from_secs(30);

/// Default maximum accepted incoming SHiP frame size (`256 MiB`; genesis-era deltas are large).
/// A message above it is spilled to a temp file instead of memory (PRR-061).
pub const DEFAULT_SHIP_DIFF_MAX_FRAME_BYTES: usize = 256 * 1024 * 1024;

/// Default maximum accepted reassembled SHiP message size (`64 GiB`). Messages above
/// [`ShipDiffConfig::max_frame_bytes`] (such as Spring's initial full-state entry, sent as one
/// fragmented message) are spilled to the OS temp directory and compared from there.
pub const DEFAULT_SHIP_DIFF_MAX_MESSAGE_BYTES: u64 = 64 * 1024 * 1024 * 1024;

/// Default cap on fully-detailed [`BlockDivergence`] entries retained in the report.
pub const DEFAULT_SHIP_DIFF_MAX_REPORTED: usize = 1_000;

/// Compared field names, in wire order.
pub const SHIP_DIFF_FIELDS: [&str; 6] = [
    "this_block",
    "prev_block",
    "block",
    "traces",
    "deltas",
    "finality_data",
];

/// Which of the two compared endpoints a value refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ShipDiffSide {
    /// Reference Spring `nodeos` endpoint (`--spring`).
    Spring,
    /// `antelope-node` shadow endpoint (`--rust`).
    Rust,
}

impl fmt::Display for ShipDiffSide {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Spring => "spring",
            Self::Rust => "rust",
        })
    }
}

/// Half-open block range `[begin, end)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BlockRange {
    /// Inclusive first block number.
    pub begin: u32,
    /// Exclusive one-past-last block number.
    pub end: u32,
}

impl BlockRange {
    /// Returns `true` when the range contains no blocks.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.begin >= self.end
    }

    /// Number of blocks in the range.
    #[must_use]
    pub const fn len(&self) -> u32 {
        self.end.saturating_sub(self.begin)
    }

    /// Intersection of two half-open ranges (possibly empty).
    #[must_use]
    pub fn intersect(&self, other: &Self) -> Self {
        Self {
            begin: self.begin.max(other.begin),
            end: self.end.min(other.end),
        }
    }
}

impl fmt::Display for BlockRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}, {})", self.begin, self.end)
    }
}

/// Errors returned by [`run_ship_diff`] (all map to CLI exit code `2`).
#[derive(Debug, Error)]
pub enum ShipDiffError {
    /// Endpoint URL could not be parsed or resolved.
    #[error("invalid {side} SHiP endpoint URL '{url}': {reason}")]
    InvalidUrl {
        /// Endpoint side.
        side: ShipDiffSide,
        /// Offending URL.
        url: String,
        /// Human-readable reason.
        reason: String,
    },
    /// Transport / protocol failure talking to one endpoint.
    #[error("{side} SHiP endpoint error: {source}")]
    Endpoint {
        /// Endpoint side.
        side: ShipDiffSide,
        /// Underlying SHiP client error.
        #[source]
        source: ShipError,
    },
    /// Endpoint returned a result variant that does not match the request.
    #[error("{side} SHiP endpoint returned an unexpected result: {detail}")]
    UnexpectedResult {
        /// Endpoint side.
        side: ShipDiffSide,
        /// Description of the unexpected result.
        detail: String,
    },
    /// The two endpoints serve different chains.
    #[error("chain_id mismatch: spring={spring} rust={rust}")]
    ChainIdMismatch {
        /// Spring endpoint chain ID.
        spring: Checksum256,
        /// Rust endpoint chain ID.
        rust: Checksum256,
    },
    /// The endpoints' available ranges for the requested streams do not overlap.
    #[error(
        "no overlapping available block range for the requested streams: spring {spring} rust {rust}"
    )]
    NoOverlap {
        /// Spring endpoint available range.
        spring: BlockRange,
        /// Rust endpoint available range.
        rust: BlockRange,
    },
    /// The requested start block is outside the overlapping available range.
    #[error("requested range {requested} starts outside the overlapping available range {overlap}")]
    RangeOutsideOverlap {
        /// Requested range.
        requested: BlockRange,
        /// Overlapping available range.
        overlap: BlockRange,
    },
    /// The two streams stopped lining up by block number beyond the comparison window.
    #[error(
        "streams misaligned: {spring_pending} spring and {rust_pending} rust blocks pending without a match"
    )]
    Misaligned {
        /// Pending unmatched Spring frames.
        spring_pending: usize,
        /// Pending unmatched Rust frames.
        rust_pending: usize,
    },
    /// Invalid comparator configuration.
    #[error("invalid ship diff configuration: {0}")]
    Config(String),
}

/// Configuration for [`run_ship_diff`].
#[derive(Debug, Clone)]
pub struct ShipDiffConfig {
    /// Reference Spring SHiP endpoint (`ws://HOST:PORT`).
    pub spring_url: String,
    /// `antelope-node` SHiP endpoint (`ws://HOST:PORT`).
    pub rust_url: String,
    /// Inclusive first block (default: first block of the overlapping available range).
    pub start: Option<u32>,
    /// Exclusive end block (SHiP `end_block_num` semantics; default: end of overlap).
    /// May exceed the current overlap to tail live blocks as they are produced.
    pub end: Option<u32>,
    /// Number of blocks to compare from `start` (mutually exclusive with `end`).
    pub count: Option<u32>,
    /// Only stream blocks at or below each endpoint's LIB.
    pub irreversible_only: bool,
    /// Request and compare `signed_block` bytes.
    pub fetch_block: bool,
    /// Request and compare `transaction_trace[]` bytes.
    pub fetch_traces: bool,
    /// Request and compare `table_delta[]` bytes.
    pub fetch_deltas: bool,
    /// Request and compare Savanna `finality_data` bytes (`v1` only).
    pub fetch_finality_data: bool,
    /// Use `get_status_request_v0` / `get_blocks_request_v0` (pre-Savanna peers).
    pub no_finality: bool,
    /// Per-endpoint `max_messages_in_flight` credit window.
    pub max_in_flight: u32,
    /// Stop at the first divergent block.
    pub fail_fast: bool,
    /// Per-operation socket timeout (connect, handshake, each receive).
    pub timeout: Duration,
    /// Maximum accepted incoming SHiP frame size, and the largest message kept in memory:
    /// larger fragmented messages are spilled to a temp file (PRR-061).
    pub max_frame_bytes: usize,
    /// Maximum accepted reassembled message size (spilled to disk above `max_frame_bytes`).
    pub max_message_bytes: u64,
    /// Cap on fully-detailed divergences kept in the report (counts are always exact).
    pub max_reported_divergences: usize,
}

impl ShipDiffConfig {
    /// Creates a configuration comparing all streams with production defaults.
    #[must_use]
    pub fn new(spring_url: impl Into<String>, rust_url: impl Into<String>) -> Self {
        Self {
            spring_url: spring_url.into(),
            rust_url: rust_url.into(),
            start: None,
            end: None,
            count: None,
            irreversible_only: false,
            fetch_block: true,
            fetch_traces: true,
            fetch_deltas: true,
            fetch_finality_data: true,
            no_finality: false,
            max_in_flight: DEFAULT_SHIP_DIFF_MAX_IN_FLIGHT,
            fail_fast: false,
            timeout: DEFAULT_SHIP_DIFF_TIMEOUT,
            max_frame_bytes: DEFAULT_SHIP_DIFF_MAX_FRAME_BYTES,
            max_message_bytes: DEFAULT_SHIP_DIFF_MAX_MESSAGE_BYTES,
            max_reported_divergences: DEFAULT_SHIP_DIFF_MAX_REPORTED,
        }
    }

    const fn wants_finality(&self) -> bool {
        self.fetch_finality_data && !self.no_finality
    }

    fn validate(&self) -> Result<(), ShipDiffError> {
        if self.max_in_flight == 0 {
            return Err(ShipDiffError::Config("max_in_flight must be > 0".into()));
        }
        if self.max_frame_bytes == 0 {
            return Err(ShipDiffError::Config("max_frame_bytes must be > 0".into()));
        }
        if self.max_message_bytes < self.max_frame_bytes as u64 {
            return Err(ShipDiffError::Config(
                "max_message_bytes must be >= max_frame_bytes".into(),
            ));
        }
        if self.timeout.is_zero() {
            return Err(ShipDiffError::Config("timeout must be > 0".into()));
        }
        if self.count.is_some() && self.end.is_some() {
            return Err(ShipDiffError::Config(
                "count and end are mutually exclusive".into(),
            ));
        }
        if self.count == Some(0) {
            return Err(ShipDiffError::Config("count must be > 0".into()));
        }
        if !(self.fetch_block || self.fetch_traces || self.fetch_deltas || self.wants_finality()) {
            return Err(ShipDiffError::Config(
                "at least one of fetch_block / fetch_traces / fetch_deltas / fetch_finality_data must be enabled".into(),
            ));
        }
        Ok(())
    }
}

/// Byte-level difference in one compared field of one block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldDiff {
    /// Field name (one of [`SHIP_DIFF_FIELDS`]).
    pub field: String,
    /// Spring byte length (`None` when the optional field / block was absent).
    pub spring_len: Option<u64>,
    /// Rust byte length (`None` when the optional field / block was absent).
    pub rust_len: Option<u64>,
    /// `rust_len - spring_len` (absent counts as `0`).
    pub len_delta: i64,
    /// First differing byte offset (`None` when exactly one side is absent).
    pub first_diff_offset: Option<u64>,
    /// Lowercase hex SHA-256 of the Spring bytes.
    pub spring_sha256: Option<String>,
    /// Lowercase hex SHA-256 of the Rust bytes.
    pub rust_sha256: Option<String>,
}

/// One block whose aligned SHiP results differ.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockDivergence {
    /// Aligned block number.
    pub block_num: u32,
    /// Spring `this_block.block_id`.
    pub spring_block_id: Option<Checksum256>,
    /// Rust `this_block.block_id`.
    pub rust_block_id: Option<Checksum256>,
    /// Set when one endpoint never delivered this block at all.
    pub missing_on: Option<ShipDiffSide>,
    /// Every differing field, in wire order.
    pub fields: Vec<FieldDiff>,
}

/// Per-endpoint connection, status, latency, and throughput telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EndpointTelemetry {
    /// Endpoint URL as configured.
    pub url: String,
    /// Resolved socket address.
    pub resolved_addr: String,
    /// TCP connect + RFC 6455 upgrade + ABI frame time.
    pub connect_ms: f64,
    /// `get_status_request` round-trip time.
    pub status_rtt_ms: f64,
    /// SHA-256 of the initial SHiP ABI JSON text frame.
    pub abi_sha256: String,
    /// Head block number reported by `get_status_result`.
    pub head_block_num: u32,
    /// Head block ID reported by `get_status_result`.
    pub head_block_id: Checksum256,
    /// LIB block number reported by `get_status_result`.
    pub last_irreversible_block_num: u32,
    /// Available range for the requested streams.
    pub available: BlockRange,
    /// `get_blocks_result` messages consumed by the comparator.
    pub messages: u64,
    /// Sum of compared payload bytes (`block` + `traces` + `deltas` + `finality_data`).
    pub payload_bytes: u64,
    /// Fork rewinds observed (`this_block.block_num` went backwards).
    pub rewinds: u64,
    /// Time from `get_blocks_request` to the first result.
    pub first_block_ms: Option<f64>,
    /// Mean gap between consecutive results.
    pub mean_inter_arrival_ms: Option<f64>,
    /// Maximum gap between consecutive results.
    pub max_inter_arrival_ms: Option<f64>,
    /// Time from `get_blocks_request` to the last consumed result.
    pub stream_secs: f64,
    /// Consumed results per second.
    pub blocks_per_sec: f64,
    /// Consumed payload MiB per second.
    pub mib_per_sec: f64,
}

/// Complete comparator report (serializable to the `--json-out` JSON schema).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShipDiffReport {
    /// Report schema identifier.
    pub schema: String,
    /// Shared chain ID.
    pub chain_id: Checksum256,
    /// `true` when both initial SHiP ABI JSON frames are byte-identical.
    pub abi_identical: bool,
    /// `"v1"` (Savanna, finality-aware) or `"v0"` (`--no-finality`).
    pub protocol: String,
    /// Overlapping available range for the requested streams at status time.
    pub overlap: BlockRange,
    /// Requested comparison range.
    pub range: BlockRange,
    /// `irreversible_only` request flag.
    pub irreversible_only: bool,
    /// `fetch_block` request flag.
    pub fetch_block: bool,
    /// `fetch_traces` request flag.
    pub fetch_traces: bool,
    /// `fetch_deltas` request flag.
    pub fetch_deltas: bool,
    /// `fetch_finality_data` request flag (always `false` with `v0`).
    pub fetch_finality_data: bool,
    /// Aligned blocks compared (including unmatched ones).
    pub blocks_compared: u64,
    /// Aligned blocks with zero differing fields.
    pub blocks_identical: u64,
    /// Blocks with at least one differing field.
    pub divergent_blocks: u64,
    /// Blocks delivered by exactly one endpoint.
    pub unmatched_blocks: u64,
    /// Detailed divergences (capped at `max_reported_divergences`).
    pub divergences: Vec<BlockDivergence>,
    /// `true` when `divergences` was capped.
    pub divergences_truncated: bool,
    /// Divergent-block count per field name.
    pub field_divergence_counts: BTreeMap<String, u64>,
    /// Total bytes compared across both endpoints.
    pub bytes_compared: u64,
    /// `true` when `--fail-fast` stopped the run at the first divergence.
    pub aborted_fail_fast: bool,
    /// Mean `rust_arrival - spring_arrival` per aligned block (positive = Rust later).
    pub arrival_skew_ms_mean: Option<f64>,
    /// Maximum absolute arrival skew per aligned block.
    pub arrival_skew_ms_max_abs: Option<f64>,
    /// Spring endpoint telemetry.
    pub spring: EndpointTelemetry,
    /// Rust endpoint telemetry.
    pub rust: EndpointTelemetry,
    /// Wall-clock duration of the whole run.
    pub elapsed_ms: f64,
}

/// JSON report schema identifier shared with the upstream `fleet-router` shadow tee.
pub const SHIP_DIFF_REPORT_SCHEMA: &str = "antelope-ship-diff/v1";

impl ShipDiffReport {
    /// `true` when zero divergences (including unmatched blocks) were found.
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.divergent_blocks == 0
    }

    /// Process exit code: `0` = clean, `1` = at least one divergence.
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        if self.is_clean() { 0 } else { 1 }
    }

    /// Human-readable multi-line summary.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut out = format!(
            "SHIP DIFF ({protocol}) chain_id={chain}\n\
             range:            {range} (overlap {overlap})\n\
             streams:          block={b} traces={t} deltas={d} finality_data={f} irreversible_only={irr}\n\
             blocks_compared:  {cmp}\n\
             blocks_identical: {ident}\n\
             divergent_blocks: {div} (unmatched {unm})\n\
             bytes_compared:   {bytes}\n\
             abi_identical:    {abi}\n",
            protocol = self.protocol,
            chain = self.chain_id,
            range = self.range,
            overlap = self.overlap,
            b = self.fetch_block,
            t = self.fetch_traces,
            d = self.fetch_deltas,
            f = self.fetch_finality_data,
            irr = self.irreversible_only,
            cmp = self.blocks_compared,
            ident = self.blocks_identical,
            div = self.divergent_blocks,
            unm = self.unmatched_blocks,
            bytes = self.bytes_compared,
            abi = self.abi_identical,
        );
        for (side, t) in [("spring", &self.spring), ("rust", &self.rust)] {
            out.push_str(&format!(
                "{side:<6} head=#{} lib=#{} msgs={} bytes={} first={:.1}ms rate={:.1} blk/s {:.2} MiB/s rewinds={}\n",
                t.head_block_num,
                t.last_irreversible_block_num,
                t.messages,
                t.payload_bytes,
                t.first_block_ms.unwrap_or(0.0),
                t.blocks_per_sec,
                t.mib_per_sec,
                t.rewinds,
            ));
        }
        for d in self.divergences.iter().take(20) {
            for f in &d.fields {
                out.push_str(&format!(
                    "DIVERGENCE block #{} field={} offset={} spring_len={} rust_len={} spring_sha256={} rust_sha256={}\n",
                    d.block_num,
                    f.field,
                    f.first_diff_offset
                        .map_or_else(|| "-".to_string(), |o| o.to_string()),
                    f.spring_len.map_or_else(|| "absent".to_string(), |l| l.to_string()),
                    f.rust_len.map_or_else(|| "absent".to_string(), |l| l.to_string()),
                    f.spring_sha256.as_deref().unwrap_or("-"),
                    f.rust_sha256.as_deref().unwrap_or("-"),
                ));
            }
        }
        if self.divergences.len() > 20 || self.divergences_truncated {
            out.push_str("... (see --json-out for the complete divergence list)\n");
        }
        if self.aborted_fail_fast {
            out.push_str("aborted: --fail-fast stopped at the first divergence\n");
        }
        out.push_str(if self.is_clean() {
            "RESULT: IDENTICAL"
        } else {
            "RESULT: DIVERGED"
        });
        out
    }
}

// ============================================================================
// Byte comparison helpers
// ============================================================================

/// Returns the first differing byte offset between `a` and `b` (`None` when identical).
///
/// When one slice is a strict prefix of the other, returns the shorter length.
#[must_use]
pub fn first_diff_offset(a: &[u8], b: &[u8]) -> Option<usize> {
    if a == b {
        return None;
    }
    const CHUNK: usize = 64;
    let common = a.len().min(b.len());
    let mut base = 0usize;
    for (ca, cb) in a[..common].chunks(CHUNK).zip(b[..common].chunks(CHUNK)) {
        if ca != cb {
            let pos = ca
                .iter()
                .zip(cb.iter())
                .position(|(x, y)| x != y)
                .unwrap_or(0);
            return Some(base + pos);
        }
        base += ca.len();
    }
    Some(common)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Compares one field; returns `Some(FieldDiff)` on any difference.
#[must_use]
pub fn diff_field(field: &str, spring: Option<&[u8]>, rust: Option<&[u8]>) -> Option<FieldDiff> {
    let offset = match (spring, rust) {
        (None, None) => return None,
        (Some(s), Some(r)) => Some(first_diff_offset(s, r)? as u64),
        _ => None,
    };
    let len = |v: Option<&[u8]>| v.map(|b| b.len() as u64);
    let spring_len = len(spring);
    let rust_len = len(rust);
    let len_delta = rust_len.unwrap_or(0) as i64 - spring_len.unwrap_or(0) as i64;
    Some(FieldDiff {
        field: field.to_string(),
        spring_len,
        rust_len,
        len_delta,
        first_diff_offset: offset,
        spring_sha256: spring.map(sha256_hex),
        rust_sha256: rust.map(sha256_hex),
    })
}

/// Exact `fc::raw` bytes of an optional `block_position` (`[present][u32 LE num][32-byte id]`).
fn encode_position(pos: Option<&BlockPosition>) -> Vec<u8> {
    let mut out = Vec::with_capacity(37);
    match pos {
        None => out.push(0),
        Some(p) => {
            out.push(1);
            out.extend_from_slice(&p.block_num.to_le_bytes());
            out.extend_from_slice(p.block_id.as_bytes());
        }
    }
    out
}

/// Compares two aligned `get_blocks_result` payloads field-by-field.
///
/// `None` for a side means that endpoint never delivered the block at all.
#[must_use]
pub fn compare_block_results(
    block_num: u32,
    spring: Option<&GetBlocksResultV1>,
    rust: Option<&GetBlocksResultV1>,
) -> Option<BlockDivergence> {
    let pos_bytes = |r: Option<&GetBlocksResultV1>, prev: bool| -> Option<Vec<u8>> {
        r.map(|r| {
            encode_position(if prev {
                r.base.prev_block.as_ref()
            } else {
                r.base.this_block.as_ref()
            })
        })
    };
    let s_this = pos_bytes(spring, false);
    let r_this = pos_bytes(rust, false);
    let s_prev = pos_bytes(spring, true);
    let r_prev = pos_bytes(rust, true);

    let pick = |r: Option<&GetBlocksResultV1>, field: usize| -> Option<Vec<u8>> {
        let r = r?;
        match field {
            2 => r.base.block.clone(),
            3 => r.base.traces.clone(),
            4 => r.base.deltas.clone(),
            _ => r.finality_data.clone(),
        }
    };

    let mut fields = Vec::new();
    if let Some(d) = diff_field(SHIP_DIFF_FIELDS[0], s_this.as_deref(), r_this.as_deref()) {
        fields.push(d);
    }
    if let Some(d) = diff_field(SHIP_DIFF_FIELDS[1], s_prev.as_deref(), r_prev.as_deref()) {
        fields.push(d);
    }
    for (idx, name) in SHIP_DIFF_FIELDS.iter().enumerate().skip(2) {
        let s = pick(spring, idx);
        let r = pick(rust, idx);
        if let Some(d) = diff_field(name, s.as_deref(), r.as_deref()) {
            fields.push(d);
        }
    }

    if fields.is_empty() {
        return None;
    }
    let block_id =
        |r: Option<&GetBlocksResultV1>| r.and_then(|r| r.base.this_block.map(|p| p.block_id));
    Some(BlockDivergence {
        block_num,
        spring_block_id: block_id(spring),
        rust_block_id: block_id(rust),
        missing_on: match (spring, rust) {
            (None, Some(_)) => Some(ShipDiffSide::Spring),
            (Some(_), None) => Some(ShipDiffSide::Rust),
            _ => None,
        },
        fields,
    })
}

fn payload_len(r: &GetBlocksResultV1) -> u64 {
    [
        r.base.block.as_ref(),
        r.base.traces.as_ref(),
        r.base.deltas.as_ref(),
        r.finality_data.as_ref(),
    ]
    .iter()
    .flatten()
    .map(|v| v.len() as u64)
    .sum()
}

// ============================================================================
// Endpoint resolution, connection, and status
// ============================================================================

/// Parses a `ws://HOST[:PORT][/]` SHiP endpoint URL into `(host, port)`.
///
/// `wss://` is rejected (the in-tree client speaks plain RFC 6455; terminate TLS upstream).
pub fn parse_ws_url(url: &str) -> Result<(String, u16), String> {
    let trimmed = url.trim();
    let rest = if let Some(r) = trimmed.strip_prefix("ws://") {
        r
    } else if trimmed.starts_with("wss://") {
        return Err("wss:// is not supported; point at a plain ws:// SHiP listener".into());
    } else if trimmed.contains("://") {
        return Err("scheme must be ws://".into());
    } else {
        trimmed
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if !(path.is_empty() || path == "/") {
        return Err(format!(
            "unsupported request path '{path}' (SHiP listens on '/')"
        ));
    }
    if authority.is_empty() {
        return Err("missing host".into());
    }
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        let close = after
            .find(']')
            .ok_or_else(|| "unterminated IPv6 literal".to_string())?;
        let host = &after[..close];
        let tail = &after[close + 1..];
        let port = match tail.strip_prefix(':') {
            Some(p) => p
                .parse::<u16>()
                .map_err(|_| format!("invalid port '{p}'"))?,
            None if tail.is_empty() => 80,
            None => return Err(format!("unexpected trailing '{tail}'")),
        };
        (host.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                p.parse::<u16>()
                    .map_err(|_| format!("invalid port '{p}'"))?,
            ),
            None => (authority.to_string(), 80),
        }
    };
    if host.is_empty() {
        return Err("missing host".into());
    }
    Ok((host, port))
}

async fn resolve(side: ShipDiffSide, url: &str) -> Result<SocketAddr, ShipDiffError> {
    let invalid = |reason: String| ShipDiffError::InvalidUrl {
        side,
        url: url.to_string(),
        reason,
    };
    let (host, port) = parse_ws_url(url).map_err(invalid)?;
    let mut addrs = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| invalid(format!("DNS resolution failed: {e}")))?;
    addrs
        .next()
        .ok_or_else(|| invalid("host resolved to zero addresses".into()))
}

struct OpenedEndpoint {
    client: ShipWsClient,
    abi_json: String,
    status: GetStatusResultV1,
    telemetry: EndpointTelemetry,
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1_000.0
}

async fn open_endpoint(
    side: ShipDiffSide,
    url: &str,
    cfg: &ShipDiffConfig,
) -> Result<OpenedEndpoint, ShipDiffError> {
    let endpoint = |source| ShipDiffError::Endpoint { side, source };
    let addr = resolve(side, url).await?;
    let t0 = Instant::now();
    let (mut client, abi_json) = ShipWsClient::connect(addr, cfg.timeout, cfg.max_frame_bytes)
        .await
        .map_err(endpoint)?;
    client.set_max_message_bytes(cfg.max_message_bytes);
    let connect_ms = ms(t0.elapsed());

    let t1 = Instant::now();
    let req = if cfg.no_finality {
        ShipRequest::GetStatusV0
    } else {
        ShipRequest::GetStatusV1
    };
    client.send_request(&req).await.map_err(endpoint)?;
    let status = match client.recv_result().await.map_err(endpoint)? {
        ShipResult::GetStatusV1(s) => s,
        ShipResult::GetStatusV0(base) => GetStatusResultV1 {
            base,
            finality_data_begin_block: 0,
            finality_data_end_block: 0,
        },
        other => {
            return Err(ShipDiffError::UnexpectedResult {
                side,
                detail: format!("expected get_status_result, got {}", result_kind(&other)),
            });
        }
    };
    let status_rtt_ms = ms(t1.elapsed());

    let telemetry = EndpointTelemetry {
        url: url.to_string(),
        resolved_addr: addr.to_string(),
        connect_ms,
        status_rtt_ms,
        abi_sha256: sha256_hex(abi_json.as_bytes()),
        head_block_num: status.base.head.block_num,
        head_block_id: status.base.head.block_id,
        last_irreversible_block_num: status.base.last_irreversible.block_num,
        available: available_range(&status, cfg),
        messages: 0,
        payload_bytes: 0,
        rewinds: 0,
        first_block_ms: None,
        mean_inter_arrival_ms: None,
        max_inter_arrival_ms: None,
        stream_secs: 0.0,
        blocks_per_sec: 0.0,
        mib_per_sec: 0.0,
    };
    Ok(OpenedEndpoint {
        client,
        abi_json,
        status,
        telemetry,
    })
}

const fn result_kind(r: &ShipResult) -> &'static str {
    match r {
        ShipResult::GetStatusV0(_) => "get_status_result_v0",
        ShipResult::GetBlocksV0(_) => "get_blocks_result_v0",
        ShipResult::GetBlocksV1(_) => "get_blocks_result_v1",
        ShipResult::GetStatusV1(_) => "get_status_result_v1",
    }
}

/// Available half-open range on one endpoint for every stream requested by `cfg`.
///
/// The upper bound is `head + 1` (or `last_irreversible + 1` with `irreversible_only`); each
/// requested history stream (`traces` → `trace_*`, `deltas` → `chain_state_*`,
/// `finality_data` → `finality_data_*`) narrows the range. A requested stream whose history is
/// disabled (`[0, 0)`) yields an empty range.
#[must_use]
pub fn available_range(status: &GetStatusResultV1, cfg: &ShipDiffConfig) -> BlockRange {
    let tip = if cfg.irreversible_only {
        status.base.last_irreversible.block_num
    } else {
        status.base.head.block_num
    };
    let mut range = BlockRange {
        begin: 1,
        end: tip.saturating_add(1),
    };
    let s: &GetStatusResultV0 = &status.base;
    if cfg.fetch_traces {
        range = range.intersect(&BlockRange {
            begin: s.trace_begin_block,
            end: s.trace_end_block,
        });
    }
    if cfg.fetch_deltas {
        range = range.intersect(&BlockRange {
            begin: s.chain_state_begin_block,
            end: s.chain_state_end_block,
        });
    }
    if cfg.wants_finality() {
        range = range.intersect(&BlockRange {
            begin: status.finality_data_begin_block,
            end: status.finality_data_end_block,
        });
    }
    range
}

fn resolve_range(cfg: &ShipDiffConfig, overlap: BlockRange) -> Result<BlockRange, ShipDiffError> {
    let start = cfg.start.unwrap_or(overlap.begin);
    let end = match (cfg.end, cfg.count) {
        (Some(e), _) => e,
        (None, Some(c)) => start.saturating_add(c),
        (None, None) => overlap.end,
    };
    let requested = BlockRange { begin: start, end };
    if requested.is_empty() {
        return Err(ShipDiffError::Config(format!(
            "empty requested range {requested}"
        )));
    }
    if start < overlap.begin || start >= overlap.end {
        return Err(ShipDiffError::RangeOutsideOverlap { requested, overlap });
    }
    Ok(requested)
}

// ============================================================================
// Streaming
// ============================================================================

struct Frame {
    block_num: u32,
    result: GetBlocksResultV1,
    /// `block`, `traces`, `deltas` and `finality_data` above the in-memory limit, kept in a
    /// spill file (PRR-061); the matching `result` field is `None`.
    large: [Option<ShipLargeBytes>; 4],
    arrived: Instant,
    rewind: bool,
}

impl Frame {
    fn has_large(&self) -> bool {
        self.large.iter().any(Option::is_some)
    }

    fn payload_len(&self) -> u64 {
        payload_len(&self.result)
            + self
                .large
                .iter()
                .flatten()
                .map(ShipLargeBytes::len)
                .sum::<u64>()
    }

    /// Field `idx` of [`SHIP_DIFF_FIELDS`] (`2..=5`), from memory or the spill file.
    fn field(&self, idx: usize) -> Option<FieldSrc<'_>> {
        let (inline, large) = match idx {
            2 => (self.result.base.block.as_deref(), &self.large[0]),
            3 => (self.result.base.traces.as_deref(), &self.large[1]),
            4 => (self.result.base.deltas.as_deref(), &self.large[2]),
            _ => (self.result.finality_data.as_deref(), &self.large[3]),
        };
        inline
            .map(FieldSrc::Mem)
            .or_else(|| large.as_ref().map(FieldSrc::Large))
    }
}

/// One compared field's bytes: in memory or in a spill file.
#[derive(Clone, Copy)]
enum FieldSrc<'a> {
    Mem(&'a [u8]),
    Large(&'a ShipLargeBytes),
}

impl<'a> FieldSrc<'a> {
    fn len(&self) -> u64 {
        match self {
            Self::Mem(b) => b.len() as u64,
            Self::Large(l) => l.len(),
        }
    }

    const fn mem(self) -> Option<&'a [u8]> {
        match self {
            Self::Mem(b) => Some(b),
            Self::Large(_) => None,
        }
    }

    fn reader(self) -> std::io::Result<Box<dyn std::io::Read + 'a>> {
        Ok(match self {
            Self::Mem(b) => Box::new(b),
            Self::Large(l) => Box::new(l.reader()?),
        })
    }
}

/// Reads up to `buf.len()` bytes, stopping early only at EOF.
fn read_full(r: &mut dyn std::io::Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = r.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

/// Streaming SHA-256 and the first differing offset of two optional fields, without loading
/// a spilled side into memory (PRR-061).
fn diff_field_streamed(
    field: &str,
    spring: Option<FieldSrc<'_>>,
    rust: Option<FieldSrc<'_>>,
) -> std::io::Result<Option<FieldDiff>> {
    let is_mem = |f: Option<FieldSrc<'_>>| !matches!(f, Some(FieldSrc::Large(_)));
    if is_mem(spring) && is_mem(rust) {
        return Ok(diff_field(
            field,
            spring.and_then(FieldSrc::mem),
            rust.and_then(FieldSrc::mem),
        ));
    }
    const CHUNK: usize = 1024 * 1024;
    let mut s_reader = spring.map(|f| f.reader()).transpose()?;
    let mut r_reader = rust.map(|f| f.reader()).transpose()?;
    let mut s_hash = Sha256::new();
    let mut r_hash = Sha256::new();
    let mut s_buf = vec![0u8; CHUNK];
    let mut r_buf = vec![0u8; CHUNK];
    let mut offset = 0u64;
    let mut first_diff: Option<u64> = None;
    loop {
        let s_n = match s_reader.as_mut() {
            Some(r) => read_full(r.as_mut(), &mut s_buf)?,
            None => 0,
        };
        let r_n = match r_reader.as_mut() {
            Some(r) => read_full(r.as_mut(), &mut r_buf)?,
            None => 0,
        };
        if s_n == 0 && r_n == 0 {
            break;
        }
        s_hash.update(&s_buf[..s_n]);
        r_hash.update(&r_buf[..r_n]);
        if first_diff.is_none()
            && spring.is_some()
            && rust.is_some()
            && let Some(d) = first_diff_offset(&s_buf[..s_n], &r_buf[..r_n])
        {
            first_diff = Some(offset + d as u64);
        }
        offset += s_n.max(r_n) as u64;
    }
    let s_len = spring.map(|f| f.len());
    let r_len = rust.map(|f| f.len());
    let identical = spring.is_some() && rust.is_some() && first_diff.is_none();
    if identical || (spring.is_none() && rust.is_none()) {
        return Ok(None);
    }
    Ok(Some(FieldDiff {
        field: field.to_string(),
        spring_len: s_len,
        rust_len: r_len,
        len_delta: r_len.unwrap_or(0) as i64 - s_len.unwrap_or(0) as i64,
        first_diff_offset: first_diff,
        spring_sha256: spring.map(|_| hex::encode(s_hash.finalize())),
        rust_sha256: rust.map(|_| hex::encode(r_hash.finalize())),
    }))
}

/// [`compare_block_results`] for frames with spilled fields: positions compare in memory,
/// payload fields stream from their spill files (PRR-061).
fn compare_frames(
    block_num: u32,
    spring: Option<&Frame>,
    rust: Option<&Frame>,
) -> Option<BlockDivergence> {
    if !spring.is_some_and(Frame::has_large) && !rust.is_some_and(Frame::has_large) {
        return compare_block_results(
            block_num,
            spring.map(|f| &f.result),
            rust.map(|f| &f.result),
        );
    }
    let positions = |f: &Frame| GetBlocksResultV1 {
        base: GetBlocksResultV0 {
            head: f.result.base.head,
            last_irreversible: f.result.base.last_irreversible,
            this_block: f.result.base.this_block,
            prev_block: f.result.base.prev_block,
            block: None,
            traces: None,
            deltas: None,
        },
        finality_data: None,
    };
    let s_pos = spring.map(positions);
    let r_pos = rust.map(positions);
    let mut div = compare_block_results(block_num, s_pos.as_ref(), r_pos.as_ref()).unwrap_or(
        BlockDivergence {
            block_num,
            spring_block_id: spring.and_then(|f| f.result.base.this_block.map(|p| p.block_id)),
            rust_block_id: rust.and_then(|f| f.result.base.this_block.map(|p| p.block_id)),
            missing_on: None,
            fields: Vec::new(),
        },
    );
    for (idx, name) in SHIP_DIFF_FIELDS.iter().enumerate().skip(2) {
        let s = spring.and_then(|f| f.field(idx));
        let r = rust.and_then(|f| f.field(idx));
        match diff_field_streamed(name, s, r) {
            Ok(Some(d)) => div.fields.push(d),
            Ok(None) => {}
            Err(err) => {
                tracing::warn!(block_num, field = name, error = %err, "SHiP diff could not read a spilled field");
                div.fields.push(FieldDiff {
                    field: (*name).to_string(),
                    spring_len: s.map(|f| f.len()),
                    rust_len: r.map(|f| f.len()),
                    len_delta: r.map_or(0, |f| f.len()) as i64 - s.map_or(0, |f| f.len()) as i64,
                    first_diff_offset: None,
                    spring_sha256: None,
                    rust_sha256: None,
                });
            }
        }
    }
    (!div.fields.is_empty()).then_some(div)
}

type FrameMsg = Result<Frame, ShipDiffError>;

/// Per-endpoint streaming task: sends `get_blocks_request`, forwards every result to the
/// comparator through a bounded channel (backpressure), then acks in batches so the server's
/// credit window only replenishes once the comparator accepted the frames.
async fn stream_endpoint(
    side: ShipDiffSide,
    mut client: ShipWsClient,
    request: ShipRequest,
    range: BlockRange,
    ack_batch: u32,
    spill_threshold: usize,
    tx: mpsc::Sender<FrameMsg>,
) {
    let endpoint = |source| ShipDiffError::Endpoint { side, source };
    if let Err(e) = client.send_request(&request).await {
        let _ = tx.send(Err(endpoint(e))).await;
        return;
    }
    let mut next_expected = range.begin;
    let mut unacked = 0u32;
    loop {
        let res = match client.recv_result_large(spill_threshold).await {
            Ok(ShipReceivedResult::Inline(r)) => r,
            Ok(ShipReceivedResult::Large(large)) => {
                let arrived = Instant::now();
                let (block_num, rewind) = match large.result.base.this_block {
                    Some(pos) => (pos.block_num, pos.block_num < next_expected),
                    None => (next_expected, false),
                };
                next_expected = block_num.saturating_add(1);
                let frame = Frame {
                    block_num,
                    result: large.result,
                    large: [
                        large.large_block,
                        large.large_traces,
                        large.large_deltas,
                        large.large_finality_data,
                    ],
                    arrived,
                    rewind,
                };
                if tx.send(Ok(frame)).await.is_err() || next_expected >= range.end {
                    break;
                }
                unacked += 1;
                if unacked >= ack_batch {
                    if let Err(e) = client
                        .send_request(&ShipRequest::GetBlocksAckV0 {
                            num_messages: unacked,
                        })
                        .await
                    {
                        let _ = tx.send(Err(endpoint(e))).await;
                        return;
                    }
                    unacked = 0;
                }
                continue;
            }
            Err(e) => {
                let _ = tx.send(Err(endpoint(e))).await;
                return;
            }
        };
        let arrived = Instant::now();
        let result = match res {
            ShipResult::GetBlocksV1(r) => r,
            ShipResult::GetBlocksV0(base) => GetBlocksResultV1 {
                base,
                finality_data: None,
            },
            other => {
                let _ = tx
                    .send(Err(ShipDiffError::UnexpectedResult {
                        side,
                        detail: format!("expected get_blocks_result, got {}", result_kind(&other)),
                    }))
                    .await;
                return;
            }
        };
        let (block_num, rewind) = match result.base.this_block {
            Some(pos) => (pos.block_num, pos.block_num < next_expected),
            None => (next_expected, false),
        };
        next_expected = block_num.saturating_add(1);
        let frame = Frame {
            block_num,
            result,
            large: [None, None, None, None],
            arrived,
            rewind,
        };
        if tx.send(Ok(frame)).await.is_err() {
            break; // comparator finished (fail-fast)
        }
        if next_expected >= range.end {
            break;
        }
        unacked += 1;
        if unacked >= ack_batch {
            if let Err(e) = client
                .send_request(&ShipRequest::GetBlocksAckV0 {
                    num_messages: unacked,
                })
                .await
            {
                let _ = tx.send(Err(endpoint(e))).await;
                return;
            }
            unacked = 0;
        }
    }
    let _ = client.close().await;
}

#[derive(Default)]
struct SideStats {
    messages: u64,
    payload_bytes: u64,
    rewinds: u64,
    first: Option<Instant>,
    last: Option<Instant>,
    gap_sum: Duration,
    gap_max: Duration,
}

impl SideStats {
    fn observe(&mut self, f: &Frame) {
        self.messages += 1;
        self.payload_bytes += f.payload_len();
        if f.rewind {
            self.rewinds += 1;
        }
        if let Some(prev) = self.last {
            let gap = f.arrived.saturating_duration_since(prev);
            self.gap_sum += gap;
            self.gap_max = self.gap_max.max(gap);
        }
        self.first.get_or_insert(f.arrived);
        self.last = Some(f.arrived);
    }

    fn finish(&self, t: &mut EndpointTelemetry, stream_start: Instant) {
        t.messages = self.messages;
        t.payload_bytes = self.payload_bytes;
        t.rewinds = self.rewinds;
        t.first_block_ms = self
            .first
            .map(|f| ms(f.saturating_duration_since(stream_start)));
        if self.messages > 1 {
            let gaps = (self.messages - 1) as f64;
            t.mean_inter_arrival_ms = Some(ms(self.gap_sum) / gaps);
            t.max_inter_arrival_ms = Some(ms(self.gap_max));
        }
        let secs = self.last.map_or(0.0, |l| {
            l.saturating_duration_since(stream_start).as_secs_f64()
        });
        t.stream_secs = secs;
        if secs > 0.0 {
            t.blocks_per_sec = self.messages as f64 / secs;
            t.mib_per_sec = self.payload_bytes as f64 / (1024.0 * 1024.0) / secs;
        }
    }
}

struct Comparator {
    max_reported: usize,
    blocks_compared: u64,
    blocks_identical: u64,
    divergent_blocks: u64,
    unmatched_blocks: u64,
    divergences: Vec<BlockDivergence>,
    truncated: bool,
    field_counts: BTreeMap<String, u64>,
    bytes_compared: u64,
    skew_sum_ms: f64,
    skew_max_abs_ms: f64,
    skew_samples: u64,
}

impl Comparator {
    fn new(max_reported: usize) -> Self {
        Self {
            max_reported,
            blocks_compared: 0,
            blocks_identical: 0,
            divergent_blocks: 0,
            unmatched_blocks: 0,
            divergences: Vec::new(),
            truncated: false,
            field_counts: BTreeMap::new(),
            bytes_compared: 0,
            skew_sum_ms: 0.0,
            skew_max_abs_ms: 0.0,
            skew_samples: 0,
        }
    }

    fn compare(&mut self, block_num: u32, spring: Option<&Frame>, rust: Option<&Frame>) {
        self.blocks_compared += 1;
        for f in [spring, rust].into_iter().flatten() {
            self.bytes_compared += f.payload_len() + 74; // + two encoded positions
        }
        if let (Some(s), Some(r)) = (spring, rust) {
            let skew = if r.arrived >= s.arrived {
                ms(r.arrived - s.arrived)
            } else {
                -ms(s.arrived - r.arrived)
            };
            self.skew_sum_ms += skew;
            self.skew_max_abs_ms = self.skew_max_abs_ms.max(skew.abs());
            self.skew_samples += 1;
        } else {
            self.unmatched_blocks += 1;
        }
        match compare_frames(block_num, spring, rust) {
            None => self.blocks_identical += 1,
            Some(div) => {
                self.divergent_blocks += 1;
                for f in &div.fields {
                    *self.field_counts.entry(f.field.clone()).or_insert(0) += 1;
                }
                tracing::warn!(
                    block_num,
                    fields = ?div.fields.iter().map(|f| f.field.as_str()).collect::<Vec<_>>(),
                    "SHiP divergence"
                );
                if self.divergences.len() < self.max_reported {
                    self.divergences.push(div);
                } else {
                    self.truncated = true;
                }
            }
        }
    }
}

/// Runs the dual-client SHiP v1 shadow comparison described in the module docs.
///
/// Returns a [`ShipDiffReport`] whenever both streams were compared to completion (or until
/// `fail_fast` stopped at the first divergence); returns [`ShipDiffError`] on any operational
/// failure (bad URL, transport error, `chain_id` mismatch, no range overlap, timeout).
pub async fn run_ship_diff(cfg: &ShipDiffConfig) -> Result<ShipDiffReport, ShipDiffError> {
    cfg.validate()?;
    let run_start = Instant::now();

    let (spring, rust) = tokio::join!(
        open_endpoint(ShipDiffSide::Spring, &cfg.spring_url, cfg),
        open_endpoint(ShipDiffSide::Rust, &cfg.rust_url, cfg),
    );
    let (spring, rust) = (spring?, rust?);

    let chain_id = spring.status.base.chain_id;
    if chain_id != rust.status.base.chain_id {
        return Err(ShipDiffError::ChainIdMismatch {
            spring: chain_id,
            rust: rust.status.base.chain_id,
        });
    }
    let overlap = spring
        .telemetry
        .available
        .intersect(&rust.telemetry.available);
    if overlap.is_empty() {
        return Err(ShipDiffError::NoOverlap {
            spring: spring.telemetry.available,
            rust: rust.telemetry.available,
        });
    }
    let range = resolve_range(cfg, overlap)?;
    let abi_identical = spring.abi_json == rust.abi_json;

    let base = GetBlocksRequestV0 {
        start_block_num: range.begin,
        end_block_num: range.end,
        max_messages_in_flight: cfg.max_in_flight,
        have_positions: Vec::new(),
        irreversible_only: cfg.irreversible_only,
        fetch_block: cfg.fetch_block,
        fetch_traces: cfg.fetch_traces,
        fetch_deltas: cfg.fetch_deltas,
    };
    let request = if cfg.no_finality {
        ShipRequest::GetBlocksV0(base)
    } else {
        ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
            base,
            fetch_finality_data: cfg.fetch_finality_data,
        })
    };

    let ack_batch = (cfg.max_in_flight / 2).max(1);
    let chan_cap = usize::try_from(cfg.max_in_flight)
        .unwrap_or(usize::MAX)
        .clamp(1, 1_024);
    let window = chan_cap.saturating_mul(4).max(64);

    let (s_tx, mut s_rx) = mpsc::channel::<FrameMsg>(chan_cap);
    let (r_tx, mut r_rx) = mpsc::channel::<FrameMsg>(chan_cap);
    let mut spring_tel = spring.telemetry;
    let mut rust_tel = rust.telemetry;
    let stream_start = Instant::now();
    let handles: [JoinHandle<()>; 2] = [
        tokio::spawn(stream_endpoint(
            ShipDiffSide::Spring,
            spring.client,
            request.clone(),
            range,
            ack_batch,
            cfg.max_frame_bytes,
            s_tx,
        )),
        tokio::spawn(stream_endpoint(
            ShipDiffSide::Rust,
            rust.client,
            request,
            range,
            ack_batch,
            cfg.max_frame_bytes,
            r_tx,
        )),
    ];

    let outcome = compare_streams(cfg, &mut s_rx, &mut r_rx, window).await;
    drop(s_rx);
    drop(r_rx);
    for h in handles {
        if !h.is_finished() {
            h.abort();
        }
        let _ = h.await;
    }
    let (cmp, s_stats, r_stats, aborted) = outcome?;
    s_stats.finish(&mut spring_tel, stream_start);
    r_stats.finish(&mut rust_tel, stream_start);

    let (skew_mean, skew_max) = if cmp.skew_samples > 0 {
        (
            Some(cmp.skew_sum_ms / cmp.skew_samples as f64),
            Some(cmp.skew_max_abs_ms),
        )
    } else {
        (None, None)
    };

    Ok(ShipDiffReport {
        schema: SHIP_DIFF_REPORT_SCHEMA.to_string(),
        chain_id,
        abi_identical,
        protocol: if cfg.no_finality { "v0" } else { "v1" }.to_string(),
        overlap,
        range,
        irreversible_only: cfg.irreversible_only,
        fetch_block: cfg.fetch_block,
        fetch_traces: cfg.fetch_traces,
        fetch_deltas: cfg.fetch_deltas,
        fetch_finality_data: cfg.wants_finality(),
        blocks_compared: cmp.blocks_compared,
        blocks_identical: cmp.blocks_identical,
        divergent_blocks: cmp.divergent_blocks,
        unmatched_blocks: cmp.unmatched_blocks,
        divergences: cmp.divergences,
        divergences_truncated: cmp.truncated,
        field_divergence_counts: cmp.field_counts,
        bytes_compared: cmp.bytes_compared,
        aborted_fail_fast: aborted,
        arrival_skew_ms_mean: skew_mean,
        arrival_skew_ms_max_abs: skew_max,
        spring: spring_tel,
        rust: rust_tel,
        elapsed_ms: ms(run_start.elapsed()),
    })
}

type CompareOutcome = Result<(Comparator, SideStats, SideStats, bool), ShipDiffError>;

async fn compare_streams(
    cfg: &ShipDiffConfig,
    s_rx: &mut mpsc::Receiver<FrameMsg>,
    r_rx: &mut mpsc::Receiver<FrameMsg>,
    window: usize,
) -> CompareOutcome {
    let mut cmp = Comparator::new(cfg.max_reported_divergences);
    let mut s_stats = SideStats::default();
    let mut r_stats = SideStats::default();
    let mut s_pending: BTreeMap<u32, Frame> = BTreeMap::new();
    let mut r_pending: BTreeMap<u32, Frame> = BTreeMap::new();
    let mut s_open = true;
    let mut r_open = true;

    while s_open || r_open {
        // Stop draining a side that is `window` blocks ahead (backpressure to its server).
        let poll_s = s_open && s_pending.len() < window;
        let poll_r = r_open && r_pending.len() < window;
        if !poll_s && !poll_r {
            return Err(ShipDiffError::Misaligned {
                spring_pending: s_pending.len(),
                rust_pending: r_pending.len(),
            });
        }
        tokio::select! {
            msg = s_rx.recv(), if poll_s => match msg {
                Some(Ok(frame)) => {
                    s_stats.observe(&frame);
                    ingest(&mut cmp, ShipDiffSide::Spring, frame, &mut s_pending, &mut r_pending, r_open);
                }
                Some(Err(e)) => return Err(e),
                None => {
                    s_open = false;
                    for (n, f) in std::mem::take(&mut r_pending) {
                        cmp.compare(n, None, Some(&f));
                    }
                }
            },
            msg = r_rx.recv(), if poll_r => match msg {
                Some(Ok(frame)) => {
                    r_stats.observe(&frame);
                    ingest(&mut cmp, ShipDiffSide::Rust, frame, &mut r_pending, &mut s_pending, s_open);
                }
                Some(Err(e)) => return Err(e),
                None => {
                    r_open = false;
                    for (n, f) in std::mem::take(&mut s_pending) {
                        cmp.compare(n, Some(&f), None);
                    }
                }
            },
        }
        if cfg.fail_fast && cmp.divergent_blocks > 0 {
            return Ok((cmp, s_stats, r_stats, true));
        }
    }
    Ok((cmp, s_stats, r_stats, false))
}

/// Aligns one frame from `side` against the other side's pending frames.
fn ingest(
    cmp: &mut Comparator,
    side: ShipDiffSide,
    frame: Frame,
    own_pending: &mut BTreeMap<u32, Frame>,
    other_pending: &mut BTreeMap<u32, Frame>,
    other_open: bool,
) {
    let n = frame.block_num;
    if let Some(other) = other_pending.remove(&n) {
        match side {
            ShipDiffSide::Spring => cmp.compare(n, Some(&frame), Some(&other)),
            ShipDiffSide::Rust => cmp.compare(n, Some(&other), Some(&frame)),
        }
    } else if !other_open {
        match side {
            ShipDiffSide::Spring => cmp.compare(n, Some(&frame), None),
            ShipDiffSide::Rust => cmp.compare(n, None, Some(&frame)),
        }
    } else {
        // Latest delivery wins on a fork re-send of the same block number.
        own_pending.insert(n, frame);
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::ship_server::{
        ShipArchive, ShipBlockRecord, ShipServer, ShipServerConfig, ShipServerHandle,
    };

    fn id(seed: u32, tag: u8) -> Checksum256 {
        let mut b = [0u8; 32];
        b[..4].copy_from_slice(&seed.to_be_bytes());
        b[4] = tag;
        b[31] = 0xA5;
        Checksum256::from_bytes(b)
    }

    fn chain(tag: u8) -> Checksum256 {
        Checksum256::from_bytes([tag; 32])
    }

    fn record(n: u32) -> ShipBlockRecord {
        let fill = |tag: u8, len: usize| -> Vec<u8> {
            (0..len)
                .map(|i| tag ^ (n as u8).wrapping_mul(31) ^ (i as u8))
                .collect()
        };
        ShipBlockRecord {
            block_num: n,
            block_id: id(n, 0xB1),
            prev_block_id: Some(id(n - 1, 0xB1)),
            raw_block: Some(fill(0x10, 96)),
            traces: Some(fill(0x20, 160)),
            deltas: Some(fill(0x30, 200)),
            finality_data: Some(fill(0x40, 120)),
        }
    }

    async fn serve(
        chain_id: Checksum256,
        blocks: std::ops::RangeInclusive<u32>,
        tamper: impl Fn(&mut ShipBlockRecord),
    ) -> ShipServerHandle {
        let archive = ShipArchive::new(chain_id, 4_096, true, true, true);
        for n in blocks {
            let mut rec = record(n);
            tamper(&mut rec);
            let pos = BlockPosition {
                block_num: n,
                block_id: rec.block_id,
            };
            archive.record_block(rec, pos, pos);
        }
        let cfg = ShipServerConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        ShipServer::bind(cfg, archive)
            .await
            .expect("bind ship server")
    }

    fn cfg_for(a: &ShipServerHandle, b: &ShipServerHandle) -> ShipDiffConfig {
        let mut cfg = ShipDiffConfig::new(
            format!("ws://{}", a.local_addr()),
            format!("ws://{}/", b.local_addr()),
        );
        cfg.timeout = Duration::from_secs(10);
        cfg.max_in_flight = 4;
        cfg
    }

    fn only_field(report: &ShipDiffReport, block_num: u32) -> &BlockDivergence {
        report
            .divergences
            .iter()
            .find(|d| d.block_num == block_num)
            .unwrap_or_else(|| panic!("no divergence for block {block_num}: {report:#?}"))
    }

    #[test]
    fn first_diff_offset_cases() {
        assert_eq!(first_diff_offset(b"abc", b"abc"), None);
        assert_eq!(first_diff_offset(b"abc", b"abd"), Some(2));
        assert_eq!(first_diff_offset(b"ab", b"abc"), Some(2));
        assert_eq!(first_diff_offset(b"", b"x"), Some(0));
        let a = vec![7u8; 1_000];
        let mut b = a.clone();
        b[777] = 8;
        assert_eq!(first_diff_offset(&a, &b), Some(777));
    }

    #[test]
    fn diff_field_presence_and_lengths() {
        assert!(diff_field("traces", None, None).is_none());
        assert!(diff_field("traces", Some(b"x"), Some(b"x")).is_none());
        let d = diff_field("traces", Some(b"abcd"), None).expect("diff");
        assert_eq!(d.spring_len, Some(4));
        assert_eq!(d.rust_len, None);
        assert_eq!(d.len_delta, -4);
        assert_eq!(d.first_diff_offset, None);
        assert_eq!(
            d.spring_sha256.as_deref(),
            Some(sha256_hex(b"abcd").as_str())
        );
        assert!(d.rust_sha256.is_none());
        let d = diff_field("deltas", Some(b"abc"), Some(b"abcde")).expect("diff");
        assert_eq!(d.first_diff_offset, Some(3));
        assert_eq!(d.len_delta, 2);
    }

    #[test]
    fn parse_ws_url_variants() {
        assert_eq!(
            parse_ws_url("ws://127.0.0.1:8080").unwrap(),
            ("127.0.0.1".into(), 8080)
        );
        assert_eq!(
            parse_ws_url("ws://localhost:8080/").unwrap(),
            ("localhost".into(), 8080)
        );
        assert_eq!(
            parse_ws_url("ws://[::1]:9000").unwrap(),
            ("::1".into(), 9000)
        );
        assert_eq!(
            parse_ws_url("192.0.2.10:8080").unwrap(),
            ("192.0.2.10".into(), 8080)
        );
        assert_eq!(
            parse_ws_url("ws://example.invalid").unwrap(),
            ("example.invalid".into(), 80)
        );
        assert!(parse_ws_url("wss://192.0.2.10:443").is_err());
        assert!(parse_ws_url("http://192.0.2.10:8080").is_err());
        assert!(parse_ws_url("ws://192.0.2.10:8080/ship").is_err());
        assert!(parse_ws_url("ws://:8080").is_err());
        assert!(parse_ws_url("ws://host:notaport").is_err());
    }

    #[test]
    fn available_range_respects_streams_and_irreversible_only() {
        let status = GetStatusResultV1 {
            base: GetStatusResultV0 {
                head: BlockPosition {
                    block_num: 100,
                    block_id: id(100, 0),
                },
                last_irreversible: BlockPosition {
                    block_num: 90,
                    block_id: id(90, 0),
                },
                trace_begin_block: 10,
                trace_end_block: 101,
                chain_state_begin_block: 20,
                chain_state_end_block: 101,
                chain_id: chain(1),
            },
            finality_data_begin_block: 30,
            finality_data_end_block: 101,
        };
        let mut cfg = ShipDiffConfig::new("ws://127.0.0.1:1", "ws://127.0.0.1:2");
        assert_eq!(
            available_range(&status, &cfg),
            BlockRange {
                begin: 30,
                end: 101
            }
        );
        cfg.irreversible_only = true;
        assert_eq!(
            available_range(&status, &cfg),
            BlockRange { begin: 30, end: 91 }
        );
        cfg.fetch_finality_data = false;
        cfg.fetch_deltas = false;
        assert_eq!(
            available_range(&status, &cfg),
            BlockRange { begin: 10, end: 91 }
        );
        cfg.fetch_traces = false;
        assert_eq!(
            available_range(&status, &cfg),
            BlockRange { begin: 1, end: 91 }
        );
    }

    #[test]
    fn config_validation() {
        let mut cfg = ShipDiffConfig::new("ws://127.0.0.1:1", "ws://127.0.0.1:2");
        assert!(cfg.validate().is_ok());
        cfg.count = Some(5);
        cfg.end = Some(10);
        assert!(cfg.validate().is_err());
        cfg.end = None;
        cfg.count = Some(0);
        assert!(cfg.validate().is_err());
        cfg.count = None;
        cfg.max_in_flight = 0;
        assert!(cfg.validate().is_err());
        cfg.max_in_flight = 1;
        cfg.fetch_block = false;
        cfg.fetch_traces = false;
        cfg.fetch_deltas = false;
        cfg.no_finality = true;
        assert!(cfg.validate().is_err());
    }

    #[tokio::test]
    async fn identical_streams_report_zero_divergences() {
        let a = serve(chain(7), 10..=40, |_| {}).await;
        let b = serve(chain(7), 10..=40, |_| {}).await;
        let cfg = cfg_for(&a, &b);
        let report = run_ship_diff(&cfg).await.expect("diff");
        assert!(report.is_clean(), "{report:#?}");
        assert_eq!(report.exit_code(), 0);
        assert_eq!(report.range, BlockRange { begin: 10, end: 41 });
        assert_eq!(report.overlap, BlockRange { begin: 10, end: 41 });
        assert_eq!(report.blocks_compared, 31);
        assert_eq!(report.blocks_identical, 31);
        assert_eq!(report.unmatched_blocks, 0);
        assert!(report.abi_identical);
        assert_eq!(report.chain_id, chain(7));
        assert_eq!(report.spring.messages, 31);
        assert_eq!(report.rust.messages, 31);
        assert_eq!(report.spring.payload_bytes, 31 * (96 + 160 + 200 + 120));
        assert!(report.spring.first_block_ms.is_some());
        assert!(report.rust.blocks_per_sec > 0.0);
        assert!(report.summary().ends_with("RESULT: IDENTICAL"));
        a.wait_stopped().await;
        b.wait_stopped().await;
    }

    #[tokio::test]
    async fn single_byte_tampers_are_located_exactly() {
        let a = serve(chain(9), 1..=30, |_| {}).await;
        let b = serve(chain(9), 1..=30, |rec| match rec.block_num {
            5 => rec.traces.as_mut().expect("traces")[17] ^= 0x01,
            9 => rec.deltas.as_mut().expect("deltas")[123] ^= 0x80,
            13 => rec.finality_data.as_mut().expect("finality")[0] ^= 0xFF,
            21 => rec.block_id.0[7] ^= 0x01,
            _ => {}
        })
        .await;
        let mut cfg = cfg_for(&a, &b);
        cfg.start = Some(2);
        cfg.count = Some(25);
        let report = run_ship_diff(&cfg).await.expect("diff");
        assert_eq!(report.exit_code(), 1);
        assert_eq!(report.range, BlockRange { begin: 2, end: 27 });
        assert_eq!(report.blocks_compared, 25);
        // Block 22 carries its own honest `prev_block_id`, so the id tamper stays on block 21.
        assert_eq!(report.divergent_blocks, 4, "{report:#?}");
        assert_eq!(report.blocks_identical, 21);

        let honest = record(5);
        let d = only_field(&report, 5);
        assert_eq!(d.fields.len(), 1);
        let f = &d.fields[0];
        assert_eq!(f.field, "traces");
        assert_eq!(f.first_diff_offset, Some(17));
        assert_eq!(f.len_delta, 0);
        assert_eq!(f.spring_len, Some(160));
        assert_eq!(
            f.spring_sha256.as_deref(),
            Some(sha256_hex(honest.traces.as_deref().unwrap()).as_str())
        );
        assert_ne!(f.spring_sha256, f.rust_sha256);

        let d = only_field(&report, 9);
        assert_eq!(d.fields.len(), 1);
        assert_eq!(d.fields[0].field, "deltas");
        assert_eq!(d.fields[0].first_diff_offset, Some(123));

        let d = only_field(&report, 13);
        assert_eq!(d.fields.len(), 1);
        assert_eq!(d.fields[0].field, "finality_data");
        assert_eq!(d.fields[0].first_diff_offset, Some(0));

        // `this_block` = [present:1][block_num:4 LE][block_id:32] -> id byte 7 at offset 12.
        let d = only_field(&report, 21);
        assert_eq!(d.fields.len(), 1, "{d:#?}");
        assert_eq!(d.fields[0].field, "this_block");
        assert_eq!(d.fields[0].first_diff_offset, Some(1 + 4 + 7));
        assert_eq!(d.spring_block_id, Some(id(21, 0xB1)));
        assert_ne!(d.rust_block_id, d.spring_block_id);
        assert!(d.missing_on.is_none());

        assert_eq!(report.field_divergence_counts.get("traces"), Some(&1));
        assert_eq!(report.field_divergence_counts.get("deltas"), Some(&1));
        assert_eq!(
            report.field_divergence_counts.get("finality_data"),
            Some(&1)
        );
        assert_eq!(report.field_divergence_counts.get("this_block"), Some(&1));
        assert!(
            report
                .summary()
                .contains("DIVERGENCE block #5 field=traces offset=17")
        );
        assert!(report.summary().ends_with("RESULT: DIVERGED"));
        a.wait_stopped().await;
        b.wait_stopped().await;
    }

    #[tokio::test]
    async fn tampered_prev_block_id_is_reported_on_prev_block() {
        let a = serve(chain(3), 1..=6, |_| {}).await;
        let b = serve(chain(3), 1..=6, |rec| {
            if rec.block_num == 4 {
                rec.prev_block_id = Some(id(3, 0xEE));
            }
        })
        .await;
        let mut cfg = cfg_for(&a, &b);
        cfg.fetch_finality_data = false;
        let report = run_ship_diff(&cfg).await.expect("diff");
        assert_eq!(report.divergent_blocks, 1, "{report:#?}");
        let d = only_field(&report, 4);
        assert_eq!(d.fields.len(), 1);
        assert_eq!(d.fields[0].field, "prev_block");
        assert_eq!(d.fields[0].first_diff_offset, Some(1 + 4 + 4));
        a.wait_stopped().await;
        b.wait_stopped().await;
    }

    #[tokio::test]
    async fn fail_fast_stops_at_first_divergence() {
        let a = serve(chain(4), 1..=50, |_| {}).await;
        let b = serve(chain(4), 1..=50, |rec| {
            if rec.block_num >= 10 {
                rec.raw_block.as_mut().expect("block").push(0x00);
            }
        })
        .await;
        let mut cfg = cfg_for(&a, &b);
        cfg.fail_fast = true;
        let report = run_ship_diff(&cfg).await.expect("diff");
        assert!(report.aborted_fail_fast);
        assert_eq!(report.divergent_blocks, 1);
        let d = &report.divergences[0];
        assert_eq!(d.block_num, 10);
        assert_eq!(d.fields[0].field, "block");
        assert_eq!(d.fields[0].first_diff_offset, Some(96));
        assert_eq!(d.fields[0].len_delta, 1);
        assert!(report.blocks_compared < 50);
        a.wait_stopped().await;
        b.wait_stopped().await;
    }

    #[tokio::test]
    async fn disabled_stream_on_shadow_is_reported_as_presence_diff() {
        let a = serve(chain(5), 1..=8, |_| {}).await;
        let b = serve(chain(5), 1..=8, |rec| {
            if rec.block_num == 6 {
                rec.raw_block = None;
            }
        })
        .await;
        let cfg = cfg_for(&a, &b);
        let report = run_ship_diff(&cfg).await.expect("diff");
        assert_eq!(report.divergent_blocks, 1);
        let f = &only_field(&report, 6).fields[0];
        assert_eq!(f.field, "block");
        assert_eq!(f.spring_len, Some(96));
        assert_eq!(f.rust_len, None);
        assert_eq!(f.first_diff_offset, None);
        assert!(f.rust_sha256.is_none());
        a.wait_stopped().await;
        b.wait_stopped().await;
    }

    #[tokio::test]
    async fn chain_id_mismatch_is_rejected() {
        let a = serve(chain(1), 1..=5, |_| {}).await;
        let b = serve(chain(2), 1..=5, |_| {}).await;
        let err = run_ship_diff(&cfg_for(&a, &b)).await.expect_err("mismatch");
        match err {
            ShipDiffError::ChainIdMismatch { spring, rust } => {
                assert_eq!(spring, chain(1));
                assert_eq!(rust, chain(2));
            }
            other => panic!("unexpected error: {other}"),
        }
        a.wait_stopped().await;
        b.wait_stopped().await;
    }

    #[tokio::test]
    async fn range_overlap_is_validated() {
        let a = serve(chain(6), 10..=20, |_| {}).await;
        let b = serve(chain(6), 30..=40, |_| {}).await;
        match run_ship_diff(&cfg_for(&a, &b))
            .await
            .expect_err("no overlap")
        {
            ShipDiffError::NoOverlap { spring, rust } => {
                assert_eq!(spring, BlockRange { begin: 10, end: 21 });
                assert_eq!(rust, BlockRange { begin: 30, end: 41 });
            }
            other => panic!("unexpected error: {other}"),
        }
        a.wait_stopped().await;
        b.wait_stopped().await;

        let a = serve(chain(6), 10..=20, |_| {}).await;
        let b = serve(chain(6), 15..=25, |_| {}).await;
        let mut cfg = cfg_for(&a, &b);
        cfg.start = Some(12);
        match run_ship_diff(&cfg).await.expect_err("outside overlap") {
            ShipDiffError::RangeOutsideOverlap { requested, overlap } => {
                assert_eq!(overlap, BlockRange { begin: 15, end: 21 });
                assert_eq!(requested.begin, 12);
            }
            other => panic!("unexpected error: {other}"),
        }
        // Default range = overlap.
        cfg.start = None;
        let report = run_ship_diff(&cfg).await.expect("overlap diff");
        assert_eq!(report.range, BlockRange { begin: 15, end: 21 });
        assert_eq!(report.blocks_compared, 6);
        assert!(report.is_clean(), "{report:#?}");
        a.wait_stopped().await;
        b.wait_stopped().await;
    }

    #[tokio::test]
    async fn v0_no_finality_mode_and_json_report_roundtrip() {
        let a = serve(chain(8), 1..=12, |_| {}).await;
        let b = serve(chain(8), 1..=12, |rec| {
            if rec.block_num == 7 {
                // Finality differences must be invisible in v0 mode...
                rec.finality_data = Some(vec![0xFF]);
            }
            if rec.block_num == 11 {
                rec.deltas.as_mut().expect("deltas").truncate(50);
            }
        })
        .await;
        let mut cfg = cfg_for(&a, &b);
        cfg.no_finality = true;
        let report = run_ship_diff(&cfg).await.expect("diff");
        assert_eq!(report.protocol, "v0");
        assert!(!report.fetch_finality_data);
        assert_eq!(report.divergent_blocks, 1, "{report:#?}");
        let f = &only_field(&report, 11).fields[0];
        assert_eq!(f.field, "deltas");
        assert_eq!(f.first_diff_offset, Some(50));
        assert_eq!(f.len_delta, -150);

        let json = serde_json::to_string_pretty(&report).expect("serialize");
        let value: serde_json::Value = serde_json::from_str(&json).expect("parse");
        assert_eq!(value["schema"], SHIP_DIFF_REPORT_SCHEMA);
        assert_eq!(value["chain_id"], chain(8).to_string());
        assert_eq!(value["divergent_blocks"], 1);
        assert_eq!(value["divergences"][0]["block_num"], 11);
        assert_eq!(value["divergences"][0]["fields"][0]["field"], "deltas");
        assert_eq!(
            value["divergences"][0]["fields"][0]["first_diff_offset"],
            50
        );
        assert_eq!(value["divergences"][0]["fields"][0]["spring_len"], 200);
        assert_eq!(value["divergences"][0]["fields"][0]["rust_len"], 50);
        assert!(value["divergences"][0]["fields"][0]["spring_sha256"].is_string());
        assert!(value["spring"]["blocks_per_sec"].is_number());
        assert!(value["rust"]["messages"].is_number());
        let back: ShipDiffReport = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.divergences, report.divergences);
        assert_eq!(back.range, report.range);
        a.wait_stopped().await;
        b.wait_stopped().await;
    }

    #[tokio::test]
    async fn unreachable_endpoint_is_an_error() {
        let a = serve(chain(1), 1..=3, |_| {}).await;
        // Bind-then-drop to get a port with no listener.
        let dead = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let dead_addr = dead.local_addr().expect("addr");
        drop(dead);
        let mut cfg = ShipDiffConfig::new(
            format!("ws://{}", a.local_addr()),
            format!("ws://{dead_addr}"),
        );
        cfg.timeout = Duration::from_secs(5);
        match run_ship_diff(&cfg).await.expect_err("unreachable") {
            ShipDiffError::Endpoint { side, .. } => assert_eq!(side, ShipDiffSide::Rust),
            other => panic!("unexpected error: {other}"),
        }
        a.wait_stopped().await;
    }

    #[tokio::test]
    async fn live_tip_tailing_compares_blocks_as_they_arrive() {
        let a = serve(chain(11), 1..=5, |_| {}).await;
        let b = serve(chain(11), 1..=5, |_| {}).await;
        let a_arch = a.archive().clone();
        let b_arch = b.archive().clone();

        let pusher = tokio::spawn(async move {
            for n in 6u32..=10 {
                tokio::time::sleep(Duration::from_millis(15)).await;
                let rec = record(n);
                let pos = BlockPosition {
                    block_num: n,
                    block_id: rec.block_id,
                };
                a_arch.record_block(rec.clone(), pos, pos);
                b_arch.record_block(rec, pos, pos);
            }
        });

        let mut cfg = cfg_for(&a, &b);
        cfg.start = Some(4);
        cfg.end = Some(11); // beyond initial overlap [1, 6) -> tails live blocks 6..=10
        let report = run_ship_diff(&cfg).await.expect("live diff");
        pusher.await.expect("pusher");

        assert!(report.is_clean(), "{report:#?}");
        assert_eq!(report.overlap, BlockRange { begin: 1, end: 6 });
        assert_eq!(report.range, BlockRange { begin: 4, end: 11 });
        assert_eq!(report.blocks_compared, 7);
        assert_eq!(report.blocks_identical, 7);
        assert!(report.arrival_skew_ms_mean.is_some());
        assert!(report.arrival_skew_ms_max_abs.is_some());
        a.wait_stopped().await;
        b.wait_stopped().await;
    }

    // ---- PRR-061: messages above max_frame_bytes arrive fragmented and are spilled ----

    fn prr061_noise(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    /// Serves blocks 1..=3 from a Spring-format store whose inline limit is 64 KiB, so block 2's
    /// ~2.4 MiB deltas go out as one fragmented message of 1 MiB frames.
    async fn serve_streamed(
        chain_id: Checksum256,
        dir: &std::path::Path,
        big: &[u8],
    ) -> ShipServerHandle {
        use crate::ship_store::{ShipDiskStore, ShipDiskStoreOptions, ShipStorageFormat};
        let mut disk = ShipDiskStore::open_with_options(
            dir,
            ShipDiskStoreOptions {
                format: ShipStorageFormat::Spring,
                sync_on_append: false,
                max_inline_payload_bytes: 64 * 1024,
                ..ShipDiskStoreOptions::default()
            },
        )
        .expect("open Spring store");
        for n in 1u32..=3 {
            let mut rec = record(n);
            rec.raw_block = None;
            if n == 2 {
                rec.deltas = Some(big.to_vec());
            }
            disk.append(&rec).expect("append");
        }
        let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, true, disk);
        let cfg = ShipServerConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        ShipServer::bind(cfg, archive)
            .await
            .expect("bind ship server")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn prr061_client_receives_message_above_max_frame_bytes_via_streaming_sink() {
        let big = prr061_noise(2_500_000, 21);
        let mut tampered = big.clone();
        tampered[2_000_000] ^= 0x01;
        let (d1, d2, d3) = (
            tempfile::tempdir().unwrap(),
            tempfile::tempdir().unwrap(),
            tempfile::tempdir().unwrap(),
        );
        let a = serve_streamed(chain(61), d1.path(), &big).await;
        let b = serve_streamed(chain(61), d2.path(), &big).await;
        let c = serve_streamed(chain(61), d3.path(), &tampered).await;

        let mut cfg = cfg_for(&a, &b);
        // Each 1 MiB fragment fits; the whole message does not and is spilled to disk.
        cfg.max_frame_bytes = 1024 * 1024;
        // The timeout covers a whole reassembled message; leave room for a loaded machine.
        cfg.timeout = Duration::from_secs(60);
        cfg.start = Some(1);
        cfg.count = Some(3);
        let report = run_ship_diff(&cfg)
            .await
            .expect("diff of identical streams");
        assert_eq!(report.exit_code(), 0, "{report:#?}");
        assert_eq!(report.blocks_compared, 3);
        assert_eq!(report.blocks_identical, 3);
        assert!(report.rust.payload_bytes > 2_500_000);

        let mut cfg = cfg_for(&a, &c);
        cfg.max_frame_bytes = 1024 * 1024;
        // The timeout covers a whole reassembled message; leave room for a loaded machine.
        cfg.timeout = Duration::from_secs(60);
        cfg.start = Some(1);
        cfg.count = Some(3);
        let report = run_ship_diff(&cfg)
            .await
            .expect("diff of a tampered stream");
        assert_eq!(report.exit_code(), 1);
        assert_eq!(report.divergent_blocks, 1, "{report:#?}");
        let d = only_field(&report, 2);
        assert_eq!(d.fields.len(), 1);
        let f = &d.fields[0];
        assert_eq!(f.field, "deltas");
        assert_eq!(f.first_diff_offset, Some(2_000_000));
        assert_eq!(f.spring_len, Some(2_500_000));
        assert_eq!(f.len_delta, 0);
        assert_eq!(f.spring_sha256.as_deref(), Some(sha256_hex(&big).as_str()));
        assert_eq!(
            f.rust_sha256.as_deref(),
            Some(sha256_hex(&tampered).as_str())
        );

        // The message cap still applies to the reassembled size.
        let mut cfg = cfg_for(&a, &b);
        cfg.max_frame_bytes = 1024 * 1024;
        cfg.max_message_bytes = 2 * 1024 * 1024;
        cfg.start = Some(1);
        cfg.count = Some(3);
        assert!(run_ship_diff(&cfg).await.is_err());

        for h in [a, b, c] {
            h.shutdown();
            h.wait_stopped().await;
        }
    }
}

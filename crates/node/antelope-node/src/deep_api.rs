//! Generic, pure-Rust, zero-`unsafe` binary-framed Deep API TCP server (`[deep_api]`),
//! bounded delta archive, and async Rust [`DeepApiClient`] SDK (`ADEP` v1).
//!
//! # Protocol Overview (`ADEP` v1 — Antelope Deep Stream Protocol)
//! - **Handshake**: Client writes 6 bytes `[b'A', b'D', b'E', b'P', 0x00, 0x01]`;
//!   server verifies and replies with the same 6 bytes.
//! - **Framing**: Every message is `[1B msg_type][4B BigEndian payload_len][payload]`,
//!   strictly bounded by `max_frame_bytes` (default `16 MiB`) *before* allocating payload memory.
//! - **Authentication**: When `auth_token` is configured on the server, the first frame must be
//!   `AUTH (0x01)` matching in constant time; otherwise the server replies `ERROR (0x81)` and
//!   disconnects immediately.
//! - **Gapless Watermark -> Live Delta Handoff**: Clients paginate `SCAN_PREFIX (0x03)` or
//!   `SCAN_CONTRACT_ROWS (0x04)` at a consistent LIB watermark (`lib_block_num`, `lib_block_id`)
//!   and then invoke `SUBSCRIBE_DELTAS (0x05)` starting at `lib_block_num + 1` with credit-based
//!   backpressure (`ACK_CREDITS (0x06)`), preferably anchored at the watermark block
//!   ([`DeepApiClient::subscribe_anchored`]) so the hand-off is hash-chained.
//! - **Fail-Closed Continuity**: the in-memory archive serves nothing below its floor (the first
//!   block it received, raised by retention eviction; `GET_STATUS.delta_begin_block`). A positive
//!   `start_block_num` below the floor, a missing irreversible block, or an archived event that
//!   does not extend the chain already delivered ends the stream with `ERR_LAGGED (410)` instead
//!   of skipping blocks. `start_block_num = 0` tails from the oldest retained block without a
//!   gapless guarantee. Once a live stream reached its start block, fork events below the start
//!   (`BlockReverted`, replacement `BlockApplied`, `LibAdvanced`) are delivered as well.
//! - **Anchored Resume**: `SUBSCRIBE_DELTAS` flag `0x10` appends `[4B BE anchor_num][32B
//!   anchor_id]` (with `start_block_num = anchor_num + 1`); the server refuses with `410` unless
//!   the anchor is canonical in the archive. Older servers reject the flag with `400` and the SDK
//!   falls back to client-side anchoring.
//! - **Byte-Bounded Scans**: a `SCAN_PAGE` never exceeds `scan_page_max_bytes` (default
//!   `min(4 MiB, max_frame_bytes)`), so pages may hold fewer rows than `limit`; `has_more` is the
//!   only "more rows" signal. A single row above `max_frame_bytes` is refused with `413` naming
//!   its key. `SCAN_PREFIX` reads contract-table slots only unless `scan_slots` enables more
//!   (`403` otherwise; unknown slot ids stay `400`). Scans run off the session's event loop.
//! - **Outbound Byte Budgets**: scan pages and stream events are admitted against a
//!   per-connection and a global byte budget. Clients that pipeline requests without reading are
//!   throttled by TCP backpressure; a scan that cannot get global budget within `io_timeout` is
//!   refused with `503`.
//! - **Exposure**: a non-loopback listener without `auth_token` is refused at startup unless
//!   `allow_unauthenticated_remote` is set.
//! - **Zero-Overhead Raw Mode & Optional ABI Decoding**: By default (`decode_abi = false`),
//!   rows, mutations, and actions stream as compact binary bytes with zero `rs_abieos` or JSON
//!   allocation. When `decode_abi = true`, contract rows and action payloads are decoded off the
//!   async reactor via `rs_abieos` with graceful `None` fallback when an ABI is missing or invalid.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::Bound;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use antelope_primitives::Checksum256;
use antelope_state::keys::{decode_primary_row_key, decode_table_key};
use antelope_state::{
    FinalizedBackend, MvccScanPage, StateError, StorageSlot, TableMutation,
    scan_contract_kv_at_watermark_bounded,
};
use rs_abieos::{AbiHandle, CodecOptions};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{AcquireError, Notify, OwnedSemaphorePermit, Semaphore, broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, error, warn};

// ============================================================================
// Protocol Constants (`ADEP` v1)
// ============================================================================

/// 4-byte protocol magic (`"ADEP"` — Antelope Deep Stream Protocol).
pub const ADEP_MAGIC: [u8; 4] = *b"ADEP";

/// Protocol major version (`0`).
pub const ADEP_VERSION_MAJOR: u8 = 0x00;

/// Protocol minor version (`1`).
pub const ADEP_VERSION_MINOR: u8 = 0x01;

/// Complete 6-byte `ADEP` v1 handshake prologue sent by both client and server.
pub const ADEP_HANDSHAKE_V1: [u8; 6] = [
    ADEP_MAGIC[0],
    ADEP_MAGIC[1],
    ADEP_MAGIC[2],
    ADEP_MAGIC[3],
    ADEP_VERSION_MAJOR,
    ADEP_VERSION_MINOR,
];

/// Fixed frame header length: `[1B msg_type][4B BE payload_len]`.
pub const ADEP_FRAME_HEADER_LEN: usize = 5;

/// Default maximum accepted/emitted frame payload size (`16 MiB`).
pub const DEFAULT_DEEP_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum simultaneous Deep API TCP clients.
pub const DEFAULT_DEEP_MAX_CLIENTS: usize = 64;

/// Default bounded capacity (in canonical blocks) retained by [`DeepDeltaArchive`].
pub const DEFAULT_DEEP_ARCHIVE_CAPACITY: usize = 4_096;

/// Default per-socket handshake/write/RPC timeout in seconds (`15 s`).
pub const DEFAULT_DEEP_IO_TIMEOUT_SECS: u64 = 15;

/// Default per-client bounded outbound frame channel capacity.
pub const DEFAULT_DEEP_SEND_QUEUE_CAPACITY: usize = 128;

/// Default server-side upper bound on rows returned by a single scan page.
pub const DEFAULT_DEEP_MAX_SCAN_LIMIT: usize = 10_000;

/// Default upper bound on the encoded `SCAN_PAGE` payload size (`4 MiB`, capped at
/// `max_frame_bytes`). Pages that reach it end early with `has_more = true`.
pub const DEFAULT_DEEP_SCAN_PAGE_MAX_BYTES: usize = 4 * 1024 * 1024;

/// Default cap on outbound bytes buffered across all Deep API connections (`256 MiB`, raised to
/// `max_frame_bytes` when that is larger).
pub const DEFAULT_DEEP_MAX_TOTAL_BUFFERED_BYTES: usize = 256 * 1024 * 1024;

/// Upper bound on queued control replies per client; further requests are not read (TCP
/// backpressure) until the client drains its replies.
const MAX_PENDING_CONTROL_REPLIES: usize = 64;

/// Longest storage key rendered (hex) in an oversized-row `ERR_FRAME_TOO_LARGE` message.
const MAX_ERROR_KEY_HEX_BYTES: usize = 256;

/// Largest global outbound byte budget (one semaphore permit per byte, `u32` acquisitions).
const MAX_GLOBAL_BUDGET_BYTES: usize = u32::MAX as usize;

/// Hard upper bound on `PING` echo payload bytes.
const MAX_PING_PAYLOAD_BYTES: usize = 1_024;

/// Hard upper bound on cached `AbiHandle`s per scan page or block decode batch.
const MAX_BATCH_ABI_CACHE_ENTRIES: usize = 256;

/// Hard upper bound on filter list entries inside `SUBSCRIBE_DELTAS`.
const MAX_SUBSCRIPTION_FILTER_ITEMS: usize = 16_384;

/// Hard upper bound on client-side buffered interleaved events during a control RPC.
const MAX_CLIENT_PENDING_EVENTS: usize = 4_096;

// --- Client -> Server message opcodes ---

/// Client -> Server: bearer token authentication (`0x01`).
pub const MSG_AUTH: u8 = 0x01;
/// Client -> Server: request node status & archive bounds (`0x02`).
pub const MSG_GET_STATUS: u8 = 0x02;
/// Client -> Server: scan raw key-value prefix in a storage slot at pinned LIB (`0x03`).
pub const MSG_SCAN_PREFIX: u8 = 0x03;
/// Client -> Server: scan contract rows by `(code, optional scope, optional table)` at pinned LIB (`0x04`).
pub const MSG_SCAN_CONTRACT_ROWS: u8 = 0x04;
/// Client -> Server: open a filtered, credit-paced delta stream (`0x05`).
pub const MSG_SUBSCRIBE_DELTAS: u8 = 0x05;
/// Client -> Server: replenish flow-control send credits (`0x06`).
pub const MSG_ACK_CREDITS: u8 = 0x06;
/// Client -> Server: cancel active delta subscription (`0x07`).
pub const MSG_UNSUBSCRIBE: u8 = 0x07;
/// Client -> Server: liveness ping (`0x08`).
pub const MSG_PING: u8 = 0x08;

// --- Server -> Client message opcodes ---

/// Server -> Client: positive acknowledgement (`0x80`).
pub const MSG_OK: u8 = 0x80;
/// Server -> Client: structured error (`[2B BE code][4B BE len][utf8 msg]`) (`0x81`).
pub const MSG_ERROR: u8 = 0x81;
/// Server -> Client: [`DeepApiStatus`] response (`0x82`).
pub const MSG_STATUS: u8 = 0x82;
/// Server -> Client: [`DeepScanResult`] page response (`0x83`).
pub const MSG_SCAN_PAGE: u8 = 0x83;
/// Server -> Client: [`DeepStreamEvent::BlockApplied`] frame (`0x84`).
pub const MSG_BLOCK_APPLIED: u8 = 0x84;
/// Server -> Client: [`DeepStreamEvent::BlockReverted`] frame (`0x85`).
pub const MSG_BLOCK_REVERTED: u8 = 0x85;
/// Server -> Client: [`DeepStreamEvent::LibAdvanced`] frame (`0x86`).
pub const MSG_LIB_ADVANCED: u8 = 0x86;
/// Server -> Client: ping echo response (`0x87`).
pub const MSG_PONG: u8 = 0x87;

// --- Structured `MSG_ERROR` numeric status codes ---

/// Malformed request or invalid parameter.
pub const ERR_BAD_REQUEST: u16 = 400;
/// Missing or invalid bearer token.
pub const ERR_UNAUTHORIZED: u16 = 401;
/// Request refused by server policy (e.g. `SCAN_PREFIX` on a storage slot outside
/// [`DeepApiConfig::scan_slots`]).
pub const ERR_FORBIDDEN: u16 = 403;
/// Inbound or outbound frame exceeded `max_frame_bytes`.
pub const ERR_FRAME_TOO_LARGE: u16 = 413;
/// Subscriber fell behind the bounded [`DeepDeltaArchive`] retention window.
pub const ERR_LAGGED: u16 = 410;
/// Internal state-source or server error.
pub const ERR_INTERNAL: u16 = 500;
/// The server's global outbound byte budget stayed exhausted for `io_timeout`; retry later.
pub const ERR_BUSY: u16 = 503;

// --- `SUBSCRIBE_DELTAS` bitflags ---

const SUB_FLAG_INCLUDE_MUTATIONS: u8 = 0x01;
const SUB_FLAG_INCLUDE_ACTIONS: u8 = 0x02;
const SUB_FLAG_IRREVERSIBLE_ONLY: u8 = 0x04;
const SUB_FLAG_DECODE_ABI: u8 = 0x08;
/// Optional resume anchor: the payload carries a trailing `[4B BE anchor_num][32B anchor_id]`
/// naming the block the client already holds. `start_block_num` must equal `anchor_num + 1`.
/// Servers that predate this flag reject it with [`ERR_BAD_REQUEST`].
const SUB_FLAG_ANCHOR: u8 = 0x10;
/// `BLOCK_REVERTED` frames carry a trailing restore list (`[4B BE count]` + mutation records in
/// the `BLOCK_APPLIED` layout). Servers that predate this flag reject it with [`ERR_BAD_REQUEST`].
const SUB_FLAG_INCLUDE_RESTORE: u8 = 0x20;
const SUB_FLAGS_KNOWN_MASK: u8 = SUB_FLAG_INCLUDE_MUTATIONS
    | SUB_FLAG_INCLUDE_ACTIONS
    | SUB_FLAG_IRREVERSIBLE_ONLY
    | SUB_FLAG_DECODE_ABI
    | SUB_FLAG_ANCHOR
    | SUB_FLAG_INCLUDE_RESTORE;

// ============================================================================
// Errors
// ============================================================================

/// Errors returned by [`DeepApiServer`], [`DeepApiClient`], [`DeepStateSource`], and `ADEP` v1 codecs.
#[derive(Debug, Error)]
pub enum DeepApiError {
    /// Underlying TCP or stream I/O failure.
    #[error("Deep API I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Invalid [`DeepApiConfig`] parameter.
    #[error("invalid Deep API configuration: {0}")]
    InvalidConfig(String),
    /// `ADEP` v1 handshake or framing/codec violation.
    #[error("Deep API protocol error: {0}")]
    Protocol(String),
    /// Frame payload exceeded configured `max_frame_bytes`.
    #[error("Deep API frame size {len} exceeds maximum {max} bytes")]
    FrameTooLarge {
        /// Declared or encoded frame payload length in bytes.
        len: usize,
        /// Configured hard byte limit.
        max: usize,
    },
    /// Bearer token authentication failed or was missing.
    #[error("Deep API authentication failed: {0}")]
    Unauthorized(String),
    /// Server returned an explicit `ERROR (0x81)` frame.
    #[error("Deep API server error ({code}): {message}")]
    ServerError {
        /// Protocol error code (e.g. [`ERR_BAD_REQUEST`], [`ERR_FRAME_TOO_LARGE`]).
        code: u16,
        /// Human-readable diagnostic message.
        message: String,
    },
    /// Error propagated from a [`DeepStateSource`] backend scan.
    #[error("Deep API state source error: {0}")]
    State(String),
    /// Peer closed the TCP connection.
    #[error("Deep API connection closed")]
    Closed,
    /// Socket handshake, RPC, or I/O operation timed out.
    #[error("Deep API operation timed out after {0:?}")]
    Timeout(Duration),
    /// Background server task join failure.
    #[error("Deep API task join error: {0}")]
    Join(String),
    /// The delta stream broke block-number or block-id chaining (a gap, a missed fork event,
    /// or an event that does not extend the block the client last saw).
    #[error(
        "Deep API stream continuity violated: expected block {expected_block}, got {got_block}: {detail}"
    )]
    Continuity {
        /// Block number the next event had to carry.
        expected_block: u32,
        /// Block number the event actually carried.
        got_block: u32,
        /// Human-readable description of the broken link.
        detail: String,
    },
    /// The resume anchor (the last block the client consumed) is no longer canonical or is no
    /// longer held by the server. Roll application state back to `lib` and subscribe anchored
    /// there, or rescan when `lib` is `None`.
    #[error("Deep API resume anchor rejected ({detail}); last known LIB: {lib:?}")]
    AnchorMismatch {
        /// Last irreversible `(block_num, block_id)` the client observed, if any.
        lib: Option<(u32, Checksum256)>,
        /// Server diagnostic message.
        detail: String,
    },
}

impl From<StateError> for DeepApiError {
    fn from(err: StateError) -> Self {
        Self::State(err.to_string())
    }
}

// ============================================================================
// Constant-Time Token Verification
// ============================================================================

/// Constant-time byte-slice equality comparison (zero `unsafe`, never short-circuits on
/// mismatched content bytes).
#[must_use]
pub fn constant_time_eq(expected: &[u8], provided: &[u8]) -> bool {
    let mut diff = expected.len() ^ provided.len();
    let max_len = expected.len().max(provided.len());
    for i in 0..max_len {
        let a = expected.get(i).copied().unwrap_or(0);
        let b = provided.get(i).copied().unwrap_or(0);
        diff |= usize::from(std::hint::black_box(a ^ b));
    }
    std::hint::black_box(diff) == 0
}

// ============================================================================
// Public Domain-Agnostic Deep API Data Types & Trait Boundary
// ============================================================================

/// Current chain head, LIB watermark, state commitment, and archive coverage returned by `GET_STATUS`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DeepApiStatus {
    /// Chain identifier (`chain_id`).
    pub chain_id: Checksum256,
    /// Current head block number.
    pub head_block_num: u32,
    /// Current head block ID.
    pub head_block_id: Checksum256,
    /// Last irreversible block (LIB) number.
    pub lib_block_num: u32,
    /// Last irreversible block (LIB) ID.
    pub lib_block_id: Checksum256,
    /// Latest finalized state commitment digest, if a commitment hook is enabled.
    pub latest_state_commitment: Option<Checksum256>,
    /// Earliest block number currently retained in the delta archive (`0` when empty).
    pub delta_begin_block: u32,
    /// Latest block number currently retained in the delta archive (`0` when empty).
    pub delta_end_block: u32,
}

/// Single key-value row returned inside a [`DeepScanResult`] page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepScanRow {
    /// Canonical storage key bytes (for `StorageSlot::KeyValue`: 32-byte BE `(code, scope, table, pk)`).
    pub key: Vec<u8>,
    /// Canonical storage value bytes (for `StorageSlot::KeyValue`: `[payer: 8B LE][row_payload]`).
    pub value: Vec<u8>,
    /// Optional `rs_abieos` decoded JSON string (populated only when `decode_abi == true` and ABI decoding succeeds).
    pub decoded_json: Option<String>,
}

/// Point-in-time paginated scan response pinned to a consistent LIB watermark.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepScanResult {
    /// LIB block number at which this scan page was read.
    pub lib_block_num: u32,
    /// LIB block ID at which this scan page was read.
    pub lib_block_id: Checksum256,
    /// Ordered scanned rows.
    pub rows: Vec<DeepScanRow>,
    /// Exclusive cursor key to pass as `after_key` for the next page when `has_more == true`.
    pub next_cursor: Option<Vec<u8>>,
    /// `true` when additional rows exist beyond this page.
    pub has_more: bool,
}

/// Read-only MVCC state and ABI source consumed by [`DeepApiServer`].
///
/// All scan methods are executed off the Tokio async reactor via `tokio::task::spawn_blocking`.
pub trait DeepStateSource: Send + Sync {
    /// Returns the node's current chain status and LIB watermark.
    fn status(&self) -> DeepApiStatus;

    /// Scans up to `limit` rows in `slot_id` strictly matching `prefix` with `key > after_key`
    /// (or `key >= prefix` when `after_key` is `None`), pinned to a single consistent LIB watermark.
    fn scan_prefix(
        &self,
        slot_id: u8,
        prefix: &[u8],
        after_key: Option<&[u8]>,
        limit: usize,
    ) -> Result<DeepScanResult, DeepApiError>;

    /// Scans up to `limit` primary contract rows (`StorageSlot::KeyValue`) owned by `code`
    /// (optionally filtered by `scope` and `table`), starting strictly after `after_key`.
    fn scan_contract_rows(
        &self,
        code: u64,
        scope: Option<u64>,
        table: Option<u64>,
        after_key: Option<&[u8]>,
        limit: usize,
    ) -> Result<DeepScanResult, DeepApiError>;

    /// Byte-bounded [`Self::scan_prefix`]: stops before the row that would take the cumulative
    /// `key + value` bytes above `max_bytes` (always returning at least one matching row), with
    /// `has_more` / `next_cursor` describing the rest.
    ///
    /// The server calls this variant and additionally trims the encoded page to its byte cap.
    /// The default delegates to [`Self::scan_prefix`], which materializes up to `limit` rows;
    /// implementations backed by large stores should override it so a page never over-reads.
    fn scan_prefix_bounded(
        &self,
        slot_id: u8,
        prefix: &[u8],
        after_key: Option<&[u8]>,
        limit: usize,
        max_bytes: usize,
    ) -> Result<DeepScanResult, DeepApiError> {
        let _ = max_bytes;
        self.scan_prefix(slot_id, prefix, after_key, limit)
    }

    /// Byte-bounded [`Self::scan_contract_rows`] with the same contract as
    /// [`Self::scan_prefix_bounded`]. The default delegates to [`Self::scan_contract_rows`].
    fn scan_contract_rows_bounded(
        &self,
        code: u64,
        scope: Option<u64>,
        table: Option<u64>,
        after_key: Option<&[u8]>,
        limit: usize,
        max_bytes: usize,
    ) -> Result<DeepScanResult, DeepApiError> {
        let _ = max_bytes;
        self.scan_contract_rows(code, scope, table, after_key, limit)
    }

    /// Returns the raw binary ABI (`fc::raw` `abi_def`) currently deployed on `account`, if any.
    fn raw_abi(&self, account: u64) -> Option<Vec<u8>>;
}

/// Converts a finalized-backend [`MvccScanPage`] into a [`DeepScanResult`].
fn deep_page_from_mvcc(page: MvccScanPage) -> DeepScanResult {
    DeepScanResult {
        lib_block_num: page.watermark.lib_block_num,
        lib_block_id: page.watermark.lib_block_id,
        rows: page
            .rows
            .into_iter()
            .map(|(key, value)| DeepScanRow {
                key,
                value,
                decoded_json: None,
            })
            .collect(),
        next_cursor: page.next_cursor,
        has_more: page.has_more,
    }
}

/// Byte-bounded `SCAN_PREFIX` page read in one MVCC read transaction of a finalized backend
/// (`max_bytes == 0` disables the byte cap). Unknown slot ids map to [`ERR_BAD_REQUEST`].
pub fn finalized_scan_prefix_bounded(
    backend: &dyn FinalizedBackend,
    slot_id: u8,
    prefix: &[u8],
    after_key: Option<&[u8]>,
    limit: usize,
    max_bytes: usize,
) -> Result<DeepScanResult, DeepApiError> {
    let slot = StorageSlot::from_u8(slot_id).ok_or_else(|| DeepApiError::ServerError {
        code: ERR_BAD_REQUEST,
        message: format!("unknown storage slot_id {slot_id}"),
    })?;
    let page =
        backend.scan_prefix_at_watermark_bounded(slot, prefix, after_key, limit, max_bytes)?;
    Ok(deep_page_from_mvcc(page))
}

/// Byte-bounded `SCAN_CONTRACT_ROWS` page read in one MVCC read transaction of a finalized
/// backend (`max_bytes == 0` disables the byte cap).
pub fn finalized_scan_contract_rows_bounded(
    backend: &dyn FinalizedBackend,
    code: u64,
    scope: Option<u64>,
    table: Option<u64>,
    after_key: Option<&[u8]>,
    limit: usize,
    max_bytes: usize,
) -> Result<DeepScanResult, DeepApiError> {
    let page = scan_contract_kv_at_watermark_bounded(
        backend, code, scope, table, after_key, limit, max_bytes,
    )?;
    Ok(deep_page_from_mvcc(page))
}

/// Single state mutation emitted inside [`DeepStreamEvent::BlockApplied`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepMutationRecord {
    /// `true` for a deletion, `false` for an upsert.
    pub is_delete: bool,
    /// Physical [`StorageSlot`] / `ChainbaseTable` numeric tag (`0..=33`).
    pub table_id: u8,
    /// Canonical key bytes.
    pub key: Vec<u8>,
    /// Canonical value bytes (empty for deletes).
    pub value: Vec<u8>,
    /// Optional `rs_abieos` decoded JSON string (populated only when `decode_abi == true`).
    pub decoded_json: Option<String>,
}

impl DeepMutationRecord {
    /// Converts a Layer-2 [`TableMutation`] into a [`DeepMutationRecord`] with `decoded_json = None`.
    #[must_use]
    pub fn from_table_mutation(mutation: &TableMutation) -> Self {
        match mutation {
            TableMutation::Upsert { table, key, value } => Self {
                is_delete: false,
                table_id: StorageSlot::from_chainbase_table(*table) as u8,
                key: key.clone(),
                value: value.clone(),
                decoded_json: None,
            },
            TableMutation::Delete { table, key } => Self {
                is_delete: true,
                table_id: StorageSlot::from_chainbase_table(*table) as u8,
                key: key.clone(),
                value: Vec::new(),
                decoded_json: None,
            },
        }
    }
}

/// Single executed action record emitted inside [`DeepStreamEvent::BlockApplied`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepActionRecord {
    /// Global monotonic action sequence number.
    pub global_sequence: u64,
    /// Per-receiver monotonic action sequence number.
    pub recv_sequence: u64,
    /// Contract account declaring the action.
    pub account: u64,
    /// Account executing the action/notification.
    pub receiver: u64,
    /// Action name (`u64` Antelope encoded name).
    pub name: u64,
    /// Raw `fc::raw` action payload bytes.
    pub data: Vec<u8>,
    /// Raw action return value bytes.
    pub return_value: Vec<u8>,
    /// Optional `rs_abieos` decoded JSON string (populated only when `decode_abi == true`).
    pub decoded_json: Option<String>,
    /// Enclosing transaction ID.
    pub trx_id: Checksum256,
}

/// Rollback-aware streaming lifecycle event emitted over `ADEP` v1 subscriptions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeepStreamEvent {
    /// A block was applied to the chain tip (reversible or already irreversible).
    BlockApplied {
        /// Applied block number.
        block_num: u32,
        /// Canonical 32-byte block ID.
        block_id: Checksum256,
        /// Previous block's canonical ID.
        previous_id: Checksum256,
        /// Block timestamp in microseconds since Unix epoch.
        timestamp_us: i64,
        /// Block producer account name (`u64`).
        producer: u64,
        /// LIB block number known when this block was applied.
        lib_block_num: u32,
        /// Filtered state mutations produced by this block.
        mutations: Vec<DeepMutationRecord>,
        /// Filtered executed actions produced by this block.
        actions: Vec<DeepActionRecord>,
    },
    /// A reversible block was popped during a fork switch.
    BlockReverted {
        /// Reverted block number.
        block_num: u32,
        /// Reverted block ID.
        block_id: Checksum256,
        /// New head block number after reverting.
        new_head_block_num: u32,
        /// New head block ID after reverting.
        new_head_block_id: Checksum256,
        /// Prior values of the rows the reverted block changed (an upsert of the value before
        /// the block, or a delete when the row did not exist), so a mirror can roll the block
        /// back exactly. Sent only to subscribers that set `include_restore` (and
        /// `include_mutations`), filtered like `BlockApplied` mutations; empty otherwise.
        #[serde(default)]
        restore: Vec<DeepMutationRecord>,
    },
    /// Last Irreversible Block (LIB) advanced, optionally carrying a state commitment digest.
    LibAdvanced {
        /// Newly finalized LIB block number.
        lib_block_num: u32,
        /// Newly finalized LIB block ID.
        lib_block_id: Checksum256,
        /// Deterministic state commitment digest at `lib_block_num`, if enabled.
        state_commitment: Option<Checksum256>,
    },
}

impl DeepStreamEvent {
    /// Returns the primary block number associated with this stream event.
    #[must_use]
    pub const fn block_num(&self) -> u32 {
        match self {
            Self::BlockApplied { block_num, .. } | Self::BlockReverted { block_num, .. } => {
                *block_num
            }
            Self::LibAdvanced { lib_block_num, .. } => *lib_block_num,
        }
    }
}

/// Domain-agnostic server-side subscription filter and flow-control parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepSubscriptionFilter {
    /// First block number to stream (inclusive; e.g. `scan.lib_block_num + 1` for gapless handoff).
    pub start_block_num: u32,
    /// Initial credit window governing how many events the server may send before `ACK_CREDITS`.
    pub initial_credits: u32,
    /// Optional whitelist of [`StorageSlot`] / `ChainbaseTable` `u8` IDs for mutations (empty = all).
    pub tables: Vec<u8>,
    /// Optional whitelist of contract `code` `u64` names (empty = all).
    pub contract_codes: Vec<u64>,
    /// Optional whitelist of `(account, action_name)` pairs (`0` acts as wildcard in either position; empty = all).
    pub action_filters: Vec<(u64, u64)>,
    /// Include state mutations inside `BlockApplied` frames.
    pub include_mutations: bool,
    /// Include executed actions inside `BlockApplied` frames.
    pub include_actions: bool,
    /// When `true`, hold reversible blocks until finalized (`<= LIB`) and never emit `BlockReverted`.
    pub irreversible_only: bool,
    /// When `true`, decode `KeyValue` rows and action payloads via `rs_abieos` (zero overhead when `false`).
    pub decode_abi: bool,
    /// When `true` (with `include_mutations`), `BlockReverted` frames carry the prior values of
    /// the reverted block's rows (`SUBSCRIBE_DELTAS` flag `0x20`; servers that predate it reject
    /// the flag with `400`).
    #[serde(default)]
    pub include_restore: bool,
}

impl Default for DeepSubscriptionFilter {
    fn default() -> Self {
        Self {
            start_block_num: 1,
            initial_credits: 64,
            tables: Vec::new(),
            contract_codes: Vec::new(),
            action_filters: Vec::new(),
            include_mutations: true,
            include_actions: true,
            irreversible_only: false,
            decode_abi: false,
            include_restore: false,
        }
    }
}

// ============================================================================
// Bounded Thread-Safe Delta Archive (`DeepDeltaArchive`)
// ============================================================================

#[derive(Debug, Clone)]
struct ArchivedEvent {
    seq: u64,
    block_num: u32,
    event: DeepStreamEvent,
}

#[derive(Debug)]
struct DeepDeltaArchiveInner {
    max_retained_blocks: usize,
    next_seq: u64,
    /// Sequenced event log preserving exact causal order (`BlockApplied`, `BlockReverted`, `LibAdvanced`).
    events: VecDeque<ArchivedEvent>,
    /// Current canonical `BlockApplied` per `block_num` (reverted blocks removed on `BlockReverted`).
    canonical_blocks: BTreeMap<u32, DeepStreamEvent>,
    /// Retained `LibAdvanced` events keyed by `lib_block_num`.
    lib_events: BTreeMap<u32, DeepStreamEvent>,
    /// Highest irreversible block number observed.
    current_lib: u32,
    /// Highest block number evicted from `canonical_blocks` due to bounded ring capacity (`0` if none).
    evicted_through_block: u32,
    /// Highest block number evicted from the live sequenced `events` ring (`0` if none), including
    /// under fork-rollback churn when `canonical_blocks.len() <= max_retained_blocks`.
    live_evicted_through_block: u32,
    /// First block number this archive ever received a `BlockApplied` for (`None` until the
    /// first one). The archive is in-memory, so after a restart nothing below it can be served.
    floor_block: Option<u32>,
}

impl DeepDeltaArchiveInner {
    /// Lowest block an `irreversible_only` subscription may start at. Deliberately ignores
    /// `live_evicted_through_block`: fork churn that evicts a `BlockReverted` event from the live
    /// ring does not remove canonical blocks the irreversible stream serves.
    fn irreversible_floor(&self) -> Option<u32> {
        let evicted_floor = self.evicted_through_block.saturating_add(1);
        match self.floor_block {
            Some(floor) => Some(floor.max(evicted_floor)),
            None if self.evicted_through_block > 0 => Some(evicted_floor),
            None => None,
        }
    }

    /// Lowest block a live subscription may start at: the irreversible floor, further raised by
    /// events evicted from the live ring.
    fn live_floor(&self) -> Option<u32> {
        let live_evicted_floor = self.live_evicted_through_block.saturating_add(1);
        match self.irreversible_floor() {
            Some(floor) => Some(floor.max(live_evicted_floor)),
            None if self.live_evicted_through_block > 0 => Some(live_evicted_floor),
            None => None,
        }
    }

    /// Returns `true` when `anchor` is verifiably on the archive's current canonical chain:
    /// either the archive holds `anchor_num` with the same id, or it holds `anchor_num + 1` whose
    /// `previous_id` is the anchor id (this covers an anchor at `floor - 1`).
    fn anchor_is_canonical(&self, anchor: (u32, Checksum256)) -> bool {
        let (anchor_num, anchor_id) = anchor;
        if let Some(DeepStreamEvent::BlockApplied { block_id, .. }) =
            self.canonical_blocks.get(&anchor_num)
        {
            return *block_id == anchor_id;
        }
        if let Some(next_num) = anchor_num.checked_add(1)
            && let Some(DeepStreamEvent::BlockApplied { previous_id, .. }) =
                self.canonical_blocks.get(&next_num)
        {
            return *previous_id == anchor_id;
        }
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SubscriberLagged;

/// Reason a `SUBSCRIBE_DELTAS` request cannot be served by the archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SubscribeRejection {
    /// `start_block_num` lies below the lowest block the archive can serve gaplessly.
    BelowFloor { start: u32, floor: u32 },
    /// The resume anchor is not on the archive's canonical chain, or not held at all.
    AnchorNotCanonical { anchor_num: u32 },
}

impl SubscribeRejection {
    fn message(self) -> String {
        match self {
            Self::BelowFloor { start, floor } => format!(
                "start_block_num {start} below archive floor {floor} (node restarted or retention \
                 exceeded); rescan at a newer watermark"
            ),
            Self::AnchorNotCanonical { anchor_num } => {
                format!("anchor {anchor_num} not canonical; resume from LIB")
            }
        }
    }
}

/// Initial server-side cursor for an admitted subscription.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SubscriptionStart {
    /// Live mode: sequence number of the first event to consider.
    next_seq: u64,
    /// Live mode: `true` when no event needs to be skipped to reach `start_block_num`.
    positioned: bool,
}

/// Cursor of an `irreversible_only` subscription.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IrreversibleCursor {
    /// Next canonical block to emit (meaningless while `positioned == false`).
    next_block: u32,
    /// Highest `LibAdvanced` already emitted (or `next_block - 1` initially).
    last_emitted_lib: u32,
    /// `false` for `start_block_num == 0` until the archive has a floor to tail from.
    positioned: bool,
}

impl IrreversibleCursor {
    const fn new(start_block_num: u32) -> Self {
        Self {
            next_block: start_block_num,
            last_emitted_lib: start_block_num.saturating_sub(1),
            positioned: start_block_num > 0,
        }
    }
}

/// Per-subscription server continuity guard. Every event leaving the server must extend the
/// chain the subscriber has seen so far; anything else would be a silent gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ContinuityGuard {
    /// Block number the next `BlockApplied` must carry (`None` = not yet known).
    expect_next_applied: Option<u32>,
    /// Id the next `BlockApplied.previous_id` (or `BlockReverted.block_id`) must equal.
    expect_tip_id: Option<Checksum256>,
}

impl ContinuityGuard {
    fn new(start_block_num: u32, anchor: Option<(u32, Checksum256)>) -> Self {
        Self {
            expect_next_applied: (start_block_num > 0).then_some(start_block_num),
            expect_tip_id: anchor.map(|(_, id)| id),
        }
    }

    /// Checks `event` against the chain delivered so far and advances the guard. Returns a
    /// diagnostic on a break.
    fn check(&mut self, event: &DeepStreamEvent) -> Result<(), String> {
        match event {
            DeepStreamEvent::BlockApplied {
                block_num,
                block_id,
                previous_id,
                ..
            } => {
                if let Some(expected) = self.expect_next_applied
                    && *block_num != expected
                {
                    return Err(format!(
                        "stream continuity violated: expected block {expected}, archive has \
                         {block_num}; resubscribe from LIB"
                    ));
                }
                if let Some(tip) = self.expect_tip_id
                    && *previous_id != tip
                {
                    return Err(format!(
                        "stream continuity violated: block {block_num} does not extend the \
                         delivered chain; resubscribe from LIB"
                    ));
                }
                self.expect_next_applied = Some(block_num.saturating_add(1));
                self.expect_tip_id = Some(*block_id);
            }
            DeepStreamEvent::BlockReverted {
                block_num,
                block_id,
                new_head_block_num,
                new_head_block_id,
                ..
            } => {
                if let Some(expected) = self.expect_next_applied
                    && block_num.checked_add(1) != Some(expected)
                {
                    return Err(format!(
                        "stream continuity violated: revert of block {block_num} does not pop \
                         the delivered head {}; resubscribe from LIB",
                        expected.saturating_sub(1)
                    ));
                }
                if let Some(tip) = self.expect_tip_id
                    && *block_id != tip
                {
                    return Err(format!(
                        "stream continuity violated: reverted block {block_num} is not the \
                         delivered head; resubscribe from LIB"
                    ));
                }
                self.expect_next_applied = Some(new_head_block_num.saturating_add(1));
                self.expect_tip_id = Some(*new_head_block_id);
            }
            DeepStreamEvent::LibAdvanced { .. } => {}
        }
        Ok(())
    }
}

/// Thread-safe bounded ring archive retaining recent [`DeepStreamEvent`]s and broadcasting
/// non-blocking wakeups to live `ADEP` v1 subscribers.
///
/// Pushing new events never blocks on slow subscribers or exhausted client credit windows.
#[derive(Debug)]
pub struct DeepDeltaArchive {
    inner: RwLock<DeepDeltaArchiveInner>,
    notify_tx: broadcast::Sender<u64>,
}

impl Default for DeepDeltaArchive {
    fn default() -> Self {
        Self::new(DEFAULT_DEEP_ARCHIVE_CAPACITY)
    }
}

impl DeepDeltaArchive {
    /// Creates a new bounded [`DeepDeltaArchive`] retaining up to `max_retained_blocks` blocks.
    #[must_use]
    pub fn new(max_retained_blocks: usize) -> Self {
        let cap = max_retained_blocks.max(1);
        let (notify_tx, _) = broadcast::channel(1_024);
        Self {
            inner: RwLock::new(DeepDeltaArchiveInner {
                max_retained_blocks: cap,
                next_seq: 1,
                events: VecDeque::with_capacity(cap.min(1_024)),
                canonical_blocks: BTreeMap::new(),
                lib_events: BTreeMap::new(),
                current_lib: 0,
                evicted_through_block: 0,
                live_evicted_through_block: 0,
                floor_block: None,
            }),
            notify_tx,
        }
    }

    /// Appends a [`DeepStreamEvent`] into the bounded archive and wakes all live subscribers
    /// without ever blocking the caller.
    pub fn push(&self, event: DeepStreamEvent) {
        let seq = {
            let mut guard = self
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let seq = guard.next_seq;
            guard.next_seq = guard.next_seq.saturating_add(1);
            let block_num = event.block_num();

            match &event {
                DeepStreamEvent::BlockApplied {
                    block_num,
                    lib_block_num,
                    ..
                } => {
                    guard.floor_block.get_or_insert(*block_num);
                    guard.canonical_blocks.insert(*block_num, event.clone());
                    guard.current_lib = guard.current_lib.max(*lib_block_num);
                }
                DeepStreamEvent::BlockReverted { block_num, .. } => {
                    guard.canonical_blocks.remove(block_num);
                }
                DeepStreamEvent::LibAdvanced { lib_block_num, .. } => {
                    guard.current_lib = guard.current_lib.max(*lib_block_num);
                    guard.lib_events.insert(*lib_block_num, event.clone());
                }
            }

            guard.events.push_back(ArchivedEvent {
                seq,
                block_num,
                event,
            });

            // Enforce bounded block retention without unbounded RAM growth.
            let max_blocks = guard.max_retained_blocks;
            while guard.canonical_blocks.len() > max_blocks {
                if let Some((&oldest_block, _)) = guard.canonical_blocks.iter().next() {
                    guard.canonical_blocks.remove(&oldest_block);
                    guard.evicted_through_block = guard.evicted_through_block.max(oldest_block);
                    // Evict old LIB entries <= evicted block.
                    let stale_libs: Vec<u32> = guard
                        .lib_events
                        .range(..=oldest_block)
                        .map(|(&k, _)| k)
                        .collect();
                    for k in stale_libs {
                        guard.lib_events.remove(&k);
                    }
                } else {
                    break;
                }
            }

            // Cap raw event log to a tight multiple of `max_retained_blocks` and trim entries
            // predating the oldest retained canonical block once at capacity.
            let max_events = max_blocks.saturating_mul(4).max(16);
            while guard.events.len() > max_events {
                if let Some(ev) = guard.events.pop_front() {
                    guard.live_evicted_through_block =
                        guard.live_evicted_through_block.max(ev.block_num);
                }
            }
            if guard.canonical_blocks.len() >= max_blocks
                && let Some((&min_block, _)) = guard.canonical_blocks.iter().next()
            {
                while guard
                    .events
                    .front()
                    .is_some_and(|e| e.block_num < min_block)
                {
                    if let Some(ev) = guard.events.pop_front() {
                        guard.live_evicted_through_block =
                            guard.live_evicted_through_block.max(ev.block_num);
                    }
                }
            }
            while guard.lib_events.len() > max_blocks {
                if let Some((&oldest_lib, _)) = guard.lib_events.iter().next() {
                    guard.lib_events.remove(&oldest_lib);
                } else {
                    break;
                }
            }

            seq
        };

        // Non-blocking broadcast wake-up (ignores SendError when 0 subscribers are connected).
        let _ = self.notify_tx.send(seq);
    }

    /// Returns `(delta_begin_block, delta_end_block)` currently retained in the archive,
    /// or `(0, 0)` when empty.
    ///
    /// `delta_begin_block` is the archive floor: the lowest `start_block_num` an
    /// `irreversible_only` subscription can use gaplessly. A live subscription between it and the
    /// live floor can still get `ERR_LAGGED` under heavy fork churn.
    #[must_use]
    pub fn delta_bounds(&self) -> (u32, u32) {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let (Some((&first, _)), Some((&last, _))) = (
            guard.canonical_blocks.iter().next(),
            guard.canonical_blocks.iter().next_back(),
        ) {
            return (guard.irreversible_floor().unwrap_or(first), last);
        }
        let mut min_b = u32::MAX;
        let mut max_b = 0u32;
        for entry in &guard.events {
            min_b = min_b.min(entry.block_num);
            max_b = max_b.max(entry.block_num);
        }
        if min_b == u32::MAX {
            (0, 0)
        } else {
            (min_b, max_b)
        }
    }

    /// Returns the highest irreversible block number observed by this archive.
    #[must_use]
    pub fn current_lib(&self) -> u32 {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.current_lib
    }

    /// Returns the number of canonical blocks currently retained.
    #[must_use]
    pub fn retained_block_count(&self) -> usize {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.canonical_blocks.len()
    }

    /// Returns the number of sequenced events currently retained.
    #[must_use]
    pub fn retained_event_count(&self) -> usize {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.events.len()
    }

    /// Subscribes to non-blocking broadcast notifications fired whenever a new event is pushed.
    #[must_use]
    pub fn subscribe_notifications(&self) -> broadcast::Receiver<u64> {
        self.notify_tx.subscribe()
    }

    /// Returns the archive floor: the first block number this archive can serve gaplessly to an
    /// `irreversible_only` subscriber (`None` until the first `BlockApplied` is pushed).
    #[must_use]
    pub fn archive_floor_block(&self) -> Option<u32> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.irreversible_floor()
    }

    /// Returns the live floor: the first block number a live subscriber can start at gaplessly
    /// (`>= archive_floor_block`, raised further by fork-churn eviction of the live event ring).
    #[must_use]
    pub fn live_floor_block(&self) -> Option<u32> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.live_floor()
    }

    /// Admits a new subscription and computes its initial cursor, under one read lock so the
    /// floor, anchor and cursor all describe the same archive state.
    ///
    /// - A positive `start_block_num` below the applicable floor (live or irreversible) is
    ///   rejected: the archive cannot prove it holds every block from there.
    /// - `start_block_num == 0` tails from the oldest retained event with no gapless guarantee.
    /// - With an `anchor`, the anchor must be canonical in the archive, and a live cursor starts
    ///   right after the event that last made the anchor canonical, so the subscriber sees every
    ///   later fork event, including reverts below `start_block_num`.
    fn admit_subscription(
        &self,
        start_block_num: u32,
        irreversible_only: bool,
        anchor: Option<(u32, Checksum256)>,
    ) -> Result<SubscriptionStart, SubscribeRejection> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // An archive that never received a block (fresh start without reversible replay) cannot
        // judge the anchor; admit it and let the continuity guard, seeded with the anchor id,
        // require the first delivered block to extend it.
        if let Some(anchor) = anchor
            && guard.floor_block.is_some()
            && !guard.anchor_is_canonical(anchor)
        {
            return Err(SubscribeRejection::AnchorNotCanonical {
                anchor_num: anchor.0,
            });
        }
        let floor = if irreversible_only {
            guard.irreversible_floor()
        } else {
            guard.live_floor()
        };
        if start_block_num > 0
            && let Some(floor) = floor
            && start_block_num < floor
        {
            return Err(SubscribeRejection::BelowFloor {
                start: start_block_num,
                floor,
            });
        }
        if irreversible_only {
            return Ok(SubscriptionStart {
                next_seq: 0,
                positioned: true,
            });
        }

        if let Some((anchor_num, anchor_id)) = anchor {
            // Every event after the last application of the (still canonical) anchor extends it.
            // When that application predates the ring, every retained event does.
            let after_anchor = guard
                .events
                .iter()
                .rev()
                .find(|e| {
                    matches!(
                        &e.event,
                        DeepStreamEvent::BlockApplied { block_num, block_id, .. }
                            if *block_num == anchor_num && *block_id == anchor_id
                    )
                })
                .map(|e| e.seq.saturating_add(1));
            let next_seq = after_anchor
                .or_else(|| guard.events.front().map(|e| e.seq))
                .unwrap_or(guard.next_seq);
            return Ok(SubscriptionStart {
                next_seq,
                positioned: true,
            });
        }

        let next_seq = guard
            .events
            .iter()
            .find(|e| e.block_num >= start_block_num)
            .map_or(guard.next_seq, |e| e.seq);
        Ok(SubscriptionStart {
            next_seq,
            positioned: start_block_num == 0,
        })
    }

    /// Reads the next event for a live (`irreversible_only == false`) subscriber and advances
    /// `next_seq` past it. Returns `Err(SubscriberLagged)` if unread events were evicted.
    ///
    /// `skip_below` is `Some(start_block_num)` only while the subscription is still positioning
    /// (no event at or above its start delivered yet). Once positioned, events below the start
    /// are delivered too: a fork that pops blocks below the start must reach the subscriber as
    /// `BlockReverted`/`BlockApplied`, mirroring how SHiP rewinds its cursor on a fork.
    fn next_live_event(
        &self,
        next_seq: &mut u64,
        skip_below: Option<u32>,
    ) -> Result<Option<DeepStreamEvent>, SubscriberLagged> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if *next_seq >= guard.next_seq {
            return Ok(None);
        }

        let Some(first) = guard.events.front() else {
            return Err(SubscriberLagged);
        };
        if *next_seq < first.seq {
            return Err(SubscriberLagged);
        }

        // `events` is strictly ordered by contiguous `seq` (front.seq .. front.seq + len).
        let start_idx = (*next_seq - first.seq) as usize;
        for entry in guard.events.iter().skip(start_idx) {
            *next_seq = entry.seq.saturating_add(1);
            if skip_below.is_none_or(|start| entry.block_num >= start) {
                return Ok(Some(entry.event.clone()));
            }
        }

        Ok(None)
    }

    /// Reads the next finalized event (`BlockApplied` or `LibAdvanced`) in strict ascending block
    /// order for an `irreversible_only == true` subscriber. Never leaks reversible or reverted
    /// blocks.
    ///
    /// Strictly contiguous: once a block `<= LIB` is due, exactly that block must be in the
    /// archive, otherwise the stream fails closed with `Err(SubscriberLagged)` instead of jumping
    /// to the next retained block. `LibAdvanced(l)` is only emitted once every block `<= l` was.
    fn next_irreversible_event(
        &self,
        cursor: &mut IrreversibleCursor,
    ) -> Result<Option<DeepStreamEvent>, SubscriberLagged> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !cursor.positioned {
            // `start_block_num == 0`: tail from the oldest block the archive can serve.
            let Some(floor) = guard.irreversible_floor() else {
                return Ok(None);
            };
            *cursor = IrreversibleCursor::new(floor);
        }
        if cursor.next_block <= guard.evicted_through_block {
            return Err(SubscriberLagged);
        }
        let lib = guard.current_lib;

        if cursor.last_emitted_lib < lib
            && let Some((&l, lib_ev)) = guard
                .lib_events
                .range((
                    Bound::Excluded(cursor.last_emitted_lib),
                    Bound::Included(lib),
                ))
                .next()
            && l < cursor.next_block
        {
            cursor.last_emitted_lib = l;
            return Ok(Some(lib_ev.clone()));
        }

        if cursor.next_block <= lib {
            let Some(blk_ev) = guard.canonical_blocks.get(&cursor.next_block) else {
                // Below the floor, evicted, or never archived: never skip it silently.
                return Err(SubscriberLagged);
            };
            cursor.next_block = cursor.next_block.saturating_add(1);
            return Ok(Some(blk_ev.clone()));
        }
        Ok(None)
    }
}

// ============================================================================
// Server-Side Filtering & Optional `rs_abieos` ABI Decoding
// ============================================================================

/// Returns `true` if `table_id` corresponds to a contract-owned storage slot whose canonical key
/// starts with the 24-byte big-endian `(code, scope, table)` tuple (`keys.rs`).
#[inline]
const fn is_contract_table_slot(table_id: u8) -> bool {
    matches!(
        StorageSlot::from_u8(table_id),
        Some(
            StorageSlot::TableId
                | StorageSlot::KeyValue
                | StorageSlot::Index64
                | StorageSlot::Index128
                | StorageSlot::Index256
                | StorageSlot::IndexDouble
                | StorageSlot::IndexLongDouble
                | StorageSlot::Index64BySecondary
                | StorageSlot::Index128BySecondary
                | StorageSlot::Index256BySecondary
                | StorageSlot::IndexDoubleBySecondary
                | StorageSlot::IndexLongDoubleBySecondary
        )
    )
}

/// Storage slots that `SCAN_PREFIX` may read ([`DeepApiConfig::scan_slots`]).
///
/// Contract-table slots (`TableId`, `KeyValue` and the secondary indexes) are always scannable,
/// as is `SCAN_CONTRACT_ROWS`. System slots (accounts, code, permissions, resource state, ...)
/// must be opted into, because whole-slot scans of them are expensive and expose more than
/// contract state. A request for a disallowed slot is refused with [`ERR_FORBIDDEN`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ScanSlotPolicy {
    /// Contract-table slots only (default).
    #[default]
    ContractTables,
    /// Contract-table slots plus the listed slot ids.
    ContractTablesAnd(BTreeSet<u8>),
    /// Every storage slot (`scan_slots = ["*"]`).
    All,
}

impl ScanSlotPolicy {
    /// Contract-table slots plus `slots`.
    #[must_use]
    pub fn with_slots(slots: impl IntoIterator<Item = StorageSlot>) -> Self {
        Self::ContractTablesAnd(slots.into_iter().map(|s| s as u8).collect())
    }

    /// Returns `true` when `SCAN_PREFIX` may read `slot`.
    #[must_use]
    pub fn allows(&self, slot: StorageSlot) -> bool {
        let id = slot as u8;
        match self {
            Self::All => true,
            Self::ContractTables => is_contract_table_slot(id),
            Self::ContractTablesAnd(extra) => is_contract_table_slot(id) || extra.contains(&id),
        }
    }
}

/// Returns `true` when `addr` is a loopback bind (IPv4-mapped IPv6 loopback included).
/// Wildcard binds (`0.0.0.0`, `::`) are not loopback.
#[must_use]
pub fn is_loopback_bind(addr: SocketAddr) -> bool {
    addr.ip().to_canonical().is_loopback()
}

/// Refuses an unauthenticated Deep API listener on a non-loopback address unless the operator
/// explicitly opted in with `allow_unauthenticated_remote`.
pub fn check_deep_api_exposure(
    listen_addr: SocketAddr,
    has_auth_token: bool,
    allow_unauthenticated_remote: bool,
) -> Result<(), String> {
    if is_loopback_bind(listen_addr) || has_auth_token || allow_unauthenticated_remote {
        return Ok(());
    }
    Err(format!(
        "deep_api listen address {listen_addr} is not loopback and no auth_token is set: \
         set [deep_api].auth_token, bind a loopback address, or set \
         [deep_api].allow_unauthenticated_remote = true to expose the Deep API without \
         authentication"
    ))
}

fn mutation_matches(filter: &DeepSubscriptionFilter, m: &DeepMutationRecord) -> bool {
    if !filter.tables.is_empty() && !filter.tables.contains(&m.table_id) {
        return false;
    }
    if !filter.contract_codes.is_empty() {
        if !is_contract_table_slot(m.table_id) {
            return false;
        }
        let Some((code, _scope, _table)) = decode_table_key(&m.key) else {
            return false;
        };
        if !filter.contract_codes.contains(&code) {
            return false;
        }
    }
    true
}

fn action_matches(filter: &DeepSubscriptionFilter, act: &DeepActionRecord) -> bool {
    if !filter.action_filters.is_empty() {
        let matched = filter.action_filters.iter().any(|&(f_acct, f_name)| {
            let acct_ok = f_acct == 0 || f_acct == act.account;
            let name_ok = f_name == 0 || f_name == act.name;
            acct_ok && name_ok
        });
        if !matched {
            return false;
        }
    }
    if !filter.contract_codes.is_empty() {
        let code_ok = filter.contract_codes.contains(&act.account)
            || filter.contract_codes.contains(&act.receiver);
        if !code_ok {
            return false;
        }
    }
    true
}

fn filter_stream_event(filter: &DeepSubscriptionFilter, event: DeepStreamEvent) -> DeepStreamEvent {
    match event {
        DeepStreamEvent::BlockApplied {
            block_num,
            block_id,
            previous_id,
            timestamp_us,
            producer,
            lib_block_num,
            mutations,
            actions,
        } => {
            let filtered_mutations = if filter.include_mutations {
                mutations
                    .into_iter()
                    .filter(|m| mutation_matches(filter, m))
                    .map(|mut m| {
                        if !filter.decode_abi {
                            m.decoded_json = None;
                        }
                        m
                    })
                    .collect()
            } else {
                Vec::new()
            };

            let filtered_actions = if filter.include_actions {
                actions
                    .into_iter()
                    .filter(|a| action_matches(filter, a))
                    .map(|mut a| {
                        if !filter.decode_abi {
                            a.decoded_json = None;
                        }
                        a
                    })
                    .collect()
            } else {
                Vec::new()
            };

            DeepStreamEvent::BlockApplied {
                block_num,
                block_id,
                previous_id,
                timestamp_us,
                producer,
                lib_block_num,
                mutations: filtered_mutations,
                actions: filtered_actions,
            }
        }
        DeepStreamEvent::BlockReverted {
            block_num,
            block_id,
            new_head_block_num,
            new_head_block_id,
            restore,
        } => {
            let restore = if filter.include_restore && filter.include_mutations {
                restore
                    .into_iter()
                    .filter(|m| mutation_matches(filter, m))
                    .map(|mut m| {
                        if !filter.decode_abi {
                            m.decoded_json = None;
                        }
                        m
                    })
                    .collect()
            } else {
                Vec::new()
            };
            DeepStreamEvent::BlockReverted {
                block_num,
                block_id,
                new_head_block_num,
                new_head_block_id,
                restore,
            }
        }
        other => other,
    }
}

/// Short-lived per-batch `rs_abieos` ABI decoder cache.
///
/// Only instantiated when `decode_abi == true`; failures gracefully produce `None` without
/// terminating the scan or stream.
struct DeepAbiDecoder<'a> {
    state: &'a dyn DeepStateSource,
    handles: HashMap<u64, Option<AbiHandle>>,
    /// Default `rs_abieos` codec limits plus the per-call `abi_serializer_max_time_ms`
    /// deadline (PRR-045): a hostile row or payload decodes to `None` instead of running on.
    options: CodecOptions,
}

impl<'a> DeepAbiDecoder<'a> {
    fn new(state: &'a dyn DeepStateSource, abi_serializer_max_time_ms: Option<u64>) -> Self {
        Self {
            state,
            handles: HashMap::new(),
            options: crate::abi_codec::codec_options(abi_serializer_max_time_ms),
        }
    }

    fn get_mut(&mut self, account: u64) -> Option<&mut AbiHandle> {
        if !self.handles.contains_key(&account) {
            if self.handles.len() >= MAX_BATCH_ABI_CACHE_ENTRIES {
                self.handles.clear();
            }
            let loaded = self
                .state
                .raw_abi(account)
                .filter(|bytes| !bytes.is_empty())
                .and_then(|bytes| {
                    AbiHandle::from_bin_with_options(&bytes, self.options.clone()).ok()
                });
            self.handles.insert(account, loaded);
        }
        self.handles.get_mut(&account).and_then(Option::as_mut)
    }

    /// Decodes a canonical `StorageSlot::KeyValue` row (`key = 32B (code, scope, table, pk)`,
    /// `value = [payer: 8B LE][raw_row_payload]`) into a JSON string.
    fn decode_kv_row(&mut self, key: &[u8], value: &[u8]) -> Option<String> {
        let (code, _scope, table, _pk) = decode_primary_row_key(key)?;
        let payload = value.get(8..)?;
        let handle = self.get_mut(code)?;
        handle.decode_table_row(table, payload).ok()
    }

    /// Decodes an executed action payload using the contract's deployed ABI.
    fn decode_action(&mut self, account: u64, action_name: u64, data: &[u8]) -> Option<String> {
        let handle = self.get_mut(account)?;
        handle.decode_action(action_name, data).ok()
    }
}

fn decode_scan_rows_abi(
    state: &dyn DeepStateSource,
    slot_id: u8,
    result: &mut DeepScanResult,
    abi_serializer_max_time_ms: Option<u64>,
) {
    if slot_id != StorageSlot::KeyValue as u8 {
        return;
    }
    let mut decoder = DeepAbiDecoder::new(state, abi_serializer_max_time_ms);
    for row in &mut result.rows {
        if row.decoded_json.is_none() {
            row.decoded_json = decoder.decode_kv_row(&row.key, &row.value);
        }
    }
}

fn decode_block_applied_abi(
    state: &dyn DeepStateSource,
    event: &mut DeepStreamEvent,
    abi_serializer_max_time_ms: Option<u64>,
) {
    let (mutations, actions) = match event {
        DeepStreamEvent::BlockApplied {
            mutations, actions, ..
        } => (mutations, Some(actions)),
        DeepStreamEvent::BlockReverted { restore, .. } => (restore, None),
        DeepStreamEvent::LibAdvanced { .. } => return,
    };
    if mutations.is_empty() && actions.as_ref().is_none_or(|a| a.is_empty()) {
        return;
    }
    let mut decoder = DeepAbiDecoder::new(state, abi_serializer_max_time_ms);
    let kv_slot = StorageSlot::KeyValue as u8;
    for m in mutations.iter_mut() {
        if !m.is_delete && m.table_id == kv_slot && m.decoded_json.is_none() {
            m.decoded_json = decoder.decode_kv_row(&m.key, &m.value);
        }
    }
    for act in actions.into_iter().flatten() {
        if act.decoded_json.is_none() {
            act.decoded_json = decoder.decode_action(act.account, act.name, &act.data);
        }
    }
}

// ============================================================================
// Server Configuration & Lock-Free Telemetry (`DeepApiConfig`, `DeepApiStats`)
// ============================================================================

/// Configuration for [`DeepApiServer`].
///
/// `auth_token` is always redacted in [`fmt::Debug`] output so secrets never leak to logs.
#[derive(Clone)]
pub struct DeepApiConfig {
    /// Local TCP bind address (e.g. `127.0.0.1:9090` or `127.0.0.1:0` in tests).
    pub listen_addr: SocketAddr,
    /// Optional bearer token required in the initial `AUTH (0x01)` frame.
    pub auth_token: Option<String>,
    /// Hard maximum frame payload length in bytes (default `16 MiB`).
    pub max_frame_bytes: usize,
    /// Maximum simultaneous connected clients enforced via [`Semaphore`] (default `64`). A
    /// slot stays taken after its client disconnects until that client's in-flight scan has
    /// finished, so running blocking scans never exceed this bound either.
    pub max_clients: usize,
    /// Handshake and write I/O timeout (default `15 s`).
    pub io_timeout: Duration,
    /// Bounded per-client outbound frame channel capacity (default `128`).
    pub send_queue_capacity: usize,
    /// Server-side upper bound on `limit` in `SCAN_PREFIX` / `SCAN_CONTRACT_ROWS` (default `10_000`).
    pub max_scan_limit: usize,
    /// Upper bound on the encoded `SCAN_PAGE` payload; `None` derives
    /// `min(DEFAULT_DEEP_SCAN_PAGE_MAX_BYTES, max_frame_bytes)`.
    pub scan_page_max_bytes: Option<usize>,
    /// Storage slots `SCAN_PREFIX` may read (default: contract-table slots only).
    pub scan_slots: ScanSlotPolicy,
    /// Outbound bytes (scan pages and stream events) one connection may have queued for its
    /// writer; `None` derives `2 * scan_page_max_bytes`. A frame is always admitted onto an
    /// empty queue, so a single event between this budget and `max_frame_bytes` still flows.
    pub max_buffered_bytes_per_client: Option<usize>,
    /// Outbound bytes queued across all connections; `None` derives
    /// `max(DEFAULT_DEEP_MAX_TOTAL_BUFFERED_BYTES, max_frame_bytes)`.
    pub max_total_buffered_bytes: Option<usize>,
    /// Allows a non-loopback `listen_addr` without `auth_token` (default `false`: refused).
    pub allow_unauthenticated_remote: bool,
    /// Per-call ABI decode deadline in milliseconds for `decode_abi` (`[chain]
    /// abi_serializer_max_time_ms`, Spring `abi-serializer-max-time-ms`; default `15`, `None` =
    /// no deadline). A row or action that does not decode in time is sent undecoded.
    pub abi_serializer_max_time_ms: Option<u64>,
}

impl fmt::Debug for DeepApiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeepApiConfig")
            .field("listen_addr", &self.listen_addr)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "<redacted>"),
            )
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("max_clients", &self.max_clients)
            .field("io_timeout", &self.io_timeout)
            .field("send_queue_capacity", &self.send_queue_capacity)
            .field("max_scan_limit", &self.max_scan_limit)
            .field("scan_page_max_bytes", &self.scan_page_max_bytes)
            .field("scan_slots", &self.scan_slots)
            .field(
                "max_buffered_bytes_per_client",
                &self.max_buffered_bytes_per_client,
            )
            .field("max_total_buffered_bytes", &self.max_total_buffered_bytes)
            .field(
                "allow_unauthenticated_remote",
                &self.allow_unauthenticated_remote,
            )
            .field(
                "abi_serializer_max_time_ms",
                &self.abi_serializer_max_time_ms,
            )
            .finish()
    }
}

impl DeepApiConfig {
    /// Builds a hardened default [`DeepApiConfig`] bound to `listen_addr`.
    #[must_use]
    pub fn new(listen_addr: SocketAddr) -> Self {
        Self {
            listen_addr,
            auth_token: None,
            max_frame_bytes: DEFAULT_DEEP_MAX_FRAME_BYTES,
            max_clients: DEFAULT_DEEP_MAX_CLIENTS,
            io_timeout: Duration::from_secs(DEFAULT_DEEP_IO_TIMEOUT_SECS),
            send_queue_capacity: DEFAULT_DEEP_SEND_QUEUE_CAPACITY,
            max_scan_limit: DEFAULT_DEEP_MAX_SCAN_LIMIT,
            scan_page_max_bytes: None,
            scan_slots: ScanSlotPolicy::default(),
            max_buffered_bytes_per_client: None,
            max_total_buffered_bytes: None,
            allow_unauthenticated_remote: false,
            abi_serializer_max_time_ms: Some(crate::http_api::DEFAULT_ABI_SERIALIZER_MAX_TIME_MS),
        }
    }

    /// Effective encoded `SCAN_PAGE` byte cap.
    #[must_use]
    pub fn effective_scan_page_max_bytes(&self) -> usize {
        self.scan_page_max_bytes
            .unwrap_or_else(|| DEFAULT_DEEP_SCAN_PAGE_MAX_BYTES.min(self.max_frame_bytes))
    }

    /// Effective per-connection outbound byte budget.
    #[must_use]
    pub fn effective_max_buffered_bytes_per_client(&self) -> usize {
        self.max_buffered_bytes_per_client
            .unwrap_or_else(|| self.effective_scan_page_max_bytes().saturating_mul(2))
    }

    /// Effective global outbound byte budget.
    #[must_use]
    pub fn effective_max_total_buffered_bytes(&self) -> usize {
        self.max_total_buffered_bytes.unwrap_or_else(|| {
            DEFAULT_DEEP_MAX_TOTAL_BUFFERED_BYTES
                .max(self.max_frame_bytes)
                .min(MAX_GLOBAL_BUDGET_BYTES)
        })
    }

    fn validate(&self) -> Result<(), DeepApiError> {
        if self.max_frame_bytes == 0 {
            return Err(DeepApiError::InvalidConfig(
                "max_frame_bytes must be > 0".into(),
            ));
        }
        if self.max_clients == 0 {
            return Err(DeepApiError::InvalidConfig(
                "max_clients must be > 0".into(),
            ));
        }
        if self.io_timeout.is_zero() {
            return Err(DeepApiError::InvalidConfig("io_timeout must be > 0".into()));
        }
        if self.send_queue_capacity == 0 {
            return Err(DeepApiError::InvalidConfig(
                "send_queue_capacity must be > 0".into(),
            ));
        }
        if self.max_scan_limit == 0 {
            return Err(DeepApiError::InvalidConfig(
                "max_scan_limit must be > 0".into(),
            ));
        }
        if let Some(tok) = &self.auth_token
            && tok.is_empty()
        {
            return Err(DeepApiError::InvalidConfig(
                "auth_token cannot be an empty string (use None to disable auth)".into(),
            ));
        }
        let scan_page = self.effective_scan_page_max_bytes();
        if scan_page == 0 || scan_page > self.max_frame_bytes {
            return Err(DeepApiError::InvalidConfig(format!(
                "scan_page_max_bytes ({scan_page}) must be in 1..=max_frame_bytes ({})",
                self.max_frame_bytes
            )));
        }
        let per_client = self.effective_max_buffered_bytes_per_client();
        if per_client < scan_page {
            return Err(DeepApiError::InvalidConfig(format!(
                "max_buffered_bytes_per_client ({per_client}) must be >= scan_page_max_bytes ({scan_page})"
            )));
        }
        let total = self.effective_max_total_buffered_bytes();
        if total < self.max_frame_bytes || total > MAX_GLOBAL_BUDGET_BYTES {
            return Err(DeepApiError::InvalidConfig(format!(
                "max_total_buffered_bytes ({total}) must be in max_frame_bytes ({})..={MAX_GLOBAL_BUDGET_BYTES}",
                self.max_frame_bytes
            )));
        }
        check_deep_api_exposure(
            self.listen_addr,
            self.auth_token.is_some(),
            self.allow_unauthenticated_remote,
        )
        .map_err(DeepApiError::InvalidConfig)?;
        Ok(())
    }
}

impl Default for DeepApiConfig {
    fn default() -> Self {
        Self::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9090))
    }
}

/// Point-in-time snapshot of [`DeepApiStats`] counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DeepApiStatsSnapshot {
    /// Currently connected client count.
    pub active_clients: usize,
    /// Total TCP connections accepted since bind.
    pub total_connections: u64,
    /// Total `SCAN_PREFIX` + `SCAN_CONTRACT_ROWS` requests served.
    pub total_scans: u64,
    /// Total `BLOCK_APPLIED` + `BLOCK_REVERTED` + `LIB_ADVANCED` events dispatched.
    pub total_events_sent: u64,
    /// Total failed or missing `AUTH` attempts rejected.
    pub auth_failures: u64,
    /// Total subscriptions rejected or aborted with `ERR_LAGGED` (archive eviction, start below
    /// the archive floor, rejected resume anchor, or a continuity abort).
    pub lagged_disconnects: u64,
    /// Subset of `lagged_disconnects`: live streams aborted by the server continuity guard
    /// because the next archived event did not extend the chain already delivered.
    #[serde(default)]
    pub continuity_aborts: u64,
    /// Current archive floor (`GET_STATUS.delta_begin_block`), `0` while the archive is empty.
    #[serde(default)]
    pub archive_floor_block: u32,
    /// Outbound bytes (scan pages, stream events, in-flight scan reservations) currently
    /// queued across all connections.
    #[serde(default)]
    pub buffered_bytes: usize,
    /// Highest `buffered_bytes` observed since bind.
    #[serde(default)]
    pub buffered_bytes_high_water: usize,
    /// Highest outbound bytes observed queued on a single connection since bind.
    #[serde(default)]
    pub client_buffered_bytes_high_water: usize,
    /// Total encoded `SCAN_PAGE` payload bytes served.
    #[serde(default)]
    pub scan_bytes_total: u64,
    /// Scan pages that ended early (`has_more = true` with fewer rows than the clamped limit)
    /// because they reached `scan_page_max_bytes`.
    #[serde(default)]
    pub scan_pages_truncated_total: u64,
    /// `SCAN_PREFIX` requests refused with `ERR_FORBIDDEN` by the scan-slot policy.
    #[serde(default)]
    pub scan_denied_total: u64,
    /// Scans refused with `ERR_BUSY` because the global outbound byte budget stayed exhausted.
    #[serde(default)]
    pub busy_rejections_total: u64,
    /// Row pre-images sent in `BLOCK_REVERTED` restore lists (subscribers with `include_restore`).
    #[serde(default)]
    pub revert_restore_rows_total: u64,
}

/// Lock-free atomic telemetry counters for [`DeepApiServer`].
#[derive(Debug, Default)]
pub struct DeepApiStats {
    active_clients: AtomicUsize,
    total_connections: AtomicU64,
    total_scans: AtomicU64,
    total_events_sent: AtomicU64,
    auth_failures: AtomicU64,
    lagged_disconnects: AtomicU64,
    continuity_aborts: AtomicU64,
    buffered_bytes: AtomicUsize,
    buffered_bytes_high_water: AtomicUsize,
    client_buffered_bytes_high_water: AtomicUsize,
    scan_bytes_total: AtomicU64,
    scan_pages_truncated_total: AtomicU64,
    scan_denied_total: AtomicU64,
    busy_rejections_total: AtomicU64,
    revert_restore_rows_total: AtomicU64,
    archive: Option<ArchiveFloorSource>,
}

/// Archive handle used only to read the floor at snapshot time (`Debug` prints the floor, not
/// the archive contents).
struct ArchiveFloorSource(Arc<DeepDeltaArchive>);

impl fmt::Debug for ArchiveFloorSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArchiveFloorSource")
            .field("floor", &self.0.archive_floor_block())
            .finish()
    }
}

impl DeepApiStats {
    fn for_archive(archive: &Arc<DeepDeltaArchive>) -> Self {
        Self {
            archive: Some(ArchiveFloorSource(Arc::clone(archive))),
            ..Self::default()
        }
    }

    /// Returns a point-in-time [`DeepApiStatsSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> DeepApiStatsSnapshot {
        DeepApiStatsSnapshot {
            active_clients: self.active_clients.load(Ordering::Relaxed),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            total_scans: self.total_scans.load(Ordering::Relaxed),
            total_events_sent: self.total_events_sent.load(Ordering::Relaxed),
            auth_failures: self.auth_failures.load(Ordering::Relaxed),
            lagged_disconnects: self.lagged_disconnects.load(Ordering::Relaxed),
            continuity_aborts: self.continuity_aborts.load(Ordering::Relaxed),
            archive_floor_block: self
                .archive
                .as_ref()
                .and_then(|a| a.0.archive_floor_block())
                .unwrap_or(0),
            buffered_bytes: self.buffered_bytes.load(Ordering::Relaxed),
            buffered_bytes_high_water: self.buffered_bytes_high_water.load(Ordering::Relaxed),
            client_buffered_bytes_high_water: self
                .client_buffered_bytes_high_water
                .load(Ordering::Relaxed),
            scan_bytes_total: self.scan_bytes_total.load(Ordering::Relaxed),
            scan_pages_truncated_total: self.scan_pages_truncated_total.load(Ordering::Relaxed),
            scan_denied_total: self.scan_denied_total.load(Ordering::Relaxed),
            busy_rejections_total: self.busy_rejections_total.load(Ordering::Relaxed),
            revert_restore_rows_total: self.revert_restore_rows_total.load(Ordering::Relaxed),
        }
    }

    /// Returns total live streams aborted by the server continuity guard.
    #[must_use]
    pub fn continuity_aborts(&self) -> u64 {
        self.continuity_aborts.load(Ordering::Relaxed)
    }

    /// Returns the number of currently active clients.
    #[must_use]
    pub fn active_clients(&self) -> usize {
        self.active_clients.load(Ordering::Relaxed)
    }

    /// Returns total completed scan requests served.
    #[must_use]
    pub fn total_scans(&self) -> u64 {
        self.total_scans.load(Ordering::Relaxed)
    }

    /// Returns total stream events dispatched to clients.
    #[must_use]
    pub fn total_events_sent(&self) -> u64 {
        self.total_events_sent.load(Ordering::Relaxed)
    }

    /// Returns total rejected authentication attempts.
    #[must_use]
    pub fn auth_failures(&self) -> u64 {
        self.auth_failures.load(Ordering::Relaxed)
    }

    /// Returns total lagged subscriber rejections/disconnects (`ERR_LAGGED`).
    #[must_use]
    pub fn lagged_disconnects(&self) -> u64 {
        self.lagged_disconnects.load(Ordering::Relaxed)
    }
}

struct ActiveClientGuard {
    stats: Arc<DeepApiStats>,
}

impl ActiveClientGuard {
    fn enter(stats: Arc<DeepApiStats>) -> Self {
        stats.active_clients.fetch_add(1, Ordering::Relaxed);
        stats.total_connections.fetch_add(1, Ordering::Relaxed);
        Self { stats }
    }
}

impl Drop for ActiveClientGuard {
    fn drop(&mut self) {
        self.stats.active_clients.fetch_sub(1, Ordering::Relaxed);
    }
}

// ============================================================================
// Outbound Byte Budgets (per connection and global)
// ============================================================================

/// Per-connection outbound byte accounting shared by the session loop and its writer task.
#[derive(Debug, Default)]
struct ConnBudget {
    buffered: AtomicUsize,
    /// Signalled whenever budgeted bytes are released (frame written, dropped, or shrunk).
    released: Notify,
}

/// Reservation against the per-connection and global outbound byte budgets. Released on drop,
/// so frames dropped anywhere (writer exit, session teardown) give their budget back.
struct BudgetCharge {
    bytes: usize,
    conn: Arc<ConnBudget>,
    stats: Arc<DeepApiStats>,
    global: Option<OwnedSemaphorePermit>,
}

impl BudgetCharge {
    /// Releases everything above `bytes`.
    fn shrink_to(&mut self, bytes: usize) {
        if bytes >= self.bytes {
            return;
        }
        let freed = self.bytes - bytes;
        self.bytes = bytes;
        if let Some(permit) = self.global.as_mut() {
            let held = permit.num_permits();
            let excess = held - bytes.min(held);
            if excess > 0 {
                drop(permit.split(excess));
            }
        }
        self.conn.buffered.fetch_sub(freed, Ordering::AcqRel);
        self.stats
            .buffered_bytes
            .fetch_sub(freed, Ordering::Relaxed);
        self.conn.released.notify_one();
    }
}

impl Drop for BudgetCharge {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.conn.buffered.fetch_sub(self.bytes, Ordering::AcqRel);
            self.stats
                .buffered_bytes
                .fetch_sub(self.bytes, Ordering::Relaxed);
        }
        drop(self.global.take());
        self.conn.released.notify_one();
    }
}

/// Frame queued for a connection's writer task. Scan pages and stream events carry a
/// [`BudgetCharge`]; small control replies (`OK`, `ERROR`, `STATUS`, `PONG`) are exempt and only
/// count-capped.
struct OutFrame {
    msg_type: u8,
    payload: Vec<u8>,
    _charge: Option<BudgetCharge>,
}

impl OutFrame {
    fn control(msg_type: u8, payload: Vec<u8>) -> Self {
        Self {
            msg_type,
            payload,
            _charge: None,
        }
    }

    fn error(code: u16, message: &str) -> Self {
        Self::control(MSG_ERROR, encode_error_payload(code, message))
    }
}

type GlobalAcquire =
    Pin<Box<dyn Future<Output = Result<OwnedSemaphorePermit, AcquireError>> + Send>>;

/// Session-side admission against the byte budgets.
///
/// A request is admitted when the connection's queued bytes plus the request fit its budget,
/// or when nothing is queued (so one frame larger than the budget still progresses). Global
/// bytes come from a FIFO-fair semaphore; when they are short the acquisition future is kept
/// here and polled by the session `select!`, so the wait stays live alongside shutdown, inbound
/// frames and archive wakeups.
struct BudgetGate {
    conn: Arc<ConnBudget>,
    stats: Arc<DeepApiStats>,
    global: Arc<Semaphore>,
    global_total: usize,
    per_client: usize,
    global_wait: Option<(u32, GlobalAcquire)>,
    global_ready: Option<OwnedSemaphorePermit>,
    waiting_conn: bool,
}

impl BudgetGate {
    fn buffered(&self) -> usize {
        self.conn.buffered.load(Ordering::Acquire)
    }

    fn try_reserve(&mut self, bytes: usize) -> Option<BudgetCharge> {
        let buffered = self.buffered();
        if buffered != 0 && buffered.saturating_add(bytes) > self.per_client {
            self.waiting_conn = true;
            return None;
        }
        self.waiting_conn = false;
        let want = u32::try_from(bytes.min(self.global_total)).unwrap_or(u32::MAX);
        let global = if want == 0 {
            None
        } else {
            match self.global_ready.take() {
                Some(permit) if permit.num_permits() == want as usize => Some(permit),
                stale => {
                    drop(stale);
                    if self.global_wait.as_ref().is_some_and(|(n, _)| *n == want) {
                        return None;
                    }
                    match Arc::clone(&self.global).try_acquire_many_owned(want) {
                        Ok(permit) => {
                            self.global_wait = None;
                            Some(permit)
                        }
                        Err(_) => {
                            let sem = Arc::clone(&self.global);
                            self.global_wait = Some((
                                want,
                                Box::pin(async move { sem.acquire_many_owned(want).await }),
                            ));
                            return None;
                        }
                    }
                }
            }
        };
        let conn_total = self.conn.buffered.fetch_add(bytes, Ordering::AcqRel) + bytes;
        let global_total = self
            .stats
            .buffered_bytes
            .fetch_add(bytes, Ordering::Relaxed)
            + bytes;
        self.stats
            .client_buffered_bytes_high_water
            .fetch_max(conn_total, Ordering::Relaxed);
        self.stats
            .buffered_bytes_high_water
            .fetch_max(global_total, Ordering::Relaxed);
        Some(BudgetCharge {
            bytes,
            conn: Arc::clone(&self.conn),
            stats: Arc::clone(&self.stats),
            global,
        })
    }

    /// Drops any outstanding or completed global acquisition nobody needs anymore.
    fn cancel_wait(&mut self) {
        self.global_wait = None;
        self.global_ready = None;
        self.waiting_conn = false;
    }
}

async fn wait_global(slot: &mut Option<(u32, GlobalAcquire)>) -> Option<OwnedSemaphorePermit> {
    match slot {
        Some((_, fut)) => fut.as_mut().await.ok(),
        None => std::future::pending().await,
    }
}

// ============================================================================
// Byte-Bounded Scans
// ============================================================================

enum ScanJob {
    Prefix(ScanPrefixRequest),
    Contract(ScanContractRowsRequest),
}

#[derive(Debug, Clone, Copy)]
struct ScanLimits {
    max_rows: usize,
    max_page_bytes: usize,
    max_frame_bytes: usize,
    /// Per-call ABI decode deadline for `decode_abi` (PRR-045).
    abi_serializer_max_time_ms: Option<u64>,
}

struct EncodedScanPage {
    payload: Vec<u8>,
    /// The page ended early because it reached `max_page_bytes`.
    byte_truncated: bool,
}

/// Scan request waiting for its byte reservation.
struct PendingScan {
    job: ScanJob,
    /// Global-budget waits past this instant are answered with [`ERR_BUSY`].
    deadline: tokio::time::Instant,
}

/// Scan running on the blocking pool, holding its byte reservation.
struct InflightScan {
    handle: JoinHandle<Result<EncodedScanPage, DeepApiError>>,
    charge: BudgetCharge,
}

async fn join_inflight(
    slot: &mut Option<InflightScan>,
) -> Result<Result<EncodedScanPage, DeepApiError>, tokio::task::JoinError> {
    match slot {
        Some(scan) => (&mut scan.handle).await,
        None => std::future::pending().await,
    }
}

fn encoded_scan_row_len(row: &DeepScanRow) -> usize {
    // [4B key_len][key][4B value_len][value][1B has_json]([4B json_len][json])
    9usize
        .saturating_add(row.key.len())
        .saturating_add(row.value.len())
        .saturating_add(row.decoded_json.as_ref().map_or(0, |j| 4 + j.len()))
}

fn scan_page_header_len(next_cursor: Option<&[u8]>) -> usize {
    // [4B lib_num][32B lib_id][1B has_more][1B has_cursor]([4B len][cursor])[4B row_count]
    42usize.saturating_add(next_cursor.map_or(0, |c| 4 + c.len()))
}

/// Drops rows from the tail until the encoded page fits `max_bytes`, keeping at least one row.
/// Returns `true` when rows were dropped (`has_more` and `next_cursor` then name the rest).
fn trim_scan_page_to_bytes(page: &mut DeepScanResult, max_bytes: usize) -> bool {
    let rows_len: usize = page
        .rows
        .iter()
        .map(encoded_scan_row_len)
        .fold(0usize, usize::saturating_add);
    if scan_page_header_len(page.next_cursor.as_deref()).saturating_add(rows_len) <= max_bytes {
        return false;
    }
    let mut keep = 0usize;
    let mut used = 0usize;
    for row in &page.rows {
        let with_row = used.saturating_add(encoded_scan_row_len(row));
        if keep > 0 && scan_page_header_len(Some(&row.key)).saturating_add(with_row) > max_bytes {
            break;
        }
        used = with_row;
        keep += 1;
    }
    if keep >= page.rows.len() {
        return false;
    }
    page.rows.truncate(keep);
    page.has_more = true;
    page.next_cursor = page.rows.last().map(|r| r.key.clone());
    true
}

/// Runs one scan request on the blocking pool: a byte-bounded read from the state source,
/// optional ABI decoding, trimming of the encoded page to `max_page_bytes`, and encoding.
fn run_scan_job(
    state: &dyn DeepStateSource,
    job: ScanJob,
    limits: ScanLimits,
) -> Result<EncodedScanPage, DeepApiError> {
    let (mut page, limit, decode_abi, slot_id) = match job {
        ScanJob::Prefix(req) => {
            let limit = (req.limit as usize).min(limits.max_rows);
            let page = state.scan_prefix_bounded(
                req.slot_id,
                &req.prefix,
                req.after_key.as_deref(),
                limit,
                limits.max_page_bytes,
            )?;
            (page, limit, req.decode_abi, req.slot_id)
        }
        ScanJob::Contract(req) => {
            let limit = (req.limit as usize).min(limits.max_rows);
            let page = state.scan_contract_rows_bounded(
                req.code,
                req.scope,
                req.table,
                req.after_key.as_deref(),
                limit,
                limits.max_page_bytes,
            )?;
            (page, limit, req.decode_abi, StorageSlot::KeyValue as u8)
        }
    };
    if decode_abi {
        decode_scan_rows_abi(state, slot_id, &mut page, limits.abi_serializer_max_time_ms);
    } else {
        for row in &mut page.rows {
            row.decoded_json = None;
        }
    }
    let trimmed = trim_scan_page_to_bytes(&mut page, limits.max_page_bytes);
    let byte_truncated = trimmed || (page.has_more && page.rows.len() < limit);
    let payload = encode_scan_page_payload(&page)?;
    if payload.len() > limits.max_frame_bytes {
        let key = page.rows.first().map_or(&[][..], |r| r.key.as_slice());
        let shown = &key[..key.len().min(MAX_ERROR_KEY_HEX_BYTES)];
        return Err(DeepApiError::ServerError {
            code: ERR_FRAME_TOO_LARGE,
            message: format!(
                "scan row with key 0x{}{} encodes to {} bytes, above max_frame_bytes {}; \
                 continue with after_key set to this key to skip it",
                hex::encode(shown),
                if shown.len() < key.len() { "..." } else { "" },
                payload.len(),
                limits.max_frame_bytes
            ),
        });
    }
    Ok(EncodedScanPage {
        payload,
        byte_truncated,
    })
}

// ============================================================================
// Binary Framing & Compact Big-Endian Wire Codec (`ADEP` v1)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawFrame {
    msg_type: u8,
    payload: Vec<u8>,
}

/// Cancel-safe incremental `ADEP` v1 frame reader (`[1B msg_type][4B BE payload_len][payload]`).
///
/// Safe to poll inside `tokio::select!` or `tokio::time::timeout`: partial header or payload
/// reads are retained across cancellations so stream framing can never desynchronize.
struct FrameReader<R> {
    reader: R,
    max_frame_bytes: usize,
    header: [u8; ADEP_FRAME_HEADER_LEN],
    header_filled: usize,
    pending_frame: Option<(u8, usize)>,
    payload: Vec<u8>,
    payload_filled: usize,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    fn new(reader: R, max_frame_bytes: usize) -> Self {
        Self {
            reader,
            max_frame_bytes,
            header: [0u8; ADEP_FRAME_HEADER_LEN],
            header_filled: 0,
            pending_frame: None,
            payload: Vec::new(),
            payload_filled: 0,
        }
    }

    async fn read_frame(&mut self) -> Result<RawFrame, DeepApiError> {
        loop {
            if let Some((msg_type, expected_len)) = self.pending_frame {
                if self.payload_filled == expected_len {
                    self.pending_frame = None;
                    self.header_filled = 0;
                    self.payload_filled = 0;
                    return Ok(RawFrame {
                        msg_type,
                        payload: std::mem::take(&mut self.payload),
                    });
                }
                let n = self
                    .reader
                    .read(&mut self.payload[self.payload_filled..expected_len])
                    .await?;
                if n == 0 {
                    return Err(DeepApiError::Closed);
                }
                self.payload_filled += n;
            } else {
                while self.header_filled < ADEP_FRAME_HEADER_LEN {
                    let n = self
                        .reader
                        .read(&mut self.header[self.header_filled..])
                        .await?;
                    if n == 0 {
                        return Err(DeepApiError::Closed);
                    }
                    self.header_filled += n;
                }

                let msg_type = self.header[0];
                let payload_len = u32::from_be_bytes([
                    self.header[1],
                    self.header[2],
                    self.header[3],
                    self.header[4],
                ]) as usize;

                if payload_len > self.max_frame_bytes {
                    // Reject strictly BEFORE allocating payload memory.
                    self.header_filled = 0;
                    return Err(DeepApiError::FrameTooLarge {
                        len: payload_len,
                        max: self.max_frame_bytes,
                    });
                }

                if payload_len == 0 {
                    self.header_filled = 0;
                    return Ok(RawFrame {
                        msg_type,
                        payload: Vec::new(),
                    });
                }

                self.payload = vec![0u8; payload_len];
                self.payload_filled = 0;
                self.pending_frame = Some((msg_type, payload_len));
            }
        }
    }
}

async fn write_raw_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg_type: u8,
    payload: &[u8],
    max_frame_bytes: usize,
) -> Result<(), DeepApiError> {
    if payload.len() > max_frame_bytes {
        return Err(DeepApiError::FrameTooLarge {
            len: payload.len(),
            max: max_frame_bytes,
        });
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| DeepApiError::FrameTooLarge {
        len: payload.len(),
        max: max_frame_bytes,
    })?;
    let mut header = [0u8; ADEP_FRAME_HEADER_LEN];
    header[0] = msg_type;
    header[1..5].copy_from_slice(&len_u32.to_be_bytes());
    writer.write_all(&header).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    writer.flush().await?;
    Ok(())
}

struct WireWriter {
    buf: Vec<u8>,
}

impl WireWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn write_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_checksum(&mut self, c: &Checksum256) {
        self.buf.extend_from_slice(c.as_bytes());
    }

    fn write_opt_checksum(&mut self, c: Option<&Checksum256>) {
        match c {
            Some(digest) => {
                self.write_u8(1);
                self.write_checksum(digest);
            }
            None => self.write_u8(0),
        }
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), DeepApiError> {
        let len = u32::try_from(bytes.len())
            .map_err(|_| DeepApiError::Protocol("byte slice length exceeds u32::MAX".into()))?;
        self.write_u32(len);
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    fn write_opt_bytes(&mut self, bytes: Option<&[u8]>) -> Result<(), DeepApiError> {
        match bytes {
            Some(b) => {
                self.write_u8(1);
                self.write_bytes(b)
            }
            None => {
                self.write_u8(0);
                Ok(())
            }
        }
    }

    fn write_opt_str(&mut self, s: Option<&str>) -> Result<(), DeepApiError> {
        self.write_opt_bytes(s.map(str::as_bytes))
    }

    fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

struct WireReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn read_exact_slice(&mut self, len: usize) -> Result<&'a [u8], DeepApiError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| DeepApiError::Protocol("wire length overflow".into()))?;
        if end > self.bytes.len() {
            return Err(DeepApiError::Protocol(format!(
                "truncated frame: needed {len} bytes, only {} remaining",
                self.remaining()
            )));
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, DeepApiError> {
        Ok(self.read_exact_slice(1)?[0])
    }

    fn read_bool(&mut self) -> Result<bool, DeepApiError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(DeepApiError::Protocol(format!(
                "invalid bool tag 0x{other:02x}"
            ))),
        }
    }

    fn read_u16(&mut self) -> Result<u16, DeepApiError> {
        let s = self.read_exact_slice(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, DeepApiError> {
        let s = self.read_exact_slice(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, DeepApiError> {
        let s = self.read_exact_slice(8)?;
        Ok(u64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_i64(&mut self) -> Result<i64, DeepApiError> {
        let s = self.read_exact_slice(8)?;
        Ok(i64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_checksum(&mut self) -> Result<Checksum256, DeepApiError> {
        let s = self.read_exact_slice(32)?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(s);
        Ok(Checksum256::from_bytes(arr))
    }

    fn read_opt_checksum(&mut self) -> Result<Option<Checksum256>, DeepApiError> {
        if self.read_bool()? {
            Ok(Some(self.read_checksum()?))
        } else {
            Ok(None)
        }
    }

    fn read_bytes(&mut self) -> Result<Vec<u8>, DeepApiError> {
        let len = self.read_u32()? as usize;
        Ok(self.read_exact_slice(len)?.to_vec())
    }

    fn read_opt_bytes(&mut self) -> Result<Option<Vec<u8>>, DeepApiError> {
        if self.read_bool()? {
            Ok(Some(self.read_bytes()?))
        } else {
            Ok(None)
        }
    }

    fn read_string(&mut self) -> Result<String, DeepApiError> {
        let bytes = self.read_bytes()?;
        String::from_utf8(bytes)
            .map_err(|e| DeepApiError::Protocol(format!("invalid UTF-8 string in wire frame: {e}")))
    }

    fn read_opt_string(&mut self) -> Result<Option<String>, DeepApiError> {
        if self.read_bool()? {
            Ok(Some(self.read_string()?))
        } else {
            Ok(None)
        }
    }

    fn finish(&self, kind: &str) -> Result<(), DeepApiError> {
        if self.remaining() != 0 {
            return Err(DeepApiError::Protocol(format!(
                "trailing {} bytes in {kind} payload",
                self.remaining()
            )));
        }
        Ok(())
    }
}

// --- Payload encode/decode helpers ---

fn encode_error_payload(code: u16, message: &str) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(6 + message.len());
    w.write_u16(code);
    let msg_bytes = message.as_bytes();
    let capped = &msg_bytes[..msg_bytes.len().min(4_096)];
    let _ = w.write_bytes(capped);
    w.into_bytes()
}

fn decode_error_payload(payload: &[u8]) -> Result<(u16, String), DeepApiError> {
    let mut r = WireReader::new(payload);
    let code = r.read_u16()?;
    let message = r.read_string()?;
    r.finish("ERROR")?;
    Ok((code, message))
}

fn encode_status_payload(status: &DeepApiStatus) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(145);
    w.write_checksum(&status.chain_id);
    w.write_u32(status.head_block_num);
    w.write_checksum(&status.head_block_id);
    w.write_u32(status.lib_block_num);
    w.write_checksum(&status.lib_block_id);
    w.write_opt_checksum(status.latest_state_commitment.as_ref());
    w.write_u32(status.delta_begin_block);
    w.write_u32(status.delta_end_block);
    w.into_bytes()
}

fn decode_status_payload(payload: &[u8]) -> Result<DeepApiStatus, DeepApiError> {
    let mut r = WireReader::new(payload);
    let chain_id = r.read_checksum()?;
    let head_block_num = r.read_u32()?;
    let head_block_id = r.read_checksum()?;
    let lib_block_num = r.read_u32()?;
    let lib_block_id = r.read_checksum()?;
    let latest_state_commitment = r.read_opt_checksum()?;
    let delta_begin_block = r.read_u32()?;
    let delta_end_block = r.read_u32()?;
    r.finish("STATUS")?;
    Ok(DeepApiStatus {
        chain_id,
        head_block_num,
        head_block_id,
        lib_block_num,
        lib_block_id,
        latest_state_commitment,
        delta_begin_block,
        delta_end_block,
    })
}

struct ScanPrefixRequest {
    slot_id: u8,
    prefix: Vec<u8>,
    after_key: Option<Vec<u8>>,
    limit: u32,
    decode_abi: bool,
}

fn encode_scan_prefix_req(
    slot_id: u8,
    prefix: &[u8],
    after_key: Option<&[u8]>,
    limit: u32,
    decode_abi: bool,
) -> Result<Vec<u8>, DeepApiError> {
    let mut w = WireWriter::with_capacity(16 + prefix.len() + after_key.map_or(0, <[u8]>::len));
    w.write_u8(slot_id);
    w.write_bytes(prefix)?;
    w.write_opt_bytes(after_key)?;
    w.write_u32(limit);
    w.write_bool(decode_abi);
    Ok(w.into_bytes())
}

fn decode_scan_prefix_req(payload: &[u8]) -> Result<ScanPrefixRequest, DeepApiError> {
    let mut r = WireReader::new(payload);
    let slot_id = r.read_u8()?;
    let prefix = r.read_bytes()?;
    let after_key = r.read_opt_bytes()?;
    let limit = r.read_u32()?;
    let decode_abi = r.read_bool()?;
    r.finish("SCAN_PREFIX")?;
    Ok(ScanPrefixRequest {
        slot_id,
        prefix,
        after_key,
        limit,
        decode_abi,
    })
}

struct ScanContractRowsRequest {
    code: u64,
    scope: Option<u64>,
    table: Option<u64>,
    after_key: Option<Vec<u8>>,
    limit: u32,
    decode_abi: bool,
}

fn encode_scan_contract_rows_req(
    code: u64,
    scope: Option<u64>,
    table: Option<u64>,
    after_key: Option<&[u8]>,
    limit: u32,
    decode_abi: bool,
) -> Result<Vec<u8>, DeepApiError> {
    let mut w = WireWriter::with_capacity(36 + after_key.map_or(0, <[u8]>::len));
    w.write_u64(code);
    match scope {
        Some(s) => {
            w.write_u8(1);
            w.write_u64(s);
        }
        None => w.write_u8(0),
    }
    match table {
        Some(t) => {
            w.write_u8(1);
            w.write_u64(t);
        }
        None => w.write_u8(0),
    }
    w.write_opt_bytes(after_key)?;
    w.write_u32(limit);
    w.write_bool(decode_abi);
    Ok(w.into_bytes())
}

fn decode_scan_contract_rows_req(payload: &[u8]) -> Result<ScanContractRowsRequest, DeepApiError> {
    let mut r = WireReader::new(payload);
    let code = r.read_u64()?;
    let scope = if r.read_bool()? {
        Some(r.read_u64()?)
    } else {
        None
    };
    let table = if r.read_bool()? {
        Some(r.read_u64()?)
    } else {
        None
    };
    let after_key = r.read_opt_bytes()?;
    let limit = r.read_u32()?;
    let decode_abi = r.read_bool()?;
    r.finish("SCAN_CONTRACT_ROWS")?;
    Ok(ScanContractRowsRequest {
        code,
        scope,
        table,
        after_key,
        limit,
        decode_abi,
    })
}

fn encode_scan_page_payload(page: &DeepScanResult) -> Result<Vec<u8>, DeepApiError> {
    let mut w = WireWriter::with_capacity(64 + page.rows.len().saturating_mul(64));
    w.write_u32(page.lib_block_num);
    w.write_checksum(&page.lib_block_id);
    w.write_bool(page.has_more);
    w.write_opt_bytes(page.next_cursor.as_deref())?;
    let row_count = u32::try_from(page.rows.len())
        .map_err(|_| DeepApiError::Protocol("scan page row count exceeds u32::MAX".into()))?;
    w.write_u32(row_count);
    for row in &page.rows {
        w.write_bytes(&row.key)?;
        w.write_bytes(&row.value)?;
        w.write_opt_str(row.decoded_json.as_deref())?;
    }
    Ok(w.into_bytes())
}

fn decode_scan_page_payload(payload: &[u8]) -> Result<DeepScanResult, DeepApiError> {
    let mut r = WireReader::new(payload);
    let lib_block_num = r.read_u32()?;
    let lib_block_id = r.read_checksum()?;
    let has_more = r.read_bool()?;
    let next_cursor = r.read_opt_bytes()?;
    let row_count = r.read_u32()? as usize;
    // Each row takes at least 9 bytes (4B key_len + 4B val_len + 1B has_decoded_json).
    if row_count > r.remaining() / 9 {
        return Err(DeepApiError::Protocol(format!(
            "SCAN_PAGE row count {row_count} impossible for {} remaining bytes",
            r.remaining()
        )));
    }
    let mut rows = Vec::with_capacity(row_count.min(1_024));
    for _ in 0..row_count {
        let key = r.read_bytes()?;
        let value = r.read_bytes()?;
        let decoded_json = r.read_opt_string()?;
        rows.push(DeepScanRow {
            key,
            value,
            decoded_json,
        });
    }
    r.finish("SCAN_PAGE")?;
    Ok(DeepScanResult {
        lib_block_num,
        lib_block_id,
        rows,
        next_cursor,
        has_more,
    })
}

fn encode_subscribe_filter(
    filter: &DeepSubscriptionFilter,
    anchor: Option<(u32, Checksum256)>,
) -> Result<Vec<u8>, DeepApiError> {
    if filter.tables.len() > MAX_SUBSCRIPTION_FILTER_ITEMS
        || filter.contract_codes.len() > MAX_SUBSCRIPTION_FILTER_ITEMS
        || filter.action_filters.len() > MAX_SUBSCRIPTION_FILTER_ITEMS
    {
        return Err(DeepApiError::Protocol(format!(
            "subscription filter list exceeds maximum {MAX_SUBSCRIPTION_FILTER_ITEMS} entries"
        )));
    }
    let mut w = WireWriter::with_capacity(
        24 + filter.tables.len()
            + filter.contract_codes.len() * 8
            + filter.action_filters.len() * 16,
    );
    w.write_u32(filter.start_block_num);
    w.write_u32(filter.initial_credits);
    let mut flags = 0u8;
    if filter.include_mutations {
        flags |= SUB_FLAG_INCLUDE_MUTATIONS;
    }
    if filter.include_actions {
        flags |= SUB_FLAG_INCLUDE_ACTIONS;
    }
    if filter.irreversible_only {
        flags |= SUB_FLAG_IRREVERSIBLE_ONLY;
    }
    if filter.decode_abi {
        flags |= SUB_FLAG_DECODE_ABI;
    }
    if anchor.is_some() {
        flags |= SUB_FLAG_ANCHOR;
    }
    if filter.include_restore {
        flags |= SUB_FLAG_INCLUDE_RESTORE;
    }
    w.write_u8(flags);
    w.write_u32(filter.tables.len() as u32);
    for &t in &filter.tables {
        w.write_u8(t);
    }
    w.write_u32(filter.contract_codes.len() as u32);
    for &c in &filter.contract_codes {
        w.write_u64(c);
    }
    w.write_u32(filter.action_filters.len() as u32);
    for &(acct, act_name) in &filter.action_filters {
        w.write_u64(acct);
        w.write_u64(act_name);
    }
    if let Some((anchor_num, anchor_id)) = anchor {
        w.write_u32(anchor_num);
        w.write_checksum(&anchor_id);
    }
    Ok(w.into_bytes())
}

/// Decoded `SUBSCRIBE_DELTAS` request: the filter plus the optional resume anchor.
type SubscribeRequest = (DeepSubscriptionFilter, Option<(u32, Checksum256)>);

fn decode_subscribe_filter(payload: &[u8]) -> Result<SubscribeRequest, DeepApiError> {
    let mut r = WireReader::new(payload);
    let start_block_num = r.read_u32()?;
    let initial_credits = r.read_u32()?;
    let flags = r.read_u8()?;
    if (flags & !SUB_FLAGS_KNOWN_MASK) != 0 {
        return Err(DeepApiError::Protocol(format!(
            "unknown SUBSCRIBE_DELTAS flag bits: 0x{flags:02x}"
        )));
    }
    let tables_len = r.read_u32()? as usize;
    if tables_len > MAX_SUBSCRIPTION_FILTER_ITEMS || tables_len > r.remaining() {
        return Err(DeepApiError::Protocol(format!(
            "invalid SUBSCRIBE_DELTAS tables count {tables_len}"
        )));
    }
    let tables = r.read_exact_slice(tables_len)?.to_vec();

    let codes_len = r.read_u32()? as usize;
    if codes_len > MAX_SUBSCRIPTION_FILTER_ITEMS || codes_len > r.remaining() / 8 {
        return Err(DeepApiError::Protocol(format!(
            "invalid SUBSCRIBE_DELTAS contract_codes count {codes_len}"
        )));
    }
    let mut contract_codes = Vec::with_capacity(codes_len.min(1_024));
    for _ in 0..codes_len {
        contract_codes.push(r.read_u64()?);
    }

    let actions_len = r.read_u32()? as usize;
    if actions_len > MAX_SUBSCRIPTION_FILTER_ITEMS || actions_len > r.remaining() / 16 {
        return Err(DeepApiError::Protocol(format!(
            "invalid SUBSCRIBE_DELTAS action_filters count {actions_len}"
        )));
    }
    let mut action_filters = Vec::with_capacity(actions_len.min(1_024));
    for _ in 0..actions_len {
        let acct = r.read_u64()?;
        let act_name = r.read_u64()?;
        action_filters.push((acct, act_name));
    }

    let anchor = if (flags & SUB_FLAG_ANCHOR) != 0 {
        let anchor_num = r.read_u32()?;
        let anchor_id = r.read_checksum()?;
        if anchor_num.checked_add(1) != Some(start_block_num) {
            return Err(DeepApiError::Protocol(format!(
                "SUBSCRIBE_DELTAS anchor {anchor_num} must immediately precede start_block_num \
                 {start_block_num}"
            )));
        }
        Some((anchor_num, anchor_id))
    } else {
        None
    };

    r.finish("SUBSCRIBE_DELTAS")?;
    Ok((
        DeepSubscriptionFilter {
            start_block_num,
            initial_credits,
            tables,
            contract_codes,
            action_filters,
            include_mutations: (flags & SUB_FLAG_INCLUDE_MUTATIONS) != 0,
            include_actions: (flags & SUB_FLAG_INCLUDE_ACTIONS) != 0,
            irreversible_only: (flags & SUB_FLAG_IRREVERSIBLE_ONLY) != 0,
            decode_abi: (flags & SUB_FLAG_DECODE_ABI) != 0,
            include_restore: (flags & SUB_FLAG_INCLUDE_RESTORE) != 0,
        },
        anchor,
    ))
}

fn encode_stream_event(event: &DeepStreamEvent) -> Result<RawFrame, DeepApiError> {
    match event {
        DeepStreamEvent::BlockApplied {
            block_num,
            block_id,
            previous_id,
            timestamp_us,
            producer,
            lib_block_num,
            mutations,
            actions,
        } => {
            let mut w = WireWriter::with_capacity(
                128 + mutations.len().saturating_mul(64) + actions.len().saturating_mul(96),
            );
            w.write_u32(*block_num);
            w.write_checksum(block_id);
            w.write_checksum(previous_id);
            w.write_i64(*timestamp_us);
            w.write_u64(*producer);
            w.write_u32(*lib_block_num);

            let m_len = u32::try_from(mutations.len())
                .map_err(|_| DeepApiError::Protocol("mutation count exceeds u32::MAX".into()))?;
            w.write_u32(m_len);
            for m in mutations {
                write_mutation_record(&mut w, m)?;
            }

            let a_len = u32::try_from(actions.len())
                .map_err(|_| DeepApiError::Protocol("action count exceeds u32::MAX".into()))?;
            w.write_u32(a_len);
            for a in actions {
                w.write_u64(a.global_sequence);
                w.write_u64(a.recv_sequence);
                w.write_u64(a.account);
                w.write_u64(a.receiver);
                w.write_u64(a.name);
                w.write_checksum(&a.trx_id);
                w.write_bytes(&a.data)?;
                w.write_bytes(&a.return_value)?;
                w.write_opt_str(a.decoded_json.as_deref())?;
            }

            Ok(RawFrame {
                msg_type: MSG_BLOCK_APPLIED,
                payload: w.into_bytes(),
            })
        }
        DeepStreamEvent::BlockReverted {
            block_num,
            block_id,
            new_head_block_num,
            new_head_block_id,
            restore,
        } => {
            let mut w = WireWriter::with_capacity(72 + restore.len().saturating_mul(64));
            w.write_u32(*block_num);
            w.write_checksum(block_id);
            w.write_u32(*new_head_block_num);
            w.write_checksum(new_head_block_id);
            // The restore list is a trailing section, written only when non-empty: subscribers
            // that did not ask for it (and older clients) see the original 72-byte frame.
            if !restore.is_empty() {
                let r_len = u32::try_from(restore.len())
                    .map_err(|_| DeepApiError::Protocol("restore count exceeds u32::MAX".into()))?;
                w.write_u32(r_len);
                for m in restore {
                    write_mutation_record(&mut w, m)?;
                }
            }
            Ok(RawFrame {
                msg_type: MSG_BLOCK_REVERTED,
                payload: w.into_bytes(),
            })
        }
        DeepStreamEvent::LibAdvanced {
            lib_block_num,
            lib_block_id,
            state_commitment,
        } => {
            let mut w = WireWriter::with_capacity(69);
            w.write_u32(*lib_block_num);
            w.write_checksum(lib_block_id);
            w.write_opt_checksum(state_commitment.as_ref());
            Ok(RawFrame {
                msg_type: MSG_LIB_ADVANCED,
                payload: w.into_bytes(),
            })
        }
    }
}

fn write_mutation_record(w: &mut WireWriter, m: &DeepMutationRecord) -> Result<(), DeepApiError> {
    w.write_bool(m.is_delete);
    w.write_u8(m.table_id);
    w.write_bytes(&m.key)?;
    w.write_bytes(&m.value)?;
    w.write_opt_str(m.decoded_json.as_deref())
}

fn read_mutation_record(r: &mut WireReader<'_>) -> Result<DeepMutationRecord, DeepApiError> {
    let is_delete = r.read_bool()?;
    let table_id = r.read_u8()?;
    let key = r.read_bytes()?;
    let value = r.read_bytes()?;
    let decoded_json = r.read_opt_string()?;
    Ok(DeepMutationRecord {
        is_delete,
        table_id,
        key,
        value,
        decoded_json,
    })
}

fn decode_stream_event(msg_type: u8, payload: &[u8]) -> Result<DeepStreamEvent, DeepApiError> {
    let mut r = WireReader::new(payload);
    match msg_type {
        MSG_BLOCK_APPLIED => {
            let block_num = r.read_u32()?;
            let block_id = r.read_checksum()?;
            let previous_id = r.read_checksum()?;
            let timestamp_us = r.read_i64()?;
            let producer = r.read_u64()?;
            let lib_block_num = r.read_u32()?;

            let m_len = r.read_u32()? as usize;
            // Minimum mutation size: 1B is_delete + 1B table_id + 4B klen + 4B vlen + 1B json flag = 11 bytes.
            if m_len > r.remaining() / 11 {
                return Err(DeepApiError::Protocol(format!(
                    "BLOCK_APPLIED mutation count {m_len} impossible for {} remaining bytes",
                    r.remaining()
                )));
            }
            let mut mutations = Vec::with_capacity(m_len.min(1_024));
            for _ in 0..m_len {
                mutations.push(read_mutation_record(&mut r)?);
            }

            let a_len = r.read_u32()? as usize;
            // Minimum action size: 5*8B + 32B trx_id + 4B data_len + 4B ret_len + 1B json flag = 81 bytes.
            if a_len > r.remaining() / 81 {
                return Err(DeepApiError::Protocol(format!(
                    "BLOCK_APPLIED action count {a_len} impossible for {} remaining bytes",
                    r.remaining()
                )));
            }
            let mut actions = Vec::with_capacity(a_len.min(1_024));
            for _ in 0..a_len {
                let global_sequence = r.read_u64()?;
                let recv_sequence = r.read_u64()?;
                let account = r.read_u64()?;
                let receiver = r.read_u64()?;
                let name = r.read_u64()?;
                let trx_id = r.read_checksum()?;
                let data = r.read_bytes()?;
                let return_value = r.read_bytes()?;
                let decoded_json = r.read_opt_string()?;
                actions.push(DeepActionRecord {
                    global_sequence,
                    recv_sequence,
                    account,
                    receiver,
                    name,
                    data,
                    return_value,
                    decoded_json,
                    trx_id,
                });
            }

            r.finish("BLOCK_APPLIED")?;
            Ok(DeepStreamEvent::BlockApplied {
                block_num,
                block_id,
                previous_id,
                timestamp_us,
                producer,
                lib_block_num,
                mutations,
                actions,
            })
        }
        MSG_BLOCK_REVERTED => {
            let block_num = r.read_u32()?;
            let block_id = r.read_checksum()?;
            let new_head_block_num = r.read_u32()?;
            let new_head_block_id = r.read_checksum()?;
            let mut restore = Vec::new();
            if r.remaining() > 0 {
                let r_len = r.read_u32()? as usize;
                if r_len > r.remaining() / 11 {
                    return Err(DeepApiError::Protocol(format!(
                        "BLOCK_REVERTED restore count {r_len} impossible for {} remaining bytes",
                        r.remaining()
                    )));
                }
                restore.reserve(r_len.min(1_024));
                for _ in 0..r_len {
                    restore.push(read_mutation_record(&mut r)?);
                }
            }
            r.finish("BLOCK_REVERTED")?;
            Ok(DeepStreamEvent::BlockReverted {
                block_num,
                block_id,
                new_head_block_num,
                new_head_block_id,
                restore,
            })
        }
        MSG_LIB_ADVANCED => {
            let lib_block_num = r.read_u32()?;
            let lib_block_id = r.read_checksum()?;
            let state_commitment = r.read_opt_checksum()?;
            r.finish("LIB_ADVANCED")?;
            Ok(DeepStreamEvent::LibAdvanced {
                lib_block_num,
                lib_block_id,
                state_commitment,
            })
        }
        other => Err(DeepApiError::Protocol(format!(
            "unexpected stream event opcode 0x{other:02x}"
        ))),
    }
}

// ============================================================================
// Async `DeepApiServer`
// ============================================================================

/// Running `ADEP` v1 Deep API TCP server handle.
pub struct DeepApiServer {
    local_addr: SocketAddr,
    stats: Arc<DeepApiStats>,
    archive: Arc<DeepDeltaArchive>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
}

impl DeepApiServer {
    /// Binds a TCP listener and spawns the background `ADEP` v1 Deep API accept loop.
    pub async fn bind(
        config: DeepApiConfig,
        state: Arc<dyn DeepStateSource>,
        archive: Arc<DeepDeltaArchive>,
    ) -> Result<Self, DeepApiError> {
        config.validate()?;

        let listener = TcpListener::bind(config.listen_addr).await?;
        let local_addr = listener.local_addr()?;
        if !is_loopback_bind(local_addr) {
            if config.auth_token.is_none() {
                error!(
                    %local_addr,
                    "SECURITY WARNING: Deep API listens on a non-loopback address without authentication (allow_unauthenticated_remote = true); anyone who can reach it can scan state and stream deltas"
                );
            } else {
                warn!(
                    %local_addr,
                    "Deep API listens on a non-loopback address; its bearer token crosses plaintext TCP, so restrict the network path to trusted clients"
                );
            }
        }
        let stats = Arc::new(DeepApiStats::for_archive(&archive));
        let client_semaphore = Arc::new(Semaphore::new(config.max_clients));
        let byte_budget = Arc::new(Semaphore::new(config.effective_max_total_buffered_bytes()));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let task_cfg = Arc::new(config);
        let task_stats = Arc::clone(&stats);
        let task_archive = Arc::clone(&archive);
        let task_shutdown_rx = shutdown_rx.clone();

        let accept_task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = listener.accept() => res,
                };

                let (stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        warn!(error = %e, "deep_api accept error");
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);

                let Ok(permit) = Arc::clone(&client_semaphore).try_acquire_owned() else {
                    debug!(%peer_addr, "deep_api max_clients reached; closing peer");
                    drop(stream);
                    continue;
                };

                let conn_cfg = Arc::clone(&task_cfg);
                let conn_state = Arc::clone(&state);
                let conn_archive = Arc::clone(&task_archive);
                let conn_stats = Arc::clone(&task_stats);
                let conn_shutdown = task_shutdown_rx.clone();
                let conn_budget = Arc::clone(&byte_budget);

                tokio::spawn(async move {
                    let _permit = permit;
                    let _guard = ActiveClientGuard::enter(Arc::clone(&conn_stats));
                    if let Err(err) = handle_deep_connection(
                        stream,
                        conn_cfg,
                        conn_state,
                        conn_archive,
                        conn_stats,
                        conn_budget,
                        conn_shutdown,
                    )
                    .await
                    {
                        debug!(%peer_addr, error = %err, "deep_api client disconnected");
                    }
                });
            }
        });

        Ok(Self {
            local_addr,
            stats,
            archive,
            shutdown_tx,
            accept_task,
        })
    }

    /// Returns the actual bound local socket address (useful when binding `:0` in tests).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns a shared handle to the server's lock-free [`DeepApiStats`].
    #[must_use]
    pub fn stats(&self) -> Arc<DeepApiStats> {
        Arc::clone(&self.stats)
    }

    /// Returns a point-in-time snapshot of [`DeepApiStats`].
    #[must_use]
    pub fn stats_snapshot(&self) -> DeepApiStatsSnapshot {
        self.stats.snapshot()
    }

    /// Returns a reference to the backing [`DeepDeltaArchive`].
    #[must_use]
    pub const fn archive(&self) -> &Arc<DeepDeltaArchive> {
        &self.archive
    }

    /// Non-blocking signal notifying the accept loop and active connections to begin shutdown.
    pub fn signal_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Signals graceful shutdown to the accept loop and all active connections, then awaits exit.
    pub async fn shutdown(self) -> Result<(), DeepApiError> {
        let _ = self.shutdown_tx.send(true);
        self.accept_task
            .await
            .map_err(|e| DeepApiError::Join(e.to_string()))?;
        Ok(())
    }
}

struct ActiveSubscription {
    filter: DeepSubscriptionFilter,
    credits: u32,
    /// Live mode: next archive sequence number to read.
    next_seq: u64,
    /// Live mode: `false` until the first event at or above `start_block_num` was delivered;
    /// only then are events below the start (fork reverts) passed through.
    positioned: bool,
    /// Irreversible mode cursor.
    irreversible: IrreversibleCursor,
    /// Server-side continuity guard applied to every event before it is sent.
    continuity: ContinuityGuard,
    /// Encoded event already taken from the archive but not yet admitted by the byte budgets;
    /// always retried before the next archive event is fetched.
    pending_frame: Option<RawFrame>,
}

async fn perform_server_adep_handshake(
    stream: &mut TcpStream,
    timeout: Duration,
) -> Result<(), DeepApiError> {
    let mut client_hello = [0u8; ADEP_HANDSHAKE_V1.len()];
    tokio::time::timeout(timeout, stream.read_exact(&mut client_hello))
        .await
        .map_err(|_| DeepApiError::Timeout(timeout))?
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                DeepApiError::Closed
            } else {
                DeepApiError::Io(e)
            }
        })?;

    if client_hello != ADEP_HANDSHAKE_V1 {
        return Err(DeepApiError::Protocol(format!(
            "invalid ADEP handshake prologue: {:02x?}",
            client_hello
        )));
    }

    tokio::time::timeout(timeout, async {
        stream.write_all(&ADEP_HANDSHAKE_V1).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| DeepApiError::Timeout(timeout))??;

    Ok(())
}

async fn handle_deep_connection(
    mut stream: TcpStream,
    config: Arc<DeepApiConfig>,
    state: Arc<dyn DeepStateSource>,
    archive: Arc<DeepDeltaArchive>,
    stats: Arc<DeepApiStats>,
    byte_budget: Arc<Semaphore>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), DeepApiError> {
    perform_server_adep_handshake(&mut stream, config.io_timeout).await?;

    let (read_half, mut write_half) = stream.into_split();
    let mut frame_reader = FrameReader::new(read_half, config.max_frame_bytes);

    let (out_tx, mut out_rx) = mpsc::channel::<OutFrame>(config.send_queue_capacity);
    let write_timeout = config.io_timeout;
    let max_frame_bytes = config.max_frame_bytes;
    let mut writer_task = tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            let res = tokio::time::timeout(
                write_timeout,
                write_raw_frame(
                    &mut write_half,
                    frame.msg_type,
                    &frame.payload,
                    max_frame_bytes,
                ),
            )
            .await;
            // Dropping the written frame releases its byte budget.
            drop(frame);
            if res.is_err() || matches!(res, Ok(Err(_))) {
                break;
            }
        }
    });

    let per_client = config.effective_max_buffered_bytes_per_client();
    let scan_limits = ScanLimits {
        max_rows: config.max_scan_limit,
        max_page_bytes: config.effective_scan_page_max_bytes(),
        max_frame_bytes: config.max_frame_bytes,
        abi_serializer_max_time_ms: config.abi_serializer_max_time_ms,
    };
    let conn_budget = Arc::new(ConnBudget::default());
    let mut gate = BudgetGate {
        conn: Arc::clone(&conn_budget),
        stats: Arc::clone(&stats),
        global: byte_budget,
        global_total: config.effective_max_total_buffered_bytes(),
        per_client,
        global_wait: None,
        global_ready: None,
        waiting_conn: false,
    };

    let mut authenticated = config.auth_token.is_none();
    let auth_deadline = tokio::time::sleep(config.io_timeout);
    tokio::pin!(auth_deadline);
    let mut archive_rx = archive.subscribe_notifications();
    let mut active_sub: Option<ActiveSubscription> = None;
    let mut control_queue: VecDeque<OutFrame> = VecDeque::new();
    let mut fatal_error_to_send: Option<(u16, String)> = None;
    let mut pending_scan: Option<PendingScan> = None;
    let mut inflight_scan: Option<InflightScan> = None;

    let session_result: Result<(), DeepApiError> = 'session: loop {
        gate.waiting_conn = false;

        // 1. Drain prioritized control replies (`OK`, `ERROR`, `STATUS`, `SCAN_PAGE`, `PONG`).
        while out_tx.capacity() > 0 {
            let Some(frame) = control_queue.pop_front() else {
                break;
            };
            if let Err(err) = out_tx.try_send(frame) {
                if let mpsc::error::TrySendError::Full(frame) = err {
                    control_queue.push_front(frame);
                }
                break;
            }
        }

        // 2. Start a scan once its page-sized byte reservation is available. The scan runs on
        //    the blocking pool and is polled by the `select!` below, so event delivery, archive
        //    wakeups, the auth deadline and shutdown stay live while it runs.
        if inflight_scan.is_none()
            && let Some(pending) = pending_scan.take()
        {
            match gate.try_reserve(scan_limits.max_page_bytes) {
                Some(charge) => {
                    let state_bg = Arc::clone(&state);
                    let job = pending.job;
                    let handle = tokio::task::spawn_blocking(move || {
                        run_scan_job(state_bg.as_ref(), job, scan_limits)
                    });
                    inflight_scan = Some(InflightScan { handle, charge });
                }
                None => pending_scan = Some(pending),
            }
        }

        // 3. Deliver subscription events bounded by `sub.credits`, `out_tx` capacity and the
        //    byte budgets. An event that is fetched but not yet admitted is parked in
        //    `sub.pending_frame` and retried first, never dropped or re-fetched.
        let mut has_ready_outbound = !control_queue.is_empty();
        if control_queue.is_empty()
            && pending_scan.is_none()
            && authenticated
            && let Some(sub) = active_sub.as_mut()
        {
            while sub.credits > 0 {
                if out_tx.capacity() == 0 {
                    has_ready_outbound = true;
                    break;
                }

                let frame = if let Some(parked) = sub.pending_frame.take() {
                    parked
                } else {
                    let next_res = if sub.filter.irreversible_only {
                        archive.next_irreversible_event(&mut sub.irreversible)
                    } else {
                        let skip_below = (!sub.positioned).then_some(sub.filter.start_block_num);
                        archive.next_live_event(&mut sub.next_seq, skip_below)
                    };

                    let next_raw = match next_res {
                        Ok(ev) => ev,
                        Err(SubscriberLagged) => {
                            stats.lagged_disconnects.fetch_add(1, Ordering::Relaxed);
                            active_sub = None;
                            control_queue.push_back(OutFrame::error(
                                ERR_LAGGED,
                                "subscriber fell behind delta archive retention window",
                            ));
                            has_ready_outbound = true;
                            break;
                        }
                    };

                    let Some(raw_event) = next_raw else {
                        break;
                    };
                    sub.positioned = true;

                    if let Err(detail) = sub.continuity.check(&raw_event) {
                        stats.lagged_disconnects.fetch_add(1, Ordering::Relaxed);
                        stats.continuity_aborts.fetch_add(1, Ordering::Relaxed);
                        warn!(
                            start_block_num = sub.filter.start_block_num,
                            irreversible_only = sub.filter.irreversible_only,
                            event_block_num = raw_event.block_num(),
                            %detail,
                            "deep_api subscription aborted by continuity guard"
                        );
                        active_sub = None;
                        control_queue.push_back(OutFrame::error(ERR_LAGGED, &detail));
                        has_ready_outbound = true;
                        break;
                    }

                    let mut filtered = filter_stream_event(&sub.filter, raw_event);
                    let needs_decode = match &filtered {
                        DeepStreamEvent::BlockApplied {
                            mutations, actions, ..
                        } => !mutations.is_empty() || !actions.is_empty(),
                        DeepStreamEvent::BlockReverted { restore, .. } => !restore.is_empty(),
                        DeepStreamEvent::LibAdvanced { .. } => false,
                    };
                    if sub.filter.decode_abi && needs_decode {
                        let state_for_decode = Arc::clone(&state);
                        let max_time_ms = config.abi_serializer_max_time_ms;
                        filtered = match tokio::task::spawn_blocking(move || {
                            decode_block_applied_abi(
                                state_for_decode.as_ref(),
                                &mut filtered,
                                max_time_ms,
                            );
                            filtered
                        })
                        .await
                        {
                            Ok(ev) => ev,
                            Err(e) => {
                                break 'session Err(DeepApiError::Join(e.to_string()));
                            }
                        };
                    }

                    let restore_rows = match &filtered {
                        DeepStreamEvent::BlockReverted { restore, .. } => restore.len() as u64,
                        _ => 0,
                    };
                    let frame = match encode_stream_event(&filtered) {
                        Ok(f) => f,
                        Err(e) => {
                            active_sub = None;
                            control_queue.push_back(OutFrame::error(ERR_INTERNAL, &e.to_string()));
                            has_ready_outbound = true;
                            break;
                        }
                    };

                    if frame.payload.len() > config.max_frame_bytes {
                        active_sub = None;
                        control_queue.push_back(OutFrame::error(
                            ERR_FRAME_TOO_LARGE,
                            &format!(
                                "outbound stream event ({} bytes) exceeds max_frame_bytes ({})",
                                frame.payload.len(),
                                config.max_frame_bytes
                            ),
                        ));
                        has_ready_outbound = true;
                        break;
                    }
                    if restore_rows > 0 {
                        stats
                            .revert_restore_rows_total
                            .fetch_add(restore_rows, Ordering::Relaxed);
                    }
                    frame
                };

                let Some(charge) = gate.try_reserve(frame.payload.len()) else {
                    sub.pending_frame = Some(frame);
                    break;
                };
                match out_tx.try_send(OutFrame {
                    msg_type: frame.msg_type,
                    payload: frame.payload,
                    _charge: Some(charge),
                }) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(out)) => {
                        sub.pending_frame = Some(RawFrame {
                            msg_type: out.msg_type,
                            payload: out.payload,
                        });
                        has_ready_outbound = true;
                        break;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => break,
                }
                sub.credits -= 1;
                stats.total_events_sent.fetch_add(1, Ordering::Relaxed);
            }
        }

        // A global acquisition nobody needs anymore (subscription ended, scan rejected) must not
        // keep holding shared budget.
        let needs_budget = pending_scan.is_some()
            || active_sub
                .as_ref()
                .is_some_and(|sub| sub.pending_frame.is_some());
        if !needs_budget {
            gate.cancel_wait();
        }

        if writer_task.is_finished() {
            break Ok(());
        }

        // Inbound requests are read only while no scan is pending or running (replies stay in
        // request order) and while this connection's replies are drained; a client that
        // pipelines without reading is throttled by TCP instead of being disconnected.
        let budget_full = gate.buffered() >= per_client;
        let read_open = inflight_scan.is_none()
            && pending_scan.is_none()
            && control_queue.len() < MAX_PENDING_CONTROL_REPLIES
            && !budget_full;
        let watch_released = gate.waiting_conn || budget_full;
        let scan_deadline = pending_scan.as_ref().map(|p| p.deadline);
        let busy_armed = scan_deadline.is_some() && gate.global_wait.is_some();
        let busy_sleep = tokio::time::sleep_until(
            scan_deadline.unwrap_or_else(|| tokio::time::Instant::now() + config.io_timeout),
        );

        // 4. Reactively wait for the next inbound frame, scan completion, budget release,
        //    archive wakeup, outbound capacity, writer termination, auth deadline, or shutdown.
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break 'session Ok(());
                }
            }
            () = &mut auth_deadline, if !authenticated => {
                stats.auth_failures.fetch_add(1, Ordering::Relaxed);
                fatal_error_to_send = Some((
                    ERR_UNAUTHORIZED,
                    "authentication timed out".into(),
                ));
                break 'session Err(DeepApiError::Timeout(config.io_timeout));
            }
            () = out_tx.closed() => {
                break 'session Ok(());
            }
            permit_res = out_tx.reserve(), if has_ready_outbound => {
                if permit_res.is_err() {
                    break 'session Ok(());
                }
                // Outbound writer queue has capacity again; top of loop flushes immediately.
            }
            () = conn_budget.released.notified(), if watch_released => {
                // The writer released budgeted bytes; top of loop retries admission.
            }
            permit = wait_global(&mut gate.global_wait) => {
                gate.global_wait = None;
                gate.global_ready = permit;
            }
            () = busy_sleep, if busy_armed => {
                gate.cancel_wait();
                pending_scan = None;
                stats.busy_rejections_total.fetch_add(1, Ordering::Relaxed);
                debug!("deep_api scan rejected: global outbound byte budget exhausted");
                control_queue.push_back(OutFrame::error(
                    ERR_BUSY,
                    "Deep API outbound byte budget exhausted; retry the scan later",
                ));
            }
            res = join_inflight(&mut inflight_scan) => {
                let Some(InflightScan { mut charge, .. }) = inflight_scan.take() else {
                    continue;
                };
                match res {
                    Ok(Ok(page)) => {
                        stats.total_scans.fetch_add(1, Ordering::Relaxed);
                        stats.scan_bytes_total.fetch_add(
                            u64::try_from(page.payload.len()).unwrap_or(u64::MAX),
                            Ordering::Relaxed,
                        );
                        if page.byte_truncated {
                            stats
                                .scan_pages_truncated_total
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        charge.shrink_to(page.payload.len());
                        control_queue.push_back(OutFrame {
                            msg_type: MSG_SCAN_PAGE,
                            payload: page.payload,
                            _charge: Some(charge),
                        });
                    }
                    Ok(Err(DeepApiError::ServerError { code, message })) => {
                        control_queue.push_back(OutFrame::error(code, &message));
                    }
                    Ok(Err(e)) => {
                        control_queue.push_back(OutFrame::error(ERR_INTERNAL, &e.to_string()));
                    }
                    Err(e) => {
                        control_queue.push_back(OutFrame::error(ERR_INTERNAL, &e.to_string()));
                    }
                }
            }
            notify = archive_rx.recv() => {
                match notify {
                    Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {
                        // Top of loop checks archive against our exact subscriber cursor.
                    }
                    Err(broadcast::error::RecvError::Closed) => break 'session Ok(()),
                }
            }
            frame_res = frame_reader.read_frame(), if read_open => {
                let frame = match frame_res {
                    Ok(f) => f,
                    Err(DeepApiError::Closed) => break Ok(()),
                    Err(e @ DeepApiError::FrameTooLarge { .. }) => {
                        fatal_error_to_send = Some((ERR_FRAME_TOO_LARGE, e.to_string()));
                        break Err(e);
                    }
                    Err(e) => {
                        fatal_error_to_send = Some((ERR_BAD_REQUEST, e.to_string()));
                        break Err(e);
                    }
                };

                // Enforce mandatory AUTH before any other command when `auth_token` is configured.
                if !authenticated {
                    if frame.msg_type != MSG_AUTH {
                        stats.auth_failures.fetch_add(1, Ordering::Relaxed);
                        fatal_error_to_send = Some((
                            ERR_UNAUTHORIZED,
                            "authentication required before issuing commands".into(),
                        ));
                        break Err(DeepApiError::Unauthorized(
                            "first frame was not AUTH".into(),
                        ));
                    }

                    let mut r = WireReader::new(&frame.payload);
                    let provided = match r.read_bytes().and_then(|b| {
                        r.finish("AUTH")?;
                        Ok(b)
                    }) {
                        Ok(b) => b,
                        Err(e) => {
                            stats.auth_failures.fetch_add(1, Ordering::Relaxed);
                            fatal_error_to_send = Some((ERR_UNAUTHORIZED, e.to_string()));
                            break Err(DeepApiError::Unauthorized(e.to_string()));
                        }
                    };

                    let expected = config
                        .auth_token
                        .as_deref()
                        .expect("unauthenticated only when auth_token is Some");
                    if !constant_time_eq(expected.as_bytes(), &provided) {
                        stats.auth_failures.fetch_add(1, Ordering::Relaxed);
                        fatal_error_to_send =
                            Some((ERR_UNAUTHORIZED, "invalid bearer auth token".into()));
                        break Err(DeepApiError::Unauthorized(
                            "invalid bearer auth token".into(),
                        ));
                    }

                    authenticated = true;
                    control_queue.push_back(OutFrame::control(MSG_OK, Vec::new()));
                    continue;
                }

                match frame.msg_type {
                    MSG_AUTH => {
                        let mut r = WireReader::new(&frame.payload);
                        let provided = match r.read_bytes().and_then(|b| {
                            r.finish("AUTH")?;
                            Ok(b)
                        }) {
                            Ok(b) => b,
                            Err(e) => {
                                control_queue
                                    .push_back(OutFrame::error(ERR_BAD_REQUEST, &e.to_string()));
                                continue;
                            }
                        };
                        if let Some(expected) = config.auth_token.as_deref()
                            && !constant_time_eq(expected.as_bytes(), &provided)
                        {
                            stats.auth_failures.fetch_add(1, Ordering::Relaxed);
                            fatal_error_to_send =
                                Some((ERR_UNAUTHORIZED, "invalid bearer auth token".into()));
                            break Err(DeepApiError::Unauthorized(
                                "invalid bearer auth token".into(),
                            ));
                        }
                        control_queue.push_back(OutFrame::control(MSG_OK, Vec::new()));
                    }

                    MSG_GET_STATUS => {
                        if !frame.payload.is_empty() {
                            control_queue.push_back(OutFrame::error(
                                ERR_BAD_REQUEST,
                                "GET_STATUS expects empty payload",
                            ));
                            continue;
                        }
                        let mut status = state.status();
                        let (arc_begin, arc_end) = archive.delta_bounds();
                        if arc_begin > 0 || arc_end > 0 {
                            status.delta_begin_block = arc_begin;
                            status.delta_end_block = arc_end;
                        }
                        control_queue
                            .push_back(OutFrame::control(MSG_STATUS, encode_status_payload(&status)));
                    }

                    MSG_SCAN_PREFIX => {
                        let req = match decode_scan_prefix_req(&frame.payload) {
                            Ok(req) => req,
                            Err(e) => {
                                control_queue
                                    .push_back(OutFrame::error(ERR_BAD_REQUEST, &e.to_string()));
                                continue;
                            }
                        };
                        // Unknown slot ids are malformed requests (400) whatever the policy;
                        // known slots outside the policy are refused (403).
                        let Some(slot) = StorageSlot::from_u8(req.slot_id) else {
                            control_queue.push_back(OutFrame::error(
                                ERR_BAD_REQUEST,
                                &format!("unknown storage slot_id {}", req.slot_id),
                            ));
                            continue;
                        };
                        if !config.scan_slots.allows(slot) {
                            stats.scan_denied_total.fetch_add(1, Ordering::Relaxed);
                            control_queue.push_back(OutFrame::error(
                                ERR_FORBIDDEN,
                                &format!(
                                    "SCAN_PREFIX on storage slot '{}' ({}) is not enabled by \
                                     [deep_api].scan_slots",
                                    slot.table_name(),
                                    req.slot_id
                                ),
                            ));
                            continue;
                        }
                        pending_scan = Some(PendingScan {
                            job: ScanJob::Prefix(req),
                            deadline: tokio::time::Instant::now() + config.io_timeout,
                        });
                    }

                    MSG_SCAN_CONTRACT_ROWS => {
                        let req = match decode_scan_contract_rows_req(&frame.payload) {
                            Ok(req) => req,
                            Err(e) => {
                                control_queue
                                    .push_back(OutFrame::error(ERR_BAD_REQUEST, &e.to_string()));
                                continue;
                            }
                        };
                        if req.scope.is_none() && req.table.is_some() {
                            control_queue.push_back(OutFrame::error(
                                ERR_BAD_REQUEST,
                                "SCAN_CONTRACT_ROWS cannot filter by table without specifying scope",
                            ));
                            continue;
                        }
                        pending_scan = Some(PendingScan {
                            job: ScanJob::Contract(req),
                            deadline: tokio::time::Instant::now() + config.io_timeout,
                        });
                    }

                    MSG_SUBSCRIBE_DELTAS => {
                        let (filter, anchor) = match decode_subscribe_filter(&frame.payload) {
                            Ok(req) => req,
                            Err(e) => {
                                control_queue
                                    .push_back(OutFrame::error(ERR_BAD_REQUEST, &e.to_string()));
                                continue;
                            }
                        };

                        let start = match archive.admit_subscription(
                            filter.start_block_num,
                            filter.irreversible_only,
                            anchor,
                        ) {
                            Ok(start) => start,
                            Err(rejection) => {
                                stats.lagged_disconnects.fetch_add(1, Ordering::Relaxed);
                                control_queue
                                    .push_back(OutFrame::error(ERR_LAGGED, &rejection.message()));
                                continue;
                            }
                        };
                        let credits = filter.initial_credits;
                        let irreversible = IrreversibleCursor::new(filter.start_block_num);
                        let continuity = ContinuityGuard::new(filter.start_block_num, anchor);
                        active_sub = Some(ActiveSubscription {
                            filter,
                            credits,
                            next_seq: start.next_seq,
                            positioned: start.positioned,
                            irreversible,
                            continuity,
                            pending_frame: None,
                        });
                        control_queue.push_back(OutFrame::control(MSG_OK, Vec::new()));
                    }

                    MSG_ACK_CREDITS => {
                        let mut r = WireReader::new(&frame.payload);
                        let delta = match r.read_u32().and_then(|v| {
                            r.finish("ACK_CREDITS")?;
                            Ok(v)
                        }) {
                            Ok(v) => v,
                            Err(e) => {
                                control_queue
                                    .push_back(OutFrame::error(ERR_BAD_REQUEST, &e.to_string()));
                                continue;
                            }
                        };
                        if let Some(sub) = active_sub.as_mut() {
                            sub.credits = sub.credits.saturating_add(delta);
                        }
                    }

                    MSG_UNSUBSCRIBE => {
                        if !frame.payload.is_empty() {
                            control_queue.push_back(OutFrame::error(
                                ERR_BAD_REQUEST,
                                "UNSUBSCRIBE expects empty payload",
                            ));
                            continue;
                        }
                        active_sub = None;
                        control_queue.push_back(OutFrame::control(MSG_OK, Vec::new()));
                    }

                    MSG_PING => {
                        if frame.payload.len() > MAX_PING_PAYLOAD_BYTES {
                            control_queue.push_back(OutFrame::error(
                                ERR_BAD_REQUEST,
                                &format!("PING payload exceeds {MAX_PING_PAYLOAD_BYTES} bytes"),
                            ));
                            continue;
                        }
                        control_queue.push_back(OutFrame::control(MSG_PONG, frame.payload));
                    }

                    other => {
                        control_queue.push_back(OutFrame::error(
                            ERR_BAD_REQUEST,
                            &format!("unknown ADEP message opcode 0x{other:02x}"),
                        ));
                    }
                }
            }
        }
    };

    let flush_timeout = config.io_timeout.min(Duration::from_secs(2));
    if let Some((code, msg)) = fatal_error_to_send {
        let _ = tokio::time::timeout(flush_timeout, out_tx.send(OutFrame::error(code, &msg))).await;
    }
    drop(out_tx);
    if tokio::time::timeout(flush_timeout, &mut writer_task)
        .await
        .is_err()
    {
        writer_task.abort();
    }
    // The socket is closed (writer done, reader dropped) before waiting on the scan, so the
    // peer sees the disconnect promptly.
    drop(frame_reader);
    // A blocking scan cannot be cancelled, so the session does not return while one is still
    // running: its byte reservation stays charged and the caller keeps holding this
    // connection's `max_clients` permit until the scan has really finished (it is bounded by
    // one page). Detaching it instead would let a client that connects, starts a scan and
    // disconnects in a loop stack unbounded blocking scans beyond `max_clients`.
    if let Some(InflightScan { handle, charge }) = inflight_scan.take() {
        if let Err(err) = handle.await {
            debug!(error = %err, "deep_api in-flight scan failed after session end");
        }
        drop(charge);
    }
    session_result
}

// ============================================================================
// Async Rust Client SDK (`DeepApiClient`)
// ============================================================================

/// Client-side position in a delta stream, used to verify chaining and to resume a
/// subscription (also on a new connection, via [`DeepApiClient::set_stream_position`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeepStreamPosition {
    /// Current chain tip `(block_num, block_id)` as delivered by the stream: the last
    /// `BlockApplied`, or the new head named by the last `BlockReverted`.
    pub last_block: Option<(u32, Checksum256)>,
    /// Last `LibAdvanced` `(lib_block_num, lib_block_id)` delivered by the stream (or the anchor
    /// passed to [`DeepApiClient::subscribe_anchored`]).
    pub last_lib: Option<(u32, Checksum256)>,
}

/// Sticky terminal state of the client's current subscription, returned by every
/// [`DeepApiClient::next_event`] call until the next subscribe.
#[derive(Debug, Clone)]
enum ClientTerminal {
    Server {
        code: u16,
        message: String,
    },
    Continuity {
        expected_block: u32,
        got_block: u32,
        detail: String,
    },
}

impl ClientTerminal {
    fn to_error(&self) -> DeepApiError {
        match self {
            Self::Server { code, message } => DeepApiError::ServerError {
                code: *code,
                message: message.clone(),
            },
            Self::Continuity {
                expected_block,
                got_block,
                detail,
            } => DeepApiError::Continuity {
                expected_block: *expected_block,
                got_block: *got_block,
                detail: detail.clone(),
            },
        }
    }
}

/// Error codes the server sends when it aborts the active subscription from the delivery path
/// (`ERR_LAGGED`, an oversized outbound event, an encode failure).
const fn is_stream_abort_code(code: u16) -> bool {
    matches!(code, ERR_LAGGED | ERR_FRAME_TOO_LARGE | ERR_INTERNAL)
}

/// Async Rust client SDK for the `ADEP` v1 Deep API binary TCP protocol.
///
/// By default the client verifies stream continuity: every `BlockApplied` must extend the last
/// delivered block (`block_num + 1` and matching `previous_id`), and every `BlockReverted` must
/// pop exactly the last delivered head. A break is returned as [`DeepApiError::Continuity`].
pub struct DeepApiClient {
    reader: FrameReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
    max_frame_bytes: usize,
    io_timeout: Duration,
    pending_events: VecDeque<DeepStreamEvent>,
    position: DeepStreamPosition,
    verify_continuity: bool,
    terminal: Option<ClientTerminal>,
    /// `true` while the server holds a subscription for this connection.
    server_sub_active: bool,
}

impl DeepApiClient {
    /// Connects to an `ADEP` v1 [`DeepApiServer`] using default frame limits (`16 MiB`) and
    /// I/O timeout (`15 s`), optionally authenticating with `auth_token`.
    pub async fn connect(addr: SocketAddr, auth_token: Option<&str>) -> Result<Self, DeepApiError> {
        Self::connect_with_options(
            addr,
            auth_token,
            DEFAULT_DEEP_MAX_FRAME_BYTES,
            Duration::from_secs(DEFAULT_DEEP_IO_TIMEOUT_SECS),
        )
        .await
    }

    /// Connects to an `ADEP` v1 [`DeepApiServer`] with explicit frame size cap and I/O timeout.
    pub async fn connect_with_options(
        addr: SocketAddr,
        auth_token: Option<&str>,
        max_frame_bytes: usize,
        io_timeout: Duration,
    ) -> Result<Self, DeepApiError> {
        if max_frame_bytes == 0 {
            return Err(DeepApiError::InvalidConfig(
                "max_frame_bytes must be > 0".into(),
            ));
        }
        if io_timeout.is_zero() {
            return Err(DeepApiError::InvalidConfig("io_timeout must be > 0".into()));
        }

        let mut stream = tokio::time::timeout(io_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| DeepApiError::Timeout(io_timeout))??;
        let _ = stream.set_nodelay(true);

        // Perform exact 6-byte ADEP v1 handshake.
        tokio::time::timeout(io_timeout, async {
            stream.write_all(&ADEP_HANDSHAKE_V1).await?;
            stream.flush().await?;
            let mut server_hello = [0u8; ADEP_HANDSHAKE_V1.len()];
            stream.read_exact(&mut server_hello).await?;
            if server_hello != ADEP_HANDSHAKE_V1 {
                return Err(DeepApiError::Protocol(format!(
                    "unexpected server ADEP handshake: {:02x?}",
                    server_hello
                )));
            }
            Ok::<(), DeepApiError>(())
        })
        .await
        .map_err(|_| DeepApiError::Timeout(io_timeout))??;

        let (read_half, write_half) = stream.into_split();
        let mut client = Self {
            reader: FrameReader::new(read_half, max_frame_bytes),
            writer: write_half,
            max_frame_bytes,
            io_timeout,
            pending_events: VecDeque::new(),
            position: DeepStreamPosition::default(),
            verify_continuity: true,
            terminal: None,
            server_sub_active: false,
        };

        if let Some(token) = auth_token {
            client.authenticate(token).await?;
        }

        Ok(client)
    }

    async fn send_frame(&mut self, msg_type: u8, payload: &[u8]) -> Result<(), DeepApiError> {
        tokio::time::timeout(
            self.io_timeout,
            write_raw_frame(&mut self.writer, msg_type, payload, self.max_frame_bytes),
        )
        .await
        .map_err(|_| DeepApiError::Timeout(self.io_timeout))?
    }

    /// Reads frames until the reply of type `expected_type` arrives, buffering interleaved stream
    /// events for [`Self::next_event`].
    ///
    /// When `lagged_is_reply` is `false`, an `ERR_LAGGED` arriving meanwhile is the abort of the
    /// active subscription, not this RPC's reply: it is stored and returned by the next
    /// [`Self::next_event`] (after the events buffered before it) instead of being lost.
    async fn read_control_frame(
        &mut self,
        expected_type: u8,
        lagged_is_reply: bool,
    ) -> Result<RawFrame, DeepApiError> {
        let timeout = self.io_timeout;
        tokio::time::timeout(timeout, async {
            loop {
                let frame = self.reader.read_frame().await?;
                match frame.msg_type {
                    t if t == expected_type => return Ok(frame),
                    MSG_ERROR => {
                        let (code, message) = decode_error_payload(&frame.payload)?;
                        if code == ERR_UNAUTHORIZED {
                            return Err(DeepApiError::Unauthorized(message));
                        }
                        if code == ERR_LAGGED && !lagged_is_reply {
                            self.server_sub_active = false;
                            if self.terminal.is_none() {
                                self.terminal = Some(ClientTerminal::Server { code, message });
                            }
                            continue;
                        }
                        return Err(DeepApiError::ServerError { code, message });
                    }
                    MSG_BLOCK_APPLIED | MSG_BLOCK_REVERTED | MSG_LIB_ADVANCED => {
                        let ev = decode_stream_event(frame.msg_type, &frame.payload)?;
                        if self.terminal.is_some() {
                            // The subscription already ended (or broke); nothing after that
                            // point may be handed to the application.
                            continue;
                        }
                        if self.pending_events.len() >= MAX_CLIENT_PENDING_EVENTS {
                            return Err(DeepApiError::Protocol(
                                "client buffered event backlog exceeded during RPC".into(),
                            ));
                        }
                        self.pending_events.push_back(ev);
                    }
                    other => {
                        return Err(DeepApiError::Protocol(format!(
                            "unexpected response opcode 0x{other:02x} (expected 0x{expected_type:02x})"
                        )));
                    }
                }
            }
        })
        .await
        .map_err(|_| DeepApiError::Timeout(timeout))?
    }

    /// Authenticates this connection using a bearer token (`AUTH 0x01`).
    pub async fn authenticate(&mut self, token: &str) -> Result<(), DeepApiError> {
        let mut w = WireWriter::with_capacity(4 + token.len());
        w.write_bytes(token.as_bytes())?;
        self.send_frame(MSG_AUTH, &w.into_bytes()).await?;
        let _ = self.read_control_frame(MSG_OK, false).await?;
        Ok(())
    }

    /// Queries node head/LIB status, commitment digest, and archive bounds (`GET_STATUS 0x02`).
    pub async fn get_status(&mut self) -> Result<DeepApiStatus, DeepApiError> {
        self.send_frame(MSG_GET_STATUS, &[]).await?;
        let frame = self.read_control_frame(MSG_STATUS, false).await?;
        decode_status_payload(&frame.payload)
    }

    /// Paginates raw rows in `slot_id` matching `prefix` at a pinned LIB watermark (`SCAN_PREFIX 0x03`).
    pub async fn scan_prefix(
        &mut self,
        slot_id: u8,
        prefix: &[u8],
        after_key: Option<&[u8]>,
        limit: u32,
        decode_abi: bool,
    ) -> Result<DeepScanResult, DeepApiError> {
        let payload = encode_scan_prefix_req(slot_id, prefix, after_key, limit, decode_abi)?;
        self.send_frame(MSG_SCAN_PREFIX, &payload).await?;
        let frame = self.read_control_frame(MSG_SCAN_PAGE, false).await?;
        decode_scan_page_payload(&frame.payload)
    }

    /// Paginates primary contract rows (`StorageSlot::KeyValue`) at a pinned LIB watermark
    /// (`SCAN_CONTRACT_ROWS 0x04`).
    pub async fn scan_contract_rows(
        &mut self,
        code: u64,
        scope: Option<u64>,
        table: Option<u64>,
        after_key: Option<&[u8]>,
        limit: u32,
        decode_abi: bool,
    ) -> Result<DeepScanResult, DeepApiError> {
        let payload =
            encode_scan_contract_rows_req(code, scope, table, after_key, limit, decode_abi)?;
        self.send_frame(MSG_SCAN_CONTRACT_ROWS, &payload).await?;
        let frame = self.read_control_frame(MSG_SCAN_PAGE, false).await?;
        decode_scan_page_payload(&frame.payload)
    }

    /// Sends one `SUBSCRIBE_DELTAS`, first cancelling a subscription the server still holds so
    /// that an `ERR_LAGGED` can only be this request's reply. Events read before the `OK`
    /// belong to the previous subscription (the server sends control replies before events)
    /// and are discarded.
    async fn subscribe_request(
        &mut self,
        filter: &DeepSubscriptionFilter,
        anchor: Option<(u32, Checksum256)>,
    ) -> Result<(), DeepApiError> {
        if self.server_sub_active {
            self.unsubscribe().await?;
        }
        let payload = encode_subscribe_filter(filter, anchor)?;
        self.send_frame(MSG_SUBSCRIBE_DELTAS, &payload).await?;
        let reply = self.read_control_frame(MSG_OK, true).await;
        self.pending_events.clear();
        self.terminal = None;
        reply?;
        self.server_sub_active = true;
        Ok(())
    }

    /// Sends an anchored `SUBSCRIBE_DELTAS`, falling back to client-only anchoring when the
    /// server predates the anchor flag (it rejects unknown flags with `ERR_BAD_REQUEST`).
    async fn subscribe_request_anchored(
        &mut self,
        filter: &DeepSubscriptionFilter,
        anchor: (u32, Checksum256),
    ) -> Result<(), DeepApiError> {
        match self.subscribe_request(filter, Some(anchor)).await {
            Err(DeepApiError::ServerError {
                code: ERR_BAD_REQUEST,
                ..
            }) => self.subscribe_request(filter, None).await,
            other => other,
        }
    }

    /// Starts (or replaces) a filtered, credit-paced live delta stream (`SUBSCRIBE_DELTAS 0x05`).
    ///
    /// Resets the client stream position: the first delivered block is accepted as is and every
    /// later event is verified against it. For a hash-chained hand-off from a scan watermark use
    /// [`Self::subscribe_anchored`].
    pub async fn subscribe(&mut self, filter: &DeepSubscriptionFilter) -> Result<(), DeepApiError> {
        self.subscribe_request(filter, None).await?;
        self.position = DeepStreamPosition::default();
        Ok(())
    }

    /// Subscribes right after a final `anchor` block the application already holds, typically
    /// a scan page's `(lib_block_num, lib_block_id)`. `filter.start_block_num` is replaced by
    /// `anchor.0 + 1`.
    ///
    /// The server verifies the anchor is canonical (`ERR_LAGGED` otherwise) and the client
    /// verifies the first delivered block's `previous_id` equals the anchor id.
    pub async fn subscribe_anchored(
        &mut self,
        filter: &DeepSubscriptionFilter,
        anchor: (u32, Checksum256),
    ) -> Result<(), DeepApiError> {
        let filter = anchored_filter(filter, anchor)?;
        self.subscribe_request_anchored(&filter, anchor).await?;
        self.position = DeepStreamPosition {
            last_block: Some(anchor),
            last_lib: Some(anchor),
        };
        Ok(())
    }

    /// Resumes the stream right after the last block this client consumed (see
    /// [`Self::stream_position`]; on a new connection, restore it first with
    /// [`Self::set_stream_position`]). `filter.start_block_num` is replaced by
    /// `last_block.0 + 1`.
    ///
    /// If that block is no longer canonical (a fork replaced it while disconnected) or the server
    /// no longer holds it, returns [`DeepApiError::AnchorMismatch`] carrying the last LIB seen:
    /// roll application state back to it and call [`Self::subscribe_anchored`] there.
    pub async fn resume(&mut self, filter: &DeepSubscriptionFilter) -> Result<(), DeepApiError> {
        let position = self.position;
        let Some(anchor) = position.last_block else {
            return Err(DeepApiError::InvalidConfig(
                "resume requires a stream position; subscribe first or restore one with \
                 set_stream_position"
                    .into(),
            ));
        };
        let filter = anchored_filter(filter, anchor)?;
        match self.subscribe_request_anchored(&filter, anchor).await {
            Ok(()) => {
                self.position = position;
                Ok(())
            }
            Err(DeepApiError::ServerError {
                code: ERR_LAGGED,
                message,
            }) => Err(DeepApiError::AnchorMismatch {
                lib: position.last_lib,
                detail: message,
            }),
            Err(e) => Err(e),
        }
    }

    /// Returns the client's current stream position (last delivered tip and LIB).
    #[must_use]
    pub const fn stream_position(&self) -> DeepStreamPosition {
        self.position
    }

    /// Restores a stream position, e.g. one saved from a previous connection, before
    /// [`Self::resume`]. Do not call while a subscription is streaming.
    pub const fn set_stream_position(&mut self, position: DeepStreamPosition) {
        self.position = position;
    }

    /// Enables or disables client-side continuity verification (enabled by default). The stream
    /// position is tracked either way.
    pub const fn set_verify_continuity(&mut self, verify: bool) {
        self.verify_continuity = verify;
    }

    /// Replenishes flow-control delivery credits by `credits` (`ACK_CREDITS 0x06`).
    pub async fn ack_credits(&mut self, credits: u32) -> Result<(), DeepApiError> {
        let mut w = WireWriter::with_capacity(4);
        w.write_u32(credits);
        self.send_frame(MSG_ACK_CREDITS, &w.into_bytes()).await
    }

    /// Cancels the active delta subscription and drains any in-flight events until `OK` (`UNSUBSCRIBE 0x07`).
    ///
    /// Keeps the stream position, so [`Self::resume`] can continue from it later.
    pub async fn unsubscribe(&mut self) -> Result<(), DeepApiError> {
        self.send_frame(MSG_UNSUBSCRIBE, &[]).await?;
        let timeout = self.io_timeout;
        tokio::time::timeout(timeout, async {
            loop {
                let frame = self.reader.read_frame().await?;
                match frame.msg_type {
                    MSG_OK => {
                        self.pending_events.clear();
                        self.terminal = None;
                        self.server_sub_active = false;
                        return Ok(());
                    }
                    MSG_ERROR => {
                        let (code, message) = decode_error_payload(&frame.payload)?;
                        if is_stream_abort_code(code) {
                            // The subscription ended before UNSUBSCRIBE reached the server.
                            continue;
                        }
                        return Err(DeepApiError::ServerError { code, message });
                    }
                    MSG_BLOCK_APPLIED | MSG_BLOCK_REVERTED | MSG_LIB_ADVANCED => {
                        // Discard events already in flight before UNSUBSCRIBE reached server.
                    }
                    other => {
                        return Err(DeepApiError::Protocol(format!(
                            "unexpected opcode 0x{other:02x} while awaiting UNSUBSCRIBE OK"
                        )));
                    }
                }
            }
        })
        .await
        .map_err(|_| DeepApiError::Timeout(timeout))?
    }

    /// Awaits the next [`DeepStreamEvent`] from an active subscription.
    ///
    /// Cancel-safe: may be freely wrapped in `tokio::time::timeout` or `tokio::select!` without
    /// corrupting TCP frame alignment.
    ///
    /// Once the subscription ended (server abort such as `ERR_LAGGED`, or a continuity break),
    /// every call returns that error until the next subscribe.
    pub async fn next_event(&mut self) -> Result<DeepStreamEvent, DeepApiError> {
        if let Some(ev) = self.pending_events.pop_front() {
            return self.track_event(ev);
        }
        if let Some(terminal) = &self.terminal {
            return Err(terminal.to_error());
        }
        let frame = self.reader.read_frame().await?;
        match frame.msg_type {
            MSG_BLOCK_APPLIED | MSG_BLOCK_REVERTED | MSG_LIB_ADVANCED => {
                let ev = decode_stream_event(frame.msg_type, &frame.payload)?;
                self.track_event(ev)
            }
            MSG_ERROR => {
                let (code, message) = decode_error_payload(&frame.payload)?;
                if code == ERR_UNAUTHORIZED {
                    return Err(DeepApiError::Unauthorized(message));
                }
                if is_stream_abort_code(code) {
                    self.server_sub_active = false;
                    self.terminal = Some(ClientTerminal::Server {
                        code,
                        message: message.clone(),
                    });
                }
                Err(DeepApiError::ServerError { code, message })
            }
            other => Err(DeepApiError::Protocol(format!(
                "unexpected opcode 0x{other:02x} while awaiting stream event"
            ))),
        }
    }

    /// Verifies `event` against the stream position and advances it.
    fn track_event(&mut self, event: DeepStreamEvent) -> Result<DeepStreamEvent, DeepApiError> {
        match &event {
            DeepStreamEvent::BlockApplied {
                block_num,
                block_id,
                previous_id,
                ..
            } => {
                if self.verify_continuity
                    && let Some((last_num, last_id)) = self.position.last_block
                {
                    let expected = last_num.saturating_add(1);
                    if *block_num != expected {
                        return Err(self.break_continuity(
                            expected,
                            *block_num,
                            "block number does not follow the last delivered block",
                        ));
                    }
                    if *previous_id != last_id {
                        return Err(self.break_continuity(
                            expected,
                            *block_num,
                            "previous_id does not match the last delivered block id",
                        ));
                    }
                }
                self.position.last_block = Some((*block_num, *block_id));
            }
            DeepStreamEvent::BlockReverted {
                block_num,
                block_id,
                new_head_block_num,
                new_head_block_id,
                ..
            } => {
                if self.verify_continuity
                    && let Some((last_num, last_id)) = self.position.last_block
                    && (*block_num != last_num || *block_id != last_id)
                {
                    return Err(self.break_continuity(
                        last_num,
                        *block_num,
                        "reverted block is not the last delivered head",
                    ));
                }
                self.position.last_block = Some((*new_head_block_num, *new_head_block_id));
            }
            DeepStreamEvent::LibAdvanced {
                lib_block_num,
                lib_block_id,
                ..
            } => {
                // LIB only moves forward. An anchored or resumed cursor re-delivers LibAdvanced
                // events that trail the anchor block (the core emits IrreversibleAdvanced after
                // the BlockApplied that raised it); letting them lower `last_lib` would make the
                // AnchorMismatch recovery roll back below data the application already holds.
                if self
                    .position
                    .last_lib
                    .is_none_or(|(n, _)| *lib_block_num > n)
                {
                    self.position.last_lib = Some((*lib_block_num, *lib_block_id));
                }
            }
        }
        Ok(event)
    }

    fn break_continuity(
        &mut self,
        expected_block: u32,
        got_block: u32,
        detail: &str,
    ) -> DeepApiError {
        let terminal = ClientTerminal::Continuity {
            expected_block,
            got_block,
            detail: detail.to_owned(),
        };
        let err = terminal.to_error();
        self.terminal = Some(terminal);
        // Anything buffered after the break cannot be applied either.
        self.pending_events.clear();
        err
    }

    /// Sends a liveness `PING (0x08)` with opaque `payload` and verifies the echoed `PONG (0x87)`.
    pub async fn ping(&mut self, payload: &[u8]) -> Result<Vec<u8>, DeepApiError> {
        self.send_frame(MSG_PING, payload).await?;
        let frame = self.read_control_frame(MSG_PONG, false).await?;
        Ok(frame.payload)
    }
}

/// Returns `filter` with `start_block_num = anchor.0 + 1`.
fn anchored_filter(
    filter: &DeepSubscriptionFilter,
    anchor: (u32, Checksum256),
) -> Result<DeepSubscriptionFilter, DeepApiError> {
    let start_block_num = anchor.0.checked_add(1).ok_or_else(|| {
        DeepApiError::InvalidConfig(format!("anchor block {} has no successor", anchor.0))
    })?;
    Ok(DeepSubscriptionFilter {
        start_block_num,
        ..filter.clone()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u32) -> Checksum256 {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&n.to_be_bytes());
        Checksum256::from_bytes(bytes)
    }

    fn fork_id(n: u32, fork: u8) -> Checksum256 {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&n.to_be_bytes());
        bytes[31] = fork;
        Checksum256::from_bytes(bytes)
    }

    fn applied(
        n: u32,
        block_id: Checksum256,
        previous_id: Checksum256,
        lib: u32,
    ) -> DeepStreamEvent {
        DeepStreamEvent::BlockApplied {
            block_num: n,
            block_id,
            previous_id,
            timestamp_us: i64::from(n),
            producer: 1,
            lib_block_num: lib,
            mutations: Vec::new(),
            actions: Vec::new(),
        }
    }

    fn push_chain(archive: &DeepDeltaArchive, range: std::ops::RangeInclusive<u32>, lib: u32) {
        for n in range {
            archive.push(applied(n, id(n), id(n - 1), lib));
        }
    }

    fn reverted(n: u32, block_id: Checksum256, head_id: Checksum256) -> DeepStreamEvent {
        DeepStreamEvent::BlockReverted {
            block_num: n,
            block_id,
            new_head_block_num: n - 1,
            new_head_block_id: head_id,
            restore: Vec::new(),
        }
    }

    fn lib_advanced(n: u32) -> DeepStreamEvent {
        DeepStreamEvent::LibAdvanced {
            lib_block_num: n,
            lib_block_id: id(n),
            state_commitment: None,
        }
    }

    fn drain_irreversible(
        archive: &DeepDeltaArchive,
        cursor: &mut IrreversibleCursor,
    ) -> Result<Vec<DeepStreamEvent>, SubscriberLagged> {
        let mut out = Vec::new();
        while let Some(ev) = archive.next_irreversible_event(cursor)? {
            out.push(ev);
        }
        Ok(out)
    }

    #[test]
    fn archive_rejects_live_start_below_floor_after_fresh_start() {
        let archive = DeepDeltaArchive::new(128);
        push_chain(&archive, 1_000..=1_010, 999);
        assert_eq!(archive.archive_floor_block(), Some(1_000));
        assert_eq!(archive.live_floor_block(), Some(1_000));

        // Before the fix the cursor silently jumped forward to block 1000.
        assert_eq!(
            archive.admit_subscription(500, false, None),
            Err(SubscribeRejection::BelowFloor {
                start: 500,
                floor: 1_000
            })
        );
        let ok = archive
            .admit_subscription(1_000, false, None)
            .expect("start at floor is admitted");
        assert!(!ok.positioned);
        let mut seq = ok.next_seq;
        assert_eq!(
            archive
                .next_live_event(&mut seq, Some(1_000))
                .expect("event")
                .map(|e| e.block_num()),
            Some(1_000)
        );
        // `start == 0` keeps its tail-from-oldest meaning.
        assert!(
            archive
                .admit_subscription(0, false, None)
                .expect("start 0")
                .positioned
        );
    }

    #[test]
    fn irreversible_start_below_floor_is_lagged() {
        let archive = DeepDeltaArchive::new(128);
        push_chain(&archive, 1_000..=1_010, 1_010);
        let rejection = archive
            .admit_subscription(500, true, None)
            .expect_err("start below the floor must be rejected");
        assert_eq!(
            rejection,
            SubscribeRejection::BelowFloor {
                start: 500,
                floor: 1_000
            }
        );
        assert!(rejection.message().contains("below archive floor 1000"));
        // Even if admission were bypassed, the stream itself fails closed.
        let mut cursor = IrreversibleCursor::new(500);
        assert_eq!(
            archive.next_irreversible_event(&mut cursor),
            Err(SubscriberLagged)
        );
        assert_eq!(archive.delta_bounds(), (1_000, 1_010));
    }

    #[test]
    fn irreversible_admission_ignores_fork_churn_eviction() {
        // retain 8 blocks => at most 32 sequenced events.
        let archive = DeepDeltaArchive::new(8);
        push_chain(&archive, 101..=106, 106);
        for cycle in 0u8..17 {
            let fork = fork_id(107, cycle);
            archive.push(applied(107, fork, id(106), 106));
            archive.push(reverted(107, fork, id(106)));
        }
        assert_eq!(archive.retained_block_count(), 6);
        assert!(archive.live_floor_block().expect("live floor") > 106);
        assert_eq!(archive.archive_floor_block(), Some(101));

        assert!(matches!(
            archive.admit_subscription(101, false, None),
            Err(SubscribeRejection::BelowFloor { start: 101, .. })
        ));
        archive
            .admit_subscription(101, true, None)
            .expect("irreversible start inside canonical retention is admitted");
        let mut cursor = IrreversibleCursor::new(101);
        let blocks: Vec<u32> = drain_irreversible(&archive, &mut cursor)
            .expect("no lag")
            .iter()
            .map(DeepStreamEvent::block_num)
            .collect();
        assert_eq!(blocks, vec![101, 102, 103, 104, 105, 106]);
    }

    #[test]
    fn irreversible_start_zero_tails_from_floor() {
        let archive = DeepDeltaArchive::new(64);
        let mut empty_cursor = IrreversibleCursor::new(0);
        assert_eq!(archive.next_irreversible_event(&mut empty_cursor), Ok(None));

        push_chain(&archive, 50..=55, 55);
        archive.push(lib_advanced(55));
        let got = drain_irreversible(&archive, &mut empty_cursor).expect("no lag");
        let nums: Vec<u32> = got.iter().map(DeepStreamEvent::block_num).collect();
        assert_eq!(nums, vec![50, 51, 52, 53, 54, 55, 55]);
        assert!(matches!(got[6], DeepStreamEvent::LibAdvanced { .. }));

        let mut fresh = IrreversibleCursor::new(0);
        let first = archive
            .next_irreversible_event(&mut fresh)
            .expect("no lag")
            .expect("event");
        assert_eq!(first.block_num(), 50);
    }

    #[test]
    fn irreversible_stream_fails_closed_on_internal_gap() {
        let archive = DeepDeltaArchive::new(64);
        archive.push(applied(10, id(10), id(9), 10));
        archive.push(applied(12, id(12), id(11), 12));
        archive.push(lib_advanced(12));
        let mut cursor = IrreversibleCursor::new(10);
        let first = archive
            .next_irreversible_event(&mut cursor)
            .expect("no lag")
            .expect("block 10");
        assert_eq!(first.block_num(), 10);
        // Before the fix the stream jumped from 10 to 12 and then emitted LibAdvanced(12).
        assert_eq!(
            archive.next_irreversible_event(&mut cursor),
            Err(SubscriberLagged)
        );
    }

    #[test]
    fn irreversible_lib_advanced_only_after_its_blocks() {
        let archive = DeepDeltaArchive::new(64);
        push_chain(&archive, 20..=22, 19);
        archive.push(lib_advanced(21));
        archive.push(lib_advanced(22));
        let mut cursor = IrreversibleCursor::new(20);
        let got = drain_irreversible(&archive, &mut cursor).expect("no lag");
        let kinds: Vec<(bool, u32)> = got
            .iter()
            .map(|e| {
                (
                    matches!(e, DeepStreamEvent::LibAdvanced { .. }),
                    e.block_num(),
                )
            })
            .collect();
        assert_eq!(
            kinds,
            vec![
                (false, 20),
                (false, 21),
                (true, 21),
                (false, 22),
                (true, 22)
            ]
        );
    }

    #[test]
    fn live_positioning_skips_only_until_start_then_delivers_fork_events_below_it() {
        let archive = DeepDeltaArchive::new(64);
        push_chain(&archive, 101..=104, 100);
        let start = archive
            .admit_subscription(106, false, None)
            .expect("start above head is admitted");
        assert!(!start.positioned);
        let mut seq = start.next_seq;
        // Unpositioned: Applied(105) is below the start and skipped.
        archive.push(applied(105, id(105), id(104), 100));
        assert_eq!(archive.next_live_event(&mut seq, Some(106)), Ok(None));
        archive.push(applied(106, id(106), id(105), 100));
        assert_eq!(
            archive
                .next_live_event(&mut seq, Some(106))
                .expect("event")
                .map(|e| e.block_num()),
            Some(106)
        );
        // Positioned: the fork popping 106 and 105 is delivered in full.
        archive.push(reverted(106, id(106), id(105)));
        archive.push(reverted(105, id(105), id(104)));
        archive.push(applied(105, fork_id(105, 1), id(104), 100));
        let mut guard = ContinuityGuard::new(106, None);
        guard
            .check(&applied(106, id(106), id(105), 100))
            .expect("first block");
        let mut tail = Vec::new();
        while let Some(ev) = archive.next_live_event(&mut seq, None).expect("no lag") {
            guard.check(&ev).expect("chain stays continuous");
            tail.push(ev.block_num());
        }
        assert_eq!(tail, vec![106, 105, 105]);
    }

    #[test]
    fn continuity_guard_rejects_gaps_wrong_reverts_and_foreign_parents() {
        let mut guard = ContinuityGuard::new(10, None);
        assert!(guard.check(&applied(11, id(11), id(10), 0)).is_err());
        guard.check(&applied(10, id(10), id(9), 0)).expect("10");
        assert!(
            guard
                .check(&applied(11, id(11), fork_id(10, 7), 0))
                .is_err(),
            "previous_id must equal the delivered tip"
        );
        assert!(guard.check(&reverted(9, id(9), id(8))).is_err());
        assert!(guard.check(&reverted(10, fork_id(10, 7), id(9))).is_err());
        guard.check(&lib_advanced(3)).expect("LIB is not chained");
        guard.check(&reverted(10, id(10), id(9))).expect("pop 10");
        guard
            .check(&applied(10, fork_id(10, 2), id(9), 0))
            .expect("replacement 10");

        let mut anchored = ContinuityGuard::new(21, Some((20, id(20))));
        assert!(
            anchored
                .check(&applied(21, id(21), fork_id(20, 1), 0))
                .is_err()
        );
        let mut unpositioned = ContinuityGuard::new(0, None);
        unpositioned
            .check(&applied(77, id(77), id(76), 0))
            .expect("start 0 accepts any first block");
    }

    #[test]
    fn anchored_admission_verifies_canonical_anchor_and_positions_after_it() {
        let archive = DeepDeltaArchive::new(64);
        push_chain(&archive, 101..=104, 100);
        // Fork at 105: 105a applied, popped, 105b applied.
        archive.push(applied(105, fork_id(105, 0xA), id(104), 100));
        archive.push(reverted(105, fork_id(105, 0xA), id(104)));
        archive.push(applied(105, fork_id(105, 0xB), id(104), 100));

        // Anchor at floor - 1 is verified through block 101's previous_id.
        archive
            .admit_subscription(101, false, Some((100, id(100))))
            .expect("floor - 1 anchor");
        assert!(matches!(
            archive.admit_subscription(101, false, Some((100, fork_id(100, 1)))),
            Err(SubscribeRejection::AnchorNotCanonical { anchor_num: 100 })
        ));
        assert!(matches!(
            archive.admit_subscription(106, false, Some((105, fork_id(105, 0xA)))),
            Err(SubscribeRejection::AnchorNotCanonical { anchor_num: 105 })
        ));
        assert!(matches!(
            archive.admit_subscription(99, false, Some((98, id(98)))),
            Err(SubscribeRejection::AnchorNotCanonical { anchor_num: 98 })
        ));

        // Anchored at 104: the cursor starts right after Applied(104), so the subscriber sees the
        // whole fork at 105, which extends 104 consistently.
        let start = archive
            .admit_subscription(105, false, Some((104, id(104))))
            .expect("canonical anchor");
        assert!(start.positioned);
        let mut seq = start.next_seq;
        let mut guard = ContinuityGuard::new(105, Some((104, id(104))));
        let mut got = Vec::new();
        while let Some(ev) = archive.next_live_event(&mut seq, None).expect("no lag") {
            guard.check(&ev).expect("anchored stream is continuous");
            got.push(ev);
        }
        assert_eq!(got.len(), 3);

        // Anchored at the current head: nothing to replay.
        let head = archive
            .admit_subscription(106, false, Some((105, fork_id(105, 0xB))))
            .expect("head anchor");
        let mut seq = head.next_seq;
        assert_eq!(archive.next_live_event(&mut seq, None), Ok(None));
    }

    #[test]
    fn anchored_admission_on_empty_archive_defers_to_the_continuity_guard() {
        // A restarted node without reversible replay holds nothing yet; refusing the anchor here
        // would loop the documented LIB recovery until the next block arrives.
        let archive = DeepDeltaArchive::new(64);
        for irreversible_only in [false, true] {
            let start = archive
                .admit_subscription(51, irreversible_only, Some((50, id(50))))
                .expect("anchor admitted on an empty archive");
            assert!(start.positioned);
        }
        let start = archive
            .admit_subscription(51, false, Some((50, id(50))))
            .expect("admitted");
        archive.push(applied(51, id(51), fork_id(50, 1), 50));
        let mut seq = start.next_seq;
        let ev = archive
            .next_live_event(&mut seq, None)
            .expect("no lag")
            .expect("block 51");
        // The first block must still extend the anchor.
        let mut guard = ContinuityGuard::new(51, Some((50, id(50))));
        assert!(guard.check(&ev).is_err());

        // Once the archive holds blocks, the anchor is verified against them again.
        assert!(matches!(
            archive.admit_subscription(51, false, Some((50, id(50)))),
            Err(SubscribeRejection::AnchorNotCanonical { anchor_num: 50 })
        ));
    }

    #[test]
    fn block_reverted_restore_is_a_trailing_section_and_opt_in() {
        let restore = vec![
            DeepMutationRecord {
                is_delete: false,
                table_id: StorageSlot::KeyValue as u8,
                key: vec![1, 2, 3],
                value: b"prior".to_vec(),
                decoded_json: Some("{\"v\":1}".to_owned()),
            },
            DeepMutationRecord {
                is_delete: true,
                table_id: StorageSlot::Account as u8,
                key: vec![9],
                value: Vec::new(),
                decoded_json: None,
            },
        ];
        let event = DeepStreamEvent::BlockReverted {
            block_num: 7,
            block_id: id(7),
            new_head_block_num: 6,
            new_head_block_id: id(6),
            restore: restore.clone(),
        };

        // Without the flag the restore list is filtered out and the frame keeps its legacy size.
        let legacy = filter_stream_event(&DeepSubscriptionFilter::default(), event.clone());
        let frame = encode_stream_event(&legacy).expect("encode");
        assert_eq!(frame.msg_type, MSG_BLOCK_REVERTED);
        assert_eq!(frame.payload.len(), 72);
        assert_eq!(
            decode_stream_event(frame.msg_type, &frame.payload).expect("decode legacy"),
            DeepStreamEvent::BlockReverted {
                block_num: 7,
                block_id: id(7),
                new_head_block_num: 6,
                new_head_block_id: id(6),
                restore: Vec::new(),
            }
        );

        // Opted in: filtered like BlockApplied mutations and round-tripped.
        let opted = DeepSubscriptionFilter {
            include_restore: true,
            tables: vec![StorageSlot::KeyValue as u8],
            ..DeepSubscriptionFilter::default()
        };
        let filtered = filter_stream_event(&opted, event.clone());
        let frame = encode_stream_event(&filtered).expect("encode");
        let decoded = decode_stream_event(frame.msg_type, &frame.payload).expect("decode");
        let mut expected = restore[0].clone();
        expected.decoded_json = None;
        assert!(matches!(
            decoded,
            DeepStreamEvent::BlockReverted { restore: ref r, .. } if *r == vec![expected.clone()]
        ));

        // `include_restore` needs `include_mutations`.
        let no_mutations = DeepSubscriptionFilter {
            include_restore: true,
            include_mutations: false,
            ..DeepSubscriptionFilter::default()
        };
        assert!(matches!(
            filter_stream_event(&no_mutations, event),
            DeepStreamEvent::BlockReverted { restore, .. } if restore.is_empty()
        ));

        // A truncated restore section is a protocol error, not a silent empty list.
        let mut truncated = frame.payload.clone();
        truncated.truncate(truncated.len() - 1);
        assert!(decode_stream_event(MSG_BLOCK_REVERTED, &truncated).is_err());

        // The subscribe flag round-trips.
        let payload = encode_subscribe_filter(&opted, None).expect("encode subscribe");
        assert_eq!(
            payload[8] & SUB_FLAG_INCLUDE_RESTORE,
            SUB_FLAG_INCLUDE_RESTORE
        );
        let (decoded_filter, _) = decode_subscribe_filter(&payload).expect("decode subscribe");
        assert!(decoded_filter.include_restore);
        let plain = encode_subscribe_filter(&DeepSubscriptionFilter::default(), None)
            .expect("encode subscribe");
        assert_eq!(plain[8] & SUB_FLAG_INCLUDE_RESTORE, 0);
    }

    #[test]
    fn subscribe_codec_round_trips_anchor_and_rejects_misplaced_anchor() {
        let filter = DeepSubscriptionFilter {
            start_block_num: 43,
            ..DeepSubscriptionFilter::default()
        };
        let plain = encode_subscribe_filter(&filter, None).expect("encode");
        assert_eq!(
            decode_subscribe_filter(&plain).expect("decode"),
            (filter.clone(), None)
        );

        let anchored = encode_subscribe_filter(&filter, Some((42, id(42)))).expect("encode");
        assert_eq!(anchored.len(), plain.len() + 36);
        assert_eq!(anchored[8] & SUB_FLAG_ANCHOR, SUB_FLAG_ANCHOR);
        assert_eq!(
            decode_subscribe_filter(&anchored).expect("decode"),
            (filter.clone(), Some((42, id(42))))
        );

        let misplaced = encode_subscribe_filter(&filter, Some((40, id(40)))).expect("encode");
        assert!(decode_subscribe_filter(&misplaced).is_err());

        // A flag without its trailing anchor bytes is truncated.
        let mut truncated = plain;
        truncated[8] |= SUB_FLAG_ANCHOR;
        assert!(decode_subscribe_filter(&truncated).is_err());
    }

    #[test]
    fn stats_snapshot_reports_archive_floor() {
        let archive = Arc::new(DeepDeltaArchive::new(16));
        let stats = DeepApiStats::for_archive(&archive);
        assert_eq!(stats.snapshot().archive_floor_block, 0);
        push_chain(&archive, 7..=9, 6);
        let snap = stats.snapshot();
        assert_eq!(snap.archive_floor_block, 7);
        assert_eq!(snap.continuity_aborts, 0);
        assert!(format!("{stats:?}").contains("floor"));
    }

    fn row(key: &[u8], value_len: usize, json: Option<&str>) -> DeepScanRow {
        DeepScanRow {
            key: key.to_vec(),
            value: vec![0x5A; value_len],
            decoded_json: json.map(str::to_owned),
        }
    }

    fn page(rows: Vec<DeepScanRow>) -> DeepScanResult {
        DeepScanResult {
            lib_block_num: 9,
            lib_block_id: id(9),
            rows,
            next_cursor: None,
            has_more: false,
        }
    }

    #[test]
    fn scan_page_size_model_matches_the_encoder() {
        let mut p = page(vec![
            row(b"k1", 10, None),
            row(b"key-2", 0, Some("{\"a\":1}")),
            row(&[7u8; 32], 300, None),
        ]);
        let model = |p: &DeepScanResult| {
            scan_page_header_len(p.next_cursor.as_deref())
                + p.rows.iter().map(encoded_scan_row_len).sum::<usize>()
        };
        assert_eq!(model(&p), encode_scan_page_payload(&p).unwrap().len());
        p.has_more = true;
        p.next_cursor = Some(b"key-2".to_vec());
        assert_eq!(model(&p), encode_scan_page_payload(&p).unwrap().len());
    }

    #[test]
    fn trim_keeps_pages_under_the_byte_cap_and_always_one_row() {
        let rows: Vec<DeepScanRow> = (0u8..10).map(|i| row(&[i; 8], 1_000, None)).collect();
        let mut p = page(rows);
        let cap = 3_500;
        assert!(trim_scan_page_to_bytes(&mut p, cap));
        let encoded = encode_scan_page_payload(&p).unwrap();
        assert!(encoded.len() <= cap, "{} > {cap}", encoded.len());
        assert_eq!(p.rows.len(), 3);
        assert!(p.has_more);
        assert_eq!(p.next_cursor.as_deref(), Some(&[2u8; 8][..]));

        // Already within the cap: untouched.
        assert!(!trim_scan_page_to_bytes(&mut p, cap));
        assert_eq!(p.rows.len(), 3);

        // A single row above the cap is kept so pagination always progresses.
        let mut big = page(vec![row(b"a", 10_000, None), row(b"b", 1, None)]);
        assert!(trim_scan_page_to_bytes(&mut big, 100));
        assert_eq!(big.rows.len(), 1);
        assert_eq!(big.next_cursor.as_deref(), Some(&b"a"[..]));

        // Decoded JSON counts towards the cap.
        let json = "x".repeat(2_000);
        let mut decoded = page(vec![row(b"a", 10, Some(&json)), row(b"b", 10, Some(&json))]);
        assert!(trim_scan_page_to_bytes(&mut decoded, 3_000));
        assert_eq!(decoded.rows.len(), 1);
    }

    #[test]
    fn finalized_bounded_scans_cut_pages_inside_the_backend() {
        use antelope_state::{MemBackend, StorageWriteOp};
        let backend = MemBackend::new();
        let code = 0x1111_u64;
        let ops: Vec<StorageWriteOp> = (0u64..5)
            .map(|pk| StorageWriteOp::Put {
                slot: StorageSlot::KeyValue,
                key: antelope_state::keys::encode_primary_row_key(code, 1, 2, pk).to_vec(),
                value: vec![pk as u8; 1_000],
            })
            .collect();
        backend.apply_batch(&ops, None).expect("seed rows");

        // Unbounded (`max_bytes == 0`) returns every row.
        let all = finalized_scan_prefix_bounded(
            &backend,
            StorageSlot::KeyValue as u8,
            &code.to_be_bytes(),
            None,
            100,
            0,
        )
        .unwrap();
        assert_eq!(all.rows.len(), 5);
        assert!(!all.has_more);

        // Bounded pages stop before the row that would exceed the cap.
        let first = finalized_scan_prefix_bounded(
            &backend,
            StorageSlot::KeyValue as u8,
            &code.to_be_bytes(),
            None,
            100,
            2_500,
        )
        .unwrap();
        assert_eq!(first.rows.len(), 2);
        assert!(first.has_more);
        let rest = finalized_scan_contract_rows_bounded(
            &backend,
            code,
            Some(1),
            Some(2),
            first.next_cursor.as_deref(),
            100,
            2_500,
        )
        .unwrap();
        assert_eq!(rest.rows.len(), 2);
        assert_eq!(rest.rows[0].key, all.rows[2].key);

        let bad = finalized_scan_prefix_bounded(&backend, 255, &[], None, 1, 0)
            .expect_err("unknown slot");
        assert!(matches!(bad, DeepApiError::ServerError { code, .. } if code == ERR_BAD_REQUEST));
    }

    #[test]
    fn exposure_check_canonicalizes_mapped_loopback_and_refuses_wildcards() {
        let addr = |s: &str| s.parse::<SocketAddr>().unwrap();
        assert!(check_deep_api_exposure(addr("127.0.0.1:1"), false, false).is_ok());
        assert!(check_deep_api_exposure(addr("[::1]:1"), false, false).is_ok());
        assert!(check_deep_api_exposure(addr("[::ffff:127.0.0.1]:1"), false, false).is_ok());
        assert!(check_deep_api_exposure(addr("0.0.0.0:1"), false, false).is_err());
        assert!(check_deep_api_exposure(addr("[::]:1"), false, false).is_err());
        assert!(check_deep_api_exposure(addr("[::ffff:192.0.2.1]:1"), false, false).is_err());
        assert!(check_deep_api_exposure(addr("0.0.0.0:1"), true, false).is_ok());
        assert!(check_deep_api_exposure(addr("0.0.0.0:1"), false, true).is_ok());

        let mut cfg = DeepApiConfig::new(addr("0.0.0.0:1"));
        assert!(matches!(
            cfg.validate(),
            Err(DeepApiError::InvalidConfig(_))
        ));
        cfg.allow_unauthenticated_remote = true;
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn derived_budgets_follow_small_frame_limits() {
        let mut cfg = DeepApiConfig {
            max_frame_bytes: 1_024,
            ..DeepApiConfig::default()
        };
        assert_eq!(cfg.effective_scan_page_max_bytes(), 1_024);
        assert_eq!(cfg.effective_max_buffered_bytes_per_client(), 2_048);
        assert!(cfg.validate().is_ok());
        cfg.scan_page_max_bytes = Some(4_096);
        assert!(cfg.validate().is_err());
    }

    fn test_gate(per_client: usize, global_total: usize) -> BudgetGate {
        BudgetGate {
            conn: Arc::new(ConnBudget::default()),
            stats: Arc::new(DeepApiStats::default()),
            global: Arc::new(Semaphore::new(global_total)),
            global_total,
            per_client,
            global_wait: None,
            global_ready: None,
            waiting_conn: false,
        }
    }

    #[tokio::test]
    async fn budget_gate_admits_oversize_on_empty_queue_and_releases_on_drop() {
        let mut gate = test_gate(1_000, 10_000);
        let big = gate
            .try_reserve(3_000)
            .expect("oversize admitted on empty queue");
        assert_eq!(gate.buffered(), 3_000);
        assert!(
            gate.try_reserve(1).is_none(),
            "queue above the per-connection budget"
        );
        assert!(gate.waiting_conn);
        drop(big);
        assert_eq!(gate.buffered(), 0);
        assert_eq!(gate.stats.snapshot().buffered_bytes, 0);
        assert_eq!(
            gate.stats.snapshot().client_buffered_bytes_high_water,
            3_000
        );

        let mut small = gate.try_reserve(600).expect("fits");
        assert!(gate.try_reserve(600).is_none(), "600 + 600 > 1000");
        small.shrink_to(100);
        assert_eq!(gate.buffered(), 100);
        assert_eq!(gate.global.available_permits(), 9_900);
        let other = gate.try_reserve(600).expect("fits after shrink");
        drop((small, other));
        assert_eq!(gate.global.available_permits(), 10_000);
    }

    #[tokio::test]
    async fn budget_gate_waits_for_global_budget_fifo() {
        let mut holder = test_gate(10_000, 1_000);
        let mut waiter = test_gate(10_000, 1_000);
        waiter.global = Arc::clone(&holder.global);
        let held = holder.try_reserve(800).expect("global available");
        assert!(waiter.try_reserve(500).is_none());
        assert!(waiter.global_wait.is_some());
        // Retrying the same amount keeps the queued acquisition instead of re-queueing.
        assert!(waiter.try_reserve(500).is_none());
        drop(held);
        let permit =
            tokio::time::timeout(Duration::from_secs(1), wait_global(&mut waiter.global_wait))
                .await
                .expect("woken by the release");
        waiter.global_wait = None;
        waiter.global_ready = permit;
        let charge = waiter.try_reserve(500).expect("ready permit consumed");
        assert_eq!(holder.global.available_permits(), 500);
        drop(charge);
        waiter.cancel_wait();
        assert_eq!(holder.global.available_permits(), 1_000);
    }
}

/// PRR-045 phase 1c: `decode_abi` honors `abi_serializer_max_time_ms` and the codec limits.
#[cfg(test)]
mod prr045_abi_limit_tests {
    use super::*;
    use std::str::FromStr;

    use antelope_primitives::Name;
    use rs_abieos::Abieos;

    struct AbiOnlyState(Vec<u8>);

    impl DeepStateSource for AbiOnlyState {
        fn status(&self) -> DeepApiStatus {
            DeepApiStatus::default()
        }

        fn scan_prefix(
            &self,
            _slot_id: u8,
            _prefix: &[u8],
            _after_key: Option<&[u8]>,
            _limit: usize,
        ) -> Result<DeepScanResult, DeepApiError> {
            Err(DeepApiError::Protocol("not used by this test".into()))
        }

        fn scan_contract_rows(
            &self,
            _code: u64,
            _scope: Option<u64>,
            _table: Option<u64>,
            _after_key: Option<&[u8]>,
            _limit: usize,
        ) -> Result<DeepScanResult, DeepApiError> {
            Err(DeepApiError::Protocol("not used by this test".into()))
        }

        fn raw_abi(&self, _account: u64) -> Option<Vec<u8>> {
            Some(self.0.clone())
        }
    }

    #[test]
    fn prr045_deep_decode_honors_abi_serializer_max_time_ms_and_limits() {
        let abi = Abieos::new()
            .abi_json_to_bin(
                r#"{"version":"eosio::abi/1.1","types":[],
                "structs":[{"name":"blob","base":"","fields":[{"name":"items","type":"uint8[]"}]},
                           {"name":"node","base":"","fields":[{"name":"next","type":"node?"}]}],
                "actions":[{"name":"blob","type":"blob","ricardian_contract":""},
                           {"name":"node","type":"node","ricardian_contract":""}],
                "tables":[],"ricardian_clauses":[],"error_messages":[],"abi_extensions":[],
                "variants":[]}"#,
            )
            .unwrap();
        let state = AbiOnlyState(abi);
        let blob = Name::from_str("blob").unwrap().as_u64();
        let node = Name::from_str("node").unwrap().as_u64();

        let mut decoder = DeepAbiDecoder::new(&state, Some(15));
        assert_eq!(
            decoder.decode_action(1, blob, &[2, 7, 9]).as_deref(),
            Some(r#"{"items":[7,9]}"#)
        );
        // Codec limits: a self-recursive optional fails instead of exhausting the stack.
        let mut deep = vec![1u8; 10_000];
        deep.push(0);
        assert_eq!(decoder.decode_action(1, node, &deep), None);

        // Before, decoding had no deadline: a zero deadline now expires at the first poll.
        let mut decoder = DeepAbiDecoder::new(&state, Some(0));
        assert_eq!(decoder.decode_action(1, blob, &[2, 7, 9]), None);
    }
}

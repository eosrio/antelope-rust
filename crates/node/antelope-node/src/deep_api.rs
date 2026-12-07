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
//!   backpressure (`ACK_CREDITS (0x06)`).
//! - **Zero-Overhead Raw Mode & Optional ABI Decoding**: By default (`decode_abi = false`),
//!   rows, mutations, and actions stream as compact binary bytes with zero `rs_abieos` or JSON
//!   allocation. When `decode_abi = true`, contract rows and action payloads are decoded off the
//!   async reactor via `rs_abieos` with graceful `None` fallback when an ABI is missing or invalid.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::Bound;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use antelope_primitives::Checksum256;
use antelope_state::keys::{decode_primary_row_key, decode_table_key};
use antelope_state::{StateError, StorageSlot, TableMutation};
use rs_abieos::AbiHandle;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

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

/// Hard upper bound on queued control replies per slow client before disconnect.
const MAX_PENDING_CONTROL_REPLIES: usize = 64;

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
/// Inbound or outbound frame exceeded `max_frame_bytes`.
pub const ERR_FRAME_TOO_LARGE: u16 = 413;
/// Subscriber fell behind the bounded [`DeepDeltaArchive`] retention window.
pub const ERR_LAGGED: u16 = 410;
/// Internal state-source or server error.
pub const ERR_INTERNAL: u16 = 500;

// --- `SUBSCRIBE_DELTAS` bitflags ---

const SUB_FLAG_INCLUDE_MUTATIONS: u8 = 0x01;
const SUB_FLAG_INCLUDE_ACTIONS: u8 = 0x02;
const SUB_FLAG_IRREVERSIBLE_ONLY: u8 = 0x04;
const SUB_FLAG_DECODE_ABI: u8 = 0x08;
const SUB_FLAGS_KNOWN_MASK: u8 = SUB_FLAG_INCLUDE_MUTATIONS
    | SUB_FLAG_INCLUDE_ACTIONS
    | SUB_FLAG_IRREVERSIBLE_ONLY
    | SUB_FLAG_DECODE_ABI;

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

    /// Returns the raw binary ABI (`fc::raw` `abi_def`) currently deployed on `account`, if any.
    fn raw_abi(&self, account: u64) -> Option<Vec<u8>>;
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SubscriberLagged;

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
            return (first, last);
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

    /// Computes the starting sequence cursor for a live (`irreversible_only == false`) subscriber.
    /// Fails closed with `SubscriberLagged` if a positive `start_block_num` was already evicted
    /// (from either canonical block retention or fork-churn event eviction).
    fn initial_live_cursor(&self, start_block_num: u32) -> Result<u64, SubscriberLagged> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if start_block_num > 0
            && (start_block_num <= guard.evicted_through_block
                || start_block_num <= guard.live_evicted_through_block)
        {
            return Err(SubscriberLagged);
        }
        for entry in &guard.events {
            if entry.block_num >= start_block_num {
                return Ok(entry.seq);
            }
        }
        Ok(guard.next_seq)
    }

    /// Returns `true` if `start_block_num` (> 0) has already been evicted from the bounded ring.
    fn is_block_evicted(&self, start_block_num: u32) -> bool {
        if start_block_num == 0 {
            return false;
        }
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        start_block_num <= guard.evicted_through_block
    }

    /// Reads the next matching event for a live (`irreversible_only == false`) subscriber and
    /// advances `next_seq` past it. Returns `Err(SubscriberLagged)` if unread events were evicted.
    fn next_live_event(
        &self,
        next_seq: &mut u64,
        start_block_num: u32,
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
            if entry.block_num >= start_block_num {
                return Ok(Some(entry.event.clone()));
            }
        }

        Ok(None)
    }

    /// Reads the next finalized event (`BlockApplied` or `LibAdvanced`) in strict ascending block
    /// order for an `irreversible_only == true` subscriber. Never leaks reversible or reverted blocks,
    /// and returns `Err(SubscriberLagged)` if `next_block` was evicted while paused.
    fn next_irreversible_event(
        &self,
        next_block: &mut u32,
        last_emitted_lib: &mut u32,
    ) -> Result<Option<DeepStreamEvent>, SubscriberLagged> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *next_block > 0 && *next_block <= guard.evicted_through_block {
            return Err(SubscriberLagged);
        }
        let lib = guard.current_lib;

        let next_blk = if *next_block <= lib {
            guard
                .canonical_blocks
                .range(*next_block..=lib)
                .next()
                .map(|(&b, ev)| (b, ev))
        } else {
            None
        };

        let next_lib = if *last_emitted_lib < lib {
            guard
                .lib_events
                .range((Bound::Excluded(*last_emitted_lib), Bound::Included(lib)))
                .next()
                .map(|(&l, ev)| (l, ev))
        } else {
            None
        };

        match (next_blk, next_lib) {
            (Some((b, blk_ev)), Some((l, _))) if b <= l => {
                *next_block = b.saturating_add(1);
                Ok(Some(blk_ev.clone()))
            }
            (Some((b, blk_ev)), None) => {
                *next_block = b.saturating_add(1);
                Ok(Some(blk_ev.clone()))
            }
            (_, Some((l, lib_ev))) => {
                *last_emitted_lib = l;
                Ok(Some(lib_ev.clone()))
            }
            (None, None) => Ok(None),
        }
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
}

impl<'a> DeepAbiDecoder<'a> {
    fn new(state: &'a dyn DeepStateSource) -> Self {
        Self {
            state,
            handles: HashMap::new(),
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
                .and_then(|bytes| AbiHandle::from_bin(&bytes).ok());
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

fn decode_scan_rows_abi(state: &dyn DeepStateSource, slot_id: u8, result: &mut DeepScanResult) {
    if slot_id != StorageSlot::KeyValue as u8 {
        return;
    }
    let mut decoder = DeepAbiDecoder::new(state);
    for row in &mut result.rows {
        if row.decoded_json.is_none() {
            row.decoded_json = decoder.decode_kv_row(&row.key, &row.value);
        }
    }
}

fn decode_block_applied_abi(state: &dyn DeepStateSource, event: &mut DeepStreamEvent) {
    let DeepStreamEvent::BlockApplied {
        mutations, actions, ..
    } = event
    else {
        return;
    };
    if mutations.is_empty() && actions.is_empty() {
        return;
    }
    let mut decoder = DeepAbiDecoder::new(state);
    let kv_slot = StorageSlot::KeyValue as u8;
    for m in mutations.iter_mut() {
        if !m.is_delete && m.table_id == kv_slot && m.decoded_json.is_none() {
            m.decoded_json = decoder.decode_kv_row(&m.key, &m.value);
        }
    }
    for act in actions.iter_mut() {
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
    /// Maximum simultaneous connected clients enforced via [`Semaphore`] (default `64`).
    pub max_clients: usize,
    /// Handshake and write I/O timeout (default `15 s`).
    pub io_timeout: Duration,
    /// Bounded per-client outbound frame channel capacity (default `128`).
    pub send_queue_capacity: usize,
    /// Server-side upper bound on `limit` in `SCAN_PREFIX` / `SCAN_CONTRACT_ROWS` (default `10_000`).
    pub max_scan_limit: usize,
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
        }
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
    /// Total subscriptions rejected or aborted due to falling behind the bounded delta archive.
    pub lagged_disconnects: u64,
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
}

impl DeepApiStats {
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
        }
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

fn encode_subscribe_filter(filter: &DeepSubscriptionFilter) -> Result<Vec<u8>, DeepApiError> {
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
    Ok(w.into_bytes())
}

fn decode_subscribe_filter(payload: &[u8]) -> Result<DeepSubscriptionFilter, DeepApiError> {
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

    r.finish("SUBSCRIBE_DELTAS")?;
    Ok(DeepSubscriptionFilter {
        start_block_num,
        initial_credits,
        tables,
        contract_codes,
        action_filters,
        include_mutations: (flags & SUB_FLAG_INCLUDE_MUTATIONS) != 0,
        include_actions: (flags & SUB_FLAG_INCLUDE_ACTIONS) != 0,
        irreversible_only: (flags & SUB_FLAG_IRREVERSIBLE_ONLY) != 0,
        decode_abi: (flags & SUB_FLAG_DECODE_ABI) != 0,
    })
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
                w.write_bool(m.is_delete);
                w.write_u8(m.table_id);
                w.write_bytes(&m.key)?;
                w.write_bytes(&m.value)?;
                w.write_opt_str(m.decoded_json.as_deref())?;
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
        } => {
            let mut w = WireWriter::with_capacity(72);
            w.write_u32(*block_num);
            w.write_checksum(block_id);
            w.write_u32(*new_head_block_num);
            w.write_checksum(new_head_block_id);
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
                let is_delete = r.read_bool()?;
                let table_id = r.read_u8()?;
                let key = r.read_bytes()?;
                let value = r.read_bytes()?;
                let decoded_json = r.read_opt_string()?;
                mutations.push(DeepMutationRecord {
                    is_delete,
                    table_id,
                    key,
                    value,
                    decoded_json,
                });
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
            r.finish("BLOCK_REVERTED")?;
            Ok(DeepStreamEvent::BlockReverted {
                block_num,
                block_id,
                new_head_block_num,
                new_head_block_id,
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
        let stats = Arc::new(DeepApiStats::default());
        let client_semaphore = Arc::new(Semaphore::new(config.max_clients));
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

                tokio::spawn(async move {
                    let _permit = permit;
                    let _guard = ActiveClientGuard::enter(Arc::clone(&conn_stats));
                    if let Err(err) = handle_deep_connection(
                        stream,
                        conn_cfg,
                        conn_state,
                        conn_archive,
                        conn_stats,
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
    next_seq: u64,
    next_irrev_block: u32,
    last_emitted_lib: u32,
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
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), DeepApiError> {
    perform_server_adep_handshake(&mut stream, config.io_timeout).await?;

    let (read_half, mut write_half) = stream.into_split();
    let mut frame_reader = FrameReader::new(read_half, config.max_frame_bytes);

    let (out_tx, mut out_rx) = mpsc::channel::<RawFrame>(config.send_queue_capacity);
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
            if res.is_err() || matches!(res, Ok(Err(_))) {
                break;
            }
        }
    });

    let mut authenticated = config.auth_token.is_none();
    let auth_deadline = tokio::time::sleep(config.io_timeout);
    tokio::pin!(auth_deadline);
    let mut archive_rx = archive.subscribe_notifications();
    let mut active_sub: Option<ActiveSubscription> = None;
    let mut control_queue: VecDeque<RawFrame> = VecDeque::new();
    let mut fatal_error_to_send: Option<(u16, String)> = None;

    let session_result: Result<(), DeepApiError> = 'session: loop {
        // 1. Drain prioritized control replies (`OK`, `ERROR`, `STATUS`, `SCAN_PAGE`, `PONG`).
        while !control_queue.is_empty() && out_tx.capacity() > 0 {
            let frame = control_queue.pop_front().expect("checked non-empty");
            if out_tx.try_send(frame).is_err() {
                break;
            }
        }

        // 2. Deliver subscription events strictly bounded by `sub.credits` and `out_tx` capacity.
        let mut has_ready_outbound = !control_queue.is_empty();
        if control_queue.is_empty()
            && authenticated
            && let Some(sub) = active_sub.as_mut()
        {
            while sub.credits > 0 {
                if out_tx.capacity() == 0 {
                    has_ready_outbound = true;
                    break;
                }

                let next_res = if sub.filter.irreversible_only {
                    archive.next_irreversible_event(
                        &mut sub.next_irrev_block,
                        &mut sub.last_emitted_lib,
                    )
                } else {
                    archive.next_live_event(&mut sub.next_seq, sub.filter.start_block_num)
                };

                let next_raw = match next_res {
                    Ok(ev) => ev,
                    Err(SubscriberLagged) => {
                        stats.lagged_disconnects.fetch_add(1, Ordering::Relaxed);
                        active_sub = None;
                        control_queue.push_back(RawFrame {
                            msg_type: MSG_ERROR,
                            payload: encode_error_payload(
                                ERR_LAGGED,
                                "subscriber fell behind delta archive retention window",
                            ),
                        });
                        has_ready_outbound = true;
                        break;
                    }
                };

                let Some(raw_event) = next_raw else {
                    break;
                };

                let mut filtered = filter_stream_event(&sub.filter, raw_event);
                if sub.filter.decode_abi
                    && let DeepStreamEvent::BlockApplied {
                        ref mutations,
                        ref actions,
                        ..
                    } = filtered
                    && (!mutations.is_empty() || !actions.is_empty())
                {
                    let state_for_decode = Arc::clone(&state);
                    filtered = match tokio::task::spawn_blocking(move || {
                        decode_block_applied_abi(state_for_decode.as_ref(), &mut filtered);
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

                let frame = match encode_stream_event(&filtered) {
                    Ok(f) => f,
                    Err(e) => {
                        active_sub = None;
                        control_queue.push_back(RawFrame {
                            msg_type: MSG_ERROR,
                            payload: encode_error_payload(ERR_INTERNAL, &e.to_string()),
                        });
                        has_ready_outbound = true;
                        break;
                    }
                };

                if frame.payload.len() > config.max_frame_bytes {
                    active_sub = None;
                    control_queue.push_back(RawFrame {
                        msg_type: MSG_ERROR,
                        payload: encode_error_payload(
                            ERR_FRAME_TOO_LARGE,
                            &format!(
                                "outbound stream event ({} bytes) exceeds max_frame_bytes ({})",
                                frame.payload.len(),
                                config.max_frame_bytes
                            ),
                        ),
                    });
                    has_ready_outbound = true;
                    break;
                }

                if out_tx.try_send(frame).is_err() {
                    break;
                }
                sub.credits -= 1;
                stats.total_events_sent.fetch_add(1, Ordering::Relaxed);
            }
        }

        if writer_task.is_finished() {
            break Ok(());
        }

        // 3. Reactively wait for next inbound frame, archive wakeup, outbound capacity,
        //    writer termination, auth deadline, or shutdown.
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
            notify = archive_rx.recv() => {
                match notify {
                    Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {
                        // Top of loop checks archive against our exact subscriber cursor.
                    }
                    Err(broadcast::error::RecvError::Closed) => break 'session Ok(()),
                }
            }
            frame_res = frame_reader.read_frame() => {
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
                    control_queue.push_back(RawFrame {
                        msg_type: MSG_OK,
                        payload: Vec::new(),
                    });
                    continue;
                }

                // Backpressure guard on abusive control-command flooding.
                if control_queue.len() >= MAX_PENDING_CONTROL_REPLIES {
                    fatal_error_to_send = Some((
                        ERR_BAD_REQUEST,
                        "client control reply backlog exceeded".into(),
                    ));
                    break Err(DeepApiError::Protocol(
                        "client control reply backlog exceeded".into(),
                    ));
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
                                control_queue.push_back(RawFrame {
                                    msg_type: MSG_ERROR,
                                    payload: encode_error_payload(ERR_BAD_REQUEST, &e.to_string()),
                                });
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
                        control_queue.push_back(RawFrame {
                            msg_type: MSG_OK,
                            payload: Vec::new(),
                        });
                    }

                    MSG_GET_STATUS => {
                        if !frame.payload.is_empty() {
                            control_queue.push_back(RawFrame {
                                msg_type: MSG_ERROR,
                                payload: encode_error_payload(
                                    ERR_BAD_REQUEST,
                                    "GET_STATUS expects empty payload",
                                ),
                            });
                            continue;
                        }
                        let mut status = state.status();
                        let (arc_begin, arc_end) = archive.delta_bounds();
                        if arc_begin > 0 || arc_end > 0 {
                            status.delta_begin_block = arc_begin;
                            status.delta_end_block = arc_end;
                        }
                        control_queue.push_back(RawFrame {
                            msg_type: MSG_STATUS,
                            payload: encode_status_payload(&status),
                        });
                    }

                    MSG_SCAN_PREFIX => {
                        let req = match decode_scan_prefix_req(&frame.payload) {
                            Ok(req) => req,
                            Err(e) => {
                                control_queue.push_back(RawFrame {
                                    msg_type: MSG_ERROR,
                                    payload: encode_error_payload(ERR_BAD_REQUEST, &e.to_string()),
                                });
                                continue;
                            }
                        };
                        let clamped_limit = (req.limit as usize).min(config.max_scan_limit);
                        let state_bg = Arc::clone(&state);
                        let scan_res = tokio::task::spawn_blocking(move || {
                            let mut page = state_bg.scan_prefix(
                                req.slot_id,
                                &req.prefix,
                                req.after_key.as_deref(),
                                clamped_limit,
                            )?;
                            if req.decode_abi {
                                decode_scan_rows_abi(state_bg.as_ref(), req.slot_id, &mut page);
                            } else {
                                for row in &mut page.rows {
                                    row.decoded_json = None;
                                }
                            }
                            Ok::<DeepScanResult, DeepApiError>(page)
                        })
                        .await;

                        match scan_res {
                            Ok(Ok(page)) => {
                                stats.total_scans.fetch_add(1, Ordering::Relaxed);
                                match encode_scan_page_payload(&page) {
                                    Ok(payload) if payload.len() <= config.max_frame_bytes => {
                                        control_queue.push_back(RawFrame {
                                            msg_type: MSG_SCAN_PAGE,
                                            payload,
                                        });
                                    }
                                    Ok(payload) => {
                                        control_queue.push_back(RawFrame {
                                            msg_type: MSG_ERROR,
                                            payload: encode_error_payload(
                                                ERR_FRAME_TOO_LARGE,
                                                &format!(
                                                    "SCAN_PAGE size {} exceeds max_frame_bytes {}",
                                                    payload.len(),
                                                    config.max_frame_bytes
                                                ),
                                            ),
                                        });
                                    }
                                    Err(e) => {
                                        control_queue.push_back(RawFrame {
                                            msg_type: MSG_ERROR,
                                            payload: encode_error_payload(
                                                ERR_INTERNAL,
                                                &e.to_string(),
                                            ),
                                        });
                                    }
                                }
                            }
                            Ok(Err(DeepApiError::ServerError { code, message })) => {
                                control_queue.push_back(RawFrame {
                                    msg_type: MSG_ERROR,
                                    payload: encode_error_payload(code, &message),
                                });
                            }
                            Ok(Err(e)) => {
                                control_queue.push_back(RawFrame {
                                    msg_type: MSG_ERROR,
                                    payload: encode_error_payload(ERR_INTERNAL, &e.to_string()),
                                });
                            }
                            Err(e) => {
                                control_queue.push_back(RawFrame {
                                    msg_type: MSG_ERROR,
                                    payload: encode_error_payload(ERR_INTERNAL, &e.to_string()),
                                });
                            }
                        }
                    }

                    MSG_SCAN_CONTRACT_ROWS => {
                        let req = match decode_scan_contract_rows_req(&frame.payload) {
                            Ok(req) => req,
                            Err(e) => {
                                control_queue.push_back(RawFrame {
                                    msg_type: MSG_ERROR,
                                    payload: encode_error_payload(ERR_BAD_REQUEST, &e.to_string()),
                                });
                                continue;
                            }
                        };
                        if req.scope.is_none() && req.table.is_some() {
                            control_queue.push_back(RawFrame {
                                msg_type: MSG_ERROR,
                                payload: encode_error_payload(
                                    ERR_BAD_REQUEST,
                                    "SCAN_CONTRACT_ROWS cannot filter by table without specifying scope",
                                ),
                            });
                            continue;
                        }
                        let clamped_limit = (req.limit as usize).min(config.max_scan_limit);
                        let state_bg = Arc::clone(&state);
                        let scan_res = tokio::task::spawn_blocking(move || {
                            let mut page = state_bg.scan_contract_rows(
                                req.code,
                                req.scope,
                                req.table,
                                req.after_key.as_deref(),
                                clamped_limit,
                            )?;
                            if req.decode_abi {
                                decode_scan_rows_abi(
                                    state_bg.as_ref(),
                                    StorageSlot::KeyValue as u8,
                                    &mut page,
                                );
                            } else {
                                for row in &mut page.rows {
                                    row.decoded_json = None;
                                }
                            }
                            Ok::<DeepScanResult, DeepApiError>(page)
                        })
                        .await;

                        match scan_res {
                            Ok(Ok(page)) => {
                                stats.total_scans.fetch_add(1, Ordering::Relaxed);
                                match encode_scan_page_payload(&page) {
                                    Ok(payload) if payload.len() <= config.max_frame_bytes => {
                                        control_queue.push_back(RawFrame {
                                            msg_type: MSG_SCAN_PAGE,
                                            payload,
                                        });
                                    }
                                    Ok(payload) => {
                                        control_queue.push_back(RawFrame {
                                            msg_type: MSG_ERROR,
                                            payload: encode_error_payload(
                                                ERR_FRAME_TOO_LARGE,
                                                &format!(
                                                    "SCAN_PAGE size {} exceeds max_frame_bytes {}",
                                                    payload.len(),
                                                    config.max_frame_bytes
                                                ),
                                            ),
                                        });
                                    }
                                    Err(e) => {
                                        control_queue.push_back(RawFrame {
                                            msg_type: MSG_ERROR,
                                            payload: encode_error_payload(
                                                ERR_INTERNAL,
                                                &e.to_string(),
                                            ),
                                        });
                                    }
                                }
                            }
                            Ok(Err(DeepApiError::ServerError { code, message })) => {
                                control_queue.push_back(RawFrame {
                                    msg_type: MSG_ERROR,
                                    payload: encode_error_payload(code, &message),
                                });
                            }
                            Ok(Err(e)) => {
                                control_queue.push_back(RawFrame {
                                    msg_type: MSG_ERROR,
                                    payload: encode_error_payload(ERR_INTERNAL, &e.to_string()),
                                });
                            }
                            Err(e) => {
                                control_queue.push_back(RawFrame {
                                    msg_type: MSG_ERROR,
                                    payload: encode_error_payload(ERR_INTERNAL, &e.to_string()),
                                });
                            }
                        }
                    }

                    MSG_SUBSCRIBE_DELTAS => {
                        let filter = match decode_subscribe_filter(&frame.payload) {
                            Ok(f) => f,
                            Err(e) => {
                                control_queue.push_back(RawFrame {
                                    msg_type: MSG_ERROR,
                                    payload: encode_error_payload(ERR_BAD_REQUEST, &e.to_string()),
                                });
                                continue;
                            }
                        };

                        let next_seq = if filter.irreversible_only {
                            if archive.is_block_evicted(filter.start_block_num) {
                                stats.lagged_disconnects.fetch_add(1, Ordering::Relaxed);
                                control_queue.push_back(RawFrame {
                                    msg_type: MSG_ERROR,
                                    payload: encode_error_payload(
                                        ERR_LAGGED,
                                        &format!(
                                            "requested start_block_num {} has already been evicted from delta archive",
                                            filter.start_block_num
                                        ),
                                    ),
                                });
                                continue;
                            }
                            0
                        } else {
                            match archive.initial_live_cursor(filter.start_block_num) {
                                Ok(seq) => seq,
                                Err(SubscriberLagged) => {
                                    stats.lagged_disconnects.fetch_add(1, Ordering::Relaxed);
                                    control_queue.push_back(RawFrame {
                                        msg_type: MSG_ERROR,
                                        payload: encode_error_payload(
                                            ERR_LAGGED,
                                            &format!(
                                                "requested start_block_num {} has already been evicted from delta archive",
                                                filter.start_block_num
                                            ),
                                        ),
                                    });
                                    continue;
                                }
                            }
                        };
                        let next_irrev_block = filter.start_block_num;
                        let last_emitted_lib = filter.start_block_num.saturating_sub(1);
                        let credits = filter.initial_credits;
                        active_sub = Some(ActiveSubscription {
                            filter,
                            credits,
                            next_seq,
                            next_irrev_block,
                            last_emitted_lib,
                        });
                        control_queue.push_back(RawFrame {
                            msg_type: MSG_OK,
                            payload: Vec::new(),
                        });
                    }

                    MSG_ACK_CREDITS => {
                        let mut r = WireReader::new(&frame.payload);
                        let delta = match r.read_u32().and_then(|v| {
                            r.finish("ACK_CREDITS")?;
                            Ok(v)
                        }) {
                            Ok(v) => v,
                            Err(e) => {
                                control_queue.push_back(RawFrame {
                                    msg_type: MSG_ERROR,
                                    payload: encode_error_payload(ERR_BAD_REQUEST, &e.to_string()),
                                });
                                continue;
                            }
                        };
                        if let Some(sub) = active_sub.as_mut() {
                            sub.credits = sub.credits.saturating_add(delta);
                        }
                    }

                    MSG_UNSUBSCRIBE => {
                        if !frame.payload.is_empty() {
                            control_queue.push_back(RawFrame {
                                msg_type: MSG_ERROR,
                                payload: encode_error_payload(
                                    ERR_BAD_REQUEST,
                                    "UNSUBSCRIBE expects empty payload",
                                ),
                            });
                            continue;
                        }
                        active_sub = None;
                        control_queue.push_back(RawFrame {
                            msg_type: MSG_OK,
                            payload: Vec::new(),
                        });
                    }

                    MSG_PING => {
                        if frame.payload.len() > MAX_PING_PAYLOAD_BYTES {
                            control_queue.push_back(RawFrame {
                                msg_type: MSG_ERROR,
                                payload: encode_error_payload(
                                    ERR_BAD_REQUEST,
                                    &format!(
                                        "PING payload exceeds {MAX_PING_PAYLOAD_BYTES} bytes"
                                    ),
                                ),
                            });
                            continue;
                        }
                        control_queue.push_back(RawFrame {
                            msg_type: MSG_PONG,
                            payload: frame.payload,
                        });
                    }

                    other => {
                        control_queue.push_back(RawFrame {
                            msg_type: MSG_ERROR,
                            payload: encode_error_payload(
                                ERR_BAD_REQUEST,
                                &format!("unknown ADEP message opcode 0x{other:02x}"),
                            ),
                        });
                    }
                }
            }
        }
    };

    let flush_timeout = config.io_timeout.min(Duration::from_secs(2));
    if let Some((code, msg)) = fatal_error_to_send {
        let _ = tokio::time::timeout(
            flush_timeout,
            out_tx.send(RawFrame {
                msg_type: MSG_ERROR,
                payload: encode_error_payload(code, &msg),
            }),
        )
        .await;
    }
    drop(out_tx);
    if tokio::time::timeout(flush_timeout, &mut writer_task)
        .await
        .is_err()
    {
        writer_task.abort();
    }
    session_result
}

// ============================================================================
// Async Rust Client SDK (`DeepApiClient`)
// ============================================================================

/// Async Rust client SDK for the `ADEP` v1 Deep API binary TCP protocol.
pub struct DeepApiClient {
    reader: FrameReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
    max_frame_bytes: usize,
    io_timeout: Duration,
    pending_events: VecDeque<DeepStreamEvent>,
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

    async fn read_control_frame(&mut self, expected_type: u8) -> Result<RawFrame, DeepApiError> {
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
                        return Err(DeepApiError::ServerError { code, message });
                    }
                    MSG_BLOCK_APPLIED | MSG_BLOCK_REVERTED | MSG_LIB_ADVANCED => {
                        let ev = decode_stream_event(frame.msg_type, &frame.payload)?;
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
        let _ = self.read_control_frame(MSG_OK).await?;
        Ok(())
    }

    /// Queries node head/LIB status, commitment digest, and archive bounds (`GET_STATUS 0x02`).
    pub async fn get_status(&mut self) -> Result<DeepApiStatus, DeepApiError> {
        self.send_frame(MSG_GET_STATUS, &[]).await?;
        let frame = self.read_control_frame(MSG_STATUS).await?;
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
        let frame = self.read_control_frame(MSG_SCAN_PAGE).await?;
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
        let frame = self.read_control_frame(MSG_SCAN_PAGE).await?;
        decode_scan_page_payload(&frame.payload)
    }

    /// Starts (or replaces) a filtered, credit-paced live delta stream (`SUBSCRIBE_DELTAS 0x05`).
    pub async fn subscribe(&mut self, filter: &DeepSubscriptionFilter) -> Result<(), DeepApiError> {
        let payload = encode_subscribe_filter(filter)?;
        self.send_frame(MSG_SUBSCRIBE_DELTAS, &payload).await?;
        let _ = self.read_control_frame(MSG_OK).await?;
        Ok(())
    }

    /// Replenishes flow-control delivery credits by `credits` (`ACK_CREDITS 0x06`).
    pub async fn ack_credits(&mut self, credits: u32) -> Result<(), DeepApiError> {
        let mut w = WireWriter::with_capacity(4);
        w.write_u32(credits);
        self.send_frame(MSG_ACK_CREDITS, &w.into_bytes()).await
    }

    /// Cancels the active delta subscription and drains any in-flight events until `OK` (`UNSUBSCRIBE 0x07`).
    pub async fn unsubscribe(&mut self) -> Result<(), DeepApiError> {
        self.send_frame(MSG_UNSUBSCRIBE, &[]).await?;
        let timeout = self.io_timeout;
        tokio::time::timeout(timeout, async {
            loop {
                let frame = self.reader.read_frame().await?;
                match frame.msg_type {
                    MSG_OK => {
                        self.pending_events.clear();
                        return Ok(());
                    }
                    MSG_ERROR => {
                        let (code, message) = decode_error_payload(&frame.payload)?;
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
    pub async fn next_event(&mut self) -> Result<DeepStreamEvent, DeepApiError> {
        if let Some(ev) = self.pending_events.pop_front() {
            return Ok(ev);
        }
        let frame = self.reader.read_frame().await?;
        match frame.msg_type {
            MSG_BLOCK_APPLIED | MSG_BLOCK_REVERTED | MSG_LIB_ADVANCED => {
                decode_stream_event(frame.msg_type, &frame.payload)
            }
            MSG_ERROR => {
                let (code, message) = decode_error_payload(&frame.payload)?;
                if code == ERR_UNAUTHORIZED {
                    Err(DeepApiError::Unauthorized(message))
                } else {
                    Err(DeepApiError::ServerError { code, message })
                }
            }
            other => Err(DeepApiError::Protocol(format!(
                "unexpected opcode 0x{other:02x} while awaiting stream event"
            ))),
        }
    }

    /// Sends a liveness `PING (0x08)` with opaque `payload` and verifies the echoed `PONG (0x87)`.
    pub async fn ping(&mut self, payload: &[u8]) -> Result<Vec<u8>, DeepApiError> {
        self.send_frame(MSG_PING, payload).await?;
        let frame = self.read_control_frame(MSG_PONG).await?;
        Ok(frame.payload)
    }
}

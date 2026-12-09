//! Pure-Rust, zero-`unsafe` WormWire v1 (`"WW"` `0x57 0x57`) binary TCP client and
//! non-blocking asynchronous push sink (`WormDbPushWorker`) for generic Antelope
//! state deltas, actions, rollbacks, and finality watermarks.
//!
//! # Protocol Layout (WormWire v1)
//! - Client handshake sent immediately after TCP connect: `[0x57, 0x57]` (`"WW"`).
//! - Request frame: `[1B CommandID][4B BigEndian payload_len][payload]`.
//! - Response frame: `[1B ResponseCode][4B BigEndian payload_len][payload]`.
//! - Hard frame ceiling: [`MAX_WORMWIRE_FRAME_BYTES`] (`16 MiB`) enforced before
//!   allocating receive buffers and before transmitting outgoing frames.
//! - Every connect, handshake, read, and write is bounded by explicit deadlines.
//!
//! # Non-Blocking Consensus Isolation
//! [`WormDbPushHandle::try_enqueue`] uses a bounded [`tokio::sync::mpsc::Sender::try_send`]
//! so a stalled, slow, or unreachable WormDB peer can never block or slow the node's
//! consensus writer thread (unless `overflow = Block` is explicitly configured). The queue is
//! bounded both by event count and by an approximate byte budget, and the worker keeps
//! draining it while WormDB is unreachable.
//!
//! # Gap Latch (never silent)
//! Any event the sink cannot deliver intact (queue overflow, irreversible-gate overflow, LIB id
//! mismatch, a rejected event or row, or a block-number / block-id discontinuity, including a
//! discontinuity against the `meta:head` already stored in WormDB at startup) latches a gap:
//! - [`WormDbSinkStats::gap`] records the reason and the first missing block; the per-reason
//!   drop counters count events refused or discarded by the sink (queue, gate, halt, LIB id),
//!   while events WormDB rejected or that broke continuity are reported by the gap itself
//!   (`last_error_count`, the marker) rather than as drops;
//! - the worker writes `<prefix>meta:gap` (JSON [`WormDbGapMarker`]), publishes a `gap`
//!   notification on `pub_channel` when configured, and optionally invokes `EXEC` with
//!   [`EXEC_EVENT_KIND_GAP`];
//! - with [`WormDbGapPolicy::Halt`] (the default in `Kv` and `KvAndExec` modes) the sink stops
//!   pushing every later event, including watermarks, so readers see staleness instead of
//!   silently corrupted latest-state rows. A persisted `meta:gap` keeps the sink halted across
//!   restarts until the operator re-seeds the prefix and sets `clear_gap_on_start`;
//! - with [`WormDbGapPolicy::Continue`] (the default in `Exec` mode) the marker is also appended
//!   to `<prefix>meta:gaps` (capped list) and delivery resumes with the next event. Consecutive
//!   drops with only LIB advances in between count as one gap.
//!
//! Fixed-size control events (`BlockReverted`, `IrreversibleAdvanced`) may exceed the byte
//! budget by a fixed headroom (`max(queue_max_bytes / 8, 64 KiB)`), so an LIB advance can always
//! drain a full irreversible gate; past that headroom they are dropped like any other event.
//! While WormDB is unreachable, consecutive undelivered LIB advances collapse into the newest
//! one (`meta:lib` is latest-value). A sender-side drop wakes the worker, so its marker is
//! written while the node runs rather than at the next event or at shutdown.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use antelope_primitives::Checksum256;
use antelope_state::{BlockWriteSet, StorageSlot, TableMutation, decode_table_key};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

// ============================================================================
// WormWire v1 protocol constants
// ============================================================================

/// 2-byte WormWire v1 client handshake magic (`"WW"` = `0x57 0x57`).
pub const WORMWIRE_MAGIC: [u8; 2] = [0x57, 0x57];

/// Hard frame payload upper bound (`16 MiB`) enforced on both send and receive.
pub const MAX_WORMWIRE_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// WormWire v1 command opcode: `GET` (`[4B BE key_len][key]`).
pub const CMD_GET: u8 = 0x01;

/// WormWire v1 command opcode: `SET` (`[1B flags][4B BE key_len][key][4B BE val_len][value]`).
pub const CMD_SET: u8 = 0x02;

/// WormWire v1 command opcode: `DEL` (`[4B BE key_len][key]`).
pub const CMD_DEL: u8 = 0x03;

/// WormWire v1 command opcode: `STATUS` (empty payload).
pub const CMD_STATUS: u8 = 0x04;

/// WormWire v1 command opcode: `PUB` (`[4B BE channel_len][channel][4B BE msg_len][message]`).
pub const CMD_PUB: u8 = 0x08;

/// WormWire v1 command opcode: `EXEC`
/// (`[4B BE proc_len][proc_name][4B BE arg_count]([4B BE arg_len][arg])*`).
pub const CMD_EXEC: u8 = 0x09;

/// WormWire v1 command opcode: `SAVE` (empty payload).
pub const CMD_SAVE: u8 = 0x0B;

/// Default WormWire v1 command opcode: `AUTH` (`[4B BE token_len][token]`).
pub const CMD_AUTH: u8 = 0x0C;

/// `SET` flags byte: normal mutable key.
pub const SET_FLAG_NONE: u8 = 0x00;

/// `SET` flags byte: WORM (Write-Once-Read-Many) immutable flag bit (`0x01`).
pub const SET_FLAG_WORM: u8 = 0x01;

/// WormWire v1 response code: `OK` (`0x00`).
pub const RESP_OK: u8 = 0x00;

/// WormWire v1 response code: `VALUE` (`0x01`).
pub const RESP_VALUE: u8 = 0x01;

/// WormWire v1 response code: `NULL` (`0x02`).
pub const RESP_NULL: u8 = 0x02;

/// WormWire v1 response code: `ERR` (`0x03`, UTF-8 error text).
pub const RESP_ERR: u8 = 0x03;

/// WormWire v1 response code: `EVENT` (`0x04`).
pub const RESP_EVENT: u8 = 0x04;

/// Default WormDB TCP endpoint.
pub const DEFAULT_WORMDB_ENDPOINT: &str = "127.0.0.1:6389";

/// Default key namespace prefix written in KV mode.
pub const DEFAULT_WORMDB_KEY_PREFIX: &str = "antelope:";

/// Default TCP connect timeout in milliseconds (`5 s`).
pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 5_000;

/// Default per-frame socket read/write timeout in milliseconds (`5 s`).
pub const DEFAULT_IO_TIMEOUT_MS: u64 = 5_000;

/// Default bounded async queue capacity in events (`65_536`).
///
/// The queue is additionally bounded by [`DEFAULT_QUEUE_MAX_BYTES`], so a large count limit
/// lets routine WormDB restarts ride out in memory instead of latching a gap.
pub const DEFAULT_QUEUE_CAPACITY: usize = 65_536;

/// Default approximate byte budget for events queued, gated, or awaiting delivery (`256 MiB`).
pub const DEFAULT_QUEUE_MAX_BYTES: usize = 256 * 1024 * 1024;

/// Default time `overflow = Block` waits for queue space before latching a gap (`2 s`).
pub const DEFAULT_BLOCK_TIMEOUT_MS: u64 = 2_000;

/// Maximum entries kept in the `<prefix>meta:gaps` JSON list in `Continue` mode.
pub const MAX_PERSISTED_GAPS: usize = 64;

/// Interval between repeated warnings while the sink stays halted by a gap.
const GAP_WARN_INTERVAL_MS: u64 = 60_000;

/// Maximum events moved from the channel into the delivery queue per worker loop iteration.
const RX_DRAIN_BUDGET: usize = 1_024;

/// How long a graceful shutdown keeps delivering the backlog to a connected WormDB.
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Largest `queue_capacity` the bounded channel accepts (Tokio's semaphore permit limit).
pub const MAX_QUEUE_CAPACITY: usize = usize::MAX >> 3;

/// Fixed per-event overhead used by the approximate queue byte accounting.
const QUEUED_EVENT_OVERHEAD_BYTES: usize = 256;

/// Smallest headroom above `queue_max_bytes` reserved for control events (`64 KiB`); the
/// headroom is `max(queue_max_bytes / 8, CONTROL_EVENT_HEADROOM_MIN_BYTES)`.
pub const CONTROL_EVENT_HEADROOM_MIN_BYTES: u64 = 64 * 1024;

/// Byte limit for control events (`BlockReverted`, `IrreversibleAdvanced`): the block budget
/// plus a fixed headroom, so they can still drain a full gate but stay bounded.
#[must_use]
pub const fn control_event_byte_limit(queue_max_bytes: u64) -> u64 {
    let headroom = queue_max_bytes / 8;
    let headroom = if headroom > CONTROL_EVENT_HEADROOM_MIN_BYTES {
        headroom
    } else {
        CONTROL_EVENT_HEADROOM_MIN_BYTES
    };
    queue_max_bytes.saturating_add(headroom)
}

/// Default initial reconnect backoff in milliseconds (`100 ms`).
pub const DEFAULT_INITIAL_BACKOFF_MS: u64 = 100;

/// Default maximum reconnect backoff in milliseconds (`5 s`).
pub const DEFAULT_MAX_BACKOFF_MS: u64 = 5_000;

/// Hard upper bound on reversible blocks buffered while waiting for LIB in `irreversible_only` mode.
const MAX_IRREVERSIBLE_PENDING_BLOCKS: usize = 4_096;

/// Maximum frames written in a single TCP pipeline chunk before draining responses.
/// Bounds in-flight request/response bytes well inside OS TCP buffers to prevent deadlock.
const MAX_PIPELINE_CHUNK_FRAMES: usize = 256;

/// Maximum combined wire bytes written in a single TCP pipeline chunk (`512 KiB`).
const MAX_PIPELINE_CHUNK_BYTES: usize = 512 * 1024;

/// Maximum consecutive ready events coalesced into one pipelined TCP burst during catch-up.
/// Single live blocks at chain tip flush immediately with zero added wait.
const MAX_PIPELINE_BURST_EVENTS: usize = 16;

/// Default read buffer size (`64 KiB`) for coalesced WormWire response reads.
const WORMWIRE_READ_BUF_BYTES: usize = 64 * 1024;

/// Canonical binary payload version tag for `EXEC` payloads.
pub const EXEC_PAYLOAD_VERSION_V1: u8 = 0x01;

/// `EXEC` arg[0] event kind tag: `BlockApplied`.
pub const EXEC_EVENT_KIND_BLOCK_APPLIED: u8 = 0x01;

/// `EXEC` arg[0] event kind tag: `BlockReverted`.
pub const EXEC_EVENT_KIND_BLOCK_REVERTED: u8 = 0x02;

/// `EXEC` arg[0] event kind tag: `IrreversibleAdvanced`.
pub const EXEC_EVENT_KIND_LIB_ADVANCED: u8 = 0x03;

/// `EXEC` arg[0] event kind tag: gap marker (sent only when `exec_notify_gap = true`).
///
/// Args: `[0x04, first_missing_block_be, 32 zero bytes, JSON WormDbGapMarker]`.
pub const EXEC_EVENT_KIND_GAP: u8 = 0x04;

/// `EXEC` `BlockApplied` payload flag bit `0x01`: block is irreversible.
pub const EXEC_FLAG_IRREVERSIBLE: u8 = 0x01;

/// `EXEC` `BlockApplied` payload flag bit `0x02`: caller configured WORM immutability.
pub const EXEC_FLAG_WORM: u8 = 0x02;

// ============================================================================
// Errors
// ============================================================================

/// Errors returned by [`WormWireClient`], [`WormDbPushConfig`], or binary codecs.
#[derive(Debug, Error)]
pub enum WormWireError {
    /// Underlying TCP socket I/O error.
    #[error("WormWire I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Connect, read, or write exceeded its configured deadline.
    #[error("WormWire operation timed out after {0:?}")]
    Timeout(Duration),
    /// Remote WormDB server closed the connection before completing the frame.
    #[error("WormWire connection closed by peer (EOF)")]
    Closed,
    /// Outgoing or incoming frame length exceeded the hard ceiling.
    #[error("WormWire frame size {len} exceeds maximum {max} bytes")]
    FrameTooLarge {
        /// Frame payload length in bytes.
        len: usize,
        /// Configured ceiling (`<= MAX_WORMWIRE_FRAME_BYTES`).
        max: usize,
    },
    /// Remote server returned an unknown 1-byte response code.
    #[error("WormWire unknown response code 0x{0:02x}")]
    UnknownResponseCode(u8),
    /// Remote server returned an explicit `0x03 ERR` response frame.
    #[error("WormWire server error: {0}")]
    ServerError(String),
    /// Remote server returned a syntactically valid response code unexpected for this command.
    #[error("WormWire unexpected response for command 0x{command:02x}: {response_kind}")]
    UnexpectedResponse {
        /// Command opcode that was issued.
        command: u8,
        /// Description of the received response variant.
        response_kind: &'static str,
    },
    /// Client stream was left desynchronized by a previous I/O, timeout, or framing error.
    #[error("WormWire connection is poisoned and must be reconnected")]
    Poisoned,
    /// Invalid configuration parameter.
    #[error("invalid WormDB push configuration: {0}")]
    InvalidConfig(String),
    /// Canonical binary payload encoding or decoding error.
    #[error("WormWire codec error: {0}")]
    Codec(String),
}

impl WormWireError {
    /// Returns `true` when the error indicates a broken or desynchronized TCP connection
    /// that requires closing the socket and reconnecting.
    #[must_use]
    pub const fn is_transport_error(&self) -> bool {
        matches!(
            self,
            Self::Io(_)
                | Self::Timeout(_)
                | Self::Closed
                | Self::FrameTooLarge { .. }
                | Self::UnknownResponseCode(_)
                | Self::Poisoned
        )
    }
}

// ============================================================================
// WormWire v1 Binary TCP Protocol Client
// ============================================================================

/// Decoded WormWire v1 response frame (`[1B ResponseCode][4B BE payload_len][payload]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WormWireResponse {
    /// `0x00 OK` (with optional informational payload).
    Ok(Vec<u8>),
    /// `0x01 VALUE` (raw value bytes).
    Value(Vec<u8>),
    /// `0x02 NULL` (absent key / empty result).
    Null,
    /// `0x03 ERR` (UTF-8 error message from server).
    Err(String),
    /// `0x04 EVENT` (server event payload).
    Event(Vec<u8>),
}

impl WormWireResponse {
    /// Returns the numeric WormWire v1 response code byte for this variant.
    #[must_use]
    pub const fn code(&self) -> u8 {
        match self {
            Self::Ok(_) => RESP_OK,
            Self::Value(_) => RESP_VALUE,
            Self::Null => RESP_NULL,
            Self::Err(_) => RESP_ERR,
            Self::Event(_) => RESP_EVENT,
        }
    }

    /// Returns a static label identifying the response variant.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Ok(_) => "OK",
            Self::Value(_) => "VALUE",
            Self::Null => "NULL",
            Self::Err(_) => "ERR",
            Self::Event(_) => "EVENT",
        }
    }
}

/// Low-level connection options for [`WormWireClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WormWireClientOptions {
    /// TCP connect + `"WW"` handshake deadline.
    pub connect_timeout: Duration,
    /// Per-request write and per-response read deadline.
    pub io_timeout: Duration,
    /// Maximum allowed frame payload length (clamped to `1..=MAX_WORMWIRE_FRAME_BYTES`).
    pub max_frame_bytes: usize,
    /// Command opcode used by [`WormWireClient::auth`] (default [`CMD_AUTH`] = `0x0C`).
    pub auth_opcode: u8,
}

impl Default for WormWireClientOptions {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_millis(DEFAULT_CONNECT_TIMEOUT_MS),
            io_timeout: Duration::from_millis(DEFAULT_IO_TIMEOUT_MS),
            max_frame_bytes: MAX_WORMWIRE_FRAME_BYTES,
            auth_opcode: CMD_AUTH,
        }
    }
}

/// Pure-Rust, zero-`unsafe` async TCP client speaking WormWire v1 (`"WW"` `0x57 0x57`).
pub struct WormWireClient {
    stream: BufReader<TcpStream>,
    io_timeout: Duration,
    max_frame_bytes: usize,
    auth_opcode: u8,
    poisoned: bool,
}

impl fmt::Debug for WormWireClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WormWireClient")
            .field("peer_addr", &self.stream.get_ref().peer_addr().ok())
            .field("io_timeout", &self.io_timeout)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("auth_opcode", &format_args!("0x{:02x}", self.auth_opcode))
            .field("poisoned", &self.poisoned)
            .finish()
    }
}

impl WormWireClient {
    /// Connects to a WormDB endpoint, disables Nagle's algorithm when supported, and
    /// transmits the mandatory 2-byte `"WW"` (`[0x57, 0x57]`) handshake magic.
    pub async fn connect(
        endpoint: &str,
        connect_timeout: Duration,
        io_timeout: Duration,
    ) -> Result<Self, WormWireError> {
        let options = WormWireClientOptions {
            connect_timeout,
            io_timeout,
            ..WormWireClientOptions::default()
        };
        Self::connect_with_options(endpoint, options).await
    }

    /// Connects to a WormDB endpoint using explicit [`WormWireClientOptions`].
    pub async fn connect_with_options(
        endpoint: &str,
        options: WormWireClientOptions,
    ) -> Result<Self, WormWireError> {
        if options.max_frame_bytes == 0 || options.max_frame_bytes > MAX_WORMWIRE_FRAME_BYTES {
            return Err(WormWireError::InvalidConfig(format!(
                "max_frame_bytes ({}) must be in 1..={MAX_WORMWIRE_FRAME_BYTES}",
                options.max_frame_bytes
            )));
        }

        let stream = tokio::time::timeout(options.connect_timeout, async {
            let mut tcp = TcpStream::connect(endpoint).await?;
            let _ = tcp.set_nodelay(true);
            tcp.write_all(&WORMWIRE_MAGIC).await?;
            tcp.flush().await?;
            Ok::<TcpStream, std::io::Error>(tcp)
        })
        .await
        .map_err(|_| WormWireError::Timeout(options.connect_timeout))??;

        Ok(Self {
            stream: BufReader::with_capacity(WORMWIRE_READ_BUF_BYTES, stream),
            io_timeout: options.io_timeout,
            max_frame_bytes: options.max_frame_bytes,
            auth_opcode: options.auth_opcode,
            poisoned: false,
        })
    }

    /// Returns the active command opcode used by [`Self::auth`].
    #[must_use]
    pub const fn auth_opcode(&self) -> u8 {
        self.auth_opcode
    }

    /// Overrides the command opcode used by [`Self::auth`] for deployments that customize it.
    pub fn set_auth_opcode(&mut self, opcode: u8) {
        self.auth_opcode = opcode;
    }

    /// Returns the configured maximum frame payload size in bytes.
    #[must_use]
    pub const fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    /// Returns `true` if a prior I/O, timeout, or framing error invalidated this connection.
    #[must_use]
    pub const fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Sends a raw WormWire v1 request frame `[1B cmd][4B BE len][payload]` and reads
    /// the corresponding response frame `[1B code][4B BE len][payload]`.
    pub async fn send_raw(
        &mut self,
        cmd: u8,
        payload: &[u8],
    ) -> Result<WormWireResponse, WormWireError> {
        if self.poisoned {
            return Err(WormWireError::Poisoned);
        }
        if payload.len() > self.max_frame_bytes {
            return Err(WormWireError::FrameTooLarge {
                len: payload.len(),
                max: self.max_frame_bytes,
            });
        }
        let payload_len_u32 =
            u32::try_from(payload.len()).map_err(|_| WormWireError::FrameTooLarge {
                len: payload.len(),
                max: self.max_frame_bytes,
            })?;

        let mut frame = Vec::with_capacity(5 + payload.len());
        frame.push(cmd);
        frame.extend_from_slice(&payload_len_u32.to_be_bytes());
        frame.extend_from_slice(payload);

        let write_result = tokio::time::timeout(self.io_timeout, async {
            self.stream.write_all(&frame).await?;
            self.stream.flush().await?;
            Ok::<(), std::io::Error>(())
        })
        .await;

        match write_result {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                self.poisoned = true;
                return Err(map_io_error(err));
            }
            Err(_) => {
                self.poisoned = true;
                return Err(WormWireError::Timeout(self.io_timeout));
            }
        }

        self.read_response().await
    }

    /// Sends a batch of raw WormWire v1 request frames in pipelined TCP chunks,
    /// coalescing each chunk into one contiguous socket write + flush and draining
    /// the corresponding responses in strict FIFO order.
    ///
    /// All outgoing frame payload lengths are validated against `max_frame_bytes`
    /// *before* writing anything to the socket so an oversized outgoing frame never
    /// leaves partial frames on the wire or poisons the connection.
    pub async fn send_pipelined(
        &mut self,
        commands: &[(u8, Vec<u8>)],
    ) -> Result<Vec<WormWireResponse>, WormWireError> {
        if commands.is_empty() {
            return Ok(Vec::new());
        }
        if self.poisoned {
            return Err(WormWireError::Poisoned);
        }

        // Validate every outgoing frame length before touching the wire.
        for (_, payload) in commands {
            if payload.len() > self.max_frame_bytes || u32::try_from(payload.len()).is_err() {
                return Err(WormWireError::FrameTooLarge {
                    len: payload.len(),
                    max: self.max_frame_bytes,
                });
            }
        }

        let mut all_responses = Vec::with_capacity(commands.len());
        let mut wire_buf = Vec::new();
        let mut offset = 0usize;

        while offset < commands.len() {
            let mut end = offset;
            let mut chunk_bytes = 0usize;
            while end < commands.len() && (end - offset) < MAX_PIPELINE_CHUNK_FRAMES {
                let frame_len = 5usize.saturating_add(commands[end].1.len());
                if end > offset && chunk_bytes.saturating_add(frame_len) > MAX_PIPELINE_CHUNK_BYTES
                {
                    break;
                }
                chunk_bytes = chunk_bytes.saturating_add(frame_len);
                end += 1;
            }

            wire_buf.clear();
            if wire_buf.capacity() < chunk_bytes {
                wire_buf.reserve(chunk_bytes - wire_buf.len());
            }
            for (cmd, payload) in &commands[offset..end] {
                let payload_len_u32 =
                    u32::try_from(payload.len()).map_err(|_| WormWireError::FrameTooLarge {
                        len: payload.len(),
                        max: self.max_frame_bytes,
                    })?;
                wire_buf.push(*cmd);
                wire_buf.extend_from_slice(&payload_len_u32.to_be_bytes());
                wire_buf.extend_from_slice(payload);
            }

            let write_result = tokio::time::timeout(self.io_timeout, async {
                self.stream.write_all(&wire_buf).await?;
                self.stream.flush().await?;
                Ok::<(), std::io::Error>(())
            })
            .await;

            match write_result {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    self.poisoned = true;
                    return Err(map_io_error(err));
                }
                Err(_) => {
                    self.poisoned = true;
                    return Err(WormWireError::Timeout(self.io_timeout));
                }
            }

            for _ in offset..end {
                all_responses.push(self.read_response().await?);
            }

            offset = end;
        }

        Ok(all_responses)
    }

    /// Reads one WormWire v1 response frame `[1B code][4B BE len][payload]` under `io_timeout`.
    pub async fn read_response(&mut self) -> Result<WormWireResponse, WormWireError> {
        if self.poisoned {
            return Err(WormWireError::Poisoned);
        }

        let max_frame_bytes = self.max_frame_bytes;
        let read_result = tokio::time::timeout(self.io_timeout, async {
            let mut hdr = [0u8; 5];
            self.stream
                .read_exact(&mut hdr)
                .await
                .map_err(map_io_error)?;
            let code = hdr[0];
            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            if len > max_frame_bytes {
                return Err(WormWireError::FrameTooLarge {
                    len,
                    max: max_frame_bytes,
                });
            }
            let mut payload = if len == 0 { Vec::new() } else { vec![0u8; len] };
            if len > 0 {
                self.stream
                    .read_exact(&mut payload)
                    .await
                    .map_err(map_io_error)?;
            }
            decode_response(code, payload)
        })
        .await;

        match read_result {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(err)) => {
                self.poisoned = true;
                Err(err)
            }
            Err(_) => {
                self.poisoned = true;
                Err(WormWireError::Timeout(self.io_timeout))
            }
        }
    }

    /// Authenticates this connection via `AUTH` (`[4B BE token_len][token]`).
    pub async fn auth(&mut self, token: &[u8]) -> Result<(), WormWireError> {
        let payload = encode_len_prefixed_single(token, self.max_frame_bytes)?;
        let cmd = self.auth_opcode;
        match self.send_raw(cmd, &payload).await? {
            WormWireResponse::Ok(_) => Ok(()),
            WormWireResponse::Err(msg) => Err(WormWireError::ServerError(msg)),
            other => Err(WormWireError::UnexpectedResponse {
                command: cmd,
                response_kind: other.kind_name(),
            }),
        }
    }

    /// Reads a key via `GET (0x01)` (`[4B BE key_len][key]`).
    pub async fn get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, WormWireError> {
        let payload = encode_len_prefixed_single(key, self.max_frame_bytes)?;
        match self.send_raw(CMD_GET, &payload).await? {
            WormWireResponse::Value(v) => Ok(Some(v)),
            WormWireResponse::Null => Ok(None),
            WormWireResponse::Err(msg) => Err(WormWireError::ServerError(msg)),
            other => Err(WormWireError::UnexpectedResponse {
                command: CMD_GET,
                response_kind: other.kind_name(),
            }),
        }
    }

    /// Writes a key via `SET (0x02)` (`[1B flags][4B BE key_len][key][4B BE val_len][value]`).
    ///
    /// When `worm == true`, sets flag bit [`SET_FLAG_WORM`] (`0x01`).
    pub async fn set(&mut self, key: &[u8], value: &[u8], worm: bool) -> Result<(), WormWireError> {
        let flags = if worm { SET_FLAG_WORM } else { SET_FLAG_NONE };
        self.set_with_flags(key, value, flags).await
    }

    /// Writes a key via `SET (0x02)` with an explicit `flags` byte.
    pub async fn set_with_flags(
        &mut self,
        key: &[u8],
        value: &[u8],
        flags: u8,
    ) -> Result<(), WormWireError> {
        let payload = encode_set_payload(key, value, flags, self.max_frame_bytes)?;
        match self.send_raw(CMD_SET, &payload).await? {
            WormWireResponse::Ok(_) => Ok(()),
            WormWireResponse::Err(msg) => Err(WormWireError::ServerError(msg)),
            other => Err(WormWireError::UnexpectedResponse {
                command: CMD_SET,
                response_kind: other.kind_name(),
            }),
        }
    }

    /// Deletes a key via `DEL (0x03)` (`[4B BE key_len][key]`).
    ///
    /// Returns `Ok(true)` on `OK`/`VALUE` and `Ok(false)` on `NULL`.
    pub async fn del(&mut self, key: &[u8]) -> Result<bool, WormWireError> {
        let payload = encode_len_prefixed_single(key, self.max_frame_bytes)?;
        match self.send_raw(CMD_DEL, &payload).await? {
            WormWireResponse::Ok(_) | WormWireResponse::Value(_) => Ok(true),
            WormWireResponse::Null => Ok(false),
            WormWireResponse::Err(msg) => Err(WormWireError::ServerError(msg)),
            other => Err(WormWireError::UnexpectedResponse {
                command: CMD_DEL,
                response_kind: other.kind_name(),
            }),
        }
    }

    /// Queries server status via `STATUS (0x04)` (empty payload).
    pub async fn status(&mut self) -> Result<Vec<u8>, WormWireError> {
        match self.send_raw(CMD_STATUS, &[]).await? {
            WormWireResponse::Value(v) | WormWireResponse::Ok(v) => Ok(v),
            WormWireResponse::Null => Ok(Vec::new()),
            WormWireResponse::Err(msg) => Err(WormWireError::ServerError(msg)),
            other => Err(WormWireError::UnexpectedResponse {
                command: CMD_STATUS,
                response_kind: other.kind_name(),
            }),
        }
    }

    /// Publishes a message via `PUB (0x08)` (`[4B BE channel_len][channel][4B BE msg_len][message]`).
    pub async fn publish(
        &mut self,
        channel: &[u8],
        message: &[u8],
    ) -> Result<Vec<u8>, WormWireError> {
        let payload = encode_pub_payload(channel, message, self.max_frame_bytes)?;
        match self.send_raw(CMD_PUB, &payload).await? {
            WormWireResponse::Ok(v) | WormWireResponse::Value(v) => Ok(v),
            WormWireResponse::Null => Ok(Vec::new()),
            WormWireResponse::Err(msg) => Err(WormWireError::ServerError(msg)),
            other => Err(WormWireError::UnexpectedResponse {
                command: CMD_PUB,
                response_kind: other.kind_name(),
            }),
        }
    }

    /// Invokes a stored procedure via `EXEC (0x09)`
    /// (`[4B BE proc_len][proc_name][4B BE arg_count]([4B BE arg_len][arg])*`).
    ///
    /// Converts `0x03 ERR` into `Err(WormWireError::ServerError)` and returns any non-error
    /// [`WormWireResponse`] (`Ok`, `Value`, `Null`, or `Event`).
    pub async fn exec(
        &mut self,
        procedure: &str,
        args: &[&[u8]],
    ) -> Result<WormWireResponse, WormWireError> {
        let payload = encode_exec_payload(procedure, args, self.max_frame_bytes)?;
        match self.send_raw(CMD_EXEC, &payload).await? {
            WormWireResponse::Err(msg) => Err(WormWireError::ServerError(msg)),
            resp => Ok(resp),
        }
    }

    /// Requests durable persistence via `SAVE (0x0B)` (empty payload).
    pub async fn save(&mut self) -> Result<(), WormWireError> {
        match self.send_raw(CMD_SAVE, &[]).await? {
            WormWireResponse::Ok(_) | WormWireResponse::Value(_) => Ok(()),
            WormWireResponse::Err(msg) => Err(WormWireError::ServerError(msg)),
            other => Err(WormWireError::UnexpectedResponse {
                command: CMD_SAVE,
                response_kind: other.kind_name(),
            }),
        }
    }
}

fn encode_len_prefixed_single(
    bytes: &[u8],
    max_frame_bytes: usize,
) -> Result<Vec<u8>, WormWireError> {
    let total_len = 4usize
        .checked_add(bytes.len())
        .ok_or(WormWireError::FrameTooLarge {
            len: usize::MAX,
            max: max_frame_bytes,
        })?;
    if total_len > max_frame_bytes {
        return Err(WormWireError::FrameTooLarge {
            len: total_len,
            max: max_frame_bytes,
        });
    }
    let len_u32 = u32::try_from(bytes.len()).map_err(|_| WormWireError::FrameTooLarge {
        len: total_len,
        max: max_frame_bytes,
    })?;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(out)
}

fn encode_set_payload(
    key: &[u8],
    value: &[u8],
    flags: u8,
    max_frame_bytes: usize,
) -> Result<Vec<u8>, WormWireError> {
    let total_len = 1usize
        .checked_add(4)
        .and_then(|n| n.checked_add(key.len()))
        .and_then(|n| n.checked_add(4))
        .and_then(|n| n.checked_add(value.len()))
        .ok_or(WormWireError::FrameTooLarge {
            len: usize::MAX,
            max: max_frame_bytes,
        })?;
    if total_len > max_frame_bytes {
        return Err(WormWireError::FrameTooLarge {
            len: total_len,
            max: max_frame_bytes,
        });
    }
    let key_len = u32::try_from(key.len()).map_err(|_| WormWireError::FrameTooLarge {
        len: total_len,
        max: max_frame_bytes,
    })?;
    let val_len = u32::try_from(value.len()).map_err(|_| WormWireError::FrameTooLarge {
        len: total_len,
        max: max_frame_bytes,
    })?;

    let mut payload = Vec::with_capacity(total_len);
    payload.push(flags);
    payload.extend_from_slice(&key_len.to_be_bytes());
    payload.extend_from_slice(key);
    payload.extend_from_slice(&val_len.to_be_bytes());
    payload.extend_from_slice(value);
    Ok(payload)
}

fn encode_pub_payload(
    channel: &[u8],
    message: &[u8],
    max_frame_bytes: usize,
) -> Result<Vec<u8>, WormWireError> {
    let total_len = 4usize
        .checked_add(channel.len())
        .and_then(|n| n.checked_add(4))
        .and_then(|n| n.checked_add(message.len()))
        .ok_or(WormWireError::FrameTooLarge {
            len: usize::MAX,
            max: max_frame_bytes,
        })?;
    if total_len > max_frame_bytes {
        return Err(WormWireError::FrameTooLarge {
            len: total_len,
            max: max_frame_bytes,
        });
    }
    let chan_len = u32::try_from(channel.len()).map_err(|_| WormWireError::FrameTooLarge {
        len: total_len,
        max: max_frame_bytes,
    })?;
    let msg_len = u32::try_from(message.len()).map_err(|_| WormWireError::FrameTooLarge {
        len: total_len,
        max: max_frame_bytes,
    })?;

    let mut payload = Vec::with_capacity(total_len);
    payload.extend_from_slice(&chan_len.to_be_bytes());
    payload.extend_from_slice(channel);
    payload.extend_from_slice(&msg_len.to_be_bytes());
    payload.extend_from_slice(message);
    Ok(payload)
}

fn encode_exec_payload(
    procedure: &str,
    args: &[&[u8]],
    max_frame_bytes: usize,
) -> Result<Vec<u8>, WormWireError> {
    let proc_bytes = procedure.as_bytes();
    let mut total_len = 4usize
        .checked_add(proc_bytes.len())
        .and_then(|n| n.checked_add(4))
        .ok_or(WormWireError::FrameTooLarge {
            len: usize::MAX,
            max: max_frame_bytes,
        })?;
    for arg in args {
        total_len = total_len
            .checked_add(4)
            .and_then(|n| n.checked_add(arg.len()))
            .ok_or(WormWireError::FrameTooLarge {
                len: usize::MAX,
                max: max_frame_bytes,
            })?;
    }
    if total_len > max_frame_bytes {
        return Err(WormWireError::FrameTooLarge {
            len: total_len,
            max: max_frame_bytes,
        });
    }
    let proc_len = u32::try_from(proc_bytes.len()).map_err(|_| WormWireError::FrameTooLarge {
        len: total_len,
        max: max_frame_bytes,
    })?;
    let arg_count = u32::try_from(args.len()).map_err(|_| WormWireError::FrameTooLarge {
        len: total_len,
        max: max_frame_bytes,
    })?;

    let mut payload = Vec::with_capacity(total_len);
    payload.extend_from_slice(&proc_len.to_be_bytes());
    payload.extend_from_slice(proc_bytes);
    payload.extend_from_slice(&arg_count.to_be_bytes());
    for arg in args {
        let arg_len = u32::try_from(arg.len()).map_err(|_| WormWireError::FrameTooLarge {
            len: total_len,
            max: max_frame_bytes,
        })?;
        payload.extend_from_slice(&arg_len.to_be_bytes());
        payload.extend_from_slice(arg);
    }
    Ok(payload)
}

fn decode_response(code: u8, payload: Vec<u8>) -> Result<WormWireResponse, WormWireError> {
    match code {
        RESP_OK => Ok(WormWireResponse::Ok(payload)),
        RESP_VALUE => Ok(WormWireResponse::Value(payload)),
        RESP_NULL => Ok(WormWireResponse::Null),
        RESP_ERR => Ok(WormWireResponse::Err(
            String::from_utf8_lossy(&payload).into_owned(),
        )),
        RESP_EVENT => Ok(WormWireResponse::Event(payload)),
        unknown => Err(WormWireError::UnknownResponseCode(unknown)),
    }
}

fn map_io_error(err: std::io::Error) -> WormWireError {
    if err.kind() == std::io::ErrorKind::UnexpectedEof {
        WormWireError::Closed
    } else {
        WormWireError::Io(err)
    }
}

// ============================================================================
// Generic, Domain-Agnostic Antelope Push Events & Filters
// ============================================================================

/// Generic Antelope table mutation record pushed to WormDB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormDbMutationRecord {
    /// `true` for a deletion (`DEL`), `false` for an insert or update (`SET`).
    pub is_delete: bool,
    /// Numeric [`StorageSlot`] / chainbase table ID (`0..=24` for the 25 primary tables).
    pub table_id: u8,
    /// Canonical big-endian key bytes (matching `antelope_state::keys`).
    pub key: Vec<u8>,
    /// Canonical serialized row bytes (empty for deletions).
    pub value: Vec<u8>,
}

impl WormDbMutationRecord {
    /// Constructs an upsert mutation record.
    #[must_use]
    pub fn upsert(table_id: u8, key: Vec<u8>, value: Vec<u8>) -> Self {
        Self {
            is_delete: false,
            table_id,
            key,
            value,
        }
    }

    /// Constructs a delete mutation record.
    #[must_use]
    pub fn delete(table_id: u8, key: Vec<u8>) -> Self {
        Self {
            is_delete: true,
            table_id,
            key,
            value: Vec::new(),
        }
    }

    /// Converts all mutations in a [`BlockWriteSet`] into [`WormDbMutationRecord`]s.
    #[must_use]
    pub fn from_write_set(write_set: &BlockWriteSet) -> Vec<Self> {
        write_set.mutations.iter().map(Self::from).collect()
    }
}

impl From<&TableMutation> for WormDbMutationRecord {
    fn from(mutation: &TableMutation) -> Self {
        match mutation {
            TableMutation::Upsert { table, key, value } => Self {
                is_delete: false,
                table_id: StorageSlot::from_chainbase_table(*table) as u8,
                key: key.clone(),
                value: value.clone(),
            },
            TableMutation::Delete { table, key } => Self {
                is_delete: true,
                table_id: StorageSlot::from_chainbase_table(*table) as u8,
                key: key.clone(),
                value: Vec::new(),
            },
        }
    }
}

impl From<TableMutation> for WormDbMutationRecord {
    fn from(mutation: TableMutation) -> Self {
        match mutation {
            TableMutation::Upsert { table, key, value } => Self {
                is_delete: false,
                table_id: StorageSlot::from_chainbase_table(table) as u8,
                key,
                value,
            },
            TableMutation::Delete { table, key } => Self {
                is_delete: true,
                table_id: StorageSlot::from_chainbase_table(table) as u8,
                key,
                value: Vec::new(),
            },
        }
    }
}

/// Generic Antelope executed action record pushed to WormDB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormDbActionRecord {
    /// Monotonic chain-wide action receipt global sequence.
    pub global_sequence: u64,
    /// Per-receiver action receipt sequence.
    pub recv_sequence: u64,
    /// Contract code account (`u64` encoded Antelope name).
    pub account: u64,
    /// Executing receiver account (`u64` encoded Antelope name).
    pub receiver: u64,
    /// Action name (`u64` encoded Antelope name).
    pub name: u64,
    /// Authorization `(actor, permission)` pairs.
    pub authorization: Vec<(u64, u64)>,
    /// Raw `fc::raw` binary action payload bytes.
    pub data: Vec<u8>,
    /// Action return value bytes (empty if none).
    pub return_value: Vec<u8>,
    /// Captured contract console output (empty if disabled/none).
    pub console: String,
    /// Parent transaction ID.
    pub trx_id: Checksum256,
}

/// Generic Antelope block lifecycle event pushed asynchronously to WormDB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WormDbPushEvent {
    /// A block was applied to the chain state.
    BlockApplied {
        /// Applied block number.
        block_num: u32,
        /// Applied block ID.
        block_id: Checksum256,
        /// Previous block ID.
        previous_id: Checksum256,
        /// Block timestamp in microseconds since Unix epoch.
        timestamp_us: i64,
        /// Producer account name (`u64`).
        producer: u64,
        /// Last Irreversible Block number known as of this block.
        lib_block_num: u32,
        /// Whether this block is already irreversible at emission time.
        is_irreversible: bool,
        /// Ordered state mutations produced by this block.
        mutations: Vec<WormDbMutationRecord>,
        /// Ordered actions executed by this block.
        actions: Vec<WormDbActionRecord>,
    },
    /// A previously applied reversible block was popped during a fork switch.
    BlockReverted {
        /// Reverted block number.
        block_num: u32,
        /// Reverted block ID.
        block_id: Checksum256,
        /// New active head block number after reverting this block.
        new_head_block_num: u32,
        /// New active head block ID after reverting this block.
        new_head_block_id: Checksum256,
    },
    /// The Last Irreversible Block (LIB) watermark advanced.
    IrreversibleAdvanced {
        /// Newly finalized LIB block number.
        lib_block_num: u32,
        /// Newly finalized LIB block ID.
        lib_block_id: Checksum256,
        /// Optional rolling state commitment digest at `lib_block_num`.
        state_commitment: Option<Checksum256>,
    },
}

/// Delivery strategy used by [`WormDbPushWorker`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WormDbPushMode {
    /// Direct key-value writes (`SET`/`DEL`), watermark keys (`meta:head`, `meta:lib`),
    /// and optional `PUB <pub_channel>` lifecycle notifications.
    #[default]
    Kv,
    /// Invokes `EXEC <procedure>` with canonical binary args
    /// `[event_kind, block_num_be, block_id_32b, payload_bytes]` for atomic server-side apply.
    Exec {
        /// WormDB stored procedure name.
        procedure: String,
    },
    /// Executes both direct KV writes (plus optional `PUB`) and `EXEC <procedure>`.
    KvAndExec {
        /// WormDB stored procedure name.
        procedure: String,
    },
}

/// Configuration for [`WormDbPushWorker`].
///
/// `auth_token` is always redacted in [`fmt::Debug`] output so secrets never leak to logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WormDbPushConfig {
    /// WormDB TCP endpoint (`"HOST:PORT"`, default `"127.0.0.1:6389"`).
    pub endpoint: String,
    /// Optional WormWire authentication token (redacted in `Debug`).
    pub auth_token: Option<String>,
    /// WormWire `AUTH` command opcode override (default [`CMD_AUTH`] = `0x0C`).
    pub auth_opcode: u8,
    /// Key namespace prefix for KV mode (default `"antelope:"`).
    pub key_prefix: String,
    /// TCP connect + handshake timeout in milliseconds (default `5_000`).
    pub connect_timeout_ms: u64,
    /// Per-frame socket read/write timeout in milliseconds (default `5_000`).
    pub io_timeout_ms: u64,
    /// Bounded async event queue capacity in events (default `65_536`).
    pub queue_capacity: usize,
    /// Approximate byte budget for events queued, buffered by the irreversible gate, or awaiting
    /// delivery (default [`DEFAULT_QUEUE_MAX_BYTES`] = 256 MiB). An event that would exceed it
    /// is refused and latches a [`WormDbGapReason::QueueBytes`] gap.
    pub queue_max_bytes: usize,
    /// What the worker does after a gap: `None` uses the mode default
    /// ([`WormDbPushConfig::effective_on_gap`]: `Halt` for `Kv`/`KvAndExec`, `Continue` for `Exec`).
    pub on_gap: Option<WormDbGapPolicy>,
    /// Queue overflow behavior (default [`WormDbOverflowPolicy::Latch`]).
    pub overflow: WormDbOverflowPolicy,
    /// Maximum time `overflow = Block` waits for queue space before latching (default `2_000`).
    pub block_timeout_ms: u64,
    /// Delete a persisted `<prefix>meta:gap` marker at startup instead of staying halted
    /// (default `false`). Set it only after re-seeding or wiping the key prefix.
    pub clear_gap_on_start: bool,
    /// Also notify the `EXEC` procedure of gaps with [`EXEC_EVENT_KIND_GAP`] (default `false`;
    /// requires an `Exec` or `KvAndExec` mode).
    pub exec_notify_gap: bool,
    /// When `true`, reversible blocks are held until confirmed by `IrreversibleAdvanced`
    /// (and discarded silently on `BlockReverted`), guaranteeing only irreversible data
    /// is ever written to WormDB.
    pub irreversible_only: bool,
    /// When `true`, sets the WORM immutable flag (`0x01`) on row and action `SET` commands
    /// (mutable watermark keys `meta:head` and `meta:lib` always use flag `0x00`).
    pub set_worm_flag: bool,
    /// Optional allow-list of numeric [`StorageSlot`] table IDs (empty = all tables).
    pub tables: Vec<u8>,
    /// Optional allow-list of Antelope contract code accounts (`u64`, empty = all contracts).
    pub contract_codes: Vec<u64>,
    /// Optional allow-list of `(account_or_receiver, action_name)` filters (0 acts as wildcard;
    /// empty falls back to `contract_codes` when non-empty, or all actions when both are empty).
    pub action_filters: Vec<(u64, u64)>,
    /// Delivery mode (`Kv`, `Exec`, or `KvAndExec`).
    pub mode: WormDbPushMode,
    /// Optional WormWire `PUB` channel for lifecycle notifications (`block_applied`,
    /// `block_reverted`, `lib_advanced`) in `Kv` and `KvAndExec` modes.
    pub pub_channel: Option<String>,
    /// Maximum WormWire frame payload bytes (default [`MAX_WORMWIRE_FRAME_BYTES`] = 16 MiB).
    pub max_frame_bytes: usize,
    /// Initial exponential reconnect backoff in milliseconds (default `100 ms`).
    pub initial_backoff_ms: u64,
    /// Maximum capped exponential reconnect backoff in milliseconds (default `5_000 ms`).
    pub max_backoff_ms: u64,
}

impl Default for WormDbPushConfig {
    fn default() -> Self {
        Self {
            endpoint: DEFAULT_WORMDB_ENDPOINT.to_owned(),
            auth_token: None,
            auth_opcode: CMD_AUTH,
            key_prefix: DEFAULT_WORMDB_KEY_PREFIX.to_owned(),
            connect_timeout_ms: DEFAULT_CONNECT_TIMEOUT_MS,
            io_timeout_ms: DEFAULT_IO_TIMEOUT_MS,
            queue_capacity: DEFAULT_QUEUE_CAPACITY,
            queue_max_bytes: DEFAULT_QUEUE_MAX_BYTES,
            on_gap: None,
            overflow: WormDbOverflowPolicy::Latch,
            block_timeout_ms: DEFAULT_BLOCK_TIMEOUT_MS,
            clear_gap_on_start: false,
            exec_notify_gap: false,
            irreversible_only: false,
            set_worm_flag: false,
            tables: Vec::new(),
            contract_codes: Vec::new(),
            action_filters: Vec::new(),
            mode: WormDbPushMode::Kv,
            pub_channel: None,
            max_frame_bytes: MAX_WORMWIRE_FRAME_BYTES,
            initial_backoff_ms: DEFAULT_INITIAL_BACKOFF_MS,
            max_backoff_ms: DEFAULT_MAX_BACKOFF_MS,
        }
    }
}

impl fmt::Debug for WormDbPushConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WormDbPushConfig")
            .field("endpoint", &self.endpoint)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("auth_opcode", &format_args!("0x{:02x}", self.auth_opcode))
            .field("key_prefix", &self.key_prefix)
            .field("connect_timeout_ms", &self.connect_timeout_ms)
            .field("io_timeout_ms", &self.io_timeout_ms)
            .field("queue_capacity", &self.queue_capacity)
            .field("queue_max_bytes", &self.queue_max_bytes)
            .field("on_gap", &self.on_gap)
            .field("overflow", &self.overflow)
            .field("block_timeout_ms", &self.block_timeout_ms)
            .field("clear_gap_on_start", &self.clear_gap_on_start)
            .field("exec_notify_gap", &self.exec_notify_gap)
            .field("irreversible_only", &self.irreversible_only)
            .field("set_worm_flag", &self.set_worm_flag)
            .field("tables", &self.tables)
            .field("contract_codes", &self.contract_codes)
            .field("action_filters", &self.action_filters)
            .field("mode", &self.mode)
            .field("pub_channel", &self.pub_channel)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("initial_backoff_ms", &self.initial_backoff_ms)
            .field("max_backoff_ms", &self.max_backoff_ms)
            .finish()
    }
}

impl WormDbPushConfig {
    /// Validates configuration invariants before spawning [`WormDbPushWorker`].
    pub fn validate(&self) -> Result<(), WormWireError> {
        if self.endpoint.trim().is_empty() {
            return Err(WormWireError::InvalidConfig(
                "endpoint must not be empty".to_owned(),
            ));
        }
        if self.connect_timeout_ms == 0 {
            return Err(WormWireError::InvalidConfig(
                "connect_timeout_ms must be > 0".to_owned(),
            ));
        }
        if self.io_timeout_ms == 0 {
            return Err(WormWireError::InvalidConfig(
                "io_timeout_ms must be > 0".to_owned(),
            ));
        }
        if self.queue_capacity == 0 || self.queue_capacity > MAX_QUEUE_CAPACITY {
            return Err(WormWireError::InvalidConfig(format!(
                "queue_capacity ({}) must be in 1..={MAX_QUEUE_CAPACITY}",
                self.queue_capacity
            )));
        }
        if self.queue_max_bytes == 0 {
            return Err(WormWireError::InvalidConfig(
                "queue_max_bytes must be > 0".to_owned(),
            ));
        }
        if self.overflow == WormDbOverflowPolicy::Block
            && (self.block_timeout_ms == 0 || self.block_timeout_ms > 60_000)
        {
            return Err(WormWireError::InvalidConfig(
                "block_timeout_ms must be in 1..=60000 when overflow = block".to_owned(),
            ));
        }
        if self.exec_notify_gap && matches!(self.mode, WormDbPushMode::Kv) {
            return Err(WormWireError::InvalidConfig(
                "exec_notify_gap requires mode exec or kv_and_exec".to_owned(),
            ));
        }
        if self.max_frame_bytes == 0 || self.max_frame_bytes > MAX_WORMWIRE_FRAME_BYTES {
            return Err(WormWireError::InvalidConfig(format!(
                "max_frame_bytes ({}) must be in 1..={MAX_WORMWIRE_FRAME_BYTES}",
                self.max_frame_bytes
            )));
        }
        if self.initial_backoff_ms == 0 || self.max_backoff_ms < self.initial_backoff_ms {
            return Err(WormWireError::InvalidConfig(
                "initial_backoff_ms must be > 0 and <= max_backoff_ms".to_owned(),
            ));
        }
        match &self.mode {
            WormDbPushMode::Kv => {}
            WormDbPushMode::Exec { procedure } | WormDbPushMode::KvAndExec { procedure } => {
                if procedure.trim().is_empty() {
                    return Err(WormWireError::InvalidConfig(
                        "EXEC procedure name must not be empty".to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Evaluates whether a table mutation matches `tables` and `contract_codes` filters.
    #[must_use]
    pub fn matches_mutation(&self, mutation: &WormDbMutationRecord) -> bool {
        if !self.tables.is_empty() && !self.tables.contains(&mutation.table_id) {
            return false;
        }
        if !self.contract_codes.is_empty() {
            if !is_contract_table_slot(mutation.table_id) {
                return false;
            }
            let Some((code, _, _)) = decode_table_key(&mutation.key) else {
                return false;
            };
            if !self.contract_codes.contains(&code) {
                return false;
            }
        }
        true
    }

    /// Evaluates whether an action matches `action_filters` (or `contract_codes` when
    /// `action_filters` is empty).
    #[must_use]
    pub fn matches_action(&self, action: &WormDbActionRecord) -> bool {
        if !self.action_filters.is_empty() {
            return self
                .action_filters
                .iter()
                .any(|&(filter_acct, filter_name)| {
                    let acct_ok = filter_acct == 0
                        || action.account == filter_acct
                        || action.receiver == filter_acct;
                    let name_ok = filter_name == 0 || action.name == filter_name;
                    acct_ok && name_ok
                });
        }
        if !self.contract_codes.is_empty() {
            return self.contract_codes.contains(&action.account)
                || self.contract_codes.contains(&action.receiver);
        }
        true
    }

    /// Gap policy in effect: the explicit `on_gap`, else `Halt` in `Kv`/`KvAndExec` modes (KV rows
    /// are latest-state, so one lost event corrupts every later row) and `Continue` in `Exec` mode.
    #[must_use]
    pub fn effective_on_gap(&self) -> WormDbGapPolicy {
        self.on_gap.unwrap_or(match self.mode {
            WormDbPushMode::Exec { .. } => WormDbGapPolicy::Continue,
            WormDbPushMode::Kv | WormDbPushMode::KvAndExec { .. } => WormDbGapPolicy::Halt,
        })
    }

    const fn writes_kv(&self) -> bool {
        matches!(
            self.mode,
            WormDbPushMode::Kv | WormDbPushMode::KvAndExec { .. }
        )
    }

    fn exec_procedure(&self) -> Option<&str> {
        match &self.mode {
            WormDbPushMode::Kv => None,
            WormDbPushMode::Exec { procedure } | WormDbPushMode::KvAndExec { procedure } => {
                Some(procedure.as_str())
            }
        }
    }

    fn client_options(&self) -> WormWireClientOptions {
        WormWireClientOptions {
            connect_timeout: Duration::from_millis(self.connect_timeout_ms),
            io_timeout: Duration::from_millis(self.io_timeout_ms),
            max_frame_bytes: self.max_frame_bytes,
            auth_opcode: self.auth_opcode,
        }
    }
}

/// Returns `true` when `table_id` is a contract-scoped table whose canonical key begins
/// with the 24-byte big-endian `(code, scope, table)` prefix (`antelope_state::keys`).
#[must_use]
pub const fn is_contract_table_slot(table_id: u8) -> bool {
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

// ============================================================================
// KV Watermark & PubSub Notification Payloads
// ============================================================================

/// JSON value stored under `<prefix>meta:head`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormDbHeadWatermark {
    /// Active head block number.
    pub block_num: u32,
    /// Active head block ID.
    pub block_id: Checksum256,
    /// Previous block ID (`Checksum256::ZERO` on revert updates when only new head is given).
    pub previous_id: Checksum256,
    /// Block timestamp in microseconds since Unix epoch (`0` on revert updates).
    pub timestamp_us: i64,
    /// Producer account name (`0` on revert updates).
    pub producer: u64,
    /// Last Irreversible Block number known as of this update.
    pub lib_block_num: u32,
    /// If set, this watermark update was caused by reverting a fork block.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reverted_block_num: Option<u32>,
}

/// JSON value stored under `<prefix>meta:lib`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormDbLibWatermark {
    /// Finalized LIB block number.
    pub lib_block_num: u32,
    /// Finalized LIB block ID.
    pub lib_block_id: Checksum256,
    /// Optional rolling state commitment digest at `lib_block_num`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_commitment: Option<Checksum256>,
}

/// Lifecycle notification published via `PUB <pub_channel>` when configured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum WormDbPubNotification {
    /// Emitted after a block's filtered deltas and watermark are written.
    BlockApplied {
        /// Applied block number.
        block_num: u32,
        /// Applied block ID.
        block_id: Checksum256,
        /// Previous block ID.
        previous_id: Checksum256,
        /// Block timestamp in microseconds since Unix epoch.
        timestamp_us: i64,
        /// Producer account name (`u64`).
        producer: u64,
        /// LIB block number as of this block.
        lib_block_num: u32,
        /// Number of matching mutations written.
        mutations: usize,
        /// Number of matching actions written.
        actions: usize,
    },
    /// Emitted when a reversible fork block is reverted.
    BlockReverted {
        /// Reverted block number.
        block_num: u32,
        /// Reverted block ID.
        block_id: Checksum256,
        /// New active head block number.
        new_head_block_num: u32,
        /// New active head block ID.
        new_head_block_id: Checksum256,
    },
    /// Emitted when the LIB watermark advances.
    LibAdvanced {
        /// New finalized LIB block number.
        lib_block_num: u32,
        /// New finalized LIB block ID.
        lib_block_id: Checksum256,
        /// Optional rolling state commitment digest.
        #[serde(skip_serializing_if = "Option::is_none")]
        state_commitment: Option<Checksum256>,
    },
    /// Emitted when the sink latches a gap (same fields as [`WormDbGapMarker`]).
    Gap {
        /// Why the gap latched.
        reason: WormDbGapReason,
        /// First block whose data may be missing or incomplete in WormDB.
        first_missing_block: u32,
        /// Last block delivered intact before the gap (`0` when unknown).
        last_good_block: u32,
        /// Gaps latched by this node process so far.
        gaps_total: u64,
        /// Policy in effect.
        on_gap: WormDbGapPolicy,
    },
}

// ============================================================================
// Canonical Binary Codec for `EXEC` Payloads & Action Values
// ============================================================================

/// Decoded `EXEC` `payload_bytes` (`arg[3]`) for `EXEC_EVENT_KIND_BLOCK_APPLIED`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WormDbExecBlockApplied {
    /// Previous block ID.
    pub previous_id: Checksum256,
    /// Block timestamp in microseconds since Unix epoch.
    pub timestamp_us: i64,
    /// Producer account name (`u64`).
    pub producer: u64,
    /// LIB block number known as of this block.
    pub lib_block_num: u32,
    /// Bitmask (`EXEC_FLAG_IRREVERSIBLE | EXEC_FLAG_WORM`).
    pub flags: u8,
    /// Filtered mutations for this block.
    pub mutations: Vec<WormDbMutationRecord>,
    /// Filtered actions for this block.
    pub actions: Vec<WormDbActionRecord>,
}

/// Decoded `EXEC` `payload_bytes` (`arg[3]`) for `EXEC_EVENT_KIND_BLOCK_REVERTED`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WormDbExecBlockReverted {
    /// New head block number after reverting the fork block.
    pub new_head_block_num: u32,
    /// New head block ID after reverting the fork block.
    pub new_head_block_id: Checksum256,
}

/// Decoded `EXEC` `payload_bytes` (`arg[3]`) for `EXEC_EVENT_KIND_LIB_ADVANCED`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WormDbExecLibAdvanced {
    /// Optional rolling state commitment digest at `lib_block_num`.
    pub state_commitment: Option<Checksum256>,
}

/// Encodes a single [`WormDbActionRecord`] into canonical big-endian binary bytes.
pub fn encode_action_record_binary(action: &WormDbActionRecord) -> Result<Vec<u8>, WormWireError> {
    let mut out = Vec::with_capacity(
        8 * 5
            + 4
            + action.authorization.len() * 16
            + 4
            + action.data.len()
            + 4
            + action.return_value.len()
            + 4
            + action.console.len()
            + 32,
    );
    write_action_record(&mut out, action)?;
    Ok(out)
}

/// Decodes a single [`WormDbActionRecord`] from canonical big-endian binary bytes.
pub fn decode_action_record_binary(bytes: &[u8]) -> Result<WormDbActionRecord, WormWireError> {
    let mut cursor = BinaryCursor::new(bytes);
    let action = read_action_record(&mut cursor)?;
    cursor.finish()?;
    Ok(action)
}

/// Encodes `EXEC` `arg[3]` (`payload_bytes`) for `BlockApplied`.
pub fn encode_exec_block_applied(
    payload: &WormDbExecBlockApplied,
) -> Result<Vec<u8>, WormWireError> {
    let mut out = Vec::with_capacity(64);
    out.push(EXEC_PAYLOAD_VERSION_V1);
    out.extend_from_slice(payload.previous_id.as_bytes());
    out.extend_from_slice(&payload.timestamp_us.to_be_bytes());
    out.extend_from_slice(&payload.producer.to_be_bytes());
    out.extend_from_slice(&payload.lib_block_num.to_be_bytes());
    out.push(payload.flags);

    let mut_count = u32::try_from(payload.mutations.len())
        .map_err(|_| WormWireError::Codec("mutation count exceeds u32::MAX".to_owned()))?;
    out.extend_from_slice(&mut_count.to_be_bytes());
    for m in &payload.mutations {
        out.push(u8::from(m.is_delete));
        out.push(m.table_id);
        write_len_bytes(&mut out, &m.key)?;
        write_len_bytes(&mut out, &m.value)?;
    }

    let act_count = u32::try_from(payload.actions.len())
        .map_err(|_| WormWireError::Codec("action count exceeds u32::MAX".to_owned()))?;
    out.extend_from_slice(&act_count.to_be_bytes());
    for a in &payload.actions {
        write_action_record(&mut out, a)?;
    }
    Ok(out)
}

/// Decodes `EXEC` `arg[3]` (`payload_bytes`) for `BlockApplied`.
pub fn decode_exec_block_applied(bytes: &[u8]) -> Result<WormDbExecBlockApplied, WormWireError> {
    let mut cursor = BinaryCursor::new(bytes);
    let ver = cursor.read_u8()?;
    if ver != EXEC_PAYLOAD_VERSION_V1 {
        return Err(WormWireError::Codec(format!(
            "unsupported EXEC BlockApplied payload version {ver}"
        )));
    }
    let previous_id = Checksum256::from_bytes(cursor.read_fixed_32()?);
    let timestamp_us = cursor.read_i64()?;
    let producer = cursor.read_u64()?;
    let lib_block_num = cursor.read_u32()?;
    let flags = cursor.read_u8()?;

    let mut_count = cursor.read_u32()? as usize;
    if mut_count > cursor.remaining() / 10 {
        return Err(WormWireError::Codec(format!(
            "mutation count {mut_count} exceeds remaining buffer capacity"
        )));
    }
    let mut mutations = Vec::with_capacity(mut_count.min(4_096));
    for _ in 0..mut_count {
        let is_delete = cursor.read_u8()? != 0;
        let table_id = cursor.read_u8()?;
        let key = cursor.read_len_bytes()?;
        let value = cursor.read_len_bytes()?;
        mutations.push(WormDbMutationRecord {
            is_delete,
            table_id,
            key,
            value,
        });
    }

    let act_count = cursor.read_u32()? as usize;
    if act_count > cursor.remaining() / 88 {
        return Err(WormWireError::Codec(format!(
            "action count {act_count} exceeds remaining buffer capacity"
        )));
    }
    let mut actions = Vec::with_capacity(act_count.min(4_096));
    for _ in 0..act_count {
        actions.push(read_action_record(&mut cursor)?);
    }

    cursor.finish()?;
    Ok(WormDbExecBlockApplied {
        previous_id,
        timestamp_us,
        producer,
        lib_block_num,
        flags,
        mutations,
        actions,
    })
}

/// Encodes `EXEC` `arg[3]` (`payload_bytes`) for `BlockReverted`.
#[must_use]
pub fn encode_exec_block_reverted(payload: &WormDbExecBlockReverted) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + 32);
    out.push(EXEC_PAYLOAD_VERSION_V1);
    out.extend_from_slice(&payload.new_head_block_num.to_be_bytes());
    out.extend_from_slice(payload.new_head_block_id.as_bytes());
    out
}

/// Decodes `EXEC` `arg[3]` (`payload_bytes`) for `BlockReverted`.
pub fn decode_exec_block_reverted(bytes: &[u8]) -> Result<WormDbExecBlockReverted, WormWireError> {
    let mut cursor = BinaryCursor::new(bytes);
    let ver = cursor.read_u8()?;
    if ver != EXEC_PAYLOAD_VERSION_V1 {
        return Err(WormWireError::Codec(format!(
            "unsupported EXEC BlockReverted payload version {ver}"
        )));
    }
    let new_head_block_num = cursor.read_u32()?;
    let new_head_block_id = Checksum256::from_bytes(cursor.read_fixed_32()?);
    cursor.finish()?;
    Ok(WormDbExecBlockReverted {
        new_head_block_num,
        new_head_block_id,
    })
}

/// Encodes `EXEC` `arg[3]` (`payload_bytes`) for `IrreversibleAdvanced`.
#[must_use]
pub fn encode_exec_lib_advanced(payload: &WormDbExecLibAdvanced) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 1 + 32);
    out.push(EXEC_PAYLOAD_VERSION_V1);
    match payload.state_commitment {
        Some(commit) => {
            out.push(1);
            out.extend_from_slice(commit.as_bytes());
        }
        None => {
            out.push(0);
        }
    }
    out
}

/// Decodes `EXEC` `arg[3]` (`payload_bytes`) for `IrreversibleAdvanced`.
pub fn decode_exec_lib_advanced(bytes: &[u8]) -> Result<WormDbExecLibAdvanced, WormWireError> {
    let mut cursor = BinaryCursor::new(bytes);
    let ver = cursor.read_u8()?;
    if ver != EXEC_PAYLOAD_VERSION_V1 {
        return Err(WormWireError::Codec(format!(
            "unsupported EXEC LibAdvanced payload version {ver}"
        )));
    }
    let state_commitment = match cursor.read_u8()? {
        0 => None,
        1 => Some(Checksum256::from_bytes(cursor.read_fixed_32()?)),
        other => {
            return Err(WormWireError::Codec(format!(
                "invalid state_commitment presence tag {other}"
            )));
        }
    };
    cursor.finish()?;
    Ok(WormDbExecLibAdvanced { state_commitment })
}

fn write_len_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), WormWireError> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| WormWireError::Codec("byte slice exceeds u32::MAX".to_owned()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn write_action_record(
    out: &mut Vec<u8>,
    action: &WormDbActionRecord,
) -> Result<(), WormWireError> {
    out.extend_from_slice(&action.global_sequence.to_be_bytes());
    out.extend_from_slice(&action.recv_sequence.to_be_bytes());
    out.extend_from_slice(&action.account.to_be_bytes());
    out.extend_from_slice(&action.receiver.to_be_bytes());
    out.extend_from_slice(&action.name.to_be_bytes());

    let auth_len = u32::try_from(action.authorization.len())
        .map_err(|_| WormWireError::Codec("authorization count exceeds u32::MAX".to_owned()))?;
    out.extend_from_slice(&auth_len.to_be_bytes());
    for &(actor, perm) in &action.authorization {
        out.extend_from_slice(&actor.to_be_bytes());
        out.extend_from_slice(&perm.to_be_bytes());
    }
    write_len_bytes(out, &action.data)?;
    write_len_bytes(out, &action.return_value)?;
    write_len_bytes(out, action.console.as_bytes())?;
    out.extend_from_slice(action.trx_id.as_bytes());
    Ok(())
}

fn read_action_record(cursor: &mut BinaryCursor<'_>) -> Result<WormDbActionRecord, WormWireError> {
    let global_sequence = cursor.read_u64()?;
    let recv_sequence = cursor.read_u64()?;
    let account = cursor.read_u64()?;
    let receiver = cursor.read_u64()?;
    let name = cursor.read_u64()?;

    let auth_len = cursor.read_u32()? as usize;
    if auth_len > cursor.remaining() / 16 {
        return Err(WormWireError::Codec(format!(
            "authorization count {auth_len} exceeds remaining buffer capacity"
        )));
    }
    let mut authorization = Vec::with_capacity(auth_len.min(64));
    for _ in 0..auth_len {
        let actor = cursor.read_u64()?;
        let perm = cursor.read_u64()?;
        authorization.push((actor, perm));
    }

    let data = cursor.read_len_bytes()?;
    let return_value = cursor.read_len_bytes()?;
    let console_bytes = cursor.read_len_bytes()?;
    let console = String::from_utf8(console_bytes)
        .map_err(|err| WormWireError::Codec(format!("invalid UTF-8 console output: {err}")))?;
    let trx_id = Checksum256::from_bytes(cursor.read_fixed_32()?);

    Ok(WormDbActionRecord {
        global_sequence,
        recv_sequence,
        account,
        receiver,
        name,
        authorization,
        data,
        return_value,
        console,
        trx_id,
    })
}

struct BinaryCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BinaryCursor<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], WormWireError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| WormWireError::Codec("buffer offset overflow".to_owned()))?;
        if end > self.buf.len() {
            return Err(WormWireError::Codec(format!(
                "unexpected EOF: need {n} bytes at offset {}, total {}",
                self.pos,
                self.buf.len()
            )));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, WormWireError> {
        Ok(self.take(1)?[0])
    }

    fn read_u32(&mut self) -> Result<u32, WormWireError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, WormWireError> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_i64(&mut self) -> Result<i64, WormWireError> {
        let b = self.take(8)?;
        Ok(i64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_fixed_32(&mut self) -> Result<[u8; 32], WormWireError> {
        let b = self.take(32)?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(b);
        Ok(arr)
    }

    fn read_len_bytes(&mut self) -> Result<Vec<u8>, WormWireError> {
        let len = self.read_u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    fn finish(self) -> Result<(), WormWireError> {
        if self.pos != self.buf.len() {
            return Err(WormWireError::Codec(format!(
                "trailing {} unconsumed bytes",
                self.buf.len() - self.pos
            )));
        }
        Ok(())
    }
}

// ============================================================================
// Gap Latch (never-silent loss accounting)
// ============================================================================

/// Why the WormDB push stream lost, refused, or could not verify data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum WormDbGapReason {
    /// The bounded event queue was full when the writer enqueued an event.
    QueueFull,
    /// Enqueuing the event would have exceeded `queue_max_bytes`.
    QueueBytes,
    /// The background worker had already exited.
    WorkerClosed,
    /// The `irreversible_only` gate evicted a buffered block at its size bound.
    GateOverflow,
    /// A buffered block did not match the finalized LIB block id (a revert was missed).
    LibIdMismatch,
    /// WormDB rejected an event (watermark, `EXEC`, unexpected response) or it could not be
    /// encoded within `max_frame_bytes`.
    EventRejected,
    /// WormDB rejected a row or action write that was not an identical WORM replay.
    RowRejected,
    /// The delivered stream skipped a block number or broke the block-id chain.
    Discontinuity,
    /// The first block after startup does not follow the `meta:head` stored in WormDB.
    StartupDiscontinuity,
    /// The first block after startup builds on a different block than the stored `meta:head`.
    StartupDivergence,
    /// A reason written by a newer node version.
    #[serde(other)]
    Unknown,
}

impl WormDbGapReason {
    /// Stable `snake_case` label (identical to the JSON encoding).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QueueFull => "queue_full",
            Self::QueueBytes => "queue_bytes",
            Self::WorkerClosed => "worker_closed",
            Self::GateOverflow => "gate_overflow",
            Self::LibIdMismatch => "lib_id_mismatch",
            Self::EventRejected => "event_rejected",
            Self::RowRejected => "row_rejected",
            Self::Discontinuity => "discontinuity",
            Self::StartupDiscontinuity => "startup_discontinuity",
            Self::StartupDivergence => "startup_divergence",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for WormDbGapReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What the push worker does after a gap latches (`[wormdb].on_gap`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WormDbGapPolicy {
    /// Stop pushing every later event (rows, actions, and watermarks). A persisted
    /// `meta:gap` keeps the sink halted across restarts until `clear_gap_on_start`.
    Halt,
    /// Record the gap in `meta:gap` and `meta:gaps`, then resume with the next event.
    Continue,
}

impl WormDbGapPolicy {
    /// Stable `snake_case` label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Halt => "halt",
            Self::Continue => "continue",
        }
    }
}

/// Behavior when the bounded queue has no room (`[wormdb].overflow`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WormDbOverflowPolicy {
    /// Never block the writer: drop the event and latch a gap.
    #[default]
    Latch,
    /// Wait up to `block_timeout_ms` for queue space before latching. This stalls block
    /// application while WormDB is slow, so it is refused on producing nodes.
    Block,
}

/// JSON value stored under `<prefix>meta:gap` (and appended to `<prefix>meta:gaps` in
/// [`WormDbGapPolicy::Continue`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormDbGapMarker {
    /// Why the gap latched.
    pub reason: WormDbGapReason,
    /// First block whose data may be missing or incomplete in WormDB.
    pub first_missing_block: u32,
    /// Last block the worker delivered intact before the gap (`0` when unknown).
    pub last_good_block: u32,
    /// Wall-clock time the marker was written, in milliseconds since the Unix epoch.
    pub latched_at_unix_ms: u64,
    /// Gaps latched by this node process so far.
    pub gaps_total: u64,
    /// Policy that was in effect.
    pub on_gap: WormDbGapPolicy,
}

/// Why an event was dropped (label of `antelope_wormdb_events_dropped_total{reason}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WormDbDropReason {
    /// Bounded queue full.
    QueueFull,
    /// Queue byte budget exhausted.
    QueueBytes,
    /// Worker already exited.
    WorkerClosed,
    /// Discarded because the sink is halted by a latched gap.
    GapHalted,
    /// Evicted from the `irreversible_only` gate at its size bound.
    GateOverflow,
    /// Buffered block contradicted the finalized LIB block id.
    LibIdMismatch,
}

impl WormDbDropReason {
    /// Number of drop reasons.
    pub const COUNT: usize = 6;

    /// Every drop reason, in label order.
    pub const ALL: [Self; Self::COUNT] = [
        Self::QueueFull,
        Self::QueueBytes,
        Self::WorkerClosed,
        Self::GapHalted,
        Self::GateOverflow,
        Self::LibIdMismatch,
    ];

    /// Stable `snake_case` label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QueueFull => "queue_full",
            Self::QueueBytes => "queue_bytes",
            Self::WorkerClosed => "worker_closed",
            Self::GapHalted => "gap_halted",
            Self::GateOverflow => "gate_overflow",
            Self::LibIdMismatch => "lib_id_mismatch",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::QueueFull => 0,
            Self::QueueBytes => 1,
            Self::WorkerClosed => 2,
            Self::GapHalted => 3,
            Self::GateOverflow => 4,
            Self::LibIdMismatch => 5,
        }
    }
}

/// Per-reason drop counters (their sum equals `events_dropped`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WormDbDropCounts {
    /// Bounded queue full.
    pub queue_full: u64,
    /// Queue byte budget exhausted.
    pub queue_bytes: u64,
    /// Worker already exited.
    pub worker_closed: u64,
    /// Discarded while halted by a gap.
    pub gap_halted: u64,
    /// Evicted from the irreversible gate.
    pub gate_overflow: u64,
    /// Contradicted the finalized LIB block id.
    pub lib_id_mismatch: u64,
}

impl WormDbDropCounts {
    /// Returns the counter for `reason`.
    #[must_use]
    pub const fn get(&self, reason: WormDbDropReason) -> u64 {
        match reason {
            WormDbDropReason::QueueFull => self.queue_full,
            WormDbDropReason::QueueBytes => self.queue_bytes,
            WormDbDropReason::WorkerClosed => self.worker_closed,
            WormDbDropReason::GapHalted => self.gap_halted,
            WormDbDropReason::GateOverflow => self.gate_overflow,
            WormDbDropReason::LibIdMismatch => self.lib_id_mismatch,
        }
    }
}

/// Maximum distinct sender-side drop runs remembered until the worker absorbs them.
const MAX_SENDER_DROP_RUNS: usize = 64;

/// Consecutive sender-side drops (by enqueue sequence number) waiting for the worker.
#[derive(Debug, Clone, Copy)]
struct SenderDropRun {
    first_seq: u64,
    last_seq: u64,
    first_block: u32,
    reason: WormDbGapReason,
    /// Continues a gap the sender already opened (no block or revert was enqueued since the
    /// previous drop): the worker records no second gap for it.
    continues_gap: bool,
}

/// Gap latch shared by [`WormDbPushSender`] and the worker.
///
/// The first latch records the reason and the first missing block and logs at `error`; later
/// gaps only increment [`Self::gaps_total`] (and lower the reported first missing block if they
/// start earlier). Consecutive sender-side drops with no block or revert enqueued in between are
/// one gap. In [`WormDbGapPolicy::Halt`] the sender short-circuits once halted, so no further
/// events are queued.
#[derive(Debug, Default)]
pub struct WormDbGapState {
    latched: AtomicBool,
    halted: AtomicBool,
    first_missing_block: AtomicU32,
    last_good_block: AtomicU32,
    gaps_total: AtomicU64,
    reason: Mutex<Option<WormDbGapReason>>,
    sender_drops: Mutex<VecDeque<SenderDropRun>>,
    sender_drops_pending: AtomicBool,
    /// Wakes an idle worker when the sender records a drop, so the gap is persisted promptly.
    drop_notify: tokio::sync::Notify,
    /// The sender dropped an event and has not enqueued a block or revert since.
    sender_gap_open: AtomicBool,
    last_halt_warn_ms: AtomicU64,
    block_degraded_warned: AtomicBool,
}

impl WormDbGapState {
    /// `true` once any gap latched in this process (or a persisted marker halted the sink).
    #[must_use]
    pub fn is_latched(&self) -> bool {
        self.latched.load(Ordering::Acquire)
    }

    /// `true` while the sink refuses every new event because of a gap.
    #[must_use]
    pub fn is_halted(&self) -> bool {
        self.halted.load(Ordering::Acquire)
    }

    /// Reason of the first latched gap.
    #[must_use]
    pub fn reason(&self) -> Option<WormDbGapReason> {
        *lock_unpoisoned(&self.reason)
    }

    /// Earliest first missing block of the latched gaps (`0` when none).
    #[must_use]
    pub fn first_missing_block(&self) -> u32 {
        self.first_missing_block.load(Ordering::Acquire)
    }

    /// Last block delivered intact before the first persisted gap (`0` when unknown).
    #[must_use]
    pub fn last_good_block(&self) -> u32 {
        self.last_good_block.load(Ordering::Acquire)
    }

    /// Gaps latched by this process.
    #[must_use]
    pub fn gaps_total(&self) -> u64 {
        self.gaps_total.load(Ordering::Acquire)
    }

    fn latch(&self, reason: WormDbGapReason, first_missing_block: u32, endpoint: &str) {
        let gaps_total = self.gaps_total.fetch_add(1, Ordering::AcqRel) + 1;
        if self
            .latched
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            *lock_unpoisoned(&self.reason) = Some(reason);
            self.first_missing_block
                .store(first_missing_block, Ordering::Release);
            tracing::error!(
                endpoint,
                reason = reason.as_str(),
                first_missing_block,
                gaps_total,
                "WormDB push stream gap latched: WormDB no longer holds a complete copy of the \
                 pushed chain data"
            );
        } else {
            if first_missing_block != 0 {
                // A later latch can start earlier (for example a delivery-side reject of an
                // event queued before a sender drop): keep the earliest missing block.
                self.first_missing_block
                    .fetch_min(first_missing_block, Ordering::AcqRel);
            }
            tracing::warn!(
                endpoint,
                reason = reason.as_str(),
                first_missing_block,
                gaps_total,
                "WormDB push stream latched another gap"
            );
        }
    }

    /// Re-latches from a persisted `meta:gap` without counting a new gap.
    fn restore(&self, reason: WormDbGapReason, first_missing_block: u32, last_good_block: u32) {
        if self
            .latched
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            *lock_unpoisoned(&self.reason) = Some(reason);
            self.first_missing_block
                .store(first_missing_block, Ordering::Release);
            self.last_good_block
                .store(last_good_block, Ordering::Release);
        }
    }

    fn push_sender_drop(
        &self,
        seq: u64,
        first_block: u32,
        reason: WormDbGapReason,
        continues_gap: bool,
    ) {
        {
            let mut runs = lock_unpoisoned(&self.sender_drops);
            let at_cap = runs.len() >= MAX_SENDER_DROP_RUNS;
            match runs.back_mut() {
                Some(back) if back.last_seq.saturating_add(1) == seq => back.last_seq = seq,
                Some(back) if at_cap => back.last_seq = back.last_seq.max(seq),
                _ => runs.push_back(SenderDropRun {
                    first_seq: seq,
                    last_seq: seq,
                    first_block,
                    reason,
                    continues_gap,
                }),
            }
            self.sender_drops_pending.store(true, Ordering::Release);
        }
        // Stores a permit when the worker is busy, so the wakeup is never lost.
        self.drop_notify.notify_one();
    }

    /// Takes the sender drop runs the worker can place in stream order: runs that start
    /// before `before_seq` (an event with that sequence number just arrived), or, when the
    /// channel is idle, runs that start at or before `next_seq` (every earlier event arrived).
    fn take_sender_drops(&self, before_seq: Option<u64>, next_seq: u64) -> Vec<SenderDropRun> {
        if !self.sender_drops_pending.load(Ordering::Acquire) {
            return Vec::new();
        }
        let mut runs = lock_unpoisoned(&self.sender_drops);
        let mut out = Vec::new();
        while let Some(front) = runs.front().copied() {
            let ready = match before_seq {
                Some(seq) => front.first_seq < seq,
                None => front.first_seq <= next_seq,
            };
            if !ready {
                break;
            }
            runs.pop_front();
            out.push(front);
        }
        if runs.is_empty() {
            self.sender_drops_pending.store(false, Ordering::Release);
        }
        out
    }
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

impl WormDbPushEvent {
    /// Block number the event refers to (`lib_block_num` for `IrreversibleAdvanced`).
    #[must_use]
    pub const fn block_num(&self) -> u32 {
        match self {
            Self::BlockApplied { block_num, .. } | Self::BlockReverted { block_num, .. } => {
                *block_num
            }
            Self::IrreversibleAdvanced { lib_block_num, .. } => *lib_block_num,
        }
    }

    /// Approximate in-memory size charged against `queue_max_bytes`.
    #[must_use]
    pub fn approximate_size_bytes(&self) -> usize {
        match self {
            Self::BlockApplied {
                mutations, actions, ..
            } => {
                let rows: usize = mutations
                    .iter()
                    .map(|m| m.key.len() + m.value.len() + 48)
                    .sum();
                let acts: usize = actions
                    .iter()
                    .map(|a| {
                        a.data.len()
                            + a.return_value.len()
                            + a.console.len()
                            + a.authorization.len() * 16
                            + 160
                    })
                    .sum();
                QUEUED_EVENT_OVERHEAD_BYTES
                    .saturating_add(rows)
                    .saturating_add(acts)
            }
            Self::BlockReverted { .. } | Self::IrreversibleAdvanced { .. } => {
                QUEUED_EVENT_OVERHEAD_BYTES
            }
        }
    }
}

// ============================================================================
// Lock-Free Telemetry Counters
// ============================================================================

/// Lock-free atomic telemetry counters exposed by [`WormDbPushHandle`].
#[derive(Debug, Default)]
pub struct WormDbSinkStats {
    /// `true` while the background worker holds an authenticated WormWire TCP session.
    pub connected: AtomicBool,
    /// Number of reconnect attempts succeeded after an initial failure or connection drop.
    pub reconnects: AtomicU64,
    /// Total WormWire protocol commands transmitted (`AUTH`, `SET`, `DEL`, `PUB`, `EXEC`).
    pub commands_sent: AtomicU64,
    /// Total `BlockApplied` events successfully pushed to WormDB.
    pub blocks_pushed: AtomicU64,
    /// Total filtered table mutations successfully pushed.
    pub mutations_pushed: AtomicU64,
    /// Total filtered actions successfully pushed.
    pub actions_pushed: AtomicU64,
    /// Total `BlockReverted` rollback events successfully pushed.
    pub reverts_pushed: AtomicU64,
    /// Total events dropped (queue full, byte budget, worker closed, halted by a gap,
    /// irreversible gate overflow, or LIB id mismatch).
    pub events_dropped: AtomicU64,
    /// Highest / most recent block number pushed to WormDB.
    pub last_pushed_block: AtomicU32,
    /// Cumulative transport, auth, or server error count observed by the worker.
    pub last_error_count: AtomicU64,
    /// Approximate bytes of events queued, buffered by the irreversible gate, or awaiting delivery.
    pub queued_bytes: AtomicU64,
    /// Drop counters indexed by [`WormDbDropReason`].
    pub drops_by_reason: [AtomicU64; WormDbDropReason::COUNT],
    /// Shared gap latch.
    pub gap: WormDbGapState,
}

/// Point-in-time serializable snapshot of [`WormDbSinkStats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WormDbSinkStatsSnapshot {
    /// Whether the worker is currently connected.
    pub connected: bool,
    /// Reconnection count.
    pub reconnects: u64,
    /// Total WormWire commands transmitted.
    pub commands_sent: u64,
    /// Total applied blocks pushed.
    pub blocks_pushed: u64,
    /// Total mutations pushed.
    pub mutations_pushed: u64,
    /// Total actions pushed.
    pub actions_pushed: u64,
    /// Total block reverts pushed.
    pub reverts_pushed: u64,
    /// Total events dropped (all reasons).
    pub events_dropped: u64,
    /// Last pushed block number.
    pub last_pushed_block: u32,
    /// Cumulative error count.
    pub last_error_count: u64,
    /// Approximate queued bytes.
    pub queued_bytes: u64,
    /// Drops by reason.
    pub drops: WormDbDropCounts,
    /// Whether a gap latched (sticky for the process lifetime).
    pub gap_latched: bool,
    /// Whether the sink is halted by a gap.
    pub gap_halted: bool,
    /// Reason of the first latched gap.
    pub gap_reason: Option<WormDbGapReason>,
    /// Earliest first missing block of the latched gaps (`0` when none).
    pub gap_first_missing_block: u32,
    /// Last block delivered intact before the first persisted gap (`0` when unknown).
    pub gap_last_good_block: u32,
    /// Gaps latched by this process.
    pub gaps_total: u64,
}

impl WormDbSinkStats {
    /// Captures a point-in-time [`WormDbSinkStatsSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> WormDbSinkStatsSnapshot {
        let drop_count =
            |reason: WormDbDropReason| self.drops_by_reason[reason.index()].load(Ordering::Relaxed);
        WormDbSinkStatsSnapshot {
            connected: self.connected.load(Ordering::Relaxed),
            reconnects: self.reconnects.load(Ordering::Relaxed),
            commands_sent: self.commands_sent.load(Ordering::Relaxed),
            blocks_pushed: self.blocks_pushed.load(Ordering::Relaxed),
            mutations_pushed: self.mutations_pushed.load(Ordering::Relaxed),
            actions_pushed: self.actions_pushed.load(Ordering::Relaxed),
            reverts_pushed: self.reverts_pushed.load(Ordering::Relaxed),
            events_dropped: self.events_dropped.load(Ordering::Relaxed),
            last_pushed_block: self.last_pushed_block.load(Ordering::Relaxed),
            last_error_count: self.last_error_count.load(Ordering::Relaxed),
            queued_bytes: self.queued_bytes.load(Ordering::Relaxed),
            drops: WormDbDropCounts {
                queue_full: drop_count(WormDbDropReason::QueueFull),
                queue_bytes: drop_count(WormDbDropReason::QueueBytes),
                worker_closed: drop_count(WormDbDropReason::WorkerClosed),
                gap_halted: drop_count(WormDbDropReason::GapHalted),
                gate_overflow: drop_count(WormDbDropReason::GateOverflow),
                lib_id_mismatch: drop_count(WormDbDropReason::LibIdMismatch),
            },
            gap_latched: self.gap.is_latched(),
            gap_halted: self.gap.is_halted(),
            gap_reason: self.gap.reason(),
            gap_first_missing_block: self.gap.first_missing_block(),
            gap_last_good_block: self.gap.last_good_block(),
            gaps_total: self.gap.gaps_total(),
        }
    }

    fn release_queued_bytes(&self, bytes: u64) {
        let mut cur = self.queued_bytes.load(Ordering::Acquire);
        loop {
            match self.queued_bytes.compare_exchange_weak(
                cur,
                cur.saturating_sub(bytes),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }
}

// ============================================================================
// Non-Blocking Push Handle, Cloneable Sender & Background Async Worker
// ============================================================================

/// Event as carried through the queue: enqueue sequence number (gaps in the sequence are
/// sender-side drops) and its byte charge against `queue_max_bytes`.
struct QueuedEvent {
    seq: u64,
    bytes: u64,
    event: WormDbPushEvent,
}

#[derive(Debug, Clone, Copy)]
struct SenderLimits {
    queue_max_bytes: u64,
    /// Byte limit for control events: `queue_max_bytes` plus a fixed headroom.
    control_max_bytes: u64,
    on_gap: WormDbGapPolicy,
    overflow: WormDbOverflowPolicy,
    block_timeout: Duration,
}

/// Cloneable non-blocking enqueue handle for submitting events from the consensus writer
/// thread without holding ownership of the worker's [`JoinHandle`].
#[derive(Clone)]
pub struct WormDbPushSender {
    tx: mpsc::Sender<QueuedEvent>,
    stats: Arc<WormDbSinkStats>,
    endpoint: Arc<str>,
    next_seq: Arc<AtomicU64>,
    limits: SenderLimits,
}

impl fmt::Debug for WormDbPushSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WormDbPushSender")
            .field("endpoint", &self.endpoint)
            .field("stats", &self.stats.snapshot())
            .finish()
    }
}

impl WormDbPushSender {
    /// Attempts to enqueue `event` without blocking the caller (unless `overflow = Block`).
    ///
    /// Returns `true` if queued. Returns `false` when the event was dropped: the queue was full,
    /// the byte budget was exhausted, the worker had exited, or the sink is halted by a gap.
    /// Every drop is counted in [`WormDbSinkStats::events_dropped`] and by reason, and the
    /// first drop since the last enqueued block or revert latches a gap in
    /// [`WormDbSinkStats::gap`] (the caller needs no action: the latch carries the state).
    /// `BlockReverted` and `IrreversibleAdvanced` may exceed the byte budget by a fixed headroom
    /// (see [`control_event_byte_limit`]) and are refused only past it.
    pub fn try_enqueue(&self, event: WormDbPushEvent) -> bool {
        let gap = &self.stats.gap;
        if gap.is_halted() {
            record_drop(&self.stats, &self.endpoint, WormDbDropReason::GapHalted);
            return false;
        }
        let block_num = event.block_num();
        // Fixed-size control events may exceed the block budget by a fixed headroom: an LIB
        // advance must be able to drain a full irreversible gate, and a revert must reach the
        // worker so the delivered chain stays consistent. The headroom still bounds them (the
        // worker drains the channel in every state, so `queue_capacity` alone would not).
        let control = !matches!(event, WormDbPushEvent::BlockApplied { .. });
        let byte_limit = if control {
            self.limits.control_max_bytes
        } else {
            self.limits.queue_max_bytes
        };
        let moves_head = !matches!(event, WormDbPushEvent::IrreversibleAdvanced { .. });
        let bytes = u64::try_from(event.approximate_size_bytes()).unwrap_or(u64::MAX);
        let seq = self.next_seq.fetch_add(1, Ordering::AcqRel);
        let deadline = self.block_deadline();
        let mut pending = QueuedEvent { seq, bytes, event };
        loop {
            let reason = if self.reserve_bytes(bytes, byte_limit) {
                match self.tx.try_send(pending) {
                    Ok(()) => {
                        if moves_head && gap.sender_gap_open.load(Ordering::Acquire) {
                            // The stream moved on: the next drop is a new gap.
                            gap.sender_gap_open.store(false, Ordering::Release);
                        }
                        return true;
                    }
                    Err(mpsc::error::TrySendError::Full(back)) => {
                        self.stats.release_queued_bytes(bytes);
                        pending = back;
                        WormDbDropReason::QueueFull
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        self.stats.release_queued_bytes(bytes);
                        self.on_drop(seq, block_num, WormDbDropReason::WorkerClosed);
                        return false;
                    }
                }
            } else {
                WormDbDropReason::QueueBytes
            };
            if deadline.is_some_and(|d| Instant::now() < d) {
                std::thread::sleep(Duration::from_millis(1));
                continue;
            }
            self.on_drop(seq, block_num, reason);
            return false;
        }
    }

    /// Returns shared lock-free telemetry counters.
    #[must_use]
    pub fn stats(&self) -> Arc<WormDbSinkStats> {
        Arc::clone(&self.stats)
    }

    /// Captures a point-in-time telemetry snapshot.
    #[must_use]
    pub fn stats_snapshot(&self) -> WormDbSinkStatsSnapshot {
        self.stats.snapshot()
    }

    /// `overflow = Block` deadline for one enqueue, or `None` when the caller must not wait.
    ///
    /// No wait while a sender gap is already open: the stream already lost an event, and waiting
    /// on every later event would only stall the writer for the whole outage.
    fn block_deadline(&self) -> Option<Instant> {
        if self.limits.overflow != WormDbOverflowPolicy::Block
            || self.stats.gap.sender_gap_open.load(Ordering::Acquire)
        {
            return None;
        }
        if !may_block_current_thread() {
            if !self
                .stats
                .gap
                .block_degraded_warned
                .swap(true, Ordering::AcqRel)
            {
                tracing::warn!(
                    endpoint = %self.endpoint,
                    "[wormdb].overflow = \"block\" cannot wait on a current-thread runtime; \
                     a full queue latches a gap immediately instead"
                );
            }
            return None;
        }
        Some(Instant::now() + self.limits.block_timeout)
    }

    /// Charges `bytes` against the budget `max`. An empty queue always admits one event so a
    /// single event larger than the budget cannot wedge the sink.
    fn reserve_bytes(&self, bytes: u64, max: u64) -> bool {
        let queued = &self.stats.queued_bytes;
        let mut cur = queued.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_add(bytes);
            if cur != 0 && next > max {
                return false;
            }
            match queued.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    fn on_drop(&self, seq: u64, block_num: u32, reason: WormDbDropReason) {
        record_drop(&self.stats, &self.endpoint, reason);
        let gap_reason = match reason {
            WormDbDropReason::QueueBytes => WormDbGapReason::QueueBytes,
            WormDbDropReason::WorkerClosed => WormDbGapReason::WorkerClosed,
            _ => WormDbGapReason::QueueFull,
        };
        let gap = &self.stats.gap;
        // Drops with no block or revert enqueued in between are one gap: latch (count, log)
        // only when a new one opens. Every drop is still counted in `events_dropped`.
        let new_gap = !gap.sender_gap_open.swap(true, Ordering::AcqRel);
        if new_gap {
            gap.latch(gap_reason, block_num, &self.endpoint);
        }
        if self.limits.on_gap == WormDbGapPolicy::Halt {
            gap.halted.store(true, Ordering::Release);
        }
        gap.push_sender_drop(seq, block_num, gap_reason, !new_gap);
    }
}

/// `overflow = Block` sleeps the calling thread; never do that on a current-thread runtime,
/// where it would also stall the worker that frees queue space.
fn may_block_current_thread() -> bool {
    !matches!(
        tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()),
        Ok(tokio::runtime::RuntimeFlavor::CurrentThread)
    )
}

/// Owning handle to a running [`WormDbPushWorker`] background Tokio task.
pub struct WormDbPushHandle {
    sender: Option<WormDbPushSender>,
    stats: Arc<WormDbSinkStats>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl fmt::Debug for WormDbPushHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WormDbPushHandle")
            .field("running", &self.task.is_some())
            .field("stats", &self.stats.snapshot())
            .finish()
    }
}

impl WormDbPushHandle {
    /// Non-blocking enqueue into the bounded WormDB push queue.
    ///
    /// Never awaits, never acquires blocking locks, and never stalls the consensus writer thread
    /// (unless `overflow = Block` is configured).
    pub fn try_enqueue(&self, event: WormDbPushEvent) -> bool {
        match &self.sender {
            Some(sender) => sender.try_enqueue(event),
            None => {
                record_drop(&self.stats, "stopped", WormDbDropReason::WorkerClosed);
                false
            }
        }
    }

    /// Returns a cloneable [`WormDbPushSender`] for forwarding events from a sink trait impl.
    #[must_use]
    pub fn sender(&self) -> Option<WormDbPushSender> {
        self.sender.clone()
    }

    /// Returns shared lock-free telemetry counters.
    #[must_use]
    pub fn stats(&self) -> Arc<WormDbSinkStats> {
        Arc::clone(&self.stats)
    }

    /// Captures a point-in-time telemetry snapshot.
    #[must_use]
    pub fn stats_snapshot(&self) -> WormDbSinkStatsSnapshot {
        self.stats.snapshot()
    }

    /// Gracefully stops the background worker, draining any queued events if currently
    /// connected and exiting promptly without leaking tasks if disconnected.
    pub async fn shutdown(mut self) {
        // Close the channel first so the worker observes end-of-stream once drained.
        self.sender = None;
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for WormDbPushHandle {
    fn drop(&mut self) {
        self.sender = None;
        let _ = self.shutdown_tx.send(true);
    }
}

fn record_drop(stats: &WormDbSinkStats, endpoint: &str, reason: WormDbDropReason) {
    let dropped = stats.events_dropped.fetch_add(1, Ordering::Relaxed) + 1;
    let by_reason = stats.drops_by_reason[reason.index()].fetch_add(1, Ordering::Relaxed) + 1;
    if reason == WormDbDropReason::GapHalted {
        // Halted sinks drop every block: warn on the first drop and then once per interval.
        let now = unix_time_ms();
        let last = stats.gap.last_halt_warn_ms.load(Ordering::Acquire);
        if (last == 0 || now.saturating_sub(last) >= GAP_WARN_INTERVAL_MS)
            && stats
                .gap
                .last_halt_warn_ms
                .compare_exchange(last, now.max(1), Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            tracing::warn!(
                endpoint,
                gap_reason = stats
                    .gap
                    .reason()
                    .map_or("unknown", WormDbGapReason::as_str),
                first_missing_block = stats.gap.first_missing_block(),
                events_dropped = dropped,
                "WormDB push sink is halted by a latched gap and drops every event; re-seed the \
                 key prefix and restart with [wormdb].clear_gap_on_start = true"
            );
        }
        return;
    }
    if by_reason == 1 || by_reason.is_power_of_two() || by_reason.is_multiple_of(1_000) {
        tracing::warn!(
            endpoint,
            reason = reason.as_str(),
            events_dropped = dropped,
            "WormDB push sink dropped event"
        );
    }
}

/// Item in the worker's ordered delivery queue.
enum DeliveryItem {
    Event(QueuedEvent),
    Gap(GapRecord),
}

#[derive(Debug, Clone, Copy)]
struct GapRecord {
    reason: WormDbGapReason,
    first_missing_block: u32,
    /// The sender already latched this gap (do not count it twice).
    from_sender: bool,
    /// In `Continue` mode, forget the continuity head when the marker is reached in stream
    /// order (receive-side gaps sit behind events that are still undelivered).
    reset_on_persist: bool,
    /// Last block delivered intact when a delivery-side gap was found; later events of the
    /// same pipelined burst may still finish before the marker is written. `None` takes the
    /// worker's value when the marker is persisted (receive-side gaps sit in stream order).
    last_good_block: Option<u32>,
}

/// Block-number and block-id chain of the delivered stream.
#[derive(Debug, Clone, Copy, Default)]
struct ContinuityTracker {
    /// Last delivered head `(block_num, block_id)`.
    head: Option<(u32, Checksum256)>,
    /// `meta:head` found in WormDB at startup (KV modes).
    startup_head: Option<(u32, Checksum256)>,
    /// The first `BlockApplied` after startup was checked against `startup_head`.
    startup_checked: bool,
}

fn ids_conflict(a: &Checksum256, b: &Checksum256) -> bool {
    !a.is_zero() && !b.is_zero() && a != b
}

impl ContinuityTracker {
    /// Returns `Err((reason, first_missing_block))` when `event` does not continue the stream.
    fn check(&self, event: &WormDbPushEvent) -> Result<(), (WormDbGapReason, u32)> {
        match event {
            WormDbPushEvent::BlockApplied {
                block_num,
                previous_id,
                ..
            } => {
                if !self.startup_checked
                    && let Some((head_num, head_id)) = self.startup_head
                {
                    // `block_num <= head_num` is a replay of blocks WormDB already holds.
                    if *block_num > head_num.saturating_add(1) {
                        return Err((
                            WormDbGapReason::StartupDiscontinuity,
                            head_num.saturating_add(1),
                        ));
                    }
                    if *block_num == head_num.saturating_add(1)
                        && ids_conflict(previous_id, &head_id)
                    {
                        return Err((WormDbGapReason::StartupDivergence, *block_num));
                    }
                }
                if let Some((head_num, head_id)) = self.head {
                    let expected = head_num.saturating_add(1);
                    if *block_num != expected {
                        let first_missing = if *block_num > expected {
                            expected
                        } else {
                            *block_num
                        };
                        return Err((WormDbGapReason::Discontinuity, first_missing));
                    }
                    if ids_conflict(previous_id, &head_id) {
                        return Err((WormDbGapReason::Discontinuity, *block_num));
                    }
                }
                Ok(())
            }
            WormDbPushEvent::BlockReverted {
                block_num,
                block_id,
                ..
            } => match self.head {
                Some((head_num, head_id))
                    if head_num != *block_num || ids_conflict(block_id, &head_id) =>
                {
                    Err((WormDbGapReason::Discontinuity, *block_num))
                }
                _ => Ok(()),
            },
            WormDbPushEvent::IrreversibleAdvanced { .. } => Ok(()),
        }
    }

    fn advance(&mut self, event: &WormDbPushEvent) {
        match event {
            WormDbPushEvent::BlockApplied {
                block_num,
                block_id,
                ..
            } => {
                self.head = Some((*block_num, *block_id));
                self.startup_checked = true;
            }
            WormDbPushEvent::BlockReverted {
                new_head_block_num,
                new_head_block_id,
                ..
            } => self.head = Some((*new_head_block_num, *new_head_block_id)),
            WormDbPushEvent::IrreversibleAdvanced { .. } => {}
        }
    }

    fn forget(&mut self) {
        self.head = None;
        self.startup_checked = true;
    }
}

/// Response evaluation for one planned event.
#[derive(Default)]
struct EventEval {
    commands_ok: u64,
    applied_mutations: u64,
    applied_actions: u64,
    row_rejects: u64,
    worm_checks: Vec<WormCheck>,
    event_failed: bool,
    first_error: Option<String>,
}

/// A WORM `SET` refused by WormDB: exempt only if the stored value is identical (a replay).
struct WormCheck {
    key: String,
    value: Vec<u8>,
    is_action: bool,
}

/// Asynchronous WormDB push worker maintaining a persistent WormWire v1 TCP connection
/// with automatic capped exponential backoff reconnect and re-authentication.
pub struct WormDbPushWorker {
    config: WormDbPushConfig,
    on_gap: WormDbGapPolicy,
    rx: mpsc::Receiver<QueuedEvent>,
    rx_closed: bool,
    shutdown_rx: watch::Receiver<bool>,
    stats: Arc<WormDbSinkStats>,
    client: Option<WormWireClient>,
    ever_attempted_connect: bool,
    backoff_ms: u64,
    next_connect_at: Option<tokio::time::Instant>,
    pending_reversible: BTreeMap<u32, QueuedEvent>,
    /// `Continue` mode with the irreversible gate: sender-side gap markers waiting for the gated
    /// blocks below their first missing block, keyed by that block.
    gated_gaps: BTreeMap<u32, GapRecord>,
    pending_delivery: VecDeque<DeliveryItem>,
    /// Next expected enqueue sequence number.
    next_seq: u64,
    /// Halted by a gap: every later event is discarded.
    cut: bool,
    tracker: ContinuityTracker,
    /// Last block delivered intact (applied head, or new head after a revert).
    last_good_block: u32,
    probe_done: bool,
    first_gap_persisted: bool,
}

impl WormDbPushWorker {
    /// Validates `config`, spawns the background Tokio task, and returns a non-blocking
    /// [`WormDbPushHandle`].
    pub fn spawn(config: WormDbPushConfig) -> Result<WormDbPushHandle, WormWireError> {
        config.validate()?;
        let (tx, rx) = mpsc::channel(config.queue_capacity);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let stats = Arc::new(WormDbSinkStats::default());
        let endpoint: Arc<str> = Arc::from(config.endpoint.as_str());
        let initial_backoff = config.initial_backoff_ms;
        let on_gap = config.effective_on_gap();
        let queue_max_bytes = u64::try_from(config.queue_max_bytes).unwrap_or(u64::MAX);
        let limits = SenderLimits {
            queue_max_bytes,
            control_max_bytes: control_event_byte_limit(queue_max_bytes),
            on_gap,
            overflow: config.overflow,
            block_timeout: Duration::from_millis(config.block_timeout_ms),
        };
        if config.clear_gap_on_start {
            tracing::warn!(
                endpoint = %config.endpoint,
                "[wormdb].clear_gap_on_start is set: a persisted gap marker is deleted at startup; \
                 unset it once the key prefix is re-seeded so later gaps are not masked across restarts"
            );
        }
        if config.set_worm_flag && config.writes_kv() {
            tracing::warn!(
                endpoint = %config.endpoint,
                "[wormdb].set_worm_flag = true in a KV mode: WormDB refuses any later update or \
                 delete of a pushed row, and the first such refusal latches a row_rejected gap"
            );
        }

        let worker = Self {
            config,
            on_gap,
            rx,
            rx_closed: false,
            shutdown_rx,
            stats: Arc::clone(&stats),
            client: None,
            ever_attempted_connect: false,
            backoff_ms: initial_backoff,
            next_connect_at: None,
            pending_reversible: BTreeMap::new(),
            gated_gaps: BTreeMap::new(),
            pending_delivery: VecDeque::new(),
            next_seq: 0,
            cut: false,
            tracker: ContinuityTracker::default(),
            last_good_block: 0,
            probe_done: false,
            first_gap_persisted: false,
        };

        let task = tokio::spawn(worker.run());
        let sender = WormDbPushSender {
            tx,
            stats: Arc::clone(&stats),
            endpoint,
            next_seq: Arc::new(AtomicU64::new(0)),
            limits,
        };

        Ok(WormDbPushHandle {
            sender: Some(sender),
            stats,
            shutdown_tx,
            task: Some(task),
        })
    }

    async fn run(mut self) {
        // Eagerly establish the initial WormWire session (and run the startup probe) so
        // telemetry reflects live status even before the first block arrives.
        let _ = self.try_connect_once().await;

        let stats = Arc::clone(&self.stats);
        let mut drain_deadline: Option<tokio::time::Instant> = None;
        loop {
            // Keep the channel drained in every state, including while WormDB is unreachable:
            // the byte budget (not the channel capacity) bounds what the worker holds.
            let rx_drained = self.drain_rx_nonblocking();
            let shutting_down = *self.shutdown_rx.borrow();

            if self.client.is_none() {
                if shutting_down {
                    break;
                }
                self.wait_for_reconnect_or_event().await;
                continue;
            }

            if shutting_down {
                // A slow but live WormDB must not hold the node's shutdown indefinitely; what is
                // left is reported as undelivered (the next startup detects the gap).
                let deadline = *drain_deadline
                    .get_or_insert_with(|| tokio::time::Instant::now() + SHUTDOWN_DRAIN_TIMEOUT);
                if tokio::time::Instant::now() >= deadline {
                    tracing::warn!(
                        endpoint = %self.config.endpoint,
                        drain_timeout_ms = SHUTDOWN_DRAIN_TIMEOUT.as_millis(),
                        "WormDB push worker shutdown drain timed out"
                    );
                    break;
                }
            }

            if !self.pending_delivery.is_empty() {
                self.deliver_next().await;
                continue;
            }

            if !rx_drained {
                continue;
            }
            if shutting_down || self.rx_closed {
                break;
            }
            tokio::select! {
                maybe = self.rx.recv() => match maybe {
                    Some(queued) => self.receive(queued),
                    None => self.rx_closed = true,
                },
                // A sender-side drop never reaches the channel: wake up to persist its gap.
                () = stats.gap.drop_notify.notified() => self.absorb_sender_drops(None),
                () = wait_for_shutdown(&mut self.shutdown_rx) => {}
            }
        }

        self.report_undelivered_on_exit();
        self.client = None;
        self.stats.connected.store(false, Ordering::Relaxed);
    }

    /// Moves up to [`RX_DRAIN_BUDGET`] events from the channel into the delivery queue.
    /// Returns `true` once the channel is empty (or closed).
    fn drain_rx_nonblocking(&mut self) -> bool {
        for _ in 0..RX_DRAIN_BUDGET {
            match self.rx.try_recv() {
                Ok(queued) => self.receive(queued),
                Err(mpsc::error::TryRecvError::Empty) => {
                    self.absorb_sender_drops(None);
                    return true;
                }
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    self.rx_closed = true;
                    self.absorb_sender_drops(None);
                    return true;
                }
            }
        }
        false
    }

    async fn wait_for_reconnect_or_event(&mut self) {
        let now = tokio::time::Instant::now();
        let deadline = match self.next_connect_at {
            Some(deadline) if deadline > now => deadline,
            _ => {
                let _ = self.try_connect_once().await;
                return;
            }
        };
        let stats = Arc::clone(&self.stats);
        tokio::select! {
            biased;
            () = wait_for_shutdown(&mut self.shutdown_rx) => {}
            maybe = self.rx.recv(), if !self.rx_closed => match maybe {
                Some(queued) => self.receive(queued),
                None => self.rx_closed = true,
            },
            () = stats.gap.drop_notify.notified() => self.absorb_sender_drops(None),
            () = tokio::time::sleep_until(deadline) => {}
        }
    }

    /// Receive path: sender-drop detection, halt discard, then the irreversible gate.
    fn receive(&mut self, queued: QueuedEvent) {
        if queued.seq > self.next_seq {
            self.absorb_sender_drops(Some(queued.seq));
        }
        self.next_seq = self.next_seq.max(queued.seq.saturating_add(1));
        if self.cut {
            self.discard(queued, WormDbDropReason::GapHalted);
            return;
        }
        let items = self.resolve_irreversible_gate(queued);
        self.admit(items);
    }

    fn absorb_sender_drops(&mut self, before_seq: Option<u64>) {
        let runs = self.stats.gap.take_sender_drops(before_seq, self.next_seq);
        for run in runs {
            self.next_seq = self.next_seq.max(run.last_seq.saturating_add(1));
            // A continuation run extends the gap recorded for the run that opened it (only
            // control events were admitted in between), so it needs no record of its own.
            if !self.cut && !run.continues_gap {
                self.enter_gap_receive(GapRecord {
                    reason: run.reason,
                    first_missing_block: run.first_block,
                    from_sender: true,
                    reset_on_persist: true,
                    last_good_block: None,
                });
            }
        }
    }

    fn admit(&mut self, items: Vec<DeliveryItem>) {
        for item in items {
            match item {
                DeliveryItem::Event(queued) => {
                    if self.cut {
                        self.discard(queued, WormDbDropReason::GapHalted);
                    } else {
                        self.coalesce_lib_advance(&queued);
                        self.pending_delivery.push_back(DeliveryItem::Event(queued));
                    }
                }
                DeliveryItem::Gap(record) => {
                    if !self.cut {
                        self.enter_gap_receive(record);
                    }
                }
            }
        }
    }

    /// While WormDB is unreachable, an LIB advance replaces an undelivered older one at the back
    /// of the delivery queue: `meta:lib` is latest-value and the newest LIB implies the older
    /// ones, so an outage holds one LIB advance instead of one per block. Connected delivery is
    /// unchanged (every LIB advance is still pushed).
    fn coalesce_lib_advance(&mut self, incoming: &QueuedEvent) {
        if self.client.is_some() {
            return;
        }
        let WormDbPushEvent::IrreversibleAdvanced {
            lib_block_num: new_lib,
            ..
        } = incoming.event
        else {
            return;
        };
        let older = matches!(
            self.pending_delivery.back(),
            Some(DeliveryItem::Event(QueuedEvent {
                event: WormDbPushEvent::IrreversibleAdvanced { lib_block_num, .. },
                ..
            })) if *lib_block_num <= new_lib
        );
        if older && let Some(DeliveryItem::Event(replaced)) = self.pending_delivery.pop_back() {
            self.stats.release_queued_bytes(replaced.bytes);
        }
    }

    /// `Halt` discards the irreversible gate: a gated block below `record.first_missing_block`
    /// never reaches WormDB either, so the marker (and the gauge) must start at the lowest one.
    fn include_discarded_gate(&self, record: &mut GapRecord) {
        if let Some((&lowest, _)) = self.pending_reversible.first_key_value()
            && lowest < record.first_missing_block
        {
            record.first_missing_block = lowest;
            self.stats
                .gap
                .first_missing_block
                .fetch_min(lowest, Ordering::AcqRel);
        }
    }

    /// Gap found on the receive side: events already queued for delivery precede it and are
    /// still delivered; the marker is written when the delivery queue reaches it.
    fn enter_gap_receive(&mut self, mut record: GapRecord) {
        if self.on_gap == WormDbGapPolicy::Halt {
            self.include_discarded_gate(&mut record);
        }
        if !record.from_sender {
            self.stats.gap.latch(
                record.reason,
                record.first_missing_block,
                &self.config.endpoint,
            );
        }
        if self.on_gap == WormDbGapPolicy::Halt {
            self.cut = true;
            self.stats.gap.halted.store(true, Ordering::Release);
            self.discard_gate();
        } else if record.from_sender
            && self
                .pending_reversible
                .range(..record.first_missing_block)
                .next()
                .is_some()
        {
            // `Continue` with the irreversible gate: blocks still gated below the missing block
            // precede the gap in the delivered stream, so the marker waits for them.
            self.gated_gaps
                .entry(record.first_missing_block)
                .or_insert(record);
            return;
        }
        self.pending_delivery.push_back(DeliveryItem::Gap(record));
    }

    /// Moves gated gap markers with `first_missing_block <= upto` (all when `None`) to `out`.
    fn take_gated_gaps(&mut self, upto: Option<u32>, out: &mut Vec<DeliveryItem>) {
        while let Some(entry) = self.gated_gaps.first_entry() {
            if upto.is_some_and(|limit| *entry.key() > limit) {
                break;
            }
            out.push(DeliveryItem::Gap(entry.remove()));
        }
    }

    /// Releases gated gap markers no gated block precedes any more.
    fn flush_gated_gaps(&mut self, out: &mut Vec<DeliveryItem>) {
        if self.gated_gaps.is_empty() {
            return;
        }
        let upto = self.pending_reversible.first_key_value().map(|(&k, _)| k);
        self.take_gated_gaps(upto, out);
    }

    /// Gap found at the head of the delivery queue: everything still queued follows it.
    fn enter_gap_delivery(&mut self, mut record: GapRecord) {
        if self.on_gap == WormDbGapPolicy::Halt {
            self.include_discarded_gate(&mut record);
        }
        record.last_good_block.get_or_insert(self.last_good_block);
        self.stats.gap.latch(
            record.reason,
            record.first_missing_block,
            &self.config.endpoint,
        );
        match self.on_gap {
            WormDbGapPolicy::Halt => {
                self.cut = true;
                self.stats.gap.halted.store(true, Ordering::Release);
                self.discard_pending();
                self.discard_gate();
            }
            WormDbGapPolicy::Continue => self.tracker.forget(),
        }
        self.pending_delivery
            .push_front(DeliveryItem::Gap(GapRecord {
                reset_on_persist: false,
                ..record
            }));
    }

    fn discard(&self, queued: QueuedEvent, reason: WormDbDropReason) {
        self.stats.release_queued_bytes(queued.bytes);
        record_drop(&self.stats, &self.config.endpoint, reason);
    }

    fn discard_gate(&mut self) {
        for (_, queued) in std::mem::take(&mut self.pending_reversible) {
            self.discard(queued, WormDbDropReason::GapHalted);
        }
    }

    fn discard_pending(&mut self) {
        for item in std::mem::take(&mut self.pending_delivery) {
            if let DeliveryItem::Event(queued) = item {
                self.discard(queued, WormDbDropReason::GapHalted);
            }
        }
    }

    fn report_undelivered_on_exit(&mut self) {
        let mut undelivered = 0usize;
        let mut unpersisted_gaps = 0usize;
        let mut first_unpersisted = 0u32;
        for item in &self.pending_delivery {
            match item {
                DeliveryItem::Event(_) => undelivered += 1,
                DeliveryItem::Gap(record) => {
                    if unpersisted_gaps == 0 {
                        first_unpersisted = record.first_missing_block;
                    }
                    unpersisted_gaps += 1;
                }
            }
        }
        while self.rx.try_recv().is_ok() {
            undelivered += 1;
        }
        // Only KV modes keep `meta:head`, which the startup probe checks for continuity.
        let detected_at_startup = self.config.writes_kv();
        if undelivered > 0 && !self.cut {
            if detected_at_startup {
                tracing::warn!(
                    endpoint = %self.config.endpoint,
                    undelivered_events = undelivered,
                    "WormDB push worker stopped with undelivered events; the next startup detects \
                     the resulting gap against the stored meta:head"
                );
            } else {
                tracing::warn!(
                    endpoint = %self.config.endpoint,
                    undelivered_events = undelivered,
                    "WormDB push worker stopped with undelivered events; exec mode keeps no \
                     meta:head, so the next startup cannot detect the resulting gap"
                );
            }
        }
        if unpersisted_gaps > 0 {
            if detected_at_startup {
                tracing::error!(
                    endpoint = %self.config.endpoint,
                    unpersisted_gap_markers = unpersisted_gaps,
                    first_missing_block = first_unpersisted,
                    "WormDB push worker stopped before its gap marker reached WormDB; only the \
                     meta:head continuity check at the next startup can still detect the gap"
                );
            } else {
                tracing::error!(
                    endpoint = %self.config.endpoint,
                    unpersisted_gap_markers = unpersisted_gaps,
                    first_missing_block = first_unpersisted,
                    "WormDB push worker stopped before its gap marker reached WormDB; exec mode \
                     keeps no meta:head, so the gap is not detectable after a restart"
                );
            }
        }
        if !self.gated_gaps.is_empty() {
            tracing::warn!(
                endpoint = %self.config.endpoint,
                gated_gap_markers = self.gated_gaps.len(),
                first_missing_block = self.gated_gaps.first_key_value().map_or(0, |(&k, _)| k),
                "WormDB push worker stopped before gated gap markers reached WormDB; the gaps \
                 stay latched in this process only"
            );
        }
        if !self.pending_reversible.is_empty() {
            tracing::debug!(
                endpoint = %self.config.endpoint,
                buffered_reversible_blocks = self.pending_reversible.len(),
                "WormDB push worker stopped with reversible blocks still gated; they are re-emitted \
                 when the node replays its reversible blocks"
            );
        }
    }

    /// Processes a single incoming event through the optional `irreversible_only` gate.
    ///
    /// Returns the ready events (and gap markers) in stream order.
    fn resolve_irreversible_gate(&mut self, mut queued: QueuedEvent) -> Vec<DeliveryItem> {
        if !self.config.irreversible_only {
            return vec![DeliveryItem::Event(queued)];
        }

        match &mut queued.event {
            WormDbPushEvent::BlockApplied {
                block_num,
                lib_block_num,
                is_irreversible,
                ..
            } => {
                let block_num = *block_num;
                if *is_irreversible || block_num <= *lib_block_num {
                    let effective_lib = (*lib_block_num).max(block_num);
                    *is_irreversible = true;
                    *lib_block_num = effective_lib;
                    let mut out = Vec::new();
                    let prior_keys: Vec<u32> = self
                        .pending_reversible
                        .range(..=block_num)
                        .map(|(&k, _)| k)
                        .collect();
                    for k in prior_keys {
                        let Some(mut buffered) = self.pending_reversible.remove(&k) else {
                            continue;
                        };
                        if k < block_num {
                            if let WormDbPushEvent::BlockApplied {
                                is_irreversible: b_irrev,
                                lib_block_num: b_lib,
                                ..
                            } = &mut buffered.event
                            {
                                *b_irrev = true;
                                *b_lib = (*b_lib).max(effective_lib);
                            }
                            self.take_gated_gaps(Some(k), &mut out);
                            out.push(DeliveryItem::Event(buffered));
                        } else {
                            // A buffered duplicate at `k == block_num` is superseded by the
                            // authoritative incoming irreversible `BlockApplied`.
                            self.stats.release_queued_bytes(buffered.bytes);
                        }
                    }
                    self.take_gated_gaps(Some(block_num), &mut out);
                    out.push(DeliveryItem::Event(queued));
                    self.flush_gated_gaps(&mut out);
                    out
                } else {
                    let mut out = Vec::new();
                    if let Some(replaced) = self.pending_reversible.remove(&block_num) {
                        self.stats.release_queued_bytes(replaced.bytes);
                    } else if self.pending_reversible.len() >= MAX_IRREVERSIBLE_PENDING_BLOCKS
                        && let Some((oldest_num, oldest)) = self.pending_reversible.pop_first()
                    {
                        self.discard(oldest, WormDbDropReason::GateOverflow);
                        out.push(DeliveryItem::Gap(GapRecord {
                            reason: WormDbGapReason::GateOverflow,
                            first_missing_block: oldest_num,
                            from_sender: false,
                            reset_on_persist: true,
                            last_good_block: None,
                        }));
                    }
                    self.pending_reversible.insert(block_num, queued);
                    self.flush_gated_gaps(&mut out);
                    out
                }
            }
            WormDbPushEvent::BlockReverted {
                block_num,
                new_head_block_num,
                ..
            } => {
                let (block_num, new_head) = (*block_num, *new_head_block_num);
                let mut stale: Vec<u32> = self
                    .pending_reversible
                    .range(new_head.saturating_add(1)..)
                    .map(|(&k, _)| k)
                    .collect();
                stale.push(block_num);
                for k in stale {
                    if let Some(dropped) = self.pending_reversible.remove(&k) {
                        self.stats.release_queued_bytes(dropped.bytes);
                    }
                }
                // Never forward rollbacks in `irreversible_only` mode because reversible blocks
                // were never pushed to WormDB.
                self.stats.release_queued_bytes(queued.bytes);
                let mut out = Vec::new();
                self.flush_gated_gaps(&mut out);
                out
            }
            WormDbPushEvent::IrreversibleAdvanced {
                lib_block_num,
                lib_block_id,
                ..
            } => {
                let (lib_num, lib_id) = (*lib_block_num, *lib_block_id);
                let mut out = Vec::new();
                let finalized_keys: Vec<u32> = self
                    .pending_reversible
                    .range(..=lib_num)
                    .map(|(&k, _)| k)
                    .collect();
                for k in finalized_keys {
                    let Some(mut buffered) = self.pending_reversible.remove(&k) else {
                        continue;
                    };
                    let id_mismatch = match &mut buffered.event {
                        WormDbPushEvent::BlockApplied {
                            block_num,
                            block_id,
                            is_irreversible,
                            lib_block_num: b_lib,
                            ..
                        } => {
                            let mismatch =
                                *block_num == lib_num && !lib_id.is_zero() && *block_id != lib_id;
                            *is_irreversible = true;
                            *b_lib = (*b_lib).max(lib_num);
                            mismatch
                        }
                        _ => false,
                    };
                    self.take_gated_gaps(Some(k), &mut out);
                    if id_mismatch {
                        // The buffered block is not the finalized one: a revert never reached
                        // the sink, so WormDB cannot be made consistent from this stream.
                        self.discard(buffered, WormDbDropReason::LibIdMismatch);
                        out.push(DeliveryItem::Gap(GapRecord {
                            reason: WormDbGapReason::LibIdMismatch,
                            first_missing_block: k,
                            from_sender: false,
                            reset_on_persist: true,
                            last_good_block: None,
                        }));
                    } else {
                        out.push(DeliveryItem::Event(buffered));
                    }
                }
                self.flush_gated_gaps(&mut out);
                out.push(DeliveryItem::Event(queued));
                out
            }
        }
    }

    /// Delivers the next gap marker or the next burst of contiguous events.
    async fn deliver_next(&mut self) {
        if matches!(self.pending_delivery.front(), Some(DeliveryItem::Gap(_))) {
            if let Some(DeliveryItem::Gap(record)) = self.pending_delivery.pop_front() {
                self.persist_gap(record).await;
            }
            return;
        }

        // Coalesce up to `MAX_PIPELINE_BURST_EVENTS` events that continue the delivered chain.
        let mut tentative = self.tracker;
        let mut batch = Vec::new();
        while batch.len() < MAX_PIPELINE_BURST_EVENTS {
            let verdict = match self.pending_delivery.front() {
                Some(DeliveryItem::Event(queued)) => tentative.check(&queued.event),
                _ => break,
            };
            if let Err((reason, first_missing_block)) = verdict {
                if batch.is_empty() {
                    tracing::error!(
                        endpoint = %self.config.endpoint,
                        reason = reason.as_str(),
                        first_missing_block,
                        last_good_block = self.last_good_block,
                        "WormDB push stream is not contiguous"
                    );
                    self.enter_gap_delivery(GapRecord {
                        reason,
                        first_missing_block,
                        from_sender: false,
                        reset_on_persist: false,
                        last_good_block: None,
                    });
                }
                // Otherwise deliver the contiguous prefix first; the next call re-checks.
                break;
            }
            if let Some(DeliveryItem::Event(queued)) = self.pending_delivery.pop_front() {
                tentative.advance(&queued.event);
                batch.push(queued);
            }
        }
        if !batch.is_empty() {
            self.deliver_batch(batch).await;
        }
    }

    fn requeue_front(&mut self, rejected: Option<QueuedEvent>, events: Vec<QueuedEvent>) {
        if let Some(queued) = rejected {
            self.pending_delivery
                .push_front(DeliveryItem::Event(queued));
        }
        for queued in events.into_iter().rev() {
            self.pending_delivery
                .push_front(DeliveryItem::Event(queued));
        }
    }

    async fn deliver_batch(&mut self, mut batch: Vec<QueuedEvent>) {
        // Events queued before a receive-side gap are still delivered while halting; only an
        // event of this batch rejected under `Halt` stops the rest of it. Those later events of
        // the pipelined burst were already written, so WormDB's `meta:head` can sit past the
        // marker's `last_good_block`; the persisted marker still halts every later start.
        let mut halted_in_batch = false;
        // 1. Plan frames in order; stop at the first event that cannot be encoded.
        let mut frames = Vec::new();
        let mut plans = Vec::with_capacity(batch.len());
        let mut plan_error: Option<WormWireError> = None;
        for queued in &batch {
            let mark = frames.len();
            match self.plan_event_frames(&queued.event, &mut frames) {
                Ok(plan) => plans.push(plan),
                Err(err) => {
                    frames.truncate(mark);
                    plan_error = Some(err);
                    break;
                }
            }
        }
        let mut rest = batch.split_off(plans.len());
        let unplannable = if plan_error.is_some() && !rest.is_empty() {
            Some(rest.remove(0))
        } else {
            None
        };
        // Events after an unplannable one were never sent: requeue them (they are re-checked).
        self.requeue_front(None, rest);

        // 2. Send the planned prefix as one pipelined burst.
        if !batch.is_empty() {
            let send_result = match self.client.as_mut() {
                Some(client) => {
                    let result = client.send_pipelined(&frames).await;
                    let poisoned = client.is_poisoned();
                    Some((result, poisoned))
                }
                None => None,
            };
            let responses = match send_result {
                Some((Ok(responses), _)) => responses,
                Some((Err(err), false)) => {
                    // Pre-write validation refused the burst (frames are sized during planning,
                    // so this is unexpected): reject the first event, retry the rest.
                    self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                    let first = batch.remove(0);
                    self.requeue_front(unplannable, batch);
                    self.reject_event(first, WormDbGapReason::EventRejected, &err.to_string());
                    return;
                }
                broken => {
                    self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                    if let Some((Err(err), _)) = &broken {
                        tracing::warn!(
                            endpoint = %self.config.endpoint,
                            batch_events = batch.len(),
                            error = %err,
                            "WormDB transport error while pushing events; scheduling reconnect"
                        );
                    }
                    self.disconnect();
                    self.requeue_front(unplannable, batch);
                    return;
                }
            };

            // 3. Evaluate per event, in order.
            let mut queue: VecDeque<(QueuedEvent, PlannedEvent)> =
                batch.into_iter().zip(plans).collect();
            let mut cursor = 0usize;
            while let Some((queued, plan)) = queue.pop_front() {
                let end = (cursor + plan.ops.len()).min(responses.len());
                let slice = &responses[cursor..end];
                cursor = end;
                if halted_in_batch {
                    // Already written, but the stream is halted at an earlier event of this batch.
                    self.stats.release_queued_bytes(queued.bytes);
                    continue;
                }
                let mut eval = self.evaluate_responses(&plan, slice);
                if !eval.worm_checks.is_empty() {
                    let checks = std::mem::take(&mut eval.worm_checks);
                    if !self.verify_worm_conflicts(&checks, &mut eval).await {
                        // Transport failure while verifying: resend this event and the rest.
                        let remaining: Vec<QueuedEvent> = std::iter::once(queued)
                            .chain(queue.into_iter().map(|(q, _)| q))
                            .collect();
                        self.requeue_front(unplannable, remaining);
                        return;
                    }
                }
                if !self.finish_event(queued, &plan, eval) && self.on_gap == WormDbGapPolicy::Halt {
                    halted_in_batch = true;
                }
            }
        }

        // 4. The unplannable event (if any) is a rejected event.
        if let Some(queued) = unplannable {
            if halted_in_batch {
                self.stats.release_queued_bytes(queued.bytes);
            } else {
                let detail = plan_error.map(|e| e.to_string()).unwrap_or_default();
                self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                self.reject_event(queued, WormDbGapReason::EventRejected, &detail);
            }
        }
    }

    /// Latches a delivery-side gap at `queued` (errors are counted by the caller).
    fn reject_event(&mut self, queued: QueuedEvent, reason: WormDbGapReason, detail: &str) {
        self.stats.release_queued_bytes(queued.bytes);
        let block_num = queued.event.block_num();
        tracing::error!(
            endpoint = %self.config.endpoint,
            block_num,
            reason = reason.as_str(),
            error = %detail,
            "WormDB did not accept a pushed event intact; latching a gap instead of advancing"
        );
        self.enter_gap_delivery(GapRecord {
            reason,
            first_missing_block: block_num,
            from_sender: false,
            reset_on_persist: false,
            last_good_block: None,
        });
    }

    async fn verify_worm_conflicts(&mut self, checks: &[WormCheck], eval: &mut EventEval) -> bool {
        let max_frame = self.config.max_frame_bytes;
        let mut frames = Vec::with_capacity(checks.len());
        for check in checks {
            match encode_len_prefixed_single(check.key.as_bytes(), max_frame) {
                Ok(payload) => frames.push((CMD_GET, payload)),
                Err(_) => frames.push((CMD_GET, Vec::new())),
            }
        }
        let result = match self.client.as_mut() {
            Some(client) => {
                let result = client.send_pipelined(&frames).await;
                let poisoned = client.is_poisoned();
                Some((result, poisoned))
            }
            None => None,
        };
        let responses = match result {
            Some((Ok(responses), _)) => responses,
            None | Some((Err(_), true)) => {
                self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                self.disconnect();
                return false;
            }
            Some((Err(_), false)) => Vec::new(),
        };
        for (idx, check) in checks.iter().enumerate() {
            let identical = matches!(
                responses.get(idx),
                Some(WormWireResponse::Value(stored)) if *stored == check.value
            );
            if identical {
                // WORM replay of an identical value (for example after a restart): not a loss.
                if check.is_action {
                    eval.applied_actions += 1;
                } else {
                    eval.applied_mutations += 1;
                }
            } else {
                self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    endpoint = %self.config.endpoint,
                    key = %check.key,
                    "WormDB refused a WORM write and holds a different value"
                );
                eval.row_rejects += 1;
                eval.first_error
                    .get_or_insert_with(|| format!("WORM conflict on {}", check.key));
            }
        }
        true
    }

    /// Accounts a delivered event; returns `false` when WormDB did not accept it intact (a gap
    /// was latched at it).
    fn finish_event(&mut self, queued: QueuedEvent, plan: &PlannedEvent, eval: EventEval) -> bool {
        if eval.commands_ok > 0 {
            self.stats
                .commands_sent
                .fetch_add(eval.commands_ok, Ordering::Relaxed);
        }
        let reason = if eval.event_failed {
            Some(WormDbGapReason::EventRejected)
        } else if eval.row_rejects > 0 {
            Some(WormDbGapReason::RowRejected)
        } else {
            None
        };
        if let Some(reason) = reason {
            // Errors were already counted per response.
            let detail = eval.first_error.unwrap_or_default();
            self.reject_event(queued, reason, &detail);
            return false;
        }

        self.stats.release_queued_bytes(queued.bytes);
        self.tracker.advance(&queued.event);
        match plan.kind {
            PlannedEventKind::BlockApplied {
                block_num,
                do_kv,
                matched_mutations,
                matched_actions,
            } => {
                let (applied_mutations, applied_actions) = if do_kv {
                    (eval.applied_mutations, eval.applied_actions)
                } else {
                    (matched_mutations, matched_actions)
                };
                self.stats.blocks_pushed.fetch_add(1, Ordering::Relaxed);
                self.stats
                    .mutations_pushed
                    .fetch_add(applied_mutations, Ordering::Relaxed);
                self.stats
                    .actions_pushed
                    .fetch_add(applied_actions, Ordering::Relaxed);
                self.stats
                    .last_pushed_block
                    .store(block_num, Ordering::Relaxed);
                self.last_good_block = block_num;
            }
            PlannedEventKind::BlockReverted { new_head_block_num } => {
                self.stats.reverts_pushed.fetch_add(1, Ordering::Relaxed);
                self.stats
                    .last_pushed_block
                    .store(new_head_block_num, Ordering::Relaxed);
                self.last_good_block = new_head_block_num;
            }
            PlannedEventKind::IrreversibleAdvanced { lib_block_num } => {
                self.stats
                    .last_pushed_block
                    .fetch_max(lib_block_num, Ordering::Relaxed);
            }
        }
        true
    }

    /// Writes the gap marker (and the `Continue` history, `PUB`, and optional `EXEC`).
    async fn persist_gap(&mut self, record: GapRecord) {
        if record.reset_on_persist && self.on_gap == WormDbGapPolicy::Continue {
            self.tracker.forget();
        }
        let last_good_block = record.last_good_block.unwrap_or(self.last_good_block);
        if !self.first_gap_persisted {
            self.stats
                .gap
                .last_good_block
                .store(last_good_block, Ordering::Release);
        }
        let marker = WormDbGapMarker {
            reason: record.reason,
            first_missing_block: record.first_missing_block,
            last_good_block,
            latched_at_unix_ms: unix_time_ms(),
            gaps_total: self.stats.gap.gaps_total(),
            on_gap: self.on_gap,
        };
        if self.write_gap_marker(&marker).await {
            self.first_gap_persisted = true;
            match self.on_gap {
                WormDbGapPolicy::Halt => tracing::error!(
                    endpoint = %self.config.endpoint,
                    reason = marker.reason.as_str(),
                    first_missing_block = marker.first_missing_block,
                    last_good_block = marker.last_good_block,
                    "WormDB gap marker written; push sink halted (on_gap = halt)"
                ),
                WormDbGapPolicy::Continue => tracing::warn!(
                    endpoint = %self.config.endpoint,
                    reason = marker.reason.as_str(),
                    first_missing_block = marker.first_missing_block,
                    last_good_block = marker.last_good_block,
                    "WormDB gap recorded in meta:gaps; continuing (on_gap = continue)"
                ),
            }
        } else {
            self.pending_delivery
                .push_front(DeliveryItem::Gap(GapRecord {
                    reset_on_persist: false,
                    ..record
                }));
        }
    }

    /// Returns `false` on a transport failure (the caller retries after reconnecting).
    async fn write_gap_marker(&mut self, marker: &WormDbGapMarker) -> bool {
        let max_frame = self.config.max_frame_bytes;
        let prefix = self.config.key_prefix.clone();
        let Ok(marker_json) = serde_json::to_vec(marker) else {
            return true;
        };

        let mut gaps_json = None;
        if self.on_gap == WormDbGapPolicy::Continue {
            let gaps_key = format!("{prefix}meta:gaps");
            let Ok(payload) = encode_len_prefixed_single(gaps_key.as_bytes(), max_frame) else {
                return true;
            };
            let existing = match self.send_meta_frames(&[(CMD_GET, payload)]).await {
                Some(responses) => responses,
                None => return false,
            };
            let mut list: Vec<WormDbGapMarker> = match existing.first() {
                Some(WormWireResponse::Value(raw)) => {
                    serde_json::from_slice(raw).unwrap_or_default()
                }
                _ => Vec::new(),
            };
            list.push(marker.clone());
            if list.len() > MAX_PERSISTED_GAPS {
                let excess = list.len() - MAX_PERSISTED_GAPS;
                list.drain(..excess);
            }
            gaps_json = serde_json::to_vec(&list).ok().map(|json| (gaps_key, json));
        }

        let mut frames = Vec::new();
        let mut labels = Vec::new();
        let gap_key = format!("{prefix}meta:gap");
        let mut push_frame =
            |label: &'static str, built: Result<(u8, Vec<u8>), WormWireError>| match built {
                Ok(frame) => {
                    frames.push(frame);
                    labels.push(label);
                }
                Err(err) => tracing::error!(
                    endpoint = %self.config.endpoint,
                    frame = label,
                    error = %err,
                    "cannot encode WormDB gap marker frame"
                ),
            };
        push_frame(
            "meta:gap",
            encode_set_payload(gap_key.as_bytes(), &marker_json, SET_FLAG_NONE, max_frame)
                .map(|p| (CMD_SET, p)),
        );
        if let Some((gaps_key, json)) = &gaps_json {
            push_frame(
                "meta:gaps",
                encode_set_payload(gaps_key.as_bytes(), json, SET_FLAG_NONE, max_frame)
                    .map(|p| (CMD_SET, p)),
            );
        }
        if self.config.writes_kv()
            && let Some(channel) = self.non_empty_pub_channel()
        {
            let note = WormDbPubNotification::Gap {
                reason: marker.reason,
                first_missing_block: marker.first_missing_block,
                last_good_block: marker.last_good_block,
                gaps_total: marker.gaps_total,
                on_gap: marker.on_gap,
            };
            let built = serde_json::to_vec(&note)
                .map_err(|e| WormWireError::Codec(e.to_string()))
                .and_then(|msg| encode_pub_payload(channel.as_bytes(), &msg, max_frame))
                .map(|p| (CMD_PUB, p));
            push_frame("pub", built);
        }
        if self.config.exec_notify_gap
            && let Some(procedure) = self.config.exec_procedure()
        {
            let kind = [EXEC_EVENT_KIND_GAP];
            let num_be = marker.first_missing_block.to_be_bytes();
            let zero_id = [0u8; 32];
            let args: [&[u8]; 4] = [&kind, &num_be, &zero_id, &marker_json];
            push_frame(
                "exec",
                encode_exec_payload(procedure, &args, max_frame).map(|p| (CMD_EXEC, p)),
            );
        }

        let Some(responses) = self.send_meta_frames(&frames).await else {
            return false;
        };
        let mut ok = 0u64;
        for (label, resp) in labels.iter().zip(&responses) {
            if let WormWireResponse::Err(msg) = resp {
                self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                tracing::error!(
                    endpoint = %self.config.endpoint,
                    frame = *label,
                    error = %msg,
                    "WormDB refused a gap marker write"
                );
            } else {
                ok += 1;
            }
        }
        self.stats.commands_sent.fetch_add(ok, Ordering::Relaxed);
        true
    }

    /// Sends bookkeeping frames. `None` means the transport failed (the client is dropped);
    /// a non-transport refusal yields an empty response list.
    async fn send_meta_frames(
        &mut self,
        frames: &[(u8, Vec<u8>)],
    ) -> Option<Vec<WormWireResponse>> {
        let client = self.client.as_mut()?;
        let result = client.send_pipelined(frames).await;
        let poisoned = client.is_poisoned();
        match result {
            Ok(responses) => Some(responses),
            Err(err) if poisoned => {
                self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    endpoint = %self.config.endpoint,
                    error = %err,
                    "WormDB transport error while writing sink metadata; scheduling reconnect"
                );
                self.disconnect();
                None
            }
            Err(err) => {
                self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                tracing::error!(
                    endpoint = %self.config.endpoint,
                    error = %err,
                    "WormDB sink metadata frame refused before sending"
                );
                Some(Vec::new())
            }
        }
    }

    /// First-connect probe: a persisted `meta:gap` (halt or clear) and, in KV modes, the stored
    /// `meta:head` used to check the first block after startup. Returns `false` on a transport
    /// failure.
    async fn startup_probe(&mut self) -> bool {
        let max_frame = self.config.max_frame_bytes;
        let prefix = self.config.key_prefix.clone();
        let gap_key = format!("{prefix}meta:gap");
        let head_key = format!("{prefix}meta:head");
        let probe_head = self.config.writes_kv();
        let mut frames = Vec::with_capacity(2);
        for key in [Some(&gap_key), probe_head.then_some(&head_key)]
            .into_iter()
            .flatten()
        {
            match encode_len_prefixed_single(key.as_bytes(), max_frame) {
                Ok(payload) => frames.push((CMD_GET, payload)),
                Err(_) => return true,
            }
        }
        let Some(responses) = self.send_meta_frames(&frames).await else {
            return false;
        };
        self.probe_done = true;
        if responses.len() != frames.len() {
            return true;
        }

        match &responses[0] {
            WormWireResponse::Value(raw) => {
                if !self.on_persisted_gap(raw, &gap_key).await {
                    return false;
                }
            }
            WormWireResponse::Null => {}
            other => tracing::warn!(
                endpoint = %self.config.endpoint,
                response_kind = other.kind_name(),
                "unexpected WormDB response probing meta:gap; persisted gap check skipped"
            ),
        }

        if probe_head {
            match &responses[1] {
                WormWireResponse::Value(raw) => {
                    match serde_json::from_slice::<WormDbHeadWatermark>(raw) {
                        Ok(head) => {
                            self.tracker.startup_head = Some((head.block_num, head.block_id));
                            self.last_good_block = head.block_num;
                            tracing::debug!(
                                endpoint = %self.config.endpoint,
                                stored_head_block = head.block_num,
                                "WormDB stored meta:head found; the first pushed block is checked against it"
                            );
                        }
                        Err(err) => tracing::warn!(
                            endpoint = %self.config.endpoint,
                            error = %err,
                            "unparseable WormDB meta:head; startup continuity check skipped"
                        ),
                    }
                }
                WormWireResponse::Null => {}
                other => tracing::warn!(
                    endpoint = %self.config.endpoint,
                    response_kind = other.kind_name(),
                    "unexpected WormDB response probing meta:head; startup continuity check skipped"
                ),
            }
        }
        true
    }

    /// Returns `false` on a transport failure.
    async fn on_persisted_gap(&mut self, raw: &[u8], gap_key: &str) -> bool {
        let marker = serde_json::from_slice::<WormDbGapMarker>(raw).ok();
        let (reason, first_missing, last_good) = marker
            .as_ref()
            .map_or((WormDbGapReason::Unknown, 0, 0), |m| {
                (m.reason, m.first_missing_block, m.last_good_block)
            });
        if self.config.clear_gap_on_start {
            let Ok(payload) =
                encode_len_prefixed_single(gap_key.as_bytes(), self.config.max_frame_bytes)
            else {
                return true;
            };
            let Some(responses) = self.send_meta_frames(&[(CMD_DEL, payload)]).await else {
                return false;
            };
            if matches!(
                responses.first(),
                Some(WormWireResponse::Ok(_) | WormWireResponse::Value(_) | WormWireResponse::Null)
            ) {
                self.stats.commands_sent.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    endpoint = %self.config.endpoint,
                    reason = reason.as_str(),
                    first_missing_block = first_missing,
                    "deleted the persisted WormDB gap marker (clear_gap_on_start = true); resuming pushes"
                );
                return true;
            }
            tracing::error!(
                endpoint = %self.config.endpoint,
                "WormDB refused to delete the persisted gap marker"
            );
        }
        match self.on_gap {
            WormDbGapPolicy::Halt => {
                self.stats.gap.restore(reason, first_missing, last_good);
                self.stats.gap.halted.store(true, Ordering::Release);
                self.cut = true;
                self.first_gap_persisted = true;
                self.discard_pending();
                self.discard_gate();
                tracing::error!(
                    endpoint = %self.config.endpoint,
                    reason = reason.as_str(),
                    first_missing_block = first_missing,
                    last_good_block = last_good,
                    "persisted WormDB gap marker found: the push sink stays halted until the key \
                     prefix is re-seeded and [wormdb].clear_gap_on_start = true"
                );
            }
            WormDbGapPolicy::Continue => tracing::warn!(
                endpoint = %self.config.endpoint,
                reason = reason.as_str(),
                first_missing_block = first_missing,
                "persisted WormDB gap marker found; continuing (on_gap = continue)"
            ),
        }
        true
    }

    async fn try_connect_once(&mut self) -> bool {
        let is_reconnect = self.ever_attempted_connect;
        self.ever_attempted_connect = true;

        let options = self.config.client_options();
        let endpoint = self.config.endpoint.clone();
        let auth_token = self.config.auth_token.clone();

        let connect_fut = async move {
            let mut client = WormWireClient::connect_with_options(&endpoint, options).await?;
            let mut auth_sent = false;
            if let Some(ref token) = auth_token {
                client.auth(token.as_bytes()).await?;
                auth_sent = true;
            }
            Ok::<(WormWireClient, bool), WormWireError>((client, auth_sent))
        };

        // Keep draining the channel while the connect (up to `connect_timeout_ms`) is pending.
        tokio::pin!(connect_fut);
        let stats = Arc::clone(&self.stats);
        let outcome = loop {
            tokio::select! {
                biased;
                () = wait_for_shutdown(&mut self.shutdown_rx) => return false,
                res = &mut connect_fut => break res,
                maybe = self.rx.recv(), if !self.rx_closed => match maybe {
                    Some(queued) => self.receive(queued),
                    None => self.rx_closed = true,
                },
                () = stats.gap.drop_notify.notified() => self.absorb_sender_drops(None),
            }
        };

        match outcome {
            Ok((client, auth_sent)) => {
                if auth_sent {
                    self.stats.commands_sent.fetch_add(1, Ordering::Relaxed);
                }
                self.client = Some(client);
                if !self.probe_done && !self.startup_probe().await {
                    // The probe's transport failure already dropped the client; back off
                    // before the next attempt instead of reconnecting in a tight loop.
                    self.schedule_reconnect();
                    return false;
                }
                if is_reconnect {
                    self.stats.reconnects.fetch_add(1, Ordering::Relaxed);
                }
                self.backoff_ms = self.config.initial_backoff_ms;
                self.next_connect_at = None;
                self.stats.connected.store(true, Ordering::Relaxed);
                tracing::debug!(
                    endpoint = %self.config.endpoint,
                    reconnected = is_reconnect,
                    authenticated = auth_sent,
                    "connected to WormDB via WormWire v1"
                );
                true
            }
            Err(err) => {
                self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                self.stats.connected.store(false, Ordering::Relaxed);
                tracing::warn!(
                    endpoint = %self.config.endpoint,
                    error = %err,
                    next_backoff_ms = self.backoff_ms,
                    "failed to connect/authenticate to WormDB"
                );
                self.schedule_reconnect();
                false
            }
        }
    }

    fn schedule_reconnect(&mut self) {
        self.next_connect_at =
            Some(tokio::time::Instant::now() + Duration::from_millis(self.backoff_ms));
        self.backoff_ms = (self.backoff_ms.saturating_mul(2)).min(self.config.max_backoff_ms);
    }

    fn disconnect(&mut self) {
        self.client = None;
        self.stats.connected.store(false, Ordering::Relaxed);
        if self.next_connect_at.is_none() {
            self.schedule_reconnect();
        }
    }

    fn plan_event_frames(
        &self,
        event: &WormDbPushEvent,
        frames: &mut Vec<(u8, Vec<u8>)>,
    ) -> Result<PlannedEvent, WormWireError> {
        let max_frame = self.config.max_frame_bytes;
        let do_kv = matches!(
            self.config.mode,
            WormDbPushMode::Kv | WormDbPushMode::KvAndExec { .. }
        );
        let exec_proc = match &self.config.mode {
            WormDbPushMode::Kv => None,
            WormDbPushMode::Exec { procedure } | WormDbPushMode::KvAndExec { procedure } => {
                Some(procedure.as_str())
            }
        };

        let mut ops = Vec::new();

        match event {
            WormDbPushEvent::BlockApplied {
                block_num,
                block_id,
                previous_id,
                timestamp_us,
                producer,
                lib_block_num,
                is_irreversible,
                mutations,
                actions,
            } => {
                let matched_mutations: Vec<&WormDbMutationRecord> = mutations
                    .iter()
                    .filter(|m| self.config.matches_mutation(m))
                    .collect();
                let matched_actions: Vec<&WormDbActionRecord> = actions
                    .iter()
                    .filter(|a| self.config.matches_action(a))
                    .collect();

                if do_kv {
                    let prefix = &self.config.key_prefix;
                    let flags = if self.config.set_worm_flag {
                        SET_FLAG_WORM
                    } else {
                        SET_FLAG_NONE
                    };

                    for m in &matched_mutations {
                        let key = format!("{prefix}row:{}:{}", m.table_id, hex::encode(&m.key));
                        if m.is_delete {
                            let payload = encode_len_prefixed_single(key.as_bytes(), max_frame)?;
                            frames.push((CMD_DEL, payload));
                        } else {
                            let payload =
                                encode_set_payload(key.as_bytes(), &m.value, flags, max_frame)?;
                            frames.push((CMD_SET, payload));
                        }
                        ops.push(PlannedOp::KvMutation {
                            block_num: *block_num,
                            key,
                            is_delete: m.is_delete,
                            worm_value: (self.config.set_worm_flag && !m.is_delete)
                                .then(|| m.value.clone()),
                        });
                    }

                    for a in &matched_actions {
                        let key = format!("{prefix}action:{block_num}:{}", a.global_sequence);
                        let val = encode_action_record_binary(a)?;
                        let payload = encode_set_payload(key.as_bytes(), &val, flags, max_frame)?;
                        frames.push((CMD_SET, payload));
                        ops.push(PlannedOp::KvAction {
                            block_num: *block_num,
                            key,
                            worm_value: self.config.set_worm_flag.then_some(val),
                        });
                    }

                    // Watermark key MUST remain mutable (`SET_FLAG_NONE`) even when `set_worm_flag = true`.
                    let head_key = format!("{prefix}meta:head");
                    let head_meta = WormDbHeadWatermark {
                        block_num: *block_num,
                        block_id: *block_id,
                        previous_id: *previous_id,
                        timestamp_us: *timestamp_us,
                        producer: *producer,
                        lib_block_num: *lib_block_num,
                        reverted_block_num: None,
                    };
                    let head_val = serde_json::to_vec(&head_meta)
                        .map_err(|e| WormWireError::Codec(e.to_string()))?;
                    let payload = encode_set_payload(
                        head_key.as_bytes(),
                        &head_val,
                        SET_FLAG_NONE,
                        max_frame,
                    )?;
                    frames.push((CMD_SET, payload));
                    ops.push(PlannedOp::KvWatermark);

                    if let Some(channel) = self.non_empty_pub_channel() {
                        let note = WormDbPubNotification::BlockApplied {
                            block_num: *block_num,
                            block_id: *block_id,
                            previous_id: *previous_id,
                            timestamp_us: *timestamp_us,
                            producer: *producer,
                            lib_block_num: *lib_block_num,
                            mutations: matched_mutations.len(),
                            actions: matched_actions.len(),
                        };
                        let msg = serde_json::to_vec(&note)
                            .map_err(|e| WormWireError::Codec(e.to_string()))?;
                        let payload = encode_pub_payload(channel.as_bytes(), &msg, max_frame)?;
                        frames.push((CMD_PUB, payload));
                        ops.push(PlannedOp::Pub);
                    }
                }

                if let Some(proc_name) = exec_proc {
                    let mut flags = 0u8;
                    if *is_irreversible {
                        flags |= EXEC_FLAG_IRREVERSIBLE;
                    }
                    if self.config.set_worm_flag {
                        flags |= EXEC_FLAG_WORM;
                    }
                    let exec_payload = WormDbExecBlockApplied {
                        previous_id: *previous_id,
                        timestamp_us: *timestamp_us,
                        producer: *producer,
                        lib_block_num: *lib_block_num,
                        flags,
                        mutations: matched_mutations.iter().map(|m| (*m).clone()).collect(),
                        actions: matched_actions.iter().map(|a| (*a).clone()).collect(),
                    };
                    let payload_bytes = encode_exec_block_applied(&exec_payload)?;
                    let kind = [EXEC_EVENT_KIND_BLOCK_APPLIED];
                    let num_be = block_num.to_be_bytes();
                    let args: [&[u8]; 4] = [&kind, &num_be, block_id.as_bytes(), &payload_bytes];
                    let payload = encode_exec_payload(proc_name, &args, max_frame)?;
                    frames.push((CMD_EXEC, payload));
                    ops.push(PlannedOp::Exec);
                }

                Ok(PlannedEvent {
                    kind: PlannedEventKind::BlockApplied {
                        block_num: *block_num,
                        do_kv,
                        matched_mutations: matched_mutations.len() as u64,
                        matched_actions: matched_actions.len() as u64,
                    },
                    ops,
                })
            }
            WormDbPushEvent::BlockReverted {
                block_num,
                block_id,
                new_head_block_num,
                new_head_block_id,
            } => {
                if do_kv {
                    let prefix = &self.config.key_prefix;
                    let head_key = format!("{prefix}meta:head");
                    let head_meta = WormDbHeadWatermark {
                        block_num: *new_head_block_num,
                        block_id: *new_head_block_id,
                        previous_id: Checksum256::ZERO,
                        timestamp_us: 0,
                        producer: 0,
                        lib_block_num: 0,
                        reverted_block_num: Some(*block_num),
                    };
                    let head_val = serde_json::to_vec(&head_meta)
                        .map_err(|e| WormWireError::Codec(e.to_string()))?;
                    let payload = encode_set_payload(
                        head_key.as_bytes(),
                        &head_val,
                        SET_FLAG_NONE,
                        max_frame,
                    )?;
                    frames.push((CMD_SET, payload));
                    ops.push(PlannedOp::KvWatermark);

                    if let Some(channel) = self.non_empty_pub_channel() {
                        let note = WormDbPubNotification::BlockReverted {
                            block_num: *block_num,
                            block_id: *block_id,
                            new_head_block_num: *new_head_block_num,
                            new_head_block_id: *new_head_block_id,
                        };
                        let msg = serde_json::to_vec(&note)
                            .map_err(|e| WormWireError::Codec(e.to_string()))?;
                        let payload = encode_pub_payload(channel.as_bytes(), &msg, max_frame)?;
                        frames.push((CMD_PUB, payload));
                        ops.push(PlannedOp::Pub);
                    }
                }

                if let Some(proc_name) = exec_proc {
                    let payload_bytes = encode_exec_block_reverted(&WormDbExecBlockReverted {
                        new_head_block_num: *new_head_block_num,
                        new_head_block_id: *new_head_block_id,
                    });
                    let kind = [EXEC_EVENT_KIND_BLOCK_REVERTED];
                    let num_be = block_num.to_be_bytes();
                    let args: [&[u8]; 4] = [&kind, &num_be, block_id.as_bytes(), &payload_bytes];
                    let payload = encode_exec_payload(proc_name, &args, max_frame)?;
                    frames.push((CMD_EXEC, payload));
                    ops.push(PlannedOp::Exec);
                }

                Ok(PlannedEvent {
                    kind: PlannedEventKind::BlockReverted {
                        new_head_block_num: *new_head_block_num,
                    },
                    ops,
                })
            }
            WormDbPushEvent::IrreversibleAdvanced {
                lib_block_num,
                lib_block_id,
                state_commitment,
            } => {
                if do_kv {
                    let prefix = &self.config.key_prefix;
                    let lib_key = format!("{prefix}meta:lib");
                    let lib_meta = WormDbLibWatermark {
                        lib_block_num: *lib_block_num,
                        lib_block_id: *lib_block_id,
                        state_commitment: *state_commitment,
                    };
                    let lib_val = serde_json::to_vec(&lib_meta)
                        .map_err(|e| WormWireError::Codec(e.to_string()))?;
                    // Watermark key MUST remain mutable (`SET_FLAG_NONE`).
                    let payload =
                        encode_set_payload(lib_key.as_bytes(), &lib_val, SET_FLAG_NONE, max_frame)?;
                    frames.push((CMD_SET, payload));
                    ops.push(PlannedOp::KvWatermark);

                    if let Some(channel) = self.non_empty_pub_channel() {
                        let note = WormDbPubNotification::LibAdvanced {
                            lib_block_num: *lib_block_num,
                            lib_block_id: *lib_block_id,
                            state_commitment: *state_commitment,
                        };
                        let msg = serde_json::to_vec(&note)
                            .map_err(|e| WormWireError::Codec(e.to_string()))?;
                        let payload = encode_pub_payload(channel.as_bytes(), &msg, max_frame)?;
                        frames.push((CMD_PUB, payload));
                        ops.push(PlannedOp::Pub);
                    }
                }

                if let Some(proc_name) = exec_proc {
                    let payload_bytes = encode_exec_lib_advanced(&WormDbExecLibAdvanced {
                        state_commitment: *state_commitment,
                    });
                    let kind = [EXEC_EVENT_KIND_LIB_ADVANCED];
                    let num_be = lib_block_num.to_be_bytes();
                    let args: [&[u8]; 4] =
                        [&kind, &num_be, lib_block_id.as_bytes(), &payload_bytes];
                    let payload = encode_exec_payload(proc_name, &args, max_frame)?;
                    frames.push((CMD_EXEC, payload));
                    ops.push(PlannedOp::Exec);
                }

                Ok(PlannedEvent {
                    kind: PlannedEventKind::IrreversibleAdvanced {
                        lib_block_num: *lib_block_num,
                    },
                    ops,
                })
            }
        }
    }

    /// Classifies the responses of one planned event. A row or action `SET` refused while
    /// `set_worm_flag` is on is queued for an identical-value check (WORM replay exemption);
    /// every other refusal marks the event or its rows rejected. `PUB` failures only lose a
    /// notification, so they are logged and counted but do not reject the event.
    fn evaluate_responses(&self, plan: &PlannedEvent, responses: &[WormWireResponse]) -> EventEval {
        let mut eval = EventEval::default();
        if responses.len() < plan.ops.len() {
            eval.event_failed = true;
            eval.first_error = Some("missing WormDB responses".to_owned());
        }

        for (op, resp) in plan.ops.iter().zip(responses.iter()) {
            match op {
                PlannedOp::KvMutation {
                    block_num,
                    key,
                    is_delete,
                    worm_value,
                } => match resp {
                    WormWireResponse::Ok(_) => {
                        eval.applied_mutations += 1;
                        eval.commands_ok += 1;
                    }
                    WormWireResponse::Value(_) | WormWireResponse::Null if *is_delete => {
                        eval.applied_mutations += 1;
                        eval.commands_ok += 1;
                    }
                    WormWireResponse::Err(msg) => {
                        if let Some(value) = worm_value {
                            eval.worm_checks.push(WormCheck {
                                key: key.clone(),
                                value: value.clone(),
                                is_action: false,
                            });
                        } else {
                            self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!(
                                endpoint = %self.config.endpoint,
                                block_num = *block_num,
                                key = %key,
                                error = %msg,
                                "WormDB rejected KV row mutation"
                            );
                            eval.row_rejects += 1;
                            eval.first_error.get_or_insert_with(|| msg.clone());
                        }
                    }
                    other => {
                        self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            endpoint = %self.config.endpoint,
                            block_num = *block_num,
                            key = %key,
                            response_kind = other.kind_name(),
                            "WormDB returned unexpected response for KV row mutation"
                        );
                        eval.event_failed = true;
                        eval.first_error
                            .get_or_insert_with(|| format!("unexpected {}", other.kind_name()));
                    }
                },
                PlannedOp::KvAction {
                    block_num,
                    key,
                    worm_value,
                } => match resp {
                    WormWireResponse::Ok(_) => {
                        eval.applied_actions += 1;
                        eval.commands_ok += 1;
                    }
                    WormWireResponse::Err(msg) => {
                        if let Some(value) = worm_value {
                            eval.worm_checks.push(WormCheck {
                                key: key.clone(),
                                value: value.clone(),
                                is_action: true,
                            });
                        } else {
                            self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!(
                                endpoint = %self.config.endpoint,
                                block_num = *block_num,
                                key = %key,
                                error = %msg,
                                "WormDB rejected KV action record"
                            );
                            eval.row_rejects += 1;
                            eval.first_error.get_or_insert_with(|| msg.clone());
                        }
                    }
                    other => {
                        self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            endpoint = %self.config.endpoint,
                            block_num = *block_num,
                            key = %key,
                            response_kind = other.kind_name(),
                            "WormDB returned unexpected response for KV action record"
                        );
                        eval.event_failed = true;
                        eval.first_error
                            .get_or_insert_with(|| format!("unexpected {}", other.kind_name()));
                    }
                },
                PlannedOp::KvWatermark => match resp {
                    WormWireResponse::Ok(_) => eval.commands_ok += 1,
                    WormWireResponse::Err(msg) => {
                        self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            endpoint = %self.config.endpoint,
                            error = %msg,
                            "WormDB rejected watermark SET"
                        );
                        eval.event_failed = true;
                        eval.first_error.get_or_insert_with(|| msg.clone());
                    }
                    other => {
                        self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            endpoint = %self.config.endpoint,
                            response_kind = other.kind_name(),
                            "WormDB returned unexpected response for watermark SET"
                        );
                        eval.event_failed = true;
                        eval.first_error
                            .get_or_insert_with(|| format!("unexpected {}", other.kind_name()));
                    }
                },
                PlannedOp::Pub => match resp {
                    WormWireResponse::Ok(_)
                    | WormWireResponse::Value(_)
                    | WormWireResponse::Null => eval.commands_ok += 1,
                    WormWireResponse::Err(msg) => {
                        self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            endpoint = %self.config.endpoint,
                            error = %msg,
                            "WormDB rejected PUB notification"
                        );
                    }
                    other => {
                        self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            endpoint = %self.config.endpoint,
                            response_kind = other.kind_name(),
                            "WormDB returned unexpected response for PUB notification"
                        );
                    }
                },
                PlannedOp::Exec => match resp {
                    WormWireResponse::Err(msg) => {
                        self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            endpoint = %self.config.endpoint,
                            error = %msg,
                            "WormDB rejected EXEC procedure"
                        );
                        eval.event_failed = true;
                        eval.first_error.get_or_insert_with(|| msg.clone());
                    }
                    _ => eval.commands_ok += 1,
                },
            }
        }
        eval
    }

    fn non_empty_pub_channel(&self) -> Option<&str> {
        self.config
            .pub_channel
            .as_deref()
            .filter(|ch| !ch.is_empty())
    }
}

enum PlannedOp {
    KvMutation {
        block_num: u32,
        key: String,
        is_delete: bool,
        /// Intended value of a WORM `SET` (checked against the stored value on refusal).
        worm_value: Option<Vec<u8>>,
    },
    KvAction {
        block_num: u32,
        key: String,
        /// Intended value of a WORM `SET` (checked against the stored value on refusal).
        worm_value: Option<Vec<u8>>,
    },
    KvWatermark,
    Pub,
    Exec,
}

enum PlannedEventKind {
    BlockApplied {
        block_num: u32,
        do_kv: bool,
        matched_mutations: u64,
        matched_actions: u64,
    },
    BlockReverted {
        new_head_block_num: u32,
    },
    IrreversibleAdvanced {
        lib_block_num: u32,
    },
}

struct PlannedEvent {
    kind: PlannedEventKind,
    ops: Vec<PlannedOp>,
}

async fn wait_for_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    if *shutdown_rx.borrow() {
        return;
    }
    while shutdown_rx.changed().await.is_ok() {
        if *shutdown_rx.borrow() {
            return;
        }
    }
}

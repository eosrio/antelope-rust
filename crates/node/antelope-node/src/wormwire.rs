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
//! consensus writer thread. Dropped events are counted atomically in
//! [`WormDbSinkStats::events_dropped`] with lock-free rate-limited warnings.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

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

/// Default bounded async queue capacity in blocks (`512`).
pub const DEFAULT_QUEUE_CAPACITY: usize = 512;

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
    /// Bounded async event queue capacity in blocks (default `512`).
    pub queue_capacity: usize,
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
        if self.queue_capacity == 0 {
            return Err(WormWireError::InvalidConfig(
                "queue_capacity must be > 0".to_owned(),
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
    /// Total events dropped because the bounded queue (or reversible buffer) was full or closed.
    pub events_dropped: AtomicU64,
    /// Highest / most recent block number pushed to WormDB.
    pub last_pushed_block: AtomicU32,
    /// Cumulative transport, auth, or server error count observed by the worker.
    pub last_error_count: AtomicU64,
}

/// Point-in-time serializable snapshot of [`WormDbSinkStats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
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
    /// Total events dropped due to backpressure.
    pub events_dropped: u64,
    /// Last pushed block number.
    pub last_pushed_block: u32,
    /// Cumulative error count.
    pub last_error_count: u64,
}

impl WormDbSinkStats {
    /// Captures a point-in-time [`WormDbSinkStatsSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> WormDbSinkStatsSnapshot {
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
        }
    }
}

// ============================================================================
// Non-Blocking Push Handle, Cloneable Sender & Background Async Worker
// ============================================================================

/// Cloneable non-blocking enqueue handle for submitting events from the consensus writer
/// thread without holding ownership of the worker's [`JoinHandle`].
#[derive(Clone)]
pub struct WormDbPushSender {
    tx: mpsc::Sender<WormDbPushEvent>,
    stats: Arc<WormDbSinkStats>,
    endpoint: Arc<str>,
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
    /// Attempts to enqueue `event` without ever blocking the caller.
    ///
    /// Returns `true` if queued, or `false` if the bounded queue is full or closed
    /// (incrementing [`WormDbSinkStats::events_dropped`] and emitting a rate-limited warning).
    pub fn try_enqueue(&self, event: WormDbPushEvent) -> bool {
        match self.tx.try_send(event) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                record_drop(&self.stats, &self.endpoint, "queue full");
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                record_drop(&self.stats, &self.endpoint, "worker closed");
                false
            }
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
    /// Never awaits, never acquires blocking locks, and never stalls the consensus writer thread.
    pub fn try_enqueue(&self, event: WormDbPushEvent) -> bool {
        match &self.sender {
            Some(sender) => sender.try_enqueue(event),
            None => {
                self.stats.events_dropped.fetch_add(1, Ordering::Relaxed);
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

fn record_drop(stats: &WormDbSinkStats, endpoint: &str, reason: &'static str) {
    let dropped = stats.events_dropped.fetch_add(1, Ordering::Relaxed) + 1;
    if dropped == 1 || dropped.is_power_of_two() || dropped.is_multiple_of(1_000) {
        tracing::warn!(
            endpoint,
            reason,
            events_dropped = dropped,
            "WormDB push sink dropped event to protect consensus writer"
        );
    }
}

/// Asynchronous WormDB push worker maintaining a persistent WormWire v1 TCP connection
/// with automatic capped exponential backoff reconnect and re-authentication.
pub struct WormDbPushWorker {
    config: WormDbPushConfig,
    rx: mpsc::Receiver<WormDbPushEvent>,
    shutdown_rx: watch::Receiver<bool>,
    stats: Arc<WormDbSinkStats>,
    client: Option<WormWireClient>,
    ever_attempted_connect: bool,
    backoff_ms: u64,
    pending_reversible: BTreeMap<u32, WormDbPushEvent>,
    pending_delivery: VecDeque<WormDbPushEvent>,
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

        let worker = Self {
            config,
            rx,
            shutdown_rx,
            stats: Arc::clone(&stats),
            client: None,
            ever_attempted_connect: false,
            backoff_ms: initial_backoff,
            pending_reversible: BTreeMap::new(),
            pending_delivery: VecDeque::new(),
        };

        let task = tokio::spawn(worker.run());
        let sender = WormDbPushSender {
            tx,
            stats: Arc::clone(&stats),
            endpoint,
        };

        Ok(WormDbPushHandle {
            sender: Some(sender),
            stats,
            shutdown_tx,
            task: Some(task),
        })
    }

    async fn run(mut self) {
        // Eagerly establish the initial WormWire session so telemetry reflects live status
        // even before the first block arrives.
        let _ = self.try_connect_once().await;

        loop {
            // Deliver any queued events from a prior mid-stream disconnect, multi-block
            // LIB flush, or backlog catch-up strictly in FIFO order, coalescing up to
            // `MAX_PIPELINE_BURST_EVENTS` immediately-ready events into one pipelined TCP burst.
            if !self.pending_delivery.is_empty() {
                if !self.ensure_connected_or_shutdown().await {
                    break;
                }
                while self.pending_delivery.len() < MAX_PIPELINE_BURST_EVENTS {
                    match self.rx.try_recv() {
                        Ok(raw) => {
                            let ready = self.resolve_irreversible_gate(raw);
                            self.pending_delivery.extend(ready);
                        }
                        Err(_) => break,
                    }
                }
                let take = self.pending_delivery.len().min(MAX_PIPELINE_BURST_EVENTS);
                let mut batch = Vec::with_capacity(take);
                for _ in 0..take {
                    if let Some(ev) = self.pending_delivery.pop_front() {
                        batch.push(ev);
                    }
                }
                self.deliver_batch_with_retry_stash(batch).await;
                continue;
            }

            // If currently disconnected, wait for reconnect backoff OR shutdown while keeping
            // the bounded channel decoupled from the writer thread.
            if self.client.is_none() {
                if *self.shutdown_rx.borrow() {
                    break;
                }
                if !self.ensure_connected_or_shutdown().await {
                    break;
                }
                continue;
            }

            // Connected and ready for the next queued event.
            let next_event = match self.rx.try_recv() {
                Ok(ev) => Some(ev),
                Err(mpsc::error::TryRecvError::Empty) => {
                    if *self.shutdown_rx.borrow() {
                        // Channel is empty and shutdown was requested: drain complete.
                        None
                    } else {
                        tokio::select! {
                            maybe_ev = self.rx.recv() => maybe_ev,
                            _ = wait_for_shutdown(&mut self.shutdown_rx) => {
                                // Drain any remaining items already buffered in `rx` while healthy.
                                self.rx.try_recv().ok()
                            }
                        }
                    }
                }
                Err(mpsc::error::TryRecvError::Disconnected) => None,
            };

            let Some(raw_event) = next_event else {
                break;
            };

            let ready_events = self.resolve_irreversible_gate(raw_event);
            self.pending_delivery.extend(ready_events);
        }

        self.disconnect();
    }

    /// Processes a single incoming event through the optional `irreversible_only` gate.
    ///
    /// Returns zero or more events ready for immediate transmission to WormDB.
    fn resolve_irreversible_gate(&mut self, mut event: WormDbPushEvent) -> Vec<WormDbPushEvent> {
        if !self.config.irreversible_only {
            return vec![event];
        }

        match event {
            WormDbPushEvent::BlockApplied {
                block_num,
                lib_block_num,
                is_irreversible,
                ..
            } => {
                if is_irreversible || block_num <= lib_block_num {
                    let effective_lib = lib_block_num.max(block_num);
                    let mut out = Vec::new();
                    let prior_keys: Vec<u32> = self
                        .pending_reversible
                        .range(..=block_num)
                        .map(|(&k, _)| k)
                        .collect();
                    for k in prior_keys {
                        if let Some(mut buffered) = self.pending_reversible.remove(&k)
                            && k < block_num
                        {
                            if let WormDbPushEvent::BlockApplied {
                                is_irreversible: ref mut b_irrev,
                                lib_block_num: ref mut b_lib,
                                ..
                            } = buffered
                            {
                                *b_irrev = true;
                                *b_lib = (*b_lib).max(effective_lib);
                            }
                            out.push(buffered);
                        }
                        // Any buffered duplicate at `k == block_num` is discarded so the
                        // authoritative incoming irreversible `BlockApplied` supersedes it.
                    }
                    if let WormDbPushEvent::BlockApplied {
                        is_irreversible: ref mut irrev,
                        lib_block_num: ref mut b_lib,
                        ..
                    } = event
                    {
                        *irrev = true;
                        *b_lib = (*b_lib).max(effective_lib);
                    }
                    out.push(event);
                    out
                } else {
                    if self.pending_reversible.len() >= MAX_IRREVERSIBLE_PENDING_BLOCKS
                        && !self.pending_reversible.contains_key(&block_num)
                        && let Some((oldest_num, _)) = self.pending_reversible.pop_first()
                    {
                        record_drop(
                            &self.stats,
                            &self.config.endpoint,
                            "irreversible buffer full",
                        );
                        tracing::debug!(
                            oldest_block_num = oldest_num,
                            "evicted oldest pending reversible block from WormDB irreversible gate"
                        );
                    }
                    self.pending_reversible.insert(block_num, event);
                    Vec::new()
                }
            }
            WormDbPushEvent::BlockReverted {
                block_num,
                new_head_block_num,
                ..
            } => {
                self.pending_reversible.remove(&block_num);
                // Also prune any stale reversible entries strictly above `new_head_block_num`.
                self.pending_reversible
                    .retain(|&num, _| num <= new_head_block_num);
                // Never forward rollbacks in `irreversible_only` mode because reversible blocks
                // were never pushed to WormDB.
                Vec::new()
            }
            WormDbPushEvent::IrreversibleAdvanced {
                lib_block_num,
                lib_block_id,
                state_commitment,
            } => {
                let mut out = Vec::new();
                let finalized_keys: Vec<u32> = self
                    .pending_reversible
                    .range(..=lib_block_num)
                    .map(|(&k, _)| k)
                    .collect();
                for k in finalized_keys {
                    if let Some(mut buffered) = self.pending_reversible.remove(&k) {
                        let id_mismatch = match &mut buffered {
                            WormDbPushEvent::BlockApplied {
                                block_num,
                                block_id,
                                is_irreversible,
                                lib_block_num: b_lib,
                                ..
                            } => {
                                let mismatch = *block_num == lib_block_num
                                    && !lib_block_id.is_zero()
                                    && *block_id != lib_block_id;
                                *is_irreversible = true;
                                *b_lib = (*b_lib).max(lib_block_num);
                                mismatch
                            }
                            _ => false,
                        };
                        if !id_mismatch {
                            out.push(buffered);
                        }
                    }
                }
                out.push(WormDbPushEvent::IrreversibleAdvanced {
                    lib_block_num,
                    lib_block_id,
                    state_commitment,
                });
                out
            }
        }
    }

    async fn deliver_batch_with_retry_stash(&mut self, batch: Vec<WormDbPushEvent>) {
        if batch.is_empty() {
            return;
        }
        if batch.len() == 1 {
            let mut single = batch;
            if let Some(ev) = single.pop() {
                let _ = self.deliver_with_retry_stash(ev).await;
            }
            return;
        }

        let mut planned_events = Vec::with_capacity(batch.len());
        let mut all_frames = Vec::new();
        for ev in &batch {
            match self.plan_event_frames(ev, &mut all_frames) {
                Ok(plan) => planned_events.push(plan),
                Err(_) => {
                    // Fall back to per-event delivery so only the offending event is skipped
                    // while all valid neighbors in the burst succeed cleanly.
                    for single in batch {
                        if !self.ensure_connected_or_shutdown().await {
                            return;
                        }
                        let _ = self.deliver_with_retry_stash(single).await;
                    }
                    return;
                }
            }
        }

        let responses = {
            let Some(client) = self.client.as_mut() else {
                self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                self.disconnect();
                for ev in batch.into_iter().rev() {
                    self.pending_delivery.push_front(ev);
                }
                return;
            };
            client.send_pipelined(&all_frames).await
        };

        match responses {
            Ok(resps) => {
                let mut cursor = 0usize;
                for plan in planned_events {
                    let end = cursor + plan.ops.len();
                    self.apply_planned_event_responses(&plan, &resps[cursor..end]);
                    cursor = end;
                }
            }
            Err(err) => {
                let stream_broken = self.client.as_ref().is_none_or(WormWireClient::is_poisoned);
                if stream_broken {
                    self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        endpoint = %self.config.endpoint,
                        batch_events = batch.len(),
                        error = %err,
                        "WormDB transport error while pushing pipelined burst; scheduling reconnect"
                    );
                    self.disconnect();
                    for ev in batch.into_iter().rev() {
                        self.pending_delivery.push_front(ev);
                    }
                } else {
                    // Pre-write validation failure (e.g. single oversized frame): deliver one-by-one
                    // so only the invalid event advances with an error.
                    for single in batch {
                        let _ = self.deliver_with_retry_stash(single).await;
                    }
                }
            }
        }
    }

    async fn deliver_with_retry_stash(&mut self, event: WormDbPushEvent) -> bool {
        match self.push_event(&event).await {
            Ok(()) => true,
            Err(err) => {
                self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                // Reconnect and replay ONLY when the TCP stream was broken/poisoned.
                // Non-poisoned errors (outgoing frame > max_frame_bytes, codec error, or
                // cleanly framed server `0x03 ERR`) must NOT trigger an infinite reconnect loop.
                let stream_broken = self.client.as_ref().is_none_or(WormWireClient::is_poisoned);
                if stream_broken {
                    tracing::warn!(
                        endpoint = %self.config.endpoint,
                        error = %err,
                        "WormDB transport error while pushing event; scheduling reconnect"
                    );
                    self.disconnect();
                    self.pending_delivery.push_front(event);
                    false
                } else {
                    tracing::warn!(
                        endpoint = %self.config.endpoint,
                        error = %err,
                        "WormDB rejected event or outgoing frame exceeded ceiling; advancing stream"
                    );
                    true
                }
            }
        }
    }

    async fn ensure_connected_or_shutdown(&mut self) -> bool {
        while self.client.is_none() {
            if *self.shutdown_rx.borrow() {
                return false;
            }
            if self.ever_attempted_connect {
                let delay = Duration::from_millis(self.backoff_ms);
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut self.shutdown_rx) => return false,
                    _ = tokio::time::sleep(delay) => {}
                }
                self.backoff_ms =
                    (self.backoff_ms.saturating_mul(2)).min(self.config.max_backoff_ms);
            }
            if self.try_connect_once().await {
                return true;
            }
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

        let outcome = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut self.shutdown_rx) => return false,
            res = connect_fut => res,
        };

        match outcome {
            Ok((client, auth_sent)) => {
                if auth_sent {
                    self.stats.commands_sent.fetch_add(1, Ordering::Relaxed);
                }
                if is_reconnect {
                    self.stats.reconnects.fetch_add(1, Ordering::Relaxed);
                }
                self.backoff_ms = self.config.initial_backoff_ms;
                self.client = Some(client);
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
                false
            }
        }
    }

    fn disconnect(&mut self) {
        self.client = None;
        self.stats.connected.store(false, Ordering::Relaxed);
    }

    async fn push_event(&mut self, event: &WormDbPushEvent) -> Result<(), WormWireError> {
        let mut frames = Vec::new();
        let plan = self.plan_event_frames(event, &mut frames)?;
        let resps = {
            let client = self.client.as_mut().ok_or(WormWireError::Closed)?;
            client.send_pipelined(&frames).await?
        };
        self.apply_planned_event_responses(&plan, &resps);
        Ok(())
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

    fn apply_planned_event_responses(&self, plan: &PlannedEvent, responses: &[WormWireResponse]) {
        let mut applied_mutations = 0u64;
        let mut applied_actions = 0u64;
        let mut commands_ok = 0u64;
        let mut event_failed = false;

        for (op, resp) in plan.ops.iter().zip(responses.iter()) {
            match op {
                PlannedOp::KvMutation {
                    block_num,
                    key,
                    is_delete,
                } => match resp {
                    WormWireResponse::Ok(_) => {
                        applied_mutations += 1;
                        commands_ok += 1;
                    }
                    WormWireResponse::Value(_) | WormWireResponse::Null if *is_delete => {
                        applied_mutations += 1;
                        commands_ok += 1;
                    }
                    WormWireResponse::Err(msg) => {
                        self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            endpoint = %self.config.endpoint,
                            block_num = *block_num,
                            key = %key,
                            error = %msg,
                            "WormDB rejected KV row mutation; continuing block"
                        );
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
                        event_failed = true;
                    }
                },
                PlannedOp::KvAction { block_num, key } => match resp {
                    WormWireResponse::Ok(_) => {
                        applied_actions += 1;
                        commands_ok += 1;
                    }
                    WormWireResponse::Err(msg) => {
                        self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            endpoint = %self.config.endpoint,
                            block_num = *block_num,
                            key = %key,
                            error = %msg,
                            "WormDB rejected KV action record; continuing block"
                        );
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
                        event_failed = true;
                    }
                },
                PlannedOp::KvWatermark => match resp {
                    WormWireResponse::Ok(_) => commands_ok += 1,
                    WormWireResponse::Err(msg) => {
                        self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            endpoint = %self.config.endpoint,
                            error = %msg,
                            "WormDB rejected watermark SET"
                        );
                        event_failed = true;
                    }
                    other => {
                        self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            endpoint = %self.config.endpoint,
                            response_kind = other.kind_name(),
                            "WormDB returned unexpected response for watermark SET"
                        );
                        event_failed = true;
                    }
                },
                PlannedOp::Pub => match resp {
                    WormWireResponse::Ok(_)
                    | WormWireResponse::Value(_)
                    | WormWireResponse::Null => commands_ok += 1,
                    WormWireResponse::Err(msg) => {
                        self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            endpoint = %self.config.endpoint,
                            error = %msg,
                            "WormDB rejected PUB notification"
                        );
                        event_failed = true;
                    }
                    other => {
                        self.stats.last_error_count.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            endpoint = %self.config.endpoint,
                            response_kind = other.kind_name(),
                            "WormDB returned unexpected response for PUB notification"
                        );
                        event_failed = true;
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
                        event_failed = true;
                    }
                    _ => commands_ok += 1,
                },
            }
        }

        if commands_ok > 0 {
            self.stats
                .commands_sent
                .fetch_add(commands_ok, Ordering::Relaxed);
        }

        if event_failed {
            return;
        }

        match plan.kind {
            PlannedEventKind::BlockApplied {
                block_num,
                do_kv,
                matched_mutations,
                matched_actions,
            } => {
                if !do_kv {
                    applied_mutations = matched_mutations;
                    applied_actions = matched_actions;
                }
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
            }
            PlannedEventKind::BlockReverted { new_head_block_num } => {
                self.stats.reverts_pushed.fetch_add(1, Ordering::Relaxed);
                self.stats
                    .last_pushed_block
                    .store(new_head_block_num, Ordering::Relaxed);
            }
            PlannedEventKind::IrreversibleAdvanced { lib_block_num } => {
                self.stats
                    .last_pushed_block
                    .fetch_max(lib_block_num, Ordering::Relaxed);
            }
        }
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
    },
    KvAction {
        block_num: u32,
        key: String,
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

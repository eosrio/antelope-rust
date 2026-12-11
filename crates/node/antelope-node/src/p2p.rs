//! Antelope Savanna P2P wire protocol (`net_plugin`) and bounded async TCP client.
//!
//! Wire layout matches `AntelopeIO/spring` (`e6a99f68b`):
//! - `plugins/net_plugin/include/eosio/net_plugin/protocol.hpp`
//! - `plugins/net_plugin/net_plugin.cpp`
//! - `libraries/chain/include/eosio/chain/block.hpp` & `transaction.hpp`
//! - `libraries/libfc/include/fc/io/raw.hpp`
//!
//! Security boundary (`SB-06`): every incoming TCP frame length prefix is validated
//! against a strict upper bound (`max_frame_bytes`, default 8 MiB matching Spring's
//! `def_send_buffer_size * 2`) before allocating any buffer, and every socket read
//! / write / connect is bounded by an explicit timeout.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use antelope_primitives::{
    BlockHeader, BlockSlot, Checksum256, CodecError, Extension, FcDecode, FcEncode, FcReader,
    FcWriter, LegacyProducerSchedule, Name, PqQcVoteSignature, SignedBlockHeader,
    TransactionReceipt, WIRE_PQ_KEY_HINT_LEN, WireBlsPublicKey, WireBlsSignature, WirePublicKey,
    WireSignature,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

/// Base constant added to Spring `proto_version_t` (`net_plugin.cpp:251`).
pub const NET_VERSION_BASE: u16 = 0x04b5;

/// Spring `net_version_range`: a `network_version` more than this far above
/// [`NET_VERSION_BASE`] decodes to [`PROTO_VERSION_BASE`] (`to_protocol_version`).
pub const NET_VERSION_RANGE: u16 = 106;

/// Spring `proto_version_t::base`: also what any `network_version` outside
/// `NET_VERSION_BASE..=NET_VERSION_BASE + NET_VERSION_RANGE` decodes to.
pub const PROTO_VERSION_BASE: u16 = 0;

/// Spring `proto_version_t::block_range`: the peer reads our earliest available block number in
/// `notice_message.known_blocks.ids[1]`.
pub const PROTO_VERSION_BLOCK_RANGE: u16 = 8;

/// Spring protocol version introducing Savanna `vote_message` (`net_plugin.cpp:267`).
pub const PROTO_VERSION_SAVANNA: u16 = 9;

/// Spring 1.2.2 Savanna `net_plugin` protocol version (`proto_version_t::gossip_bp_peers`).
///
/// Spring 1.2.2 (Alcor Testnet / Vaulta / EOS mainnet) speaks full Savanna (`vote_message` at v9,
/// `block_notice`/`block_nack` at v10, `gossip_bp_peers` at v11) on protocol version `11`.
/// Advertising `11` avoids Spring 1.2.2's `Local network version different: 11 Remote version: 12`
/// warning while remaining wire-compatible with both v11 and v12 (`trx_notice`) peers (inbound
/// handshakes accept any version in `0..=NET_VERSION_RANGE` and `NetMessage::decode_payload` still
/// decodes variant 13 `TransactionNotice` frames).
pub const PROTO_VERSION_MAX: u16 = 11;

/// Wire `network_version` advertised by this node (`0x04c0` = 1216, matching Spring 1.2.2 v11).
pub const LIGHT_CLIENT_NETWORK_VERSION: u16 = NET_VERSION_BASE + PROTO_VERSION_MAX;

/// Initial exponential reconnect backoff for failed or refused outbound P2P connections (5 s).
pub const DEFAULT_OUTBOUND_RECONNECT_INITIAL_BACKOFF: Duration = Duration::from_secs(5);

/// Maximum capped exponential reconnect backoff for outbound P2P connections (60 s, matching
/// Spring's steady-state connector retry interval).
pub const DEFAULT_OUTBOUND_RECONNECT_MAX_BACKOFF: Duration = Duration::from_secs(60);

/// Deterministic exponential backoff schedule for outbound P2P peer reconnection.
///
/// Failed or refused outbound dials follow `initial -> 2*initial -> 4*initial -> ...` up to `max`
/// (default: `5s -> 10s -> 20s -> 40s -> 60s` cap) with optional deterministic per-node jitter.
/// Calling [`Self::reset`] after a peer completes a valid handshake restores the delay to
/// `initial`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundReconnectBackoff {
    initial: Duration,
    max: Duration,
    current: Duration,
    jitter: Duration,
    consecutive_failures: u32,
}

impl OutboundReconnectBackoff {
    /// Creates a backoff schedule with the default `5s -> 10s -> 20s -> 40s -> 60s` progression
    /// and deterministic per-node `jitter`.
    #[must_use]
    pub fn new(jitter: Duration) -> Self {
        Self::with_bounds(
            DEFAULT_OUTBOUND_RECONNECT_INITIAL_BACKOFF,
            DEFAULT_OUTBOUND_RECONNECT_MAX_BACKOFF,
            jitter,
        )
    }

    /// Creates a backoff schedule with explicit `initial`, `max`, and `jitter` bounds.
    #[must_use]
    pub fn with_bounds(initial: Duration, max: Duration, jitter: Duration) -> Self {
        let clamped_max = max.max(initial);
        Self {
            initial,
            max: clamped_max,
            current: initial,
            jitter,
            consecutive_failures: 0,
        }
    }

    /// Records a failed outbound connection attempt and returns the delay before the next dial.
    pub fn on_failure(&mut self) -> Duration {
        let delay = self.current.saturating_add(self.jitter).min(self.max);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.current = self.current.saturating_mul(2).min(self.max);
        delay
    }

    /// Resets the backoff state back to `initial` after a peer completes a valid handshake.
    pub fn reset(&mut self) {
        self.current = self.initial;
        self.consecutive_failures = 0;
    }

    /// Returns the number of consecutive failed attempts since the last [`Self::reset`].
    #[must_use]
    pub const fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }
}

/// Default maximum incoming P2P frame length (`8 MiB`, matching Spring `def_send_buffer_size * 2`).
pub const DEFAULT_MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Maximum blocks requested in a single `sync_request_message` batch.
pub const DEFAULT_SYNC_BATCH_SIZE: u32 = 250;

/// Most `header_extensions` entries a P2P `signed_block` may carry (PRR-050): the codec's
/// [`antelope_primitives::MAX_HEADER_EXTENSIONS`], so P2P accepts exactly what the block log and
/// SHiP decoders accept.
///
/// Spring only accepts known header extension IDs in strictly ascending order with unique IDs
/// (`block_header.cpp` `validate_and_extract_header_extensions`), so a valid header carries at
/// most a handful. Anything larger is provably invalid and is rejected while decoding, before
/// a vector of up to 1M empty extensions is allocated.
pub const MAX_P2P_HEADER_EXTENSIONS: usize = antelope_primitives::MAX_HEADER_EXTENSIONS;

/// Most `block_extensions` entries a P2P `signed_block` may carry (PRR-050): the codec's
/// [`antelope_primitives::MAX_BLOCK_EXTENSIONS`].
///
/// Spring rejects unknown block extension IDs and repeats of unique ones (`block.cpp`
/// `validate_and_extract_extensions`; today only IDs `2` and `3` exist).
pub const MAX_P2P_BLOCK_EXTENSIONS: usize = antelope_primitives::MAX_BLOCK_EXTENSIONS;

/// Errors raised by the Antelope P2P transport or wire codec.
#[derive(Debug, Error)]
pub enum P2pError {
    /// TCP connect, read, or write failed.
    #[error("P2P I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Socket operation exceeded its configured deadline.
    #[error("P2P operation timed out after {0:?}")]
    Timeout(Duration),
    /// Peer closed the TCP connection cleanly before the expected message arrived.
    #[error("P2P peer closed connection (EOF)")]
    Closed,
    /// Incoming frame length was zero or exceeded the `SB-06` ceiling.
    #[error("P2P frame size {len} out of bounds (max {max})")]
    FrameTooLarge {
        /// Frame length advertised in the 4-byte header.
        len: usize,
        /// Configured `SB-06` maximum frame length.
        max: usize,
    },
    /// `fc::raw` binary decoding failed.
    #[error("P2P wire codec error: {0}")]
    Codec(#[from] CodecError),
    /// Peer disconnected with an explicit `go_away_message`.
    #[error("P2P peer sent go_away: {reason:?} ({detail})")]
    GoAway {
        /// Enumerated Spring `go_away_reason`.
        reason: GoAwayReason,
        /// Human-readable description.
        detail: &'static str,
    },
    /// Peer reported a different `chain_id` than our configured chain specification.
    #[error("P2P chain_id mismatch: expected {expected}, peer reported {actual}")]
    ChainIdMismatch {
        /// Expected chain ID from `--chain-spec`.
        expected: Checksum256,
        /// Chain ID returned in peer's `handshake_message`.
        actual: Checksum256,
    },
    /// Unexpected wire message received during handshake.
    #[error("P2P handshake protocol error: {0}")]
    Protocol(String),
}

/// Spring `eosio::go_away_reason` (`protocol.hpp:38-51`).
///
/// NOTE: `go_away_reason` is an unreflected C++ `enum class` whose underlying type is
/// `int` (`4` bytes LE on wire per `fc/io/raw.hpp:375-384`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoAwayReason {
    /// `0` — no reason.
    NoReason,
    /// `1` — self connection.
    SelfConnect,
    /// `2` — duplicate connection.
    Duplicate,
    /// `3` — wrong chain ID.
    WrongChain,
    /// `4` — incompatible network version.
    WrongVersion,
    /// `5` — irreversible block fork mismatch.
    Forked,
    /// `6` — unlinkable block received.
    Unlinkable,
    /// `7` — invalid transaction.
    BadTransaction,
    /// `8` — invalid block.
    Validation,
    /// `9` — benign timeout / reset condition.
    BenignOther,
    /// `10` — fatal unspecified error.
    FatalOther,
    /// `11` — peer authentication failure.
    Authentication,
    /// Any unrecognized numeric code.
    Unknown(u32),
}

impl GoAwayReason {
    /// Converts a raw 32-bit wire discriminant into [`GoAwayReason`].
    #[must_use]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::NoReason,
            1 => Self::SelfConnect,
            2 => Self::Duplicate,
            3 => Self::WrongChain,
            4 => Self::WrongVersion,
            5 => Self::Forked,
            6 => Self::Unlinkable,
            7 => Self::BadTransaction,
            8 => Self::Validation,
            9 => Self::BenignOther,
            10 => Self::FatalOther,
            11 => Self::Authentication,
            other => Self::Unknown(other),
        }
    }

    /// Converts [`GoAwayReason`] into its raw 32-bit wire discriminant.
    #[must_use]
    pub const fn to_u32(self) -> u32 {
        match self {
            Self::NoReason => 0,
            Self::SelfConnect => 1,
            Self::Duplicate => 2,
            Self::WrongChain => 3,
            Self::WrongVersion => 4,
            Self::Forked => 5,
            Self::Unlinkable => 6,
            Self::BadTransaction => 7,
            Self::Validation => 8,
            Self::BenignOther => 9,
            Self::FatalOther => 10,
            Self::Authentication => 11,
            Self::Unknown(v) => v,
        }
    }

    /// Human-readable description matching Spring `reason_str()`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoReason => "no reason",
            Self::SelfConnect => "self connect",
            Self::Duplicate => "duplicate",
            Self::WrongChain => "wrong chain",
            Self::WrongVersion => "wrong version",
            Self::Forked => "chain is forked",
            Self::Unlinkable => "unlinkable block received",
            Self::BadTransaction => "bad transaction",
            Self::Validation => "invalid block",
            Self::BenignOther => "benign other (e.g. timeout/unknown block)",
            Self::FatalOther => "fatal other",
            Self::Authentication => "authentication failure",
            Self::Unknown(_) => "unknown go_away_reason",
        }
    }
}

/// Spring `eosio::id_list_modes` (`protocol.hpp:83-88`, 4-byte LE C++ enum).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdListMode {
    /// `0` — none.
    None,
    /// `1` — catch_up.
    CatchUp,
    /// `2` — last_irr_catch_up.
    LastIrrCatchUp,
    /// `3` — normal.
    Normal,
    /// Any unrecognized value.
    Unknown(u32),
}

impl IdListMode {
    /// Converts a raw 32-bit wire discriminant into [`IdListMode`].
    #[must_use]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::None,
            1 => Self::CatchUp,
            2 => Self::LastIrrCatchUp,
            3 => Self::Normal,
            other => Self::Unknown(other),
        }
    }

    /// Converts [`IdListMode`] into its raw 32-bit wire discriminant.
    #[must_use]
    pub const fn to_u32(self) -> u32 {
        match self {
            Self::None => 0,
            Self::CatchUp => 1,
            Self::LastIrrCatchUp => 2,
            Self::Normal => 3,
            Self::Unknown(v) => v,
        }
    }
}

/// Spring `eosio::handshake_message` (variant `0`, `protocol.hpp:19-35`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeMessage {
    /// Wire network version (`NET_VERSION_BASE + proto_version`).
    pub network_version: u16,
    /// Target chain ID.
    pub chain_id: Checksum256,
    /// Ephemeral peer node ID (used to detect self-connect / duplicates).
    pub node_id: Checksum256,
    /// Peer authentication public key (empty K1 zeros when unauthenticated).
    pub key: WirePublicKey,
    /// Creation time in nanoseconds since Unix epoch.
    pub time: i64,
    /// Digest of `time` (all zeros when `sig` is empty).
    pub token: Checksum256,
    /// Authentication signature (all zeros when unauthenticated).
    pub sig: WireSignature,
    /// Advertised peer endpoint string (e.g. `antelope-rust:0:blk - <id>`).
    pub p2p_address: String,
    /// Local fork-db root (LIB) block number.
    pub fork_db_root_num: u32,
    /// Local fork-db root (LIB) block ID.
    pub fork_db_root_id: Checksum256,
    /// Local head block number.
    pub fork_db_head_num: u32,
    /// Local head block ID.
    pub fork_db_head_id: Checksum256,
    /// Operating system identifier (must be non-empty).
    pub os: String,
    /// User-agent string.
    pub agent: String,
    /// Handshake generation counter (`1` for initial handshake).
    pub generation: i16,
}

impl HandshakeMessage {
    /// Decodes the Spring `proto_version_t` offset above `NET_VERSION_BASE`, as Spring
    /// `net_plugin_impl::to_protocol_version` does: a version below `NET_VERSION_BASE` or more
    /// than `NET_VERSION_RANGE` above it is [`PROTO_VERSION_BASE`].
    #[must_use]
    pub const fn protocol_version(&self) -> u16 {
        if self.network_version < NET_VERSION_BASE {
            return PROTO_VERSION_BASE;
        }
        let v = self.network_version - NET_VERSION_BASE;
        if v > NET_VERSION_RANGE {
            PROTO_VERSION_BASE
        } else {
            v
        }
    }

    /// Constructs an unauthenticated blocks-only (`:blk`) Savanna handshake.
    #[must_use]
    pub fn new_light_client(
        chain_id: Checksum256,
        node_id: Checksum256,
        fork_db_root_num: u32,
        fork_db_root_id: Checksum256,
        fork_db_head_num: u32,
        fork_db_head_id: Checksum256,
        generation: i16,
    ) -> Self {
        Self::new_with_mode(
            chain_id,
            node_id,
            fork_db_root_num,
            fork_db_root_id,
            fork_db_head_num,
            fork_db_head_id,
            generation,
            true,
        )
    }

    /// Constructs a full-node Savanna handshake (no `:blk` suffix) so Spring `net_plugin` peers
    /// relay live `signed_block`, `vote_message`, and mempool `packed_transaction` frames.
    #[must_use]
    pub fn new_full_node(
        chain_id: Checksum256,
        node_id: Checksum256,
        fork_db_root_num: u32,
        fork_db_root_id: Checksum256,
        fork_db_head_num: u32,
        fork_db_head_id: Checksum256,
        generation: i16,
    ) -> Self {
        Self::new_with_mode(
            chain_id,
            node_id,
            fork_db_root_num,
            fork_db_root_id,
            fork_db_head_num,
            fork_db_head_id,
            generation,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_with_mode(
        chain_id: Checksum256,
        node_id: Checksum256,
        fork_db_root_num: u32,
        fork_db_root_id: Checksum256,
        fork_db_head_num: u32,
        fork_db_head_id: Checksum256,
        generation: i16,
        blocks_only: bool,
    ) -> Self {
        let now_ns = current_unix_ns();
        let short_id = &hex::encode(node_id.as_bytes())[..7];
        let (p2p_address, agent) = if blocks_only {
            // `:blk` requests a blocks-only stream so peers skip mempool tx traffic
            // while still honoring `sync_request_message` (net_plugin.cpp:3501, 3836).
            (
                format!("antelope-rust:0:blk - {short_id}"),
                "antelope-rust-light-client".to_owned(),
            )
        } else {
            (
                format!("antelope-rust:0 - {short_id}"),
                "antelope-rust".to_owned(),
            )
        };
        Self {
            network_version: LIGHT_CLIENT_NETWORK_VERSION,
            chain_id,
            node_id,
            key: WirePublicKey::K1([0u8; 33]),
            time: now_ns,
            token: Checksum256::ZERO,
            sig: WireSignature::K1([0u8; 65]),
            p2p_address,
            fork_db_root_num,
            fork_db_root_id,
            fork_db_head_num,
            fork_db_head_id,
            os: std::env::consts::OS.to_owned(),
            agent,
            generation,
        }
    }
}

impl FcEncode for HandshakeMessage {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.network_version.fc_encode(writer)?;
        self.chain_id.fc_encode(writer)?;
        self.node_id.fc_encode(writer)?;
        self.key.fc_encode(writer)?;
        self.time.fc_encode(writer)?;
        self.token.fc_encode(writer)?;
        self.sig.fc_encode(writer)?;
        self.p2p_address.fc_encode(writer)?;
        self.fork_db_root_num.fc_encode(writer)?;
        self.fork_db_root_id.fc_encode(writer)?;
        self.fork_db_head_num.fc_encode(writer)?;
        self.fork_db_head_id.fc_encode(writer)?;
        self.os.fc_encode(writer)?;
        self.agent.fc_encode(writer)?;
        self.generation.fc_encode(writer)
    }
}

impl FcDecode for HandshakeMessage {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            network_version: u16::fc_decode(reader)?,
            chain_id: Checksum256::fc_decode(reader)?,
            node_id: Checksum256::fc_decode(reader)?,
            key: WirePublicKey::fc_decode(reader)?,
            time: i64::fc_decode(reader)?,
            token: Checksum256::fc_decode(reader)?,
            sig: WireSignature::fc_decode(reader)?,
            p2p_address: String::fc_decode(reader)?,
            fork_db_root_num: u32::fc_decode(reader)?,
            fork_db_root_id: Checksum256::fc_decode(reader)?,
            fork_db_head_num: u32::fc_decode(reader)?,
            fork_db_head_id: Checksum256::fc_decode(reader)?,
            os: String::fc_decode(reader)?,
            agent: String::fc_decode(reader)?,
            generation: i16::fc_decode(reader)?,
        })
    }
}

/// Spring `eosio::chain_size_message` (variant `1`, `protocol.hpp:12-17`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainSizeMessage {
    /// Peer's last irreversible block number.
    pub last_irreversible_block_num: u32,
    /// Peer's last irreversible block ID.
    pub last_irreversible_block_id: Checksum256,
    /// Peer's head block number.
    pub head_num: u32,
    /// Peer's head block ID.
    pub head_id: Checksum256,
}

impl FcEncode for ChainSizeMessage {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.last_irreversible_block_num.fc_encode(writer)?;
        self.last_irreversible_block_id.fc_encode(writer)?;
        self.head_num.fc_encode(writer)?;
        self.head_id.fc_encode(writer)
    }
}

impl FcDecode for ChainSizeMessage {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            last_irreversible_block_num: u32::fc_decode(reader)?,
            last_irreversible_block_id: Checksum256::fc_decode(reader)?,
            head_num: u32::fc_decode(reader)?,
            head_id: Checksum256::fc_decode(reader)?,
        })
    }
}

/// Spring `eosio::go_away_message` (variant `2`, `protocol.hpp:71-74`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GoAwayMessage {
    /// Reason code (4-byte LE C++ enum).
    pub reason: GoAwayReason,
    /// Node ID (used for duplicate-connection resolution).
    pub node_id: Checksum256,
}

impl FcEncode for GoAwayMessage {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.reason.to_u32().fc_encode(writer)?;
        self.node_id.fc_encode(writer)
    }
}

impl FcDecode for GoAwayMessage {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            reason: GoAwayReason::from_u32(u32::fc_decode(reader)?),
            node_id: Checksum256::fc_decode(reader)?,
        })
    }
}

/// Spring `eosio::time_message` (variant `3`, `protocol.hpp:76-81`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TimeMessage {
    /// Origin timestamp in nanoseconds.
    pub org: i64,
    /// Receive timestamp in nanoseconds.
    pub rec: i64,
    /// Transmit timestamp in nanoseconds.
    pub xmt: i64,
    /// Destination timestamp in nanoseconds.
    pub dst: i64,
}

impl FcEncode for TimeMessage {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.org.fc_encode(writer)?;
        self.rec.fc_encode(writer)?;
        self.xmt.fc_encode(writer)?;
        self.dst.fc_encode(writer)
    }
}

impl FcDecode for TimeMessage {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            org: i64::fc_decode(reader)?,
            rec: i64::fc_decode(reader)?,
            xmt: i64::fc_decode(reader)?,
            dst: i64::fc_decode(reader)?,
        })
    }
}

/// Spring `eosio::select_ids<fc::sha256>` (`protocol.hpp:100-111`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectIds {
    /// Mode discriminant (4-byte LE C++ enum).
    pub mode: IdListMode,
    /// Pending count.
    pub pending: u32,
    /// Ordered ID list.
    pub ids: Vec<Checksum256>,
}

impl Default for SelectIds {
    fn default() -> Self {
        Self {
            mode: IdListMode::None,
            pending: 0,
            ids: Vec::new(),
        }
    }
}

impl FcEncode for SelectIds {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.mode.to_u32().fc_encode(writer)?;
        self.pending.fc_encode(writer)?;
        self.ids.fc_encode(writer)
    }
}

impl FcDecode for SelectIds {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            mode: IdListMode::from_u32(u32::fc_decode(reader)?),
            pending: u32::fc_decode(reader)?,
            ids: Vec::<Checksum256>::fc_decode(reader)?,
        })
    }
}

/// Spring `eosio::notice_message` (variant `4`, `protocol.hpp:113-117`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NoticeMessage {
    /// Known transaction IDs.
    pub known_trx: SelectIds,
    /// Known block IDs.
    pub known_blocks: SelectIds,
}

impl FcEncode for NoticeMessage {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.known_trx.fc_encode(writer)?;
        self.known_blocks.fc_encode(writer)
    }
}

impl FcDecode for NoticeMessage {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            known_trx: SelectIds::fc_decode(reader)?,
            known_blocks: SelectIds::fc_decode(reader)?,
        })
    }
}

/// Spring `eosio::request_message` (variant `5`, `protocol.hpp:119-123`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RequestMessage {
    /// Requested transaction IDs.
    pub req_trx: SelectIds,
    /// Requested block IDs.
    pub req_blocks: SelectIds,
}

impl FcEncode for RequestMessage {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.req_trx.fc_encode(writer)?;
        self.req_blocks.fc_encode(writer)
    }
}

impl FcDecode for RequestMessage {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            req_trx: SelectIds::fc_decode(reader)?,
            req_blocks: SelectIds::fc_decode(reader)?,
        })
    }
}

/// Spring `eosio::sync_request_message` (variant `6`, `protocol.hpp:125-128`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncRequestMessage {
    /// Inclusive first block number to fetch.
    pub start_block: u32,
    /// Inclusive last block number to fetch (`0` cancels pending sync).
    pub end_block: u32,
}

impl FcEncode for SyncRequestMessage {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.start_block.fc_encode(writer)?;
        self.end_block.fc_encode(writer)
    }
}

impl FcDecode for SyncRequestMessage {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            start_block: u32::fc_decode(reader)?,
            end_block: u32::fc_decode(reader)?,
        })
    }
}

/// Antelope P2P / RPC representation of Spring `eosio::chain::signed_block` (variant `7`, `block.hpp:95-146`).
///
/// Decodes the full [`SignedBlockHeader`], all [`TransactionReceipt`] entries (so the
/// light client can verify `header.transaction_mroot`), and trailing `block_extensions`
/// (`additional_block_signatures_extension` and `quorum_certificate_extension`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBlock {
    /// Consensus block header plus producer signature.
    pub header: SignedBlockHeader,
    /// Number of transaction receipts present in the block body.
    pub transaction_count: u32,
    /// Decoded transaction receipts when full block body is present (`Some` on P2P
    /// `signed_block` and RPC `get_raw_block`; `None` on header-only RPC responses).
    pub transactions: Option<Vec<TransactionReceipt>>,
    /// Trailing `block_extensions` (`ID 2 = additional_block_signatures`, `ID 3 = quorum_certificate`).
    pub block_extensions: Vec<Extension>,
}

impl SignedBlock {
    /// Converts a canonical [`antelope_primitives::SignedBlock`] into a P2P [`SignedBlock`].
    #[must_use]
    pub fn from_primitives(sb: antelope_primitives::SignedBlock) -> Self {
        let transaction_count = u32::try_from(sb.transactions.len()).unwrap_or(u32::MAX);
        Self {
            header: sb.signed_header,
            transaction_count,
            transactions: Some(sb.transactions),
            block_extensions: sb.block_extensions,
        }
    }

    /// Converts `self` into a canonical [`antelope_primitives::SignedBlock`] when full
    /// transaction receipts are present.
    #[must_use]
    pub fn to_primitives(&self) -> Option<antelope_primitives::SignedBlock> {
        self.transactions
            .as_ref()
            .map(|txs| antelope_primitives::SignedBlock {
                signed_header: self.header.clone(),
                transactions: txs.clone(),
                block_extensions: self.block_extensions.clone(),
            })
    }

    /// Returns the block number (`num_from_id(previous) + 1`).
    #[must_use]
    pub const fn block_num(&self) -> u32 {
        self.header.block_num()
    }

    /// Computes the consensus block ID (`header.block_id()`).
    pub fn block_id(&self) -> Result<Checksum256, CodecError> {
        self.header.block_id()
    }

    /// Computes `transaction_mroot` over `self.transactions` via
    /// [`antelope_primitives::SignedBlock::compute_transaction_mroot`] when receipts are present.
    pub fn compute_transaction_mroot(&self) -> Result<Option<Checksum256>, CodecError> {
        match self.to_primitives() {
            Some(prim) => prim.compute_transaction_mroot().map(Some),
            None => Ok(None),
        }
    }

    /// Verifies that `compute_transaction_mroot()` matches `self.header.header.transaction_mroot`
    /// whenever full transaction receipts are present.
    pub fn verify_transaction_mroot(&self) -> Result<(), CodecError> {
        if let Some(computed) = self.compute_transaction_mroot()?
            && computed != self.header.header.transaction_mroot
        {
            return Err(CodecError::InvalidValue {
                reason: "signed_block transaction_mroot does not match transaction receipts",
            });
        }
        Ok(())
    }
}

impl FcEncode for SignedBlock {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        let Some(txs) = self.transactions.as_ref() else {
            return Err(CodecError::InvalidValue {
                reason: "cannot fc_encode SignedBlock without full transaction receipts",
            });
        };
        self.header.fc_encode(writer)?;
        txs.fc_encode(writer)?;
        self.block_extensions.fc_encode(writer)
    }
}

/// Decodes an `fc::raw` `vector<extension>` whose element count must not exceed `cap`. The
/// count is checked before any element is decoded or allocated.
fn decode_capped_extensions(
    reader: &mut FcReader<'_>,
    cap: usize,
) -> Result<Vec<Extension>, CodecError> {
    let len = reader.read_varuint32()? as usize;
    if len > cap {
        return Err(CodecError::ArrayTooLarge { len });
    }
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        out.push(Extension::fc_decode(reader)?);
    }
    Ok(out)
}

/// Decodes a [`SignedBlockHeader`] field by field (same layout as its `FcDecode`) with
/// `header_extensions` capped at [`MAX_P2P_HEADER_EXTENSIONS`].
fn decode_capped_signed_block_header(
    reader: &mut FcReader<'_>,
) -> Result<SignedBlockHeader, CodecError> {
    let header = BlockHeader {
        timestamp: BlockSlot::fc_decode(reader)?,
        producer: Name::fc_decode(reader)?,
        confirmed: u16::fc_decode(reader)?,
        previous: Checksum256::fc_decode(reader)?,
        transaction_mroot: Checksum256::fc_decode(reader)?,
        action_mroot: Checksum256::fc_decode(reader)?,
        schedule_version: u32::fc_decode(reader)?,
        new_producers: Option::<LegacyProducerSchedule>::fc_decode(reader)?,
        header_extensions: decode_capped_extensions(reader, MAX_P2P_HEADER_EXTENSIONS)?,
    };
    Ok(SignedBlockHeader {
        header,
        producer_signature: WireSignature::fc_decode(reader)?,
    })
}

impl FcDecode for SignedBlock {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let header = decode_capped_signed_block_header(reader)?;
        let transactions = Vec::<TransactionReceipt>::fc_decode(reader)?;
        let transaction_count =
            u32::try_from(transactions.len()).map_err(|_| CodecError::ArrayTooLarge {
                len: transactions.len(),
            })?;
        let block_extensions = decode_capped_extensions(reader, MAX_P2P_BLOCK_EXTENSIONS)?;
        Ok(Self {
            header,
            transaction_count,
            transactions: Some(transactions),
            block_extensions,
        })
    }
}

/// Id and number of the block in a `signed_block` frame body (the bytes after the variant
/// tag), from its header alone: the receipts and block extensions are never decoded. Spring
/// `connection::process_next_block_message` unpacks only the `block_header` this way to drop a
/// block it already has, or one at or below its fork database root, before unpacking the
/// body. `None` when the header does not decode or its id cannot be computed.
pub(crate) fn peek_signed_block_header(body: &[u8]) -> Option<(Checksum256, u32)> {
    let mut reader = FcReader::new(body);
    let header = decode_capped_signed_block_header(&mut reader).ok()?.header;
    Some((header.block_id().ok()?, header.block_num()))
}

/// Canonical `fc::raw` bytes of a `signed_block` decoded from a `net_message` frame body.
///
/// The decoder accepts what Spring's `fc::raw::unpack` accepts, including non-canonical
/// `varuint32` encodings (an over-long tag, vector length or variant index), so the wire bytes
/// of a valid block are not always the bytes Spring would produce for it. The raw block the node
/// stores (block log, state history, fork database) and relays to peers must be the encoding of
/// what was decoded, so it is re-packed here, as Spring re-packs the `signed_block` it unpacked
/// before storing or relaying it. Returns the canonical bytes and whether the wire body differed.
pub fn canonical_signed_block_bytes(
    wire_body: &[u8],
    block: &SignedBlock,
) -> Result<(Vec<u8>, bool), CodecError> {
    let mut w = FcWriter::new();
    block.fc_encode(&mut w)?;
    let canonical = w.into_bytes();
    let differed = canonical.as_slice() != wire_body;
    Ok((canonical, differed))
}

/// Spring `eosio::chain::vote_message` (variant `9`, `vote_message.hpp:15-29`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoteMessage {
    /// Voted block ID.
    pub block_id: Checksum256,
    /// `true` for strong vote, `false` for weak vote.
    pub strong: bool,
    /// Finalizer BLS12-381 G1 public key.
    pub finalizer_key: WireBlsPublicKey,
    /// Finalizer BLS12-381 G2 signature.
    pub sig: WireBlsSignature,
}

impl FcDecode for VoteMessage {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            block_id: Checksum256::fc_decode(reader)?,
            strong: reader.read_bool()?,
            finalizer_key: WireBlsPublicKey::fc_decode(reader)?,
            sig: WireBlsSignature::fc_decode(reader)?,
        })
    }
}

/// Post-quantum Savanna finalizer vote gossip message (variant `14`, gated strictly on
/// `PQ_SAVANNA_FINALITY`; never emitted or accepted on classical Spring chains).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WirePqVoteMessage {
    /// Voted block ID.
    pub block_id: Checksum256,
    /// `true` for strong vote (`strong_digest`), `false` for weak vote (`strong_digest || "WEAK"`).
    pub strong: bool,
    /// `SHA-256(finalizer_public_key_bytes)` identifying the signing finalizer in active/pending PQ policy.
    pub key_hint: [u8; WIRE_PQ_KEY_HINT_LEN],
    /// Tagged PQ (or transition BLS) vote signature payload.
    pub signature: PqQcVoteSignature,
}

impl From<antelope_finality::PqVoteMessage> for WirePqVoteMessage {
    fn from(vote: antelope_finality::PqVoteMessage) -> Self {
        Self {
            block_id: vote.block_id,
            strong: vote.strong,
            key_hint: vote.key_hint,
            signature: vote.signature,
        }
    }
}

impl From<WirePqVoteMessage> for antelope_finality::PqVoteMessage {
    fn from(vote: WirePqVoteMessage) -> Self {
        Self {
            block_id: vote.block_id,
            strong: vote.strong,
            key_hint: vote.key_hint,
            signature: vote.signature,
        }
    }
}

impl FcEncode for WirePqVoteMessage {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.block_id.fc_encode(writer)?;
        self.strong.fc_encode(writer)?;
        writer.write_raw(&self.key_hint);
        self.signature.fc_encode(writer)
    }
}

impl FcDecode for WirePqVoteMessage {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let block_id = Checksum256::fc_decode(reader)?;
        let strong = reader.read_bool()?;
        let hint_bytes = reader.read_exact(WIRE_PQ_KEY_HINT_LEN)?;
        let mut key_hint = [0u8; WIRE_PQ_KEY_HINT_LEN];
        key_hint.copy_from_slice(hint_bytes);
        let signature = PqQcVoteSignature::fc_decode(reader)?;
        Ok(Self {
            block_id,
            strong,
            key_hint,
            signature,
        })
    }
}

/// Complete Spring `eosio::net_message` variant (`protocol.hpp:170-202`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetMessage {
    /// Variant `0`.
    Handshake(Box<HandshakeMessage>),
    /// Variant `1`.
    ChainSize(ChainSizeMessage),
    /// Variant `2`.
    GoAway(GoAwayMessage),
    /// Variant `3`.
    Time(TimeMessage),
    /// Variant `4`.
    Notice(NoticeMessage),
    /// Variant `5`.
    Request(RequestMessage),
    /// Variant `6`.
    SyncRequest(SyncRequestMessage),
    /// Variant `7`.
    SignedBlock(Box<SignedBlock>),
    /// Variant `8` (payload byte count only — skipped by light client).
    PackedTransaction {
        /// Raw payload size in bytes.
        raw_len: usize,
    },
    /// Variant `9` (Savanna finalizer vote).
    Vote(Box<VoteMessage>),
    /// Variant `10`.
    BlockNack {
        /// Nack'd block ID.
        id: Checksum256,
    },
    /// Variant `11`.
    BlockNotice {
        /// Parent block ID.
        previous: Checksum256,
        /// Announced block ID.
        id: Checksum256,
    },
    /// Variant `12` (payload byte count only — ignored by light client).
    GossipBpPeers {
        /// Raw payload size in bytes.
        raw_len: usize,
    },
    /// Variant `13`.
    TransactionNotice {
        /// Announced transaction ID.
        id: Checksum256,
    },
    /// Variant `14` (Post-Quantum Savanna finalizer vote, strictly gated on `PQ_SAVANNA_FINALITY`).
    PqVote(Box<WirePqVoteMessage>),
    /// Negotiated native topology telemetry (variant 15).
    TopologyReport(Box<crate::topology::wire::WireSignedTopologyReport>),
}

pub(crate) fn advertise_extensions(agent: &mut String, topology: bool, bp: bool) {
    agent.push_str(match (topology, bp) {
        (true, true) => " (+topo1,bpauth1)",
        (true, false) => " (+topo1)",
        (false, true) => " (+bpauth1)",
        (false, false) => "",
    });
}

impl NetMessage {
    /// Encodes `self` into an `fc::raw` payload (without the 4-byte TCP length prefix).
    pub fn encode_payload(&self) -> Result<Vec<u8>, CodecError> {
        let mut w = FcWriter::new();
        match self {
            Self::Handshake(m) => {
                w.write_varuint32(0);
                m.fc_encode(&mut w)?;
            }
            Self::ChainSize(m) => {
                w.write_varuint32(1);
                m.fc_encode(&mut w)?;
            }
            Self::GoAway(m) => {
                w.write_varuint32(2);
                m.fc_encode(&mut w)?;
            }
            Self::Time(m) => {
                w.write_varuint32(3);
                m.fc_encode(&mut w)?;
            }
            Self::Notice(m) => {
                w.write_varuint32(4);
                m.fc_encode(&mut w)?;
            }
            Self::Request(m) => {
                w.write_varuint32(5);
                m.fc_encode(&mut w)?;
            }
            Self::SyncRequest(m) => {
                w.write_varuint32(6);
                m.fc_encode(&mut w)?;
            }
            Self::BlockNack { id } => {
                w.write_varuint32(10);
                id.fc_encode(&mut w)?;
            }
            Self::BlockNotice { previous, id } => {
                w.write_varuint32(11);
                previous.fc_encode(&mut w)?;
                id.fc_encode(&mut w)?;
            }
            Self::TransactionNotice { id } => {
                w.write_varuint32(13);
                id.fc_encode(&mut w)?;
            }
            Self::PqVote(m) => {
                w.write_varuint32(14);
                m.fc_encode(&mut w)?;
            }
            Self::TopologyReport(report) => {
                w.write_varuint32(15);
                report.fc_encode(&mut w)?;
            }
            Self::SignedBlock(_)
            | Self::PackedTransaction { .. }
            | Self::Vote(_)
            | Self::GossipBpPeers { .. } => {
                return Err(CodecError::InvalidValue {
                    reason: "light client does not encode outbound block/trx/vote/gossip messages",
                });
            }
        }
        Ok(w.into_bytes())
    }

    pub(crate) fn encode_topology_frame(
        report: &crate::topology::wire::WireSignedTopologyReport,
    ) -> Result<Vec<u8>, CodecError> {
        let mut body = FcWriter::new();
        body.write_varuint32(15);
        report.fc_encode(&mut body)?;
        let payload = body.into_bytes();
        if payload.len() > crate::topology::wire::MAX_TOPOLOGY_REPORT_BYTES {
            return Err(CodecError::InvalidValue {
                reason: "oversized topology report",
            });
        }
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(&payload);
        Ok(frame)
    }

    /// Called after a full-node session has negotiated +topo1 and passed admission.
    /// The generic decoder and initial handshake never accept this extension.
    pub(crate) fn decode_negotiated_topology(payload: &[u8]) -> Result<Self, CodecError> {
        if payload.first() != Some(&15)
            || payload.len() > crate::topology::wire::MAX_TOPOLOGY_REPORT_BYTES
        {
            return Err(CodecError::InvalidValue {
                reason: "invalid topology envelope",
            });
        }
        let report = crate::topology::wire::WireSignedTopologyReport::from_fc_bytes(&payload[1..])?;
        Ok(Self::TopologyReport(Box::new(report)))
    }

    /// Reads only the `net_message` variant tag of a frame payload, exactly as
    /// [`Self::decode_payload`] would (`varuint32`, including non-canonical encodings), without
    /// decoding the body. Returns the tag and the number of payload bytes it occupies (1 when
    /// canonical, up to 5 when not), so the body starts at `payload[tag_len..]`; `None` if the
    /// payload is too short to hold a tag.
    #[must_use]
    pub fn peek_payload_tag(payload: &[u8]) -> Option<(u32, usize)> {
        let mut reader = FcReader::new(payload);
        let tag = reader.read_varuint32().ok()?;
        Some((tag, payload.len() - reader.remaining()))
    }

    /// Decodes a single `net_message` frame payload (without the 4-byte TCP length prefix).
    pub fn decode_payload(payload: &[u8]) -> Result<Self, CodecError> {
        let mut reader = FcReader::new(payload);
        let tag = reader.read_varuint32()?;
        let msg = match tag {
            0 => Self::Handshake(Box::new(HandshakeMessage::fc_decode(&mut reader)?)),
            1 => Self::ChainSize(ChainSizeMessage::fc_decode(&mut reader)?),
            2 => Self::GoAway(GoAwayMessage::fc_decode(&mut reader)?),
            3 => Self::Time(TimeMessage::fc_decode(&mut reader)?),
            4 => Self::Notice(NoticeMessage::fc_decode(&mut reader)?),
            5 => Self::Request(RequestMessage::fc_decode(&mut reader)?),
            6 => Self::SyncRequest(SyncRequestMessage::fc_decode(&mut reader)?),
            7 => Self::SignedBlock(Box::new(SignedBlock::fc_decode(&mut reader)?)),
            8 => {
                let raw_len = reader.remaining();
                let _ = reader.read_exact(raw_len)?;
                Self::PackedTransaction { raw_len }
            }
            9 => Self::Vote(Box::new(VoteMessage::fc_decode(&mut reader)?)),
            10 => Self::BlockNack {
                id: Checksum256::fc_decode(&mut reader)?,
            },
            11 => Self::BlockNotice {
                previous: Checksum256::fc_decode(&mut reader)?,
                id: Checksum256::fc_decode(&mut reader)?,
            },
            12 => {
                let raw_len = reader.remaining();
                let _ = reader.read_exact(raw_len)?;
                Self::GossipBpPeers { raw_len }
            }
            13 => Self::TransactionNotice {
                id: Checksum256::fc_decode(&mut reader)?,
            },
            14 => Self::PqVote(Box::new(WirePqVoteMessage::fc_decode(&mut reader)?)),
            other => {
                return Err(CodecError::InvalidVariantTag {
                    kind: "net_message",
                    tag: other,
                });
            }
        };

        if reader.remaining() != 0 {
            return Err(CodecError::TrailingBytes {
                kind: "net_message",
                remaining: reader.remaining(),
            });
        }
        Ok(msg)
    }
}

static EPHEMERAL_NODE_ID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Generates a fresh non-zero ephemeral 32-byte `node_id` without external RNG crates.
#[must_use]
pub fn generate_ephemeral_node_id(chain_id: Checksum256, peer_addr: &str) -> Checksum256 {
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = EPHEMERAL_NODE_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut h = Sha256::new();
    h.update(b"antelope-rust-p2p-node-id-v1");
    h.update(chain_id.as_bytes());
    h.update(peer_addr.as_bytes());
    h.update(std::process::id().to_le_bytes());
    h.update(now_ns.to_le_bytes());
    h.update(seq.to_le_bytes());
    let digest: [u8; 32] = h.finalize().into();
    Checksum256::from(digest)
}

/// Bounded async Antelope P2P TCP client.
pub struct P2pClient {
    stream: TcpStream,
    peer_addr: String,
    node_id: Checksum256,
    max_frame_bytes: usize,
    handshake_generation: i16,
    blocks_only: bool,
    topology_enabled: bool,
    bp_enabled: bool,
}

impl P2pClient {
    /// Connects to a public Antelope P2P peer (`host:port`) in blocks-only (`:blk`) light-client
    /// mode with explicit connect timeout and strict `SB-06` incoming frame size ceiling.
    pub async fn connect(
        peer_addr: &str,
        chain_id: Checksum256,
        connect_timeout: Duration,
        max_frame_bytes: usize,
    ) -> Result<Self, P2pError> {
        Self::connect_with_mode(peer_addr, chain_id, connect_timeout, max_frame_bytes, true).await
    }

    /// Connects to an Antelope P2P peer in full-node mode (receiving `signed_block`,
    /// `vote_message`, and mempool `packed_transaction` frames).
    pub async fn connect_full_node(
        peer_addr: &str,
        chain_id: Checksum256,
        connect_timeout: Duration,
        max_frame_bytes: usize,
    ) -> Result<Self, P2pError> {
        let node_id = generate_ephemeral_node_id(chain_id, peer_addr);
        Self::connect_with_mode_and_node_id(
            peer_addr,
            node_id,
            connect_timeout,
            max_frame_bytes,
            false,
        )
        .await
    }

    /// Connects to an Antelope P2P peer in full-node mode advertising an explicit local `node_id`
    /// (shared with [`crate::p2p_server::P2pServer`] for unified inbound/outbound deduplication
    /// and self-connect detection).
    pub async fn connect_full_node_with_node_id(
        peer_addr: &str,
        node_id: Checksum256,
        connect_timeout: Duration,
        max_frame_bytes: usize,
    ) -> Result<Self, P2pError> {
        Self::connect_with_mode_and_node_id(
            peer_addr,
            node_id,
            connect_timeout,
            max_frame_bytes,
            false,
        )
        .await
    }

    async fn connect_with_mode(
        peer_addr: &str,
        chain_id: Checksum256,
        connect_timeout: Duration,
        max_frame_bytes: usize,
        blocks_only: bool,
    ) -> Result<Self, P2pError> {
        let node_id = generate_ephemeral_node_id(chain_id, peer_addr);
        Self::connect_with_mode_and_node_id(
            peer_addr,
            node_id,
            connect_timeout,
            max_frame_bytes,
            blocks_only,
        )
        .await
    }

    async fn connect_with_mode_and_node_id(
        peer_addr: &str,
        node_id: Checksum256,
        connect_timeout: Duration,
        max_frame_bytes: usize,
        blocks_only: bool,
    ) -> Result<Self, P2pError> {
        let stream = tokio::time::timeout(connect_timeout, TcpStream::connect(peer_addr))
            .await
            .map_err(|_| P2pError::Timeout(connect_timeout))??;
        let _ = stream.set_nodelay(true);
        Ok(Self {
            stream,
            peer_addr: peer_addr.to_owned(),
            node_id,
            max_frame_bytes,
            handshake_generation: 0,
            blocks_only,
            topology_enabled: false,
            bp_enabled: false,
        })
    }

    pub(crate) fn set_frame_limit(&mut self, max: usize) {
        self.max_frame_bytes = max;
    }
    pub(crate) fn enable_bp_auth(&mut self) {
        self.bp_enabled = !self.blocks_only;
    }

    pub(crate) fn enable_topology(&mut self) {
        self.topology_enabled = !self.blocks_only;
    }

    /// Returns the connected peer address string.
    #[must_use]
    pub fn peer_addr(&self) -> &str {
        &self.peer_addr
    }

    /// Returns the resolved remote TCP [`SocketAddr`] of the connected peer, if available.
    #[must_use]
    pub fn peer_socket_addr(&self) -> Option<SocketAddr> {
        self.stream.peer_addr().ok()
    }

    /// Sends a Spring `go_away_message` (variant `2`) with `reason` and our local `node_id`.
    pub async fn send_go_away(
        &mut self,
        reason: GoAwayReason,
        write_timeout: Duration,
    ) -> Result<(), P2pError> {
        self.send_message(
            &NetMessage::GoAway(GoAwayMessage {
                reason,
                node_id: self.node_id,
            }),
            write_timeout,
        )
        .await
    }

    /// Sends one length-prefixed `net_message` frame (`[u32 LE len][payload]`).
    pub async fn send_message(
        &mut self,
        msg: &NetMessage,
        write_timeout: Duration,
    ) -> Result<(), P2pError> {
        let payload = msg.encode_payload()?;
        if payload.is_empty() || payload.len() > self.max_frame_bytes {
            return Err(P2pError::FrameTooLarge {
                len: payload.len(),
                max: self.max_frame_bytes,
            });
        }
        let len_u32 = u32::try_from(payload.len()).map_err(|_| P2pError::FrameTooLarge {
            len: payload.len(),
            max: self.max_frame_bytes,
        })?;
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&len_u32.to_le_bytes());
        frame.extend_from_slice(&payload);

        tokio::time::timeout(write_timeout, self.stream.write_all(&frame))
            .await
            .map_err(|_| P2pError::Timeout(write_timeout))??;
        tokio::time::timeout(write_timeout, self.stream.flush())
            .await
            .map_err(|_| P2pError::Timeout(write_timeout))??;
        Ok(())
    }

    /// Receives and decodes the next `net_message` frame with strict `SB-06` bounds.
    pub async fn recv_message(&mut self, read_timeout: Duration) -> Result<NetMessage, P2pError> {
        let mut hdr = [0u8; 4];
        match tokio::time::timeout(read_timeout, self.stream.read_exact(&mut hdr)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(P2pError::Closed);
            }
            Ok(Err(e)) => return Err(P2pError::Io(e)),
            Err(_) => return Err(P2pError::Timeout(read_timeout)),
        }

        let len = u32::from_le_bytes(hdr) as usize;
        if len == 0 || len > self.max_frame_bytes {
            return Err(P2pError::FrameTooLarge {
                len,
                max: self.max_frame_bytes,
            });
        }

        let payload = tokio::time::timeout(
            read_timeout,
            FrameBody::default().read(&mut self.stream, len),
        )
        .await
        .map_err(|_| P2pError::Timeout(read_timeout))??;
        Ok(NetMessage::decode_payload(&payload)?)
    }

    /// Splits the connected [`P2pClient`] into independent cancel-safe read and write halves
    /// so full-duplex outbound gossip can run concurrently with inbound reads without ever
    /// cancelling `read_exact` mid-frame.
    #[must_use]
    pub fn into_split(self) -> (P2pReadHalf, P2pWriteHalf) {
        let (reader, writer) = self.stream.into_split();
        (
            P2pReadHalf {
                reader,
                max_frame_bytes: self.max_frame_bytes,
                hdr_buf: [0u8; 4],
                hdr_pos: 0,
                body: FrameBody::default(),
            },
            P2pWriteHalf {
                writer,
                node_id: self.node_id,
                handshake_generation: self.handshake_generation,
                max_frame_bytes: self.max_frame_bytes,
                blocks_only: self.blocks_only,
                topology_enabled: self.topology_enabled,
                bp_enabled: self.bp_enabled,
            },
        )
    }

    /// Sends a `handshake_message` advertising our current LIB and head block.
    pub async fn send_handshake(
        &mut self,
        chain_id: Checksum256,
        fork_db_root_num: u32,
        fork_db_root_id: Checksum256,
        fork_db_head_num: u32,
        fork_db_head_id: Checksum256,
        timeout: Duration,
    ) -> Result<(), P2pError> {
        self.handshake_generation = self.handshake_generation.saturating_add(1);
        let mut msg = if self.blocks_only {
            HandshakeMessage::new_light_client(
                chain_id,
                self.node_id,
                fork_db_root_num,
                fork_db_root_id,
                fork_db_head_num,
                fork_db_head_id,
                self.handshake_generation,
            )
        } else {
            HandshakeMessage::new_full_node(
                chain_id,
                self.node_id,
                fork_db_root_num,
                fork_db_root_id,
                fork_db_head_num,
                fork_db_head_id,
                self.handshake_generation,
            )
        };
        advertise_extensions(&mut msg.agent, self.topology_enabled, self.bp_enabled);
        self.send_message(&NetMessage::Handshake(Box::new(msg)), timeout)
            .await
    }

    /// Performs the initial Antelope P2P handshake and verifies the peer's `chain_id`.
    pub async fn handshake(
        &mut self,
        chain_id: Checksum256,
        fork_db_root_num: u32,
        fork_db_root_id: Checksum256,
        fork_db_head_num: u32,
        fork_db_head_id: Checksum256,
        timeout: Duration,
    ) -> Result<HandshakeMessage, P2pError> {
        self.send_handshake(
            chain_id,
            fork_db_root_num,
            fork_db_root_id,
            fork_db_head_num,
            fork_db_head_id,
            timeout,
        )
        .await?;

        // Peers may interleave `time_message` or `gossip_bp_peers_message` before or right
        // around their handshake reply; tolerate a bounded number of control frames.
        for _ in 0..16 {
            match self.recv_message(timeout).await? {
                NetMessage::Handshake(peer_hs) => {
                    if peer_hs.chain_id != chain_id {
                        return Err(P2pError::ChainIdMismatch {
                            expected: chain_id,
                            actual: peer_hs.chain_id,
                        });
                    }
                    return Ok(*peer_hs);
                }
                NetMessage::GoAway(ga) => {
                    return Err(P2pError::GoAway {
                        reason: ga.reason,
                        detail: ga.reason.as_str(),
                    });
                }
                NetMessage::Time(tm) if tm.org == 0 && tm.xmt != 0 => {
                    let _ = self.send_time_reply(&tm, timeout).await;
                }
                _ => continue,
            }
        }
        Err(P2pError::Protocol(
            "peer did not send handshake_message within 16 frames".to_owned(),
        ))
    }

    /// Sends a `sync_request_message` asking the peer to stream `[start_block..=end_block]`.
    pub async fn request_sync_blocks(
        &mut self,
        start_block: u32,
        end_block: u32,
        timeout: Duration,
    ) -> Result<(), P2pError> {
        let req = SyncRequestMessage {
            start_block,
            end_block,
        };
        self.send_message(&NetMessage::SyncRequest(req), timeout)
            .await
    }

    /// Sends a Post-Quantum Savanna finalizer vote frame (variant `14`).
    pub async fn send_pq_vote(
        &mut self,
        vote: &WirePqVoteMessage,
        timeout: Duration,
    ) -> Result<(), P2pError> {
        self.send_message(&NetMessage::PqVote(Box::new(vote.clone())), timeout)
            .await
    }

    /// Responds to a peer's `time_message` heartbeat to keep long sync sessions alive.
    pub async fn send_time_reply(
        &mut self,
        incoming: &TimeMessage,
        timeout: Duration,
    ) -> Result<(), P2pError> {
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_nanos()).unwrap_or(0))
            .unwrap_or(0);
        let reply = TimeMessage {
            org: incoming.xmt,
            rec: now_ns,
            xmt: now_ns,
            dst: 0,
        };
        self.send_message(&NetMessage::Time(reply), timeout).await
    }
}

/// Payload reader shared by inbound, outbound and pre-handshake connections.
/// The caller already checked the global frame ceiling. Larger frames must also pass
/// the variant-specific ceiling before we allocate space for their payload.
#[derive(Default)]
pub(crate) struct FrameBody {
    tag_prefix: [u8; 5], // maximum FC varuint32 tag length
    payload: Vec<u8>,
    pos: usize,
}

impl FrameBody {
    /// Retains progress across cancellation, including partial tag prefixes.
    pub(crate) async fn read(
        &mut self,
        reader: &mut (impl AsyncRead + Unpin),
        len: usize,
    ) -> Result<Vec<u8>, P2pError> {
        use crate::topology::wire::MAX_TOPOLOGY_REPORT_BYTES;
        if self.payload.is_empty() {
            if len > MAX_TOPOLOGY_REPORT_BYTES {
                loop {
                    if let Some((tag, _)) =
                        NetMessage::peek_payload_tag(&self.tag_prefix[..self.pos])
                    {
                        let max = match tag {
                            15 => MAX_TOPOLOGY_REPORT_BYTES,
                            16 => crate::bp_peering::transport::MAX_BP_FRAME_BYTES,
                            _ => usize::MAX,
                        };
                        if len > max {
                            return Err(P2pError::FrameTooLarge { len, max });
                        }
                        break;
                    }
                    let n = reader.read(&mut self.tag_prefix[self.pos..]).await?;
                    if n == 0 {
                        return Err(P2pError::Closed);
                    }
                    self.pos += n;
                }
            }
            self.payload.resize(len, 0);
            self.payload[..self.pos].copy_from_slice(&self.tag_prefix[..self.pos]);
        }
        while self.pos < len {
            let n = reader.read(&mut self.payload[self.pos..]).await?;
            if n == 0 {
                return Err(P2pError::Closed);
            }
            self.pos += n;
        }
        self.pos = 0;
        Ok(std::mem::take(&mut self.payload))
    }
}

/// Cancel-safe, timeout-resumable reader half of a split [`P2pClient`].
///
/// Stores partial header/payload progress inside the struct so that a `P2pError::Timeout` or
/// `tokio::select!` cancellation mid-frame never drops bytes or desynchronizes TCP framing.
pub struct P2pReadHalf {
    reader: OwnedReadHalf,
    max_frame_bytes: usize,
    hdr_buf: [u8; 4],
    hdr_pos: usize,
    body: FrameBody,
}

impl P2pReadHalf {
    pub(crate) fn set_frame_limit(&mut self, max: usize) {
        self.max_frame_bytes = max;
    }

    /// Receives the next length-prefixed P2P frame, returning both the decoded [`NetMessage`] and
    /// its raw unframed payload bytes (`[varuint32 tag][body]`).
    pub async fn recv_message_with_raw(
        &mut self,
        read_timeout: Duration,
    ) -> Result<(NetMessage, Vec<u8>), P2pError> {
        let payload = self.recv_frame_payload(read_timeout).await?;
        let decoded = NetMessage::decode_payload(&payload)?;
        Ok((decoded, payload))
    }

    /// Receives the next length-prefixed P2P frame without decoding it, returning its raw
    /// unframed payload (`[varuint32 tag][body]`). Lets the caller look at the tag first and
    /// bound the cost of decoding (PRR-050) before calling [`NetMessage::decode_payload`].
    /// Cancel-safe in the same way as [`Self::recv_message_with_raw`].
    pub async fn recv_frame_payload(
        &mut self,
        read_timeout: Duration,
    ) -> Result<Vec<u8>, P2pError> {
        let deadline = tokio::time::Instant::now() + read_timeout;

        while self.hdr_pos < 4 {
            let n = match tokio::time::timeout_at(
                deadline,
                self.reader.read(&mut self.hdr_buf[self.hdr_pos..]),
            )
            .await
            {
                Ok(Ok(0)) => return Err(P2pError::Closed),
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(P2pError::Io(e)),
                Err(_) => return Err(P2pError::Timeout(read_timeout)),
            };
            self.hdr_pos += n;
        }

        let len = u32::from_le_bytes(self.hdr_buf) as usize;
        if len == 0 || len > self.max_frame_bytes {
            self.hdr_pos = 0;
            self.body = FrameBody::default();
            return Err(P2pError::FrameTooLarge {
                len,
                max: self.max_frame_bytes,
            });
        }

        let payload = tokio::time::timeout_at(deadline, self.body.read(&mut self.reader, len))
            .await
            .map_err(|_| P2pError::Timeout(read_timeout))??;
        self.hdr_pos = 0;
        Ok(payload)
    }
}

/// Writer half of a split [`P2pClient`] supporting outbound [`NetMessage`] and pre-framed gossip.
pub struct P2pWriteHalf {
    writer: OwnedWriteHalf,
    node_id: Checksum256,
    handshake_generation: i16,
    max_frame_bytes: usize,
    blocks_only: bool,
    topology_enabled: bool,
    bp_enabled: bool,
}

impl P2pWriteHalf {
    /// Sends a follow-up `handshake_message` advertising our updated LIB and head block so
    /// Spring `net_plugin` promotes this connection from catch-up sync into live push mode.
    pub async fn send_handshake(
        &mut self,
        chain_id: Checksum256,
        fork_db_root_num: u32,
        fork_db_root_id: Checksum256,
        fork_db_head_num: u32,
        fork_db_head_id: Checksum256,
        timeout: Duration,
    ) -> Result<(), P2pError> {
        self.handshake_generation = self.handshake_generation.saturating_add(1);
        let mut msg = if self.blocks_only {
            HandshakeMessage::new_light_client(
                chain_id,
                self.node_id,
                fork_db_root_num,
                fork_db_root_id,
                fork_db_head_num,
                fork_db_head_id,
                self.handshake_generation,
            )
        } else {
            HandshakeMessage::new_full_node(
                chain_id,
                self.node_id,
                fork_db_root_num,
                fork_db_root_id,
                fork_db_head_num,
                fork_db_head_id,
                self.handshake_generation,
            )
        };
        advertise_extensions(&mut msg.agent, self.topology_enabled, self.bp_enabled);
        self.send_message(&NetMessage::Handshake(Box::new(msg)), timeout)
            .await
    }
    /// Sends a pre-framed `[u32 LE len][payload]` wire frame.
    pub async fn send_raw_frame(
        &mut self,
        frame: &[u8],
        write_timeout: Duration,
    ) -> Result<(), P2pError> {
        if frame.len() < 5 || frame.len() - 4 > self.max_frame_bytes {
            return Err(P2pError::FrameTooLarge {
                len: frame.len().saturating_sub(4),
                max: self.max_frame_bytes,
            });
        }
        tokio::time::timeout(write_timeout, self.writer.write_all(frame))
            .await
            .map_err(|_| P2pError::Timeout(write_timeout))??;
        tokio::time::timeout(write_timeout, self.writer.flush())
            .await
            .map_err(|_| P2pError::Timeout(write_timeout))??;
        Ok(())
    }

    /// Encodes and sends one [`NetMessage`] frame.
    pub async fn send_message(
        &mut self,
        msg: &NetMessage,
        write_timeout: Duration,
    ) -> Result<(), P2pError> {
        let payload = msg.encode_payload()?;
        if payload.is_empty() || payload.len() > self.max_frame_bytes {
            return Err(P2pError::FrameTooLarge {
                len: payload.len(),
                max: self.max_frame_bytes,
            });
        }
        let len_u32 = u32::try_from(payload.len()).map_err(|_| P2pError::FrameTooLarge {
            len: payload.len(),
            max: self.max_frame_bytes,
        })?;
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&len_u32.to_le_bytes());
        frame.extend_from_slice(&payload);
        self.send_raw_frame(&frame, write_timeout).await
    }

    /// Sends a `sync_request_message` for `[start_block ..= end_block]`.
    pub async fn request_sync_blocks(
        &mut self,
        start_block: u32,
        end_block: u32,
        timeout: Duration,
    ) -> Result<(), P2pError> {
        self.send_message(
            &NetMessage::SyncRequest(SyncRequestMessage {
                start_block,
                end_block,
            }),
            timeout,
        )
        .await
    }

    /// Initiates a Spring-compatible `time_message` keepalive ping (`org = 0, xmt = now_ns`),
    /// returning the origin nanosecond timestamp so the reader half can measure live RTT on pong.
    pub async fn send_time_ping(&mut self, timeout: Duration) -> Result<i64, P2pError> {
        let now_ns = current_unix_ns().max(1);
        self.send_message(
            &NetMessage::Time(TimeMessage {
                org: 0,
                rec: 0,
                xmt: now_ns,
                dst: 0,
            }),
            timeout,
        )
        .await?;
        Ok(now_ns)
    }

    /// Replies to an incoming peer-initiated [`TimeMessage`] (`org == 0`).
    pub async fn send_time_reply(
        &mut self,
        incoming: &TimeMessage,
        timeout: Duration,
    ) -> Result<(), P2pError> {
        let now_ns = current_unix_ns();
        self.send_message(
            &NetMessage::Time(TimeMessage {
                org: incoming.xmt,
                rec: now_ns,
                xmt: now_ns,
                dst: 0,
            }),
            timeout,
        )
        .await
    }
}

fn current_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(0))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;
    use tokio::net::TcpListener;

    #[test]
    fn handshake_message_fc_roundtrip() {
        let chain_id = Checksum256::from([0x11; 32]);
        let node_id = Checksum256::from([0x22; 32]);
        let root_id = Checksum256::from([0x33; 32]);
        let head_id = Checksum256::from([0x44; 32]);
        let hs =
            HandshakeMessage::new_light_client(chain_id, node_id, 100, root_id, 105, head_id, 1);
        let payload = NetMessage::Handshake(Box::new(hs.clone()))
            .encode_payload()
            .expect("encode handshake");
        assert_eq!(payload[0], 0, "handshake variant index must be 0");
        let decoded = NetMessage::decode_payload(&payload).expect("decode handshake");
        assert_eq!(decoded, NetMessage::Handshake(Box::new(hs)));
    }

    #[test]
    fn go_away_reason_is_4_byte_le_enum() {
        let ga = GoAwayMessage {
            reason: GoAwayReason::WrongChain,
            node_id: Checksum256::from([0xAB; 32]),
        };
        let payload = NetMessage::GoAway(ga).encode_payload().expect("encode");
        // 1 byte variant tag (2) + 4 bytes u32 LE reason (3) + 32 bytes node_id = 37 bytes
        assert_eq!(payload.len(), 37);
        assert_eq!(&payload[0..5], &[2, 3, 0, 0, 0]);
        let decoded = NetMessage::decode_payload(&payload).expect("decode");
        assert_eq!(decoded, NetMessage::GoAway(ga));
    }

    #[test]
    fn sync_request_and_notice_roundtrip() {
        let sr = SyncRequestMessage {
            start_block: 458_493_548,
            end_block: 458_493_599,
        };
        let payload = NetMessage::SyncRequest(sr).encode_payload().unwrap();
        assert_eq!(payload.len(), 9);
        assert_eq!(payload[0], 6);
        assert_eq!(
            NetMessage::decode_payload(&payload).unwrap(),
            NetMessage::SyncRequest(sr)
        );

        let notice = NoticeMessage {
            known_trx: SelectIds {
                mode: IdListMode::None,
                pending: 0,
                ids: vec![],
            },
            known_blocks: SelectIds {
                mode: IdListMode::Normal,
                pending: 1,
                ids: vec![Checksum256::from([0x77; 32])],
            },
        };
        let np = NetMessage::Notice(notice.clone()).encode_payload().unwrap();
        assert_eq!(np[0], 4);
        assert_eq!(
            NetMessage::decode_payload(&np).unwrap(),
            NetMessage::Notice(notice)
        );
    }

    #[test]
    fn signed_block_decodes_header_skips_receipts_and_extracts_extensions() {
        let header = SignedBlockHeader {
            header: BlockHeader {
                timestamp: BlockSlot::new(123_456),
                producer: Name::from_str("eosio").unwrap(),
                confirmed: 0,
                previous: Checksum256::from([0x01; 32]),
                transaction_mroot: Checksum256::ZERO,
                action_mroot: Checksum256::ZERO,
                schedule_version: 1 << 31,
                new_producers: None,
                header_extensions: vec![Extension {
                    kind: 2,
                    data: vec![0xAA, 0xBB],
                }],
            },
            producer_signature: WireSignature::K1([0x1F; 65]),
        };

        let mut w = FcWriter::new();
        w.write_varuint32(7); // net_message::signed_block
        header.fc_encode(&mut w).unwrap();

        // 2 transaction receipts: one tx_id (variant 0), one packed_transaction (variant 1)
        w.write_varuint32(2);
        // Receipt 0: tx_id
        w.write_u8(0); // executed
        100u32.fc_encode(&mut w).unwrap();
        w.write_varuint32(12);
        w.write_varuint32(0); // variant 0: tx_id
        Checksum256::from([0x99; 32]).fc_encode(&mut w).unwrap();
        // Receipt 1: packed_transaction
        w.write_u8(0);
        250u32.fc_encode(&mut w).unwrap();
        w.write_varuint32(24);
        w.write_varuint32(1); // variant 1: packed_transaction
        vec![WireSignature::K1([0x20; 65])]
            .fc_encode(&mut w)
            .unwrap();
        w.write_u8(0); // compression::none
        w.write_bytes(&[]).unwrap(); // packed_context_free_data
        w.write_bytes(&[1, 2, 3, 4, 5]).unwrap(); // packed_trx

        // block_extensions: 1 QC extension (ID 3)
        let ext = Extension {
            kind: 3,
            data: vec![0xDE, 0xAD, 0xBE, 0xEF],
        };
        vec![ext.clone()].fc_encode(&mut w).unwrap();

        let decoded = NetMessage::decode_payload(w.as_slice()).expect("decode signed_block");
        match decoded {
            NetMessage::SignedBlock(sb) => {
                assert_eq!(sb.header, header);
                assert_eq!(sb.transaction_count, 2);
                assert_eq!(sb.block_extensions, vec![ext]);
            }
            other => panic!("expected SignedBlock, got {other:?}"),
        }
    }

    /// PRR-050: a `signed_block` frame with ~1M empty header or block extensions (a few MB on
    /// the wire, ~35 MB decoded) is rejected while decoding; a small valid count still decodes.
    #[test]
    fn prr050_signed_block_extension_counts_are_capped_before_allocation() {
        fn frame(header_exts: u32, block_exts: u32) -> Vec<u8> {
            let mut w = FcWriter::new();
            w.write_varuint32(7); // net_message::signed_block
            BlockSlot::new(1).fc_encode(&mut w).unwrap();
            Name::from_str("eosio").unwrap().fc_encode(&mut w).unwrap();
            0u16.fc_encode(&mut w).unwrap();
            Checksum256::from([0x01; 32]).fc_encode(&mut w).unwrap();
            Checksum256::ZERO.fc_encode(&mut w).unwrap();
            Checksum256::ZERO.fc_encode(&mut w).unwrap();
            (1u32 << 31).fc_encode(&mut w).unwrap();
            w.write_u8(0); // new_producers: none
            w.write_varuint32(header_exts);
            for _ in 0..header_exts {
                0u16.fc_encode(&mut w).unwrap();
                w.write_varuint32(0);
            }
            WireSignature::K1([0x1F; 65]).fc_encode(&mut w).unwrap();
            w.write_varuint32(0); // no transactions
            w.write_varuint32(block_exts);
            for _ in 0..block_exts {
                0u16.fc_encode(&mut w).unwrap();
                w.write_varuint32(0);
            }
            w.as_slice().to_vec()
        }

        let ok = NetMessage::decode_payload(&frame(3, 2)).expect("small extension counts decode");
        match ok {
            NetMessage::SignedBlock(sb) => {
                assert_eq!(sb.header.header.header_extensions.len(), 3);
                assert_eq!(sb.block_extensions.len(), 2);
            }
            other => panic!("expected SignedBlock, got {other:?}"),
        }
        let at_cap = frame(
            MAX_P2P_HEADER_EXTENSIONS as u32,
            MAX_P2P_BLOCK_EXTENSIONS as u32,
        );
        assert!(NetMessage::decode_payload(&at_cap).is_ok());

        let flood = 1_000_000u32;
        for (h, b) in [
            (flood, 0),
            (0, flood),
            (MAX_P2P_HEADER_EXTENSIONS as u32 + 1, 0),
        ] {
            let payload = frame(h, b);
            assert!(payload.len() <= DEFAULT_MAX_FRAME_BYTES);
            match NetMessage::decode_payload(&payload) {
                Err(CodecError::ArrayTooLarge { len }) => assert_eq!(len, h.max(b) as usize),
                other => panic!("expected ArrayTooLarge for {h}/{b} extensions, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn p2p_client_rejects_oversized_frame_sb06() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            // Advertise a 32 MiB frame exceeding our 1024-byte SB-06 test cap.
            let huge_len: u32 = 32 * 1024 * 1024;
            sock.write_all(&huge_len.to_le_bytes()).await.unwrap();
            sock.flush().await.unwrap();
        });

        let mut client = P2pClient::connect(
            &addr.to_string(),
            Checksum256::ZERO,
            Duration::from_secs(2),
            1024,
        )
        .await
        .unwrap();

        let err = client
            .recv_message(Duration::from_secs(2))
            .await
            .expect_err("oversized frame must be rejected");
        assert!(matches!(
            err,
            P2pError::FrameTooLarge {
                len: 33_554_432,
                max: 1024
            }
        ));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn p2p_time_ping_and_reply_round_trip_matches_spring_protocol() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let peer = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut peer_client = P2pClient {
                stream: sock,
                peer_addr: "127.0.0.1:0".to_owned(),
                node_id: Checksum256::from_bytes([0x22; 32]),
                max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
                handshake_generation: 0,
                blocks_only: true,
                topology_enabled: false,
                bp_enabled: false,
            };
            let msg = peer_client
                .recv_message(Duration::from_secs(2))
                .await
                .expect("receive time ping");
            match msg {
                NetMessage::Time(tm) => {
                    assert_eq!(tm.org, 0, "ping must carry org == 0");
                    assert!(tm.xmt > 0, "ping must carry non-zero xmt");
                    peer_client
                        .send_time_reply(&tm, Duration::from_secs(2))
                        .await
                        .expect("send time pong");
                }
                other => panic!("expected Time ping, got {other:?}"),
            }
        });

        let client = P2pClient::connect(
            &addr.to_string(),
            Checksum256::ZERO,
            Duration::from_secs(2),
            DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .unwrap();
        let (mut rx, mut tx) = client.into_split();
        let org_ns = tx
            .send_time_ping(Duration::from_secs(2))
            .await
            .expect("send time ping");
        assert!(org_ns > 0);

        let reply = rx
            .recv_message_with_raw(Duration::from_secs(2))
            .await
            .expect("receive time pong")
            .0;
        match reply {
            NetMessage::Time(pong) => {
                assert_eq!(pong.org, org_ns, "pong.org must echo ping.xmt");
                assert!(pong.xmt > 0);
                assert!(pong.rec > 0);
            }
            other => panic!("expected Time pong, got {other:?}"),
        }
        peer.await.unwrap();
    }

    /// The tag peek reports how many bytes the tag took, so the body is sliced after the tag
    /// as it was encoded (a non-canonical tag is longer than one byte), and a decoded block is
    /// re-packed canonically whatever lengths the wire used.
    #[tokio::test]
    async fn frame_body_observes_topology_and_ordinary_size_boundaries() {
        use crate::topology::wire::MAX_TOPOLOGY_REPORT_BYTES as LIMIT;
        let mut body = FrameBody::default();
        let mut bytes = vec![0x31; LIMIT];
        bytes[0] = 15;
        assert_eq!(
            body.read(&mut bytes.as_slice(), LIMIT).await.unwrap(),
            bytes
        );

        // At the next byte above the limit, receiving just the tag settles the
        // frame size decision, whether FC encoded it in one or two bytes.
        for mut tag in [&[15][..], &[0x8f, 0][..]] {
            assert!(matches!(
                body.read(&mut tag, LIMIT + 1).await,
                Err(P2pError::FrameTooLarge { len, max: LIMIT }) if len == LIMIT + 1
            ));
            assert_eq!(body.payload.capacity(), 0);
            body = FrameBody::default();
        }

        bytes[0] = 7;
        bytes.push(0x42);
        assert_eq!(
            body.read(&mut bytes.as_slice(), LIMIT + 1).await.unwrap(),
            bytes
        );
    }

    #[tokio::test]
    async fn frame_body_resumes_partial_fc_tag_and_partial_body() {
        let len = crate::topology::wire::MAX_TOPOLOGY_REPORT_BYTES + 1;
        let (mut write, mut read) = tokio::io::duplex(len);
        let mut body = FrameBody::default();
        let mut bytes = vec![0x42; len];
        bytes[..2].copy_from_slice(&[0x87, 0]); // Spring-compatible encoding of signed_block
        for part in [&bytes[..1], &bytes[1..12]] {
            write.write_all(part).await.unwrap();
            tokio::select! {
                biased;
                _ = body.read(&mut read, len) => panic!("partial frame unexpectedly finished"),
                _ = std::future::ready(()) => {}
            }
        }
        write.write_all(&bytes[12..]).await.unwrap();
        assert_eq!(body.read(&mut read, len).await.unwrap(), bytes);
    }

    #[test]
    fn peek_payload_tag_reports_the_encoded_tag_length_and_blocks_repack_canonically() {
        assert_eq!(NetMessage::peek_payload_tag(&[7, 1, 2]), Some((7, 1)));
        assert_eq!(NetMessage::peek_payload_tag(&[0x87, 0x00, 1]), Some((7, 2)));
        assert_eq!(
            NetMessage::peek_payload_tag(&[0x87, 0x80, 0x80, 0x80, 0x00, 9]),
            Some((7, 5))
        );
        assert_eq!(NetMessage::peek_payload_tag(&[]), None);
        assert_eq!(NetMessage::peek_payload_tag(&[0x87]), None);

        let block = antelope_primitives::SignedBlock {
            signed_header: antelope_primitives::SignedBlockHeader {
                header: BlockHeader {
                    timestamp: BlockSlot::new(10),
                    producer: Name::from_str("eosio").unwrap(),
                    confirmed: 0,
                    previous: Checksum256::from_bytes([3; 32]),
                    transaction_mroot: Checksum256::ZERO,
                    action_mroot: Checksum256::ZERO,
                    schedule_version: 1,
                    new_producers: None,
                    header_extensions: Vec::new(),
                },
                producer_signature: WireSignature::K1([0x1F; 65]),
            },
            transactions: Vec::new(),
            block_extensions: Vec::new(),
        };
        let canonical = block.to_fc_bytes().unwrap();
        // `header_extensions` count 0 as 0x80 0x00, `transactions` count 0 as 0x80 0x80 0x00.
        let header_len = canonical.len() - 2 - 1 - 66;
        assert_eq!(canonical[header_len], 0, "header_extensions count");
        let mut wire = canonical[..header_len].to_vec();
        wire.extend_from_slice(&[0x80, 0x00]);
        wire.extend_from_slice(&canonical[header_len + 1..canonical.len() - 2]);
        wire.extend_from_slice(&[0x80, 0x80, 0x00, 0x00]);
        let mut payload = vec![0x87, 0x00];
        payload.extend_from_slice(&wire);
        let (tag, tag_len) = NetMessage::peek_payload_tag(&payload).unwrap();
        assert_eq!((tag, tag_len), (7, 2));
        let NetMessage::SignedBlock(decoded) = NetMessage::decode_payload(&payload).unwrap() else {
            panic!("not a block");
        };
        let (bytes, differed) =
            canonical_signed_block_bytes(&payload[tag_len..], &decoded).unwrap();
        assert!(differed);
        assert_eq!(bytes, canonical);
        let (bytes, differed) = canonical_signed_block_bytes(&canonical, &decoded).unwrap();
        assert!(!differed);
        assert_eq!(bytes, canonical);
    }

    #[test]
    fn outbound_reconnect_backoff_schedule_caps_at_60s_and_resets_after_handshake() {
        let mut backoff = OutboundReconnectBackoff::new(Duration::ZERO);
        assert_eq!(backoff.consecutive_failures(), 0);
        assert_eq!(backoff.on_failure(), Duration::from_secs(5));
        assert_eq!(backoff.on_failure(), Duration::from_secs(10));
        assert_eq!(backoff.on_failure(), Duration::from_secs(20));
        assert_eq!(backoff.on_failure(), Duration::from_secs(40));
        assert_eq!(backoff.on_failure(), Duration::from_secs(60));
        assert_eq!(backoff.on_failure(), Duration::from_secs(60));
        assert_eq!(backoff.consecutive_failures(), 6);

        // After a successful handshake, backoff resets cleanly to 5s.
        backoff.reset();
        assert_eq!(backoff.consecutive_failures(), 0);
        assert_eq!(backoff.on_failure(), Duration::from_secs(5));
        assert_eq!(backoff.on_failure(), Duration::from_secs(10));

        // Deterministic jitter is added up to the 60s cap without exceeding max.
        let mut jittered = OutboundReconnectBackoff::new(Duration::from_millis(350));
        assert_eq!(jittered.on_failure(), Duration::from_millis(5_350));
        assert_eq!(jittered.on_failure(), Duration::from_millis(10_350));
        assert_eq!(jittered.on_failure(), Duration::from_millis(20_350));
        assert_eq!(jittered.on_failure(), Duration::from_millis(40_350));
        assert_eq!(jittered.on_failure(), Duration::from_secs(60));
    }

    #[test]
    fn advertised_protocol_version_matches_spring_1_2_2_and_decodes_v12_peers() {
        assert_eq!(PROTO_VERSION_MAX, 11);
        assert_eq!(LIGHT_CLIENT_NETWORK_VERSION, NET_VERSION_BASE + 11);
        assert_eq!(LIGHT_CLIENT_NETWORK_VERSION, 0x04c0);

        let mut hs = HandshakeMessage::new_full_node(
            Checksum256::ZERO,
            Checksum256::ZERO,
            0,
            Checksum256::ZERO,
            0,
            Checksum256::ZERO,
            1,
        );
        assert_eq!(hs.protocol_version(), 11);

        // Peers advertising v12 (`trx_notice`) are still decoded cleanly.
        hs.network_version = NET_VERSION_BASE + 12;
        assert_eq!(hs.protocol_version(), 12);
    }
}
